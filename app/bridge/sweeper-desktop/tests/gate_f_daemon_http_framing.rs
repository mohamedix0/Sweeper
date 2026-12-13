//! Gate F daemon HTTP framing (#192): externally visible behaviour of the
//! loopback daemon's request framing (chunked transfer coding,
//! `Content-Length` handling, header caps, and EOF truncation). Extracted
//! from `gate_f_daemon_pairing.rs` unchanged apart from sharing its
//! fixtures through `common::daemon_pairing`.

mod common;

use common::*;
use sweeper_desktop::commands_impl;

#[test]
fn chunked_initialize_and_redeem_requests_are_decoded() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Chunked Host".to_string()).expect("create");
    // A second pairing supplies the credential initialize now requires
    // (#200), leaving the first code for the chunked redeem below.
    let auth_created =
        commands_impl::create_pairing(&fx.state, "Chunked Auth".to_string()).expect("create auth");
    let (status, redeemed) = redeem_code(fx.addr, &auth_created.code);
    assert_eq!(status, 200, "auth redeem body: {redeemed}");
    let credential = redeemed["credential"].as_str().expect("credential");

    let init_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    })
    .to_string();
    let init_request = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {credential}\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n{}",
        chunked_body(&init_body, 10)
    );
    let (status, raw) = http_raw_request(fx.addr, init_request.as_bytes(), false);
    assert_eq!(status, 200, "chunked initialize must succeed: {raw}");
    let parsed: serde_json::Value = serde_json::from_str(&raw).expect("initialize JSON");
    assert_eq!(
        parsed["result"]["protocolVersion"], "2025-11-25",
        "chunked initialize must reach handle_mcp as JSON"
    );

    let redeem_body = serde_json::json!({ "code": created.code }).to_string();
    let redeem_request = format!(
        "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n{}",
        chunked_body(&redeem_body, 6)
    );
    let (status, raw) = http_raw_request(fx.addr, redeem_request.as_bytes(), false);
    assert_eq!(status, 200, "chunked redeem must succeed: {raw}");
    let parsed: serde_json::Value = serde_json::from_str(&raw).expect("redeem JSON");
    assert_eq!(parsed["principal_name"], "Chunked Host");
}

#[test]
fn chunked_body_over_cap_is_rejected_without_waiting_for_data() {
    let fx = make_fixture();
    // One chunk declaring more than the 64 KiB decoded cap: the daemon must
    // fail fast on the size line alone, not buffer or await the data.
    let request = format!(
        "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
        64 * 1024 + 1
    );
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
    assert_eq!(
        status, 400,
        "oversized chunked body must be rejected: {raw}"
    );
}

#[test]
fn chunk_size_line_limit_is_enforced_on_the_completed_line() {
    let fx = make_fixture();
    let headers = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    // Exactly at the 8192-byte chunk-size line limit (`0;<extension>`):
    // the terminating zero chunk decodes to an empty body, which routes to
    // a JSON-RPC method-not-found rather than a framing error.
    let at_limit_line = format!("0;{}", "x".repeat(8192 - 2));
    let request = format!("{headers}{at_limit_line}\r\n\r\n");
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
    assert_eq!(
        status, 200,
        "8192-byte chunk-size line must be accepted: {raw}"
    );

    // One byte over the limit: the completed line must be rejected no
    // matter how the daemon's 4096-byte reads segment its arrival.
    let over_limit_line = format!("0;{}", "x".repeat(8193 - 2));
    let request = format!("{headers}{over_limit_line}\r\n\r\n");
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
    assert_eq!(
        status, 400,
        "8193-byte chunk-size line must be rejected: {raw}"
    );
    assert!(
        raw.contains("invalid chunked body"),
        "over-limit chunk-size line must be a framing error: {raw}"
    );
}

#[test]
fn eof_before_declared_length_fails_closed_and_code_survives() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Truncated Host".to_string()).expect("create");
    let body = serde_json::json!({ "code": created.code }).to_string();
    // Declare one byte more than the complete JSON body, then half-close:
    // the incomplete request must be a framing error, never dispatched.
    let request = format!(
        "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len() + 1,
        body
    );
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), true);
    assert_eq!(status, 400, "EOF before declared length must fail: {raw}");

    // The truncated attempt must not have consumed the one-time code.
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "code must survive the truncated request: {redeemed}"
    );
    assert_eq!(redeemed["principal_name"], "Truncated Host");
}

#[test]
fn invalid_content_length_fails_closed_without_dispatching() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Framing Host".to_string()).expect("create");
    let body = serde_json::json!({ "code": created.code }).to_string();

    for bogus in ["abc", "-1", "12x", "99999999999999999999999999"] {
        let request = format!(
            "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
             Content-Length: {bogus}\r\nConnection: close\r\n\r\n{body}"
        );
        let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
        assert_eq!(
            status, 400,
            "invalid Content-Length {bogus:?} must be a framing error: {raw}"
        );
    }

    // None of the malformed attempts dispatched: the code still redeems.
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "code must survive invalid Content-Length attempts: {redeemed}"
    );
    assert_eq!(redeemed["principal_name"], "Framing Host");
}

#[test]
fn header_block_cap_applies_to_chunk_containing_terminator() {
    let fx = make_fixture();
    // Build a header block whose total length (terminator included) is
    // exactly `total`, then append no body (Content-Length: 0).
    let build = |total: usize| -> Vec<u8> {
        let prefix = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: ";
        let suffix = "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let pad_len = total - prefix.len() - suffix.len();
        format!("{prefix}{}{suffix}", "x".repeat(pad_len)).into_bytes()
    };

    // Exactly at the 16 KiB cap: accepted and routed (the empty body is a
    // JSON-RPC parse error over HTTP 200).
    let (status, raw) = http_raw_request(fx.addr, &build(16 * 1024), false);
    assert_eq!(
        status, 200,
        "header block at the 16 KiB cap must be accepted: {raw}"
    );

    // One byte over: the chunk carrying the terminator crosses the cap, so
    // the accumulated header block must still be rejected.
    let (status, raw) = http_raw_request(fx.addr, &build(16 * 1024 + 1), false);
    assert_eq!(
        status, 400,
        "header block one byte over the cap must be rejected: {raw}"
    );
    assert!(
        raw.contains("headers too large"),
        "over-cap header block must be a framing error: {raw}"
    );
}

#[test]
fn conflicting_content_length_is_rejected_and_code_survives() {
    let fx = make_fixture();
    let created = commands_impl::create_pairing(&fx.state, "Duplicate Length Host".to_string())
        .expect("create pairing");
    let body = serde_json::json!({ "code": created.code }).to_string();

    // Conflicting lengths, identical duplicates, and the reverse order are
    // all ambiguous framing: the daemon must fail closed with 400 before
    // dispatch, never let the last field silently win.
    for lengths in [
        (1usize, body.len()),
        (body.len(), 1usize),
        (body.len(), body.len()),
    ] {
        let request = format!(
            "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Content-Length: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            lengths.0, lengths.1
        );
        let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
        assert_eq!(
            status, 400,
            "duplicate Content-Length {:?} must be rejected: {raw}",
            lengths
        );
    }

    // None of the ambiguous attempts consumed the one-time code.
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "code must survive duplicate-length attempts: {redeemed}"
    );
    assert_eq!(redeemed["principal_name"], "Duplicate Length Host");
}

#[test]
fn unsupported_transfer_coding_anywhere_is_rejected_501_and_code_survives() {
    let fx = make_fixture();
    let created = commands_impl::create_pairing(&fx.state, "Transfer Host".to_string())
        .expect("create pairing");
    let body = serde_json::json!({ "code": created.code }).to_string();

    // RFC 9112 §6.1 recommends 501 Not Implemented for unsupported transfer
    // codings, but §6.3 requires 400 plus connection closure when a present
    // Transfer-Encoding's final coding is not `chunked` (that framing check
    // runs first). This daemon implements exactly one coding (`chunked`), so
    // a sole `[chunked]` coding is the only supported Transfer-Encoding.
    //
    // Unsupported codings FOLLOWED BY a final `chunked` are 501: they carry
    // a genuinely chunked body here, so accepting them would decode and
    // redeem while silently ignoring the preceding coding — rejection must
    // happen before dispatch for the code to survive.
    for transfer_encoding in ["unknown, chunked", "gzip, chunked"] {
        let request = format!(
            "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Transfer-Encoding: {transfer_encoding}\r\nConnection: close\r\n\r\n{}",
            chunked_body(&body, 6)
        );
        let raw = http_raw_full_response(fx.addr, request.as_bytes(), false);
        assert!(
            raw.starts_with("HTTP/1.1 501 Not Implemented\r\n"),
            "Transfer-Encoding {transfer_encoding:?} must be 501 with the standard reason phrase: {raw}"
        );
        assert!(
            raw.contains("\r\nConnection: close\r\n"),
            "501 must carry Connection: close semantics: {raw}"
        );
        assert!(
            raw.contains("unsupported transfer-encoding"),
            "501 must carry the fixed sanitized reason: {raw}"
        );
    }

    // A present Transfer-Encoding whose final coding is not `chunked` is a
    // framing error (400, RFC 9112 §6.3 — checked FIRST, before the 501
    // unsupported-coding rule), even when a matching Content-Length would
    // otherwise let the plaintext body through to redemption. `, gzip`
    // pins that ignoring empty elements does not redeem a non-chunked final
    // coding, and the empty-only values pin that a field with no nonempty
    // coding at all likewise has no final `chunked`.
    for transfer_encoding in ["gzip", "chunked, gzip", "identity", ", gzip", "", ","] {
        let request = format!(
            "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Transfer-Encoding: {transfer_encoding}\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        );
        let raw = http_raw_full_response(fx.addr, request.as_bytes(), false);
        assert!(
            raw.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "Transfer-Encoding {transfer_encoding:?} without final chunked must be 400: {raw}"
        );
        assert!(
            raw.contains("\r\nConnection: close\r\n"),
            "400 must carry Connection: close semantics: {raw}"
        );
    }

    // The same final-coding rule applies WITHOUT any Content-Length: a sole
    // non-`chunked` coding (`gzip` alone) is a 400 framing error (RFC 9112
    // §6.3) with connection closure, never a 501 for the coding alone — a
    // parser gated on the presence of Content-Length would wrongly pass
    // every case above yet fail this one. The plaintext body must not be
    // dispatched either (the code-survival check below covers the state).
    let request = format!(
        "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Transfer-Encoding: gzip\r\nConnection: close\r\n\r\n{body}"
    );
    let raw = http_raw_full_response(fx.addr, request.as_bytes(), false);
    assert!(
        raw.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "Transfer-Encoding: gzip without Content-Length must be 400: {raw}"
    );
    assert!(
        raw.contains("\r\nConnection: close\r\n"),
        "400 without Content-Length must carry Connection: close semantics: {raw}"
    );
    assert!(
        raw.contains("transfer-encoding missing final chunked coding"),
        "400 without Content-Length must carry the fixed reason: {raw}"
    );

    // The rejected attempts must not have consumed the one-time code.
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "code must survive unsupported transfer codings: {redeemed}"
    );
    assert_eq!(redeemed["principal_name"], "Transfer Host");
}

#[test]
fn multiple_transfer_encoding_fields_with_unsupported_coding_are_rejected_501() {
    let fx = make_fixture();
    let created = commands_impl::create_pairing(&fx.state, "Multi Transfer Host".to_string())
        .expect("create pairing");
    let body = serde_json::json!({ "code": created.code }).to_string();

    // Codings accumulate across ALL Transfer-Encoding fields: an unsupported
    // coding in an earlier field is not absolved by a later `chunked` field
    // (and a duplicated `chunked` is not the sole supported coding). Cases
    // ending in `chunked` carry a chunked body, so anything short of
    // pre-dispatch rejection would redeem the code.
    for (first, second) in [
        ("gzip", "chunked"),
        ("unknown", "chunked"),
        ("chunked", "chunked"),
    ] {
        let request = format!(
            "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Transfer-Encoding: {first}\r\nTransfer-Encoding: {second}\r\n\
             Connection: close\r\n\r\n{}",
            chunked_body(&body, 6)
        );
        let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
        assert_eq!(
            status, 501,
            "Transfer-Encoding fields {first:?} + {second:?} must be 501 before dispatch: {raw}"
        );
    }

    // An unsupported final coding in a later field is instead a framing
    // error: the accumulated list's final coding is not `chunked`, so the
    // RFC 9112 §6.3 400 rule (checked first) fires, even over a matching
    // Content-Length plaintext body.
    let request = format!(
        "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
    assert_eq!(
        status, 400,
        "Transfer-Encoding fields \"chunked\" + \"gzip\" must be 400: {raw}"
    );

    // None of the rejected attempts consumed the one-time code.
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "code must survive multi-field unsupported transfer codings: {redeemed}"
    );
    assert_eq!(redeemed["principal_name"], "Multi Transfer Host");
}

#[test]
fn duplicate_singleton_headers_are_rejected_before_dispatch_and_code_survives() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Singleton Host".to_string()).expect("create");
    let redeem_body = serde_json::json!({ "code": created.code }).to_string();

    // A second Host field — any value, including an identical repeat or a
    // loopback value after a foreign first value — is ambiguous singleton
    // framing: 400 before dispatch, never last-value-wins.
    for hosts in [
        "Host: evil.example\r\nHost: 127.0.0.1\r\n",
        "Host: 127.0.0.1\r\nHost: 127.0.0.1\r\n",
        "Host: 127.0.0.1\r\nHost: evil.example\r\n",
    ] {
        let request = format!(
            "POST /pairings/redeem HTTP/1.1\r\n{hosts}Content-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{redeem_body}",
            redeem_body.len()
        );
        let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
        assert_eq!(status, 400, "duplicate Host must be 400: {raw}");
        assert!(
            raw.contains("duplicate singleton header"),
            "duplicate Host must carry the fixed reason: {raw}"
        );
    }

    // Duplicate Origin and duplicate Authorization are singleton fields too.
    let init_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    })
    .to_string();
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:43117\r\n\
         Origin: http://127.0.0.1:43117\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{init_body}",
        init_body.len()
    );
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
    assert_eq!(status, 400, "duplicate Origin must be 400: {raw}");

    let tool_body = serde_json::json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": { "name": "sweeper_status", "arguments": {} }
    })
    .to_string();
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer first\r\n\
         Authorization: Bearer second\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tool_body}",
        tool_body.len()
    );
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
    assert_eq!(status, 400, "duplicate Authorization must be 400: {raw}");

    // None of the rejected attempts dispatched: the code still redeems.
    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "code must survive duplicate singleton headers: {redeemed}"
    );
    assert_eq!(redeemed["principal_name"], "Singleton Host");
}

#[test]
fn malformed_redeem_json_is_400_without_calling_redeem_and_code_survives() {
    let fx = make_fixture();
    let created =
        commands_impl::create_pairing(&fx.state, "Malformed Host".to_string()).expect("create");

    // Malformed JSON on the redeem route is a 400 with a fixed reason and
    // must never reach the redeem logic (which would mask it as a 401
    // code-invalid and could consume state): the code survives untouched.
    for bad in ["not json", "{", ""] {
        let (status, raw) = http_post_raw(HttpPostParams {
            addr: fx.addr,
            path: "/pairings/redeem",
            body: bad,
            headers: &[],
            host: Some("127.0.0.1"),
        });
        assert_eq!(
            status, 400,
            "malformed redeem body {bad:?} must be 400: {raw}"
        );
        assert!(
            raw.contains("invalid request body"),
            "malformed redeem body must carry the fixed reason: {raw}"
        );
    }

    let (status, redeemed) = redeem_code(fx.addr, &created.code);
    assert_eq!(
        status, 200,
        "code must still redeem after malformed bodies: {redeemed}"
    );
    assert_eq!(redeemed["principal_name"], "Malformed Host");
}

#[test]
fn sole_uppercase_chunked_coding_is_accepted_and_redeems() {
    let fx = make_fixture();
    let created = commands_impl::create_pairing(&fx.state, "Uppercase Host".to_string())
        .expect("create pairing");
    let body = serde_json::json!({ "code": created.code }).to_string();

    // Transfer codings are case-insensitive tokens: a sole `CHUNKED` is the
    // one supported coding and takes the ordinary chunked path.
    let request = format!(
        "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
         Transfer-Encoding: CHUNKED\r\nConnection: close\r\n\r\n{}",
        chunked_body(&body, 6)
    );
    let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
    assert_eq!(status, 200, "sole uppercase CHUNKED must redeem: {raw}");
    let parsed: serde_json::Value = serde_json::from_str(&raw).expect("redeem JSON");
    assert_eq!(parsed["principal_name"], "Uppercase Host");

    // Reasonable empty list elements are ignored (RFC 9110 §5.6.1.2): a
    // leading comma, a trailing comma, and doubled commas around `chunked`
    // still evaluate to the sole nonempty coding `[chunked]` and redeem a
    // genuinely chunked body. Each form gets a fresh one-time code.
    for transfer_encoding in [", chunked", "chunked,", "chunked,,", ",, chunked"] {
        let created = commands_impl::create_pairing(&fx.state, "Empty Element Host".to_string())
            .expect("create pairing");
        let body = serde_json::json!({ "code": created.code }).to_string();
        let request = format!(
            "POST /pairings/redeem HTTP/1.1\r\nHost: 127.0.0.1\r\n\
             Transfer-Encoding: {transfer_encoding}\r\nConnection: close\r\n\r\n{}",
            chunked_body(&body, 6)
        );
        let (status, raw) = http_raw_request(fx.addr, request.as_bytes(), false);
        assert_eq!(
            status, 200,
            "Transfer-Encoding {transfer_encoding:?} (empty elements ignored) must redeem: {raw}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("redeem JSON");
        assert_eq!(parsed["principal_name"], "Empty Element Host");
    }
}
