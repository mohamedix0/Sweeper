//! Supported MCP protocol revisions and protocol-version header
//! rules. Split from `gate_f_daemon_transport.rs` (#200 round 7);
//! shared helpers live in `super::support`.

use super::common::*;
use super::support::*;

#[test]
fn protocol_revision_matrix_tool_list_status_and_errors() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_job_host(&fx, "Matrix Host");

    for revision in Revision::ALL {
        let ctx = RevisionContext {
            addr: fx.addr,
            credential: &credential,
            revision,
        };
        let revision_name = revision.as_str();
        // Negotiation echoes a supported requested revision.
        let (status, body) = initialize_with(fx.addr, Some(&credential), revision);
        assert_eq!(status, 200, "initialize {revision_name}: {body}");
        assert_eq!(
            body["result"]["protocolVersion"], revision_name,
            "echo {revision_name}: {body}"
        );

        assert_revision_tool_list(ctx);
        assert_revision_status_shape(ctx);
        assert_revision_error_mapping(ctx);
    }

    // An unsupported requested revision negotiates to the latest supported.
    let (status, body) = call_initialize(fx.addr, "1999-01-01", Some(&credential));
    assert_eq!(status, 200, "unsupported initialize: {body}");
    assert_eq!(body["result"]["protocolVersion"], "2025-11-25");
}

#[test]
fn protocol_revision_matrix_job_handle_and_pagination() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_job_host(&fx, "Jobs Matrix Host");

    for revision in Revision::ALL {
        let ctx = RevisionContext {
            addr: fx.addr,
            credential: &credential,
            revision,
        };
        let revision_name = revision.as_str();
        let (status, body) = initialize_with(fx.addr, Some(&credential), revision);
        assert_eq!(status, 200, "initialize {revision_name}: {body}");

        let job_id = start_job_at_revision(ctx);
        let completed = poll_until_terminal(fx.addr, &credential, &job_id);
        assert_eq!(
            completed["status"], "completed",
            "{revision_name}: {completed}"
        );
        assert_pagination_walk(ctx, &job_id);
    }
}

#[test]
fn unsupported_protocol_version_header_rejected_before_dispatch() {
    let fx = make_job_fixture(canned_runner());
    let credential = redeem_job_host(&fx, "Header Host");

    let list = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}
    })
    .to_string();
    let (status, body) = post_mcp_body(fx.addr, Some(&credential), Some("1999-01-01"), &list);
    assert_eq!(status, 400, "unsupported header tools/list: {body}");
    assert_eq!(
        body,
        serde_json::json!({ "error": "unsupported protocol version" })
    );

    // A tools/call rejected on the header must not dispatch: no job starts.
    let call = tool_call_line(
        2,
        START_TOOL,
        serde_json::json!({ "profile": "developer-caches" }),
    );
    let (status, body) = post_mcp_body(fx.addr, Some(&credential), Some("1999-01-01"), &call);
    assert_eq!(status, 400, "unsupported header tools/call: {body}");
    assert!(
        fx.jobs.list().expect("job list").is_empty(),
        "rejected call must not start a job: {body}"
    );

    // Supported headers are unchanged.
    for revision in Revision::ALL {
        let (status, body) =
            post_mcp_body(fx.addr, Some(&credential), Some(revision.as_str()), &list);
        assert_eq!(
            status,
            200,
            "supported header {}: {body}",
            revision.as_str()
        );
    }
}

#[test]
fn missing_protocol_header_after_initialize_assumes_2025_03_26() {
    let fx = make_fixture();
    let (_id, credential) = redeem_host(&fx, "Missing Header Host");

    for negotiated in Revision::ALL {
        let (status, body) = initialize_with(fx.addr, Some(&credential), negotiated);
        assert_eq!(status, 200, "initialize: {body}");
        assert_eq!(body["result"]["protocolVersion"], negotiated.as_str());
        // Headerless subsequent request: the stateless HTTP transport has
        // no session to stick to, so the spec backwards-compatibility
        // assumption (2025-03-26) applies deterministically.
        let (status, body) = call_tool(fx.addr, Some(&credential), &[], "sweeper_status");
        assert_eq!(status, 200, "headerless status: {body}");
        assert_eq!(
            body["result"]["structuredContent"]["protocol_version"],
            "2025-03-26",
            "headerless after {} must assume 2025-03-26: {body}",
            negotiated.as_str()
        );
    }

    // An explicit legacy header still preserves the legacy shape.
    let (status, body) = call_tool(
        fx.addr,
        Some(&credential),
        &[("MCP-Protocol-Version", "2024-11-05")],
        "sweeper_status",
    );
    assert_eq!(status, 200, "legacy-header status: {body}");
    assert!(body["result"].get("structuredContent").is_none());
}
