//! DNS-rebinding defence in depth: strict loopback `Host` and `Origin`
//! validation, checked before any request body is read.

use std::net::Ipv4Addr;

use serde_json::{json, Value};

use super::http::RequestHead;

/// DNS-rebinding defence in depth, checked before any body is read:
/// a present loopback `Host` header is required on every request, and a
/// browser `Origin`, when present, must be a strict loopback origin.
/// Non-browser MCP hosts send no `Origin` at all, but HTTP/1.1 hosts must
/// always send `Host`.
pub(crate) fn check_host_and_origin(head: &RequestHead) -> Result<(), (u16, Value)> {
    if !host_is_allowed(head) {
        return Err((403, json!({ "error": "host not allowed" })));
    }
    if !origin_is_allowed(head) {
        return Err((403, json!({ "error": "origin not allowed" })));
    }
    Ok(())
}

fn host_is_allowed(head: &RequestHead) -> bool {
    matches!(&head.host, Some(host) if is_loopback_authority(host))
}

fn origin_is_allowed(head: &RequestHead) -> bool {
    match &head.origin {
        Some(origin) => is_loopback_origin(origin),
        None => true,
    }
}

/// Strict loopback authority check (`host[:port]`, no scheme): the host
/// must be exactly `localhost` (case-insensitive, no trailing dot or
/// suffix), the bracketed IPv6 literal `[::1]`, or a dotted-quad IPv4
/// address in 127.0.0.0/8. Userinfo (`@`), unbracketed IPv6, empty or
/// non-numeric ports, and any other shape are rejected.
fn is_loopback_authority(authority: &str) -> bool {
    if authority_has_forbidden_chars(authority) {
        return false;
    }
    let Some(parsed) = split_authority(authority) else {
        return false;
    };
    if !port_is_allowed(parsed.port) {
        return false;
    }
    is_loopback_host(parsed.host, parsed.bracketed)
}

/// An authority split into host and optional port. `bracketed` records the
/// `[host]` form, whose only accepted literal is `::1`.
struct ParsedAuthority<'a> {
    host: &'a str,
    port: Option<&'a str>,
    bracketed: bool,
}

fn authority_has_forbidden_chars(authority: &str) -> bool {
    if authority.is_empty() {
        return true;
    }
    if authority.contains('@') {
        return true;
    }
    authority.chars().any(|c| c.is_whitespace())
}

fn split_authority(authority: &str) -> Option<ParsedAuthority<'_>> {
    match authority.strip_prefix('[') {
        Some(rest) => parse_bracketed_authority(rest),
        None => parse_unbracketed_authority(authority),
    }
}

fn parse_bracketed_authority(rest: &str) -> Option<ParsedAuthority<'_>> {
    let end = rest.find(']')?;
    let host = &rest[..end];
    let after = &rest[end + 1..];
    if after.is_empty() {
        return Some(ParsedAuthority {
            host,
            port: None,
            bracketed: true,
        });
    }
    let port = after.strip_prefix(':')?;
    Some(ParsedAuthority {
        host,
        port: Some(port),
        bracketed: true,
    })
}

fn parse_unbracketed_authority(authority: &str) -> Option<ParsedAuthority<'_>> {
    if authority.contains('[') {
        return None;
    }
    if authority.contains(']') {
        return None;
    }
    let Some((host, port)) = authority.rsplit_once(':') else {
        return Some(ParsedAuthority {
            host: authority,
            port: None,
            bracketed: false,
        });
    };
    if host.contains(':') {
        return None; // unbracketed IPv6 or multiple colons
    }
    Some(ParsedAuthority {
        host,
        port: Some(port),
        bracketed: false,
    })
}

fn port_is_allowed(port: Option<&str>) -> bool {
    match port {
        None => true,
        Some(port) => is_valid_port(port),
    }
}

fn is_valid_port(port: &str) -> bool {
    if port.is_empty() {
        return false;
    }
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(port.parse::<u32>(), Ok(v) if v <= 65_535)
}

fn is_loopback_host(host: &str, bracketed: bool) -> bool {
    // Bracketed form: the only accepted literal is ::1 — bracketed
    // `localhost` (or any bracketed IPv4) is rejected per ADR 0005.
    if bracketed {
        return host == "::1";
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    is_loopback_ipv4(host)
}

fn is_loopback_ipv4(host: &str) -> bool {
    match host.parse::<Ipv4Addr>() {
        Ok(ip) => ip.octets()[0] == 127,
        Err(_) => false,
    }
}

/// Strict loopback `Origin` check: `<scheme>://<authority>` with scheme
/// `http` or `https`, no path (a bare trailing `/` is tolerated), and an
/// authority passing [`is_loopback_authority`].
fn is_loopback_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    let authority = rest.split('/').next().unwrap_or("");
    let after = &rest[authority.len()..];
    if !after.is_empty() && after != "/" {
        return false;
    }
    is_loopback_authority(authority)
}
