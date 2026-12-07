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
    matches!(&head.host, Some(host) if Authority(host.as_str()).is_loopback())
}

fn origin_is_allowed(head: &RequestHead) -> bool {
    match &head.origin {
        Some(origin) => Origin(origin.as_str()).is_loopback(),
        None => true,
    }
}

/// A raw authority value (`host[:port]`, no scheme), as carried by a
/// `Host` header or by the authority component of an `Origin`.
#[derive(Clone, Copy)]
struct Authority<'a>(&'a str);

impl<'a> Authority<'a> {
    /// Strict loopback authority check: the host must be exactly
    /// `localhost` (case-insensitive, no trailing dot or suffix), the
    /// bracketed IPv6 literal `[::1]`, or a dotted-quad IPv4 address in
    /// 127.0.0.0/8. Userinfo (`@`), unbracketed IPv6, empty or
    /// non-numeric ports, and any other shape are rejected.
    fn is_loopback(self) -> bool {
        if self.has_forbidden_chars() {
            return false;
        }
        let Some(parsed) = self.split() else {
            return false;
        };
        parsed.is_loopback()
    }

    fn has_forbidden_chars(self) -> bool {
        if self.0.is_empty() {
            return true;
        }
        if self.0.contains('@') {
            return true;
        }
        self.0.chars().any(|c| c.is_whitespace())
    }

    fn split(self) -> Option<ParsedAuthority<'a>> {
        if self.0.starts_with('[') {
            self.parse_bracketed()
        } else {
            self.parse_unbracketed()
        }
    }

    fn parse_bracketed(self) -> Option<ParsedAuthority<'a>> {
        let rest = self.0.strip_prefix('[')?;
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        if after.is_empty() {
            return Some(ParsedAuthority {
                host: Host::Bracketed(host),
                port: None,
            });
        }
        let port = after.strip_prefix(':')?;
        Some(ParsedAuthority {
            host: Host::Bracketed(host),
            port: Some(Port(port)),
        })
    }

    fn parse_unbracketed(self) -> Option<ParsedAuthority<'a>> {
        let authority = self.0;
        if authority.contains('[') {
            return None;
        }
        if authority.contains(']') {
            return None;
        }
        let Some((host, port)) = authority.rsplit_once(':') else {
            return Some(ParsedAuthority {
                host: Host::Unbracketed(authority),
                port: None,
            });
        };
        if host.contains(':') {
            return None; // unbracketed IPv6 or multiple colons
        }
        Some(ParsedAuthority {
            host: Host::Unbracketed(host),
            port: Some(Port(port)),
        })
    }
}

/// An authority split into its host and optional port.
struct ParsedAuthority<'a> {
    host: Host<'a>,
    port: Option<Port<'a>>,
}

impl ParsedAuthority<'_> {
    fn is_loopback(&self) -> bool {
        self.port_is_allowed() && self.host.is_loopback()
    }

    fn port_is_allowed(&self) -> bool {
        match self.port {
            None => true,
            Some(port) => port.is_valid(),
        }
    }
}

/// A raw port component: non-empty ASCII digits forming a number that
/// fits in `u16` range.
#[derive(Clone, Copy)]
struct Port<'a>(&'a str);

impl Port<'_> {
    fn is_valid(self) -> bool {
        let port = self.0;
        if port.is_empty() {
            return false;
        }
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        matches!(port.parse::<u32>(), Ok(v) if v <= 65_535)
    }
}

/// The host component of a parsed authority. The bracketed form records
/// the `[host]` spelling, whose only accepted literal is `::1`.
enum Host<'a> {
    Bracketed(&'a str),
    Unbracketed(&'a str),
}

impl Host<'_> {
    fn is_loopback(&self) -> bool {
        match self {
            // Bracketed form: the only accepted literal is ::1 — bracketed
            // `localhost` (or any bracketed IPv4) is rejected per ADR 0005.
            Host::Bracketed(host) => *host == "::1",
            Host::Unbracketed(host) => {
                host.eq_ignore_ascii_case("localhost")
                    || matches!(host.parse::<Ipv4Addr>(), Ok(ip) if ip.octets()[0] == 127)
            }
        }
    }
}

/// A raw `Origin` header value.
struct Origin<'a>(&'a str);

impl Origin<'_> {
    /// Strict loopback `Origin` check: `<scheme>://<authority>` with
    /// scheme `http` or `https`, no path (a bare trailing `/` is
    /// tolerated), and an authority passing [`Authority::is_loopback`].
    fn is_loopback(&self) -> bool {
        let Some((scheme, rest)) = self.0.split_once("://") else {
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
        Authority(authority).is_loopback()
    }
}
