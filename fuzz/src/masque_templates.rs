//! `masque_templates`: the URI templates of UDP, IP and TCP proxies (RFC
//! 9298 §3, RFC 9484 §3, draft-ietf-httpbis-connect-tcp-18 §3) and the
//! targets and scopes found in requests.
//!
//! The input is a program: a selector byte (UDP, IP or TCP, by its
//! remainder of a division by three), a template, then a request's
//! path and query. A template that parses expands to URIs with its own
//! scheme and authority, and whatever a request matches expands again.
//! With the default (well-known) templates, matching an expansion finds
//! the same target or scope: there the variables are separated by `/`.

use whitetext_core::connect_ip::{self, ScopeTarget};
use whitetext_core::connect_tcp;
use whitetext_core::connect_udp::{self, Target};
use whitetext_core::{Authority, Scheme};

use crate::input::Input;

/// The `masque_templates` fuzz target.
pub fn masque_templates(data: &[u8]) {
    let mut input = Input::new(data);
    let selector = input.byte();
    let Ok(template) = core::str::from_utf8(input.short_field()) else {
        return;
    };
    let Ok(path) = core::str::from_utf8(input.rest()) else {
        return;
    };
    let authority = Authority::from_bytes(b"proxy.example:8443").unwrap();
    match selector % 3 {
        0 => {
            if let Ok(template) = connect_udp::Template::parse(template) {
                udp(&template, path, false);
            }
            let default = connect_udp::Template::default_for(&Scheme::HTTP, &authority).unwrap();
            udp(&default, path, true);
        }
        1 => {
            if let Ok(template) = connect_ip::Template::parse(template) {
                ip(&template, path, false);
            }
            let default = connect_ip::Template::default_for(&Scheme::HTTP, &authority).unwrap();
            ip(&default, path, true);
        }
        _ => {
            if let Ok(template) = connect_tcp::Template::parse(template) {
                tcp(&template, path, false);
            }
            let default = connect_tcp::Template::default_for(&Scheme::HTTP, &authority).unwrap();
            tcp(&default, path, true);
        }
    }
}

fn udp(template: &connect_udp::Template, path: &str, default: bool) {
    let _ = template.match_variables(path);
    let Ok(target) = template.match_target(path) else {
        return;
    };
    // A target's text form reads back.
    assert_eq!(target.to_string().parse::<Target>(), Ok(target.clone()));
    let Ok(uri) = template.expand(&target) else {
        assert!(!default);
        return;
    };
    assert_eq!(uri.scheme(), Some(template.scheme()));
    assert_eq!(uri.authority(), Some(template.authority()));
    let again = template.match_target(uri.path_and_query().as_str());
    if default {
        assert_eq!(again, Ok(target));
    }
}

fn tcp(template: &connect_tcp::Template, path: &str, default: bool) {
    let _ = template.match_variables(path);
    let Ok(target) = template.match_target(path) else {
        return;
    };
    // TCP and UDP templates accept the same targets (§3).
    if let Ok(udp) = connect_udp::Template::parse(template.as_str()) {
        assert_eq!(udp.match_target(path), Ok(target.clone()));
    }
    let Ok(uri) = template.expand(&target) else {
        assert!(!default);
        return;
    };
    assert_eq!(uri.scheme(), Some(template.scheme()));
    assert_eq!(uri.authority(), Some(template.authority()));
    let again = template.match_target(uri.path_and_query().as_str());
    if default {
        assert_eq!(again, Ok(target));
    }
}

fn ip(template: &connect_ip::Template, path: &str, default: bool) {
    let Ok(scope) = template.match_scope(path) else {
        return;
    };
    // A prefix holds its own address, where ICMP always passes.
    if let ScopeTarget::Prefix(prefix) = &scope.target {
        let addr = prefix.addr();
        assert!(prefix.contains(addr));
        let icmp = if addr.is_ipv4() { 1 } else { 58 };
        assert!(scope.allows(addr, icmp));
    }
    let Ok(uri) = template.expand(&scope) else {
        assert!(!default);
        return;
    };
    assert_eq!(uri.scheme(), Some(template.scheme()));
    assert_eq!(uri.authority(), Some(template.authority()));
    let again = template.match_scope(uri.path_and_query().as_str());
    if default {
        assert_eq!(again, Ok(scope));
    }
}
