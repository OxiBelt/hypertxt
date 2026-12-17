//! Canonicalized host names, domain matching and path matching (§5.1.2
//! to §5.1.4).

use alloc::string::String;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

/// A canonicalized request host (§5.1.2): a lowercase host name of
/// NR-LDH labels and A-labels, or an IP address in its usual text form
/// (IPv6 in brackets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CanonicalHost {
    pub(super) name: String,
    pub(super) ip: bool,
}

/// Canonicalizes the host of a request URI (§5.1.2), as written in the
/// URI: a registered name, an IPv4 address, or an IPv6 address with or
/// without brackets.
///
/// A host name must already be ASCII: U-labels are refused rather than
/// converted, since that needs the IDNA tables, and so are percent-
/// encoded names and labels that are neither NR-LDH labels nor A-labels
/// (underscores, an empty label for a trailing dot), and names whose last
/// label is a number. An A-label must
/// decode as Punycode to some non-ASCII text; the full IDNA2008 check of
/// that text is not made.
pub(super) fn canonicalize(host: &str) -> Option<CanonicalHost> {
    let inner = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(addr) = inner.parse::<Ipv6Addr>() {
        let mut name = String::from("[");
        // `Display` writes the RFC 5952 text form.
        core::fmt::Write::write_fmt(&mut name, format_args!("{addr}]")).ok()?;
        return Some(CanonicalHost { name, ip: true });
    }
    if let Ok(addr) = host.parse::<Ipv4Addr>() {
        let mut name = String::new();
        core::fmt::Write::write_fmt(&mut name, format_args!("{addr}")).ok()?;
        return Some(CanonicalHost { name, ip: true });
    }
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let name = host.to_ascii_lowercase();
    if !name.split('.').all(|label| is_label(label.as_bytes())) {
        return None;
    }
    // A name whose last label is a number (decimal, or `0x` and hex
    // digits) is no DNS name, and URL parsers read it as an IPv4 address
    // (WHATWG URL "ends in a number"): as a name it could set a cookie
    // for an IP address.
    if name.rsplit('.').next().is_some_and(is_number) {
        return None;
    }
    Some(CanonicalHost { name, ip: false })
}

/// Whether `label` is a number in an IPv4 address as URL parsers read
/// one: decimal digits, or `0x` and hexadecimal digits.
fn is_number(label: &str) -> bool {
    match label.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => label.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// An NR-LDH label or an A-label (RFC 5890 §2.3.1), lowercase.
fn is_label(label: &[u8]) -> bool {
    let ldh = !label.is_empty()
        && label.len() <= 63
        && label
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        && label[0] != b'-'
        && label[label.len() - 1] != b'-';
    if !ldh {
        return false;
    }
    match label {
        [b'x', b'n', b'-', b'-', rest @ ..] => is_punycode_label(rest),
        // Other labels with hyphens in the third and fourth positions are
        // reserved (R-LDH), not NR-LDH.
        [_, _, b'-', b'-', ..] => false,
        _ => true,
    }
}

/// Whether `encoded` (an A-label without `xn--`) decodes as Punycode
/// (RFC 3492) to a string with at least one non-ASCII character and no
/// control characters: anything else is a Fake A-label (§5.1.2 step 4).
fn is_punycode_label(encoded: &[u8]) -> bool {
    const BASE: u32 = 36;
    const T_MIN: u32 = 1;
    const T_MAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    let (basic, extended) = match encoded.iter().rposition(|&b| b == b'-') {
        // With no basic code points, decoding starts at the first byte,
        // and `-` is no Punycode digit (RFC 3492 §6.2).
        Some(0) => return false,
        Some(i) => (&encoded[..i], &encoded[i + 1..]),
        None => (&b""[..], encoded),
    };
    if extended.is_empty() {
        return false;
    }
    let mut output: Vec<u32> = basic.iter().map(|&b| u32::from(b)).collect();
    let (mut n, mut i, mut bias) = (128_u32, 0_u32, 72_u32);
    let mut input = extended.iter();
    while input.len() > 0 {
        let old_i = i;
        let mut w = 1_u32;
        let mut k = BASE;
        loop {
            let Some(&byte) = input.next() else {
                return false;
            };
            let digit = match byte {
                b'a'..=b'z' => u32::from(byte - b'a'),
                b'0'..=b'9' => u32::from(byte - b'0') + 26,
                _ => return false,
            };
            let Some(next) = digit.checked_mul(w).and_then(|d| i.checked_add(d)) else {
                return false;
            };
            i = next;
            let t = if k <= bias {
                T_MIN
            } else if k >= bias + T_MAX {
                T_MAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            let Some(next) = w.checked_mul(BASE - t) else {
                return false;
            };
            w = next;
            k += BASE;
        }
        let len = output.len() as u32 + 1;
        // Bias adaptation (RFC 3492 §6.1).
        let mut delta = if old_i == 0 {
            (i - old_i) / DAMP
        } else {
            (i - old_i) / 2
        };
        delta += delta / len;
        let mut k = 0;
        while delta > ((BASE - T_MIN) * T_MAX) / 2 {
            delta /= BASE - T_MIN;
            k += BASE;
        }
        bias = k + (BASE - T_MIN + 1) * delta / (delta + SKEW);
        let Some(next) = n.checked_add(i / len) else {
            return false;
        };
        n = next;
        i %= len;
        if char::from_u32(n).is_none() || n < 0xa0 || output.len() >= 63 {
            return false;
        }
        output.insert(i as usize, n);
        i += 1;
    }
    output.iter().any(|&c| c >= 0x80)
}

/// Whether `host` domain-matches `domain` (§5.1.3): both canonical and
/// lowercase.
pub(super) fn domain_match(host: &str, ip: bool, domain: &str) -> bool {
    host == domain
        || (!ip
            && host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// The default path of a cookie set by a request to `uri_path` (§5.1.4).
pub(super) fn default_path(uri_path: &[u8]) -> &[u8] {
    match uri_path.iter().rposition(|&b| b == b'/') {
        Some(0) | None => b"/",
        Some(_) if uri_path[0] != b'/' => b"/",
        Some(i) => &uri_path[..i],
    }
}

/// Whether `request_path` path-matches `cookie_path` (§5.1.4).
pub(super) fn path_match(request_path: &[u8], cookie_path: &[u8]) -> bool {
    request_path == cookie_path
        || (request_path.starts_with(cookie_path)
            && (cookie_path.ends_with(b"/") || request_path[cookie_path.len()] == b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(host: &str) -> Option<(String, bool)> {
        canonicalize(host).map(|c| (c.name, c.ip))
    }

    #[test]
    fn canonicalizes_names_and_addresses() {
        assert_eq!(canon("Example.COM"), Some(("example.com".into(), false)));
        assert_eq!(canon("a-b.c1"), Some(("a-b.c1".into(), false)));
        assert_eq!(canon("192.0.2.1"), Some(("192.0.2.1".into(), true)));
        assert_eq!(canon("[::1]"), Some(("[::1]".into(), true)));
        assert_eq!(
            canon("2001:DB8:0:0::1"),
            Some(("[2001:db8::1]".into(), true))
        );
        // Punycode for "bücher".
        assert_eq!(
            canon("xn--bcher-kva.example"),
            Some(("xn--bcher-kva.example".into(), false))
        );
    }

    #[test]
    fn refuses_what_is_not_a_host_name() {
        for host in [
            "",
            "example.com.",
            ".example.com",
            "a..b",
            "ex_ample.com",
            "-a.example",
            "a-.example",
            "ab--c.example",
            "bücher.example",
            "ex%41mple.com",
            "[v1.x]",
            "xn--.example",
            "xn--abc.example",
            "xn--ab-.example",
            "xn---tda.example",
            "a.1.2.3.4",
            "1.2.3",
            "example.123",
            "a.0x7f",
            "1.0x7f",
            "0x7f.0.0.0x1",
            "a.0x",
        ] {
            assert_eq!(canon(host), None, "{host}");
        }
        let long = "a".repeat(64);
        assert_eq!(canon(&long), None);
    }

    #[test]
    fn matches_domains() {
        assert!(domain_match("example.com", false, "example.com"));
        assert!(domain_match("www.example.com", false, "example.com"));
        assert!(!domain_match("wwwexample.com", false, "example.com"));
        assert!(!domain_match("example.com", false, "www.example.com"));
        assert!(!domain_match("1.192.0.2.1", true, "192.0.2.1"));
        assert!(domain_match("192.0.2.1", true, "192.0.2.1"));
    }

    #[test]
    fn default_paths() {
        assert_eq!(default_path(b""), b"/");
        assert_eq!(default_path(b"/"), b"/");
        assert_eq!(default_path(b"/a"), b"/");
        assert_eq!(default_path(b"/a/b"), b"/a");
        assert_eq!(default_path(b"/a/b/"), b"/a/b");
        assert_eq!(default_path(b"a/b"), b"/");
    }

    #[test]
    fn matches_paths() {
        assert!(path_match(b"/", b"/"));
        assert!(path_match(b"/docs", b"/docs"));
        assert!(path_match(b"/docs/", b"/docs"));
        assert!(path_match(b"/docs/web", b"/docs"));
        assert!(path_match(b"/docs/web", b"/docs/"));
        assert!(!path_match(b"/docsets", b"/docs"));
        assert!(!path_match(b"/doc", b"/docs"));
        assert!(path_match(b"/anything", b"/"));
    }
}
