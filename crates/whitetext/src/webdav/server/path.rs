//! Request paths and their files.
//!
//! A request path is percent-decoded once into segments, each of which
//! must be a usable file name: not empty (except a trailing `/`), not `.`
//! or `..`, and without `/`, `\`, NUL, other control characters or, on
//! every platform so that a tree moves between them, the characters
//! Windows refuses; on Windows its device names too (`CON`, `nul.txt`),
//! which elsewhere are common file names (`aux.c`), and on Windows names
//! of the form of its short (8.3) names (`WHITET~1.COL`), which may open
//! another file. Names of the server's own temporary files are refused
//! too, in any case (with the simple Unicode case mappings). The file
//! is the root joined with the segments, and no segment may be a
//! symbolic link, so a request never leaves the root.

use std::path::{Path, PathBuf};

use whitetext_core::uri::Reference;
use whitetext_core::webdav::SimpleRef;

/// The prefix of the server's temporary files, which requests cannot
/// name and listings leave out.
pub(super) const TEMPORARY: &str = ".~whitetext-";

/// A resource path: decoded segments.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct DavPath {
    segments: Vec<String>,
}

impl DavPath {
    /// The root collection.
    #[cfg(test)]
    pub(super) fn root() -> Self {
        Self {
            segments: Vec::new(),
        }
    }

    /// Decodes the path of a request target or of a `Simple-ref`, without
    /// its query.
    pub(super) fn parse(path: &str) -> Option<Self> {
        let path = path.split('?').next()?;
        let rest = path.strip_prefix('/')?;
        let mut segments = Vec::new();
        let parts: Vec<&str> = rest.split('/').collect();
        for (i, part) in parts.iter().enumerate() {
            // A trailing `/` names a collection; empty segments elsewhere
            // are refused.
            if part.is_empty() && i + 1 == parts.len() {
                break;
            }
            let name = decode(part)?;
            if !is_name(&name) {
                return None;
            }
            segments.push(name);
        }
        Some(Self { segments })
    }

    /// The segments.
    pub(super) fn segments(&self) -> &[String] {
        &self.segments
    }

    /// Whether this is the root.
    pub(super) fn is_root(&self) -> bool {
        self.segments.is_empty()
    }

    /// The parent collection, unless this is the root.
    pub(super) fn parent(&self) -> Option<Self> {
        let (_, parent) = self.segments.split_last()?;
        Some(Self {
            segments: parent.to_vec(),
        })
    }

    /// The member `name`, which must be a valid name.
    pub(super) fn join(&self, name: &str) -> Self {
        let mut segments = self.segments.clone();
        segments.push(name.to_owned());
        Self { segments }
    }

    /// Whether `self` is `other` or below it.
    pub(super) fn starts_with(&self, other: &Self) -> bool {
        self.segments.starts_with(&other.segments)
    }

    /// `self` with its prefix `from` replaced by `to`.
    pub(super) fn rebase(&self, from: &Self, to: &Self) -> Option<Self> {
        let rest = self.segments.strip_prefix(from.segments.as_slice())?;
        let mut segments = to.segments.clone();
        segments.extend_from_slice(rest);
        Some(Self { segments })
    }

    /// The canonical URL path: each segment percent-encoded, with a
    /// trailing `/` for a collection. Lock roots and `DAV:href`s use it.
    pub(super) fn href(&self, collection: bool) -> String {
        let mut href = String::from("/");
        for (i, segment) in self.segments.iter().enumerate() {
            if i > 0 {
                href.push('/');
            }
            encode(segment, &mut href);
        }
        if collection && !self.segments.is_empty() {
            href.push('/');
        }
        href
    }

    /// The file under `root`.
    pub(super) fn file(&self, root: &Path) -> PathBuf {
        let mut file = root.to_path_buf();
        for segment in &self.segments {
            file.push(segment);
        }
        file
    }
}

/// The path a `Destination` or `If` resource tag names on this server:
/// its path if it is a path, or if it is an `http` or `https` URI whose
/// authority is `authority`, compared without regard to case or to the
/// scheme's default port. The scheme is not compared, since a server
/// behind a TLS proxy cannot tell. `None` for another server's resource
/// or an invalid path.
pub(super) fn local(reference: &SimpleRef, authority: Option<&str>) -> Option<DavPath> {
    if !reference.is_absolute() {
        return DavPath::parse(reference.as_str());
    }
    let uri = reference.to_uri().ok()?;
    let scheme = uri.scheme()?.as_str().to_ascii_lowercase();
    let port = match scheme.as_str() {
        "http" => ":80",
        "https" => ":443",
        _ => return None,
    };
    let normal = |authority: &str| {
        let authority = authority.to_ascii_lowercase();
        let host = authority
            .strip_suffix(port)
            .or_else(|| authority.strip_suffix(':'))
            .unwrap_or(&authority);
        host.to_owned()
    };
    let same_authority = authority.is_some_and(|ours| {
        uri.authority()
            .is_some_and(|theirs| normal(theirs.as_str()) == normal(ours))
    });
    if !same_authority {
        return None;
    }
    DavPath::parse(uri.path_and_query().as_str())
}

/// A request URI, against which the `DAV:href`s of a request body
/// resolve.
pub(super) struct Base {
    base: Option<Reference>,
    /// The request's authority, or a stand-in that matches nothing a
    /// client can name when it sent none.
    authority: String,
}

impl Base {
    /// The request URI of a request for `href` with `authority`.
    pub(super) fn new(authority: Option<&str>, href: &str) -> Self {
        let authority = authority.unwrap_or("authority.invalid").to_owned();
        let base = Reference::parse(format!("http://{authority}{href}").as_bytes()).ok();
        Self { base, authority }
    }

    /// The path of a reference to this server, resolved against the
    /// request URI and with dot segments removed; `None` for another
    /// server's resource or a path the server refuses.
    pub(super) fn resolve(&self, href: &str) -> Option<DavPath> {
        let reference = Reference::parse(href.trim().as_bytes()).ok()?;
        let target = reference.resolve(self.base.as_ref()?).ok()?.to_string();
        let target = target.split('#').next()?;
        let simple = SimpleRef::parse(target.as_bytes()).ok()?;
        local(&simple, Some(&self.authority))
    }
}

/// Decodes percent-encodings; `None` for a bad encoding or text that is
/// not UTF-8.
fn decode(part: &str) -> Option<String> {
    let bytes = part.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Whether `name` may name a file.
pub(super) fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !is_temporary(name)
        && !(cfg!(windows) && (is_device(name) || is_short_name(name)))
        && !name.ends_with(['.', ' '])
        && name.chars().all(|c| {
            !c.is_control() && !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
}

/// Whether `name` is the name of one of the server's temporary files, in
/// any case, since file systems may ignore it: each of its first
/// characters is the prefix's or maps to it by a simple (one character)
/// Unicode case mapping, as the case tables of file systems do, so that
/// `\u{131}` (dotless i), which Windows upper-cases to `I`, is caught too.
pub(super) fn is_temporary(name: &str) -> bool {
    let mut chars = name.chars();
    TEMPORARY.chars().all(|expected| {
        chars
            .next()
            .is_some_and(|found| same_letter(found, expected))
    })
}

/// Whether `found` is `expected`, an ASCII character, in some case.
fn same_letter(found: char, expected: char) -> bool {
    fn one(mut chars: impl Iterator<Item = char>) -> Option<char> {
        match (chars.next(), chars.next()) {
            (Some(c), None) => Some(c),
            _ => None,
        }
    }
    found == expected
        || one(found.to_lowercase()) == Some(expected.to_ascii_lowercase())
        || one(found.to_uppercase()) == Some(expected.to_ascii_uppercase())
}

/// Whether `name` has the form of a short (8.3) name that Windows makes
/// for a long one, such as `WHITET~1.COL`: a base of at most eight
/// characters ending in `~` and digits, and an extension of at most
/// three. Such a name may open another file than the one it spells (the
/// server's hidden files among them), so it is refused on Windows.
fn is_short_name(name: &str) -> bool {
    let (base, extension) = name.rsplit_once('.').unwrap_or((name, ""));
    let Some((_, number)) = base.rsplit_once('~') else {
        return false;
    };
    (1..=8).contains(&base.chars().count())
        && extension.chars().count() <= 3
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `name` is a device name of Windows, with any extension, which
/// opens the device rather than a file there.
fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let Some(number) = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
    else {
        return false;
    };
    let mut chars = number.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
    )
}

/// Appends `segment` percent-encoded: everything but unreserved
/// characters and the sub-delimiters, `:` and `@` that a path segment
/// may hold (RFC 3986 §3.3).
fn encode(segment: &str, out: &mut String) {
    for byte in segment.bytes() {
        let plain = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b'@'
            );
        if plain {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_paths() {
        let path = DavPath::parse("/a%20b/c%C3%A9/").unwrap();
        assert_eq!(path.segments(), ["a b", "cé"]);
        assert_eq!(path.href(true), "/a%20b/c%C3%A9/");
        assert_eq!(path.href(false), "/a%20b/c%C3%A9");
        assert_eq!(DavPath::parse("/").unwrap(), DavPath::root());
        assert_eq!(DavPath::root().href(true), "/");
        assert_eq!(DavPath::parse("/a?x=1").unwrap().segments(), ["a"]);
        for bad in [
            "",
            "a",
            "//a",
            "/a//b",
            "/.",
            "/a/..",
            "/a/%2e%2e",
            "/%2F",
            "/a%5Cb",
            "/a%00",
            "/a%0A",
            "/a%",
            "/a%zz",
            "/%FF",
            "/a:b",
            "/a.",
            "/a ",
            "/.~whitetext-x",
            "/.~WhiteText-x",
            "/.~wh%C4%B1tetext-x",
        ] {
            assert_eq!(DavPath::parse(bad), None, "{bad}");
        }
        for device in [
            "CON",
            "con.txt",
            "Nul.tar.gz",
            "aux .c",
            "COM1",
            "lpt9.log",
            "COM\u{b9}",
            "CONIN$",
        ] {
            assert!(is_device(device), "{device}");
            let path = format!("/{}", device.replace(' ', "%20"));
            assert_eq!(DavPath::parse(&path).is_none(), cfg!(windows), "{device}");
        }
        for name in ["CONSOLE", "COM10", "xcon", "LPT", "nul_"] {
            assert!(!is_device(name), "{name}");
        }
    }

    #[test]
    fn short_names() {
        for name in ["WHITET~1", "~WHITE~1.COL", "a~12.x", "PROGRA~1"] {
            assert!(is_short_name(name), "{name}");
            let path = format!("/{name}");
            assert_eq!(DavPath::parse(&path).is_none(), cfg!(windows), "{name}");
        }
        for name in ["~", "a~", "LONGNAME~1", "a~1.long", "a~b", "x~1y"] {
            assert!(!is_short_name(name), "{name}");
        }
        assert!(is_temporary(".~WHITETEXT-collection"));
        assert!(is_temporary(".~wh\u{131}tetext-x"));
        assert!(!is_temporary(".~whitetext"));
        assert!(!is_temporary(".~whitetexts"));
    }

    #[test]
    fn relations() {
        let a = DavPath::parse("/a").unwrap();
        let ab = DavPath::parse("/a/b").unwrap();
        assert!(ab.starts_with(&a) && !a.starts_with(&ab));
        assert!(!DavPath::parse("/ab").unwrap().starts_with(&a));
        assert_eq!(ab.parent().unwrap(), a);
        assert_eq!(DavPath::root().parent(), None);
        let moved = ab.rebase(&a, &DavPath::parse("/x/y").unwrap()).unwrap();
        assert_eq!(moved.href(false), "/x/y/b");
        assert_eq!(a.join("c d").href(false), "/a/c%20d");
        let root = Path::new("root");
        assert_eq!(ab.file(root), root.join("a").join("b"));
    }

    #[test]
    fn local_references() {
        let local_ref =
            |s: &str, authority| local(&SimpleRef::parse(s.as_bytes()).unwrap(), authority);
        assert_eq!(local_ref("/a", None), DavPath::parse("/a"));
        assert_eq!(
            local_ref("http://Host:80/a", Some("host:80")),
            DavPath::parse("/a")
        );
        assert_eq!(local_ref("http://other/a", Some("host")), None);
        assert_eq!(
            local_ref("https://host/a", Some("host")),
            DavPath::parse("/a")
        );
        assert_eq!(
            local_ref("http://host/a", Some("HOST:80")),
            DavPath::parse("/a")
        );
        assert_eq!(
            local_ref("https://host:443/a", Some("host")),
            DavPath::parse("/a")
        );
        assert_eq!(local_ref("http://host:8080/a", Some("host")), None);
        assert_eq!(local_ref("https://host:80/a", Some("host")), None);
        assert_eq!(local_ref("ftp://host/a", Some("host")), None);
        assert_eq!(local_ref("http://host/a", None), None);
        assert_eq!(local_ref("urn:x:y", Some("host")), None);
        assert_eq!(
            local_ref("http://host", Some("host")),
            Some(DavPath::root())
        );
    }
}
