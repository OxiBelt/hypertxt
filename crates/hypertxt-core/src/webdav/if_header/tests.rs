use super::*;
use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::vec;

const LOCK: &str = "urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2";
const OTHER: &str = "urn:uuid:58f202ac-22cf-11d1-b12d-002035b29092";

/// Resources by tag (`""` for the request target): an entity tag and
/// state tokens. Entity tags are compared weakly.
#[derive(Default)]
struct Resources {
    state: BTreeMap<String, (Vec<u8>, Vec<String>)>,
    asked: usize,
}

impl Resources {
    fn with(mut self, tag: &str, etag: &[u8], tokens: &[&str]) -> Self {
        let tokens = tokens.iter().map(ToString::to_string).collect();
        self.state.insert(tag.into(), (etag.into(), tokens));
        self
    }

    fn get(&self, resource: Option<&SimpleRef>) -> Option<&(Vec<u8>, Vec<String>)> {
        self.state.get(resource.map_or("", SimpleRef::as_str))
    }
}

fn opaque(tag: &[u8]) -> &[u8] {
    tag.strip_prefix(b"W/").unwrap_or(tag)
}

impl IfResolver for Resources {
    fn has_entity_tag(&mut self, resource: Option<&SimpleRef>, entity_tag: &[u8]) -> bool {
        self.asked += 1;
        self.get(resource)
            .is_some_and(|(etag, _)| opaque(etag) == opaque(entity_tag))
    }

    fn has_state_token(&mut self, resource: Option<&SimpleRef>, token: &str) -> bool {
        self.asked += 1;
        self.get(resource)
            .is_some_and(|(_, tokens)| tokens.iter().any(|t| t == token))
    }
}

fn token(negated: bool, token: &str) -> IfCondition {
    IfCondition {
        negated,
        state: IfState::Token(token.into()),
    }
}

fn etag(negated: bool, tag: &[u8]) -> IfCondition {
    IfCondition {
        negated,
        state: IfState::EntityTag(tag.into()),
    }
}

#[test]
fn no_tag_production() {
    // RFC 4918 §10.4.6, with the line breaks of the field unfolded and
    // without spaces in the entity tags (see `spaces_in_entity_tags`).
    let header = IfHeader::parse(
        b"(<urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2> \
          [\"I-am-an-ETag\"]) ([\"I-am-another-ETag\"])",
    )
    .unwrap();
    assert!(!header.is_tagged());
    assert_eq!(
        header.lists(),
        [
            IfList {
                resource: None,
                conditions: vec![token(false, LOCK), etag(false, b"\"I-am-an-ETag\"")],
            },
            IfList {
                resource: None,
                conditions: vec![etag(false, b"\"I-am-another-ETag\"")],
            },
        ]
    );
    let locked = Resources::default().with("", b"\"I-am-an-ETag\"", &[LOCK]);
    assert!(header.evaluate(&mut { locked }));
    let unlocked = Resources::default().with("", b"\"I-am-an-ETag\"", &[]);
    assert!(!header.evaluate(&mut { unlocked }));
    let other = Resources::default().with("", b"W/\"I-am-another-ETag\"", &[]);
    assert!(header.evaluate(&mut { other }));
}

#[test]
fn not() {
    // RFC 4918 §10.4.7.
    let header = IfHeader::parse(
        b"(Not <urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2>\t\
          <urn:uuid:58f202ac-22cf-11d1-b12d-002035b29092>)",
    )
    .unwrap();
    assert_eq!(
        header.lists()[0].conditions,
        [token(true, LOCK), token(false, OTHER)]
    );
    assert!(header.evaluate(&mut Resources::default().with("", b"", &[OTHER])));
    assert!(!header.evaluate(&mut Resources::default().with("", b"", &[LOCK, OTHER])));
    assert!(!header.evaluate(&mut Resources::default()));
    // `Not` is case-insensitive and needs no whitespace after it.
    let header = IfHeader::parse(b"(not<DAV:no-lock>)").unwrap();
    assert_eq!(header.lists()[0].conditions, [token(true, "DAV:no-lock")]);
}

#[test]
fn always_true_submits_tokens() {
    // RFC 4918 §10.4.8.
    let header =
        IfHeader::parse(b"(<urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2>) (Not <DAV:no-lock>)")
            .unwrap();
    assert!(header.evaluate(&mut Resources::default()));
    assert_eq!(
        header.state_tokens().collect::<Vec<_>>(),
        [(None, LOCK), (None, "DAV:no-lock")]
    );
}

#[test]
fn tagged_lists() {
    // RFC 4918 §10.4.9, without spaces in the entity tags.
    let header = IfHeader::parse(
        b"</resource1> (<urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2> \
          [W/\"A-weak-ETag\"]) ([\"strong-ETag\"])",
    )
    .unwrap();
    assert!(header.is_tagged());
    let tag = SimpleRef::parse(b"/resource1").unwrap();
    assert_eq!(header.lists().len(), 2);
    assert!(
        header
            .lists()
            .iter()
            .all(|list| list.resource.as_ref() == Some(&tag))
    );
    assert_eq!(
        header.lists()[0].conditions,
        [token(false, LOCK), etag(false, b"W/\"A-weak-ETag\"")]
    );
    let strong = Resources::default().with("/resource1", b"\"strong-ETag\"", &[]);
    assert!(header.evaluate(&mut { strong }));
    // The request target is not what the tag names.
    let target = Resources::default().with("", b"\"strong-ETag\"", &[LOCK]);
    assert!(!header.evaluate(&mut { target }));
    assert_eq!(
        header.state_tokens().collect::<Vec<_>>(),
        [(Some(&tag), LOCK)]
    );

    // Several tags, each with its own lists; RFC 4918 §10.4.10.
    let header = IfHeader::parse(
        b"<http://www.example.com/specs/> (<urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2>) \
          </b> ([\"x\"]) (Not [\"y\"])",
    )
    .unwrap();
    let resources: Vec<_> = header
        .lists()
        .iter()
        .map(|list| list.resource.as_ref().unwrap().as_str())
        .collect();
    assert_eq!(resources, ["http://www.example.com/specs/", "/b", "/b"]);
    let specs = Resources::default().with("http://www.example.com/specs/", b"", &[LOCK]);
    assert!(header.evaluate(&mut { specs }));
}

#[test]
fn unmapped_resources() {
    // RFC 4918 §10.4.11: an unmapped URL has no entity tag and no tokens.
    let header = IfHeader::parse(b"</specs/rfc2518.doc> ([\"4217\"])").unwrap();
    assert!(!header.evaluate(&mut Resources::default()));
    let header = IfHeader::parse(b"</specs/rfc2518.doc> (Not [\"4217\"])").unwrap();
    assert!(header.evaluate(&mut Resources::default()));
}

#[test]
fn evaluation_stops_early() {
    let header = IfHeader::parse(b"([\"a\"] [\"b\"] [\"c\"]) ([\"d\"]) ([\"e\"])").unwrap();
    let mut resources = Resources::default().with("", b"\"d\"", &[]);
    assert!(header.evaluate(&mut resources));
    // `"a"` fails the first list, `"d"` passes the second.
    assert_eq!(resources.asked, 2);
}

#[test]
fn entity_tags() {
    let header = IfHeader::parse(b"([\"\"] [W/\"!#~\x80\xff\"] [\"a\\b\"])").unwrap();
    assert_eq!(
        header.lists()[0].conditions,
        [
            etag(false, b"\"\""),
            etag(false, b"W/\"!#~\x80\xff\""),
            etag(false, b"\"a\\b\""),
        ]
    );
}

#[test]
fn spaces_in_entity_tags() {
    // RFC 4918 took entity tags from RFC 2616, where they were quoted
    // strings, and its examples use spaces in them. RFC 9110 §8.8.3,
    // which is newer, allows no spaces.
    assert_eq!(IfHeader::parse(b"([\"I am an ETag\"])"), Err(InvalidValue));
}

#[test]
fn invalid() {
    for bad in [
        &b""[..],
        b"   ",
        b"()",
        b"(",
        b"(<urn:x>",
        b"<urn:x>",
        b"</a>",
        b"</a> </b> (<urn:x>)",
        b"(<urn:x>) </a> (<urn:x>)",
        b"</a> (<urn:x>) ([\"x\"]) </b>",
        b"< /a> (<urn:x>)",
        b"<//evil/a> (<urn:x>)",
        b"(< urn:x>)",
        b"(<urn:x >)",
        b"(</relative>)",
        b"(<urn:x)",
        b"([ \"x\"])",
        b"([\"x\" ])",
        b"([x])",
        b"([w/\"x\"])",
        b"([\"x\"y\"])",
        b"([\"x])",
        b"([\"x\"]",
        b"([\"\x7f\"])",
        b"([\"\x01\"])",
        b"(Not)",
        b"(Not Not <urn:x>)",
        b"(Nope <urn:x>)",
        b"(<urn:x>),(<urn:y>)",
        b"(<urn:x>) junk",
        b"urn:x",
    ] {
        assert_eq!(IfHeader::parse(bad), Err(InvalidValue), "{bad:?}");
    }
}

#[test]
fn whitespace() {
    let header = IfHeader::parse(b" \t</a>\t(\t<urn:x> \t[\"y\"] ) \t").unwrap();
    assert_eq!(
        header.lists(),
        [IfList {
            resource: Some(SimpleRef::parse(b"/a").unwrap()),
            conditions: vec![token(false, "urn:x"), etag(false, b"\"y\"")],
        }]
    );
}
