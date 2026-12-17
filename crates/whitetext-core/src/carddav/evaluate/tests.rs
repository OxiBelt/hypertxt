use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::super::condition::SUPPORTED_FILTER;
use super::super::*;
use crate::StatusCode;
use crate::vcard::{self, Parameter, Property, VCard};
use crate::webdav::xml::Limits;

fn query(inside: &str) -> Result<AddressbookQuery, QueryError> {
    let body = alloc::format!(
        "<C:addressbook-query xmlns:C='urn:ietf:params:xml:ns:carddav'>\
         <C:filter>{inside}</C:filter></C:addressbook-query>"
    );
    AddressbookQuery::parse(body.as_bytes(), &Limits::DEFAULT)
}

fn card(text: &str) -> VCard {
    VCard::parse(text.as_bytes(), &vcard::Limits::DEFAULT).unwrap()
}

fn one(name: &str, text_matches: Vec<TextMatch>, param_filters: Vec<ParamFilter>) -> Filter {
    Filter {
        test: Test::AnyOf,
        prop_filters: vec![PropFilter {
            name: String::from(name),
            test: Test::AnyOf,
            condition: PropCondition::Defined {
                text_matches,
                param_filters,
            },
        }],
    }
}

fn with(text: &str, collation: Collation, match_type: MatchType) -> TextMatch {
    let mut text_match = TextMatch::new(text).with_match_type(match_type);
    text_match.collation = collation;
    text_match
}

#[test]
fn long_texts_are_refused() {
    let at_limit = "a".repeat(Filter::MAX_TEXT_LEN);
    let inside = |text: &str| {
        alloc::format!(
            "<C:prop-filter name='FN'><C:text-match>{text}</C:text-match></C:prop-filter>"
        )
    };
    assert!(query(&inside(&at_limit)).is_ok());
    // The limit counts bytes, in a property or a parameter filter.
    let over = "ä".repeat(Filter::MAX_TEXT_LEN / 2 + 1);
    let in_param = alloc::format!(
        "<C:prop-filter name='FN'><C:param-filter name='X'><C:text-match>{over}\
         </C:text-match></C:param-filter></C:prop-filter>"
    );
    for inside in [
        inside(&alloc::format!("{at_limit}a")),
        inside(&over),
        in_param,
    ] {
        let error = query(&inside).unwrap_err();
        assert_eq!(error, QueryError::Filter("limit".into()));
        assert_eq!(error.status(), StatusCode::FORBIDDEN);
        assert_eq!(error.condition(), Some(SUPPORTED_FILTER));
    }
}

#[test]
fn long_texts_against_many_values() {
    // Each test of a value takes time linear in the value alone: a text
    // longer than the value is not searched for, and texts are folded
    // once, not for each value.
    let mut many = VCard::new(vcard::Version::V4);
    let mut tagged = Property::new("EMAIL", "b");
    for i in 0..64 {
        let values = (0..256).map(|j| alloc::format!("v{i},{j}")).collect();
        tagged.parameters.push(Parameter {
            name: String::from("TYPE"),
            values,
        });
    }
    many.properties.push(tagged);
    for _ in 0..10_000 {
        many.properties.push(Property::new("EMAIL", "b"));
    }
    let huge = "b".repeat(1 << 20);
    for collation in [
        Collation::UnicodeCasemap,
        Collation::AsciiCasemap,
        Collation::Octet,
    ] {
        for match_type in [
            MatchType::Contains,
            MatchType::Equals,
            MatchType::StartsWith,
            MatchType::EndsWith,
        ] {
            let text_match = with(&huge, collation.clone(), match_type);
            let param = ParamFilter::new("TYPE", ParamCondition::Defined(Some(text_match.clone())));
            assert!(!one("EMAIL", vec![text_match], vec![param]).matches(&many));
        }
    }
    // The most tests, each with the longest text, against many values.
    let longest = TextMatch::new("z".repeat(Filter::MAX_TEXT_LEN));
    let filter = one("EMAIL", vec![longest; Filter::MAX_TESTS - 1], Vec::new());
    assert!(!filter.matches(&many));
    let prepared = filter.prepare();
    assert!(!prepared.matches(&many));
    let long = Property::new("EMAIL", "z".repeat(2000));
    assert!(prepared.matches(&VCard::new(vcard::Version::V4).with_property(long)));
}

#[test]
fn searches() {
    use Collation::{AsciiCasemap, Octet, UnicodeCasemap};
    use MatchType::{Contains, EndsWith, Equals, StartsWith};
    for (text, collation, match_type, value, expected) in [
        // The prefix table of i;ascii-casemap contains.
        ("aab", AsciiCasemap, Contains, "aaab", true),
        ("ABA", AsciiCasemap, Contains, "xxAbAbA", true),
        ("abab", AsciiCasemap, Contains, "abaabab", true),
        ("abac", AsciiCasemap, Contains, "ababab", false),
        ("", AsciiCasemap, Contains, "", true),
        ("é", AsciiCasemap, Contains, "É", false),
        ("é", AsciiCasemap, Contains, "café", true),
        ("CAF", AsciiCasemap, StartsWith, "café", true),
        ("Fé", AsciiCasemap, EndsWith, "café", true),
        ("FÉ", AsciiCasemap, EndsWith, "café", false),
        ("CAFÉ", AsciiCasemap, Equals, "café", false),
        ("CAFé", AsciiCasemap, Equals, "café", true),
        ("Caf", Octet, StartsWith, "café", false),
        ("af", Octet, Contains, "café", true),
        ("", Octet, Equals, "", true),
        // ẞ, ß and SS fold alike.
        ("ß", UnicodeCasemap, Equals, "\u{1e9e}", true),
        ("\u{1e9e}", UnicodeCasemap, Equals, "SS", true),
        ("ss", UnicodeCasemap, Contains, "Stra\u{1e9e}e", true),
        ("STRASSE", UnicodeCasemap, Equals, "stra\u{1e9e}e", true),
        ("\u{1e9e}", UnicodeCasemap, Equals, "s", false),
    ] {
        let text_match = with(text, collation, match_type);
        assert_eq!(text_match.matches(value), expected, "{text:?} {value:?}");
        let filter = one("NOTE", vec![text_match], Vec::new());
        let note =
            VCard::new(vcard::Version::V4).with_property(Property::text_property("NOTE", value));
        assert_eq!(
            filter.prepare().matches(&note),
            expected,
            "{text:?} {value:?}"
        );
    }
}

#[test]
fn negation_tests_one_property_or_parameter() {
    let found = card(
        "BEGIN:VCARD\nVERSION:3.0\nEMAIL;TYPE=work;TYPE=\"pref,voice\":a@x\n\
         EMAIL;TYPE=home:b@y\nEND:VCARD\n",
    );
    let negated = |text: &str| {
        let mut text_match = TextMatch::new(text).with_match_type(MatchType::Equals);
        text_match.negate = true;
        text_match
    };
    let param = |text: &str| {
        let condition = ParamCondition::Defined(Some(negated(text)));
        one(
            "EMAIL",
            Vec::new(),
            vec![ParamFilter::new("TYPE", condition)],
        )
    };
    // A parameter as a whole: all TYPE parameters of one property, their
    // values and the parts of their lists.
    let only_first =
        card("BEGIN:VCARD\nVERSION:3.0\nEMAIL;TYPE=work;TYPE=\"pref,voice\":a@x\nEND:VCARD\n");
    for (text, expected) in [
        ("voice", false),
        ("work", false),
        ("pref,voice", false),
        ("home", true),
    ] {
        assert_eq!(param(text).matches(&only_first), expected, "{text}");
    }
    // The second EMAIL has no `voice`: the filter matches by it.
    assert!(param("voice").matches(&found));
    // A property value: each occurrence alone.
    let value = |text: &str| one("EMAIL", vec![negated(text)], Vec::new());
    assert!(value("a@x").matches(&found));
    assert!(!value("a@x").matches(&only_first));
}

#[test]
fn prepared_filters_match_as_filters() {
    let filter = query(
        "<C:prop-filter name='FN'><C:text-match>doe</C:text-match></C:prop-filter>\
         <C:prop-filter name='TEL' test='allof'><C:param-filter name='TYPE'>\
         <C:text-match match-type='equals'>CELL</C:text-match></C:param-filter>\
         <C:text-match collation='i;octet' match-type='starts-with'>+1</C:text-match>\
         </C:prop-filter>",
    )
    .unwrap()
    .filter;
    let prepared = filter.prepare();
    for (text, expected) in [
        ("BEGIN:VCARD\nVERSION:4.0\nFN:Jane DOE\nEND:VCARD\n", true),
        (
            "BEGIN:VCARD\nVERSION:4.0\nFN:Jane\nTEL;TYPE=\"voice,cell\":+1 5\nEND:VCARD\n",
            true,
        ),
        (
            "BEGIN:VCARD\nVERSION:4.0\nFN:Jane\nTEL;TYPE=cell:+2\nTEL:+1\nEND:VCARD\n",
            false,
        ),
        ("BEGIN:VCARD\nVERSION:4.0\nFN:Jane\nEND:VCARD\n", false),
    ] {
        let found = card(text);
        assert_eq!(filter.matches(&found), expected, "{text}");
        assert_eq!(prepared.matches(&found), expected, "{text}");
    }
}

#[test]
fn folds_named_parameters_on_demand() {
    use super::super::matching::fold_unicode;
    use alloc::borrow::Cow;
    // Folding borrows what it leaves as it is.
    for kept in ["", "abc", "été,à"] {
        assert!(matches!(fold_unicode(kept), Cow::Borrowed(_)), "{kept}");
    }
    for (text, folded) in [
        ("aBc", "abc"),
        ("été É", "été é"),
        ("\u{1e9e}x", "ssx"),
        ("ß", "ss"),
    ] {
        assert!(matches!(fold_unicode(text), Cow::Owned(ref f) if f == folded));
    }
    // Several parameter filters, of names in any case, on parameters
    // among others; each named parameter tested, the first or a later.
    let tel = Property::new("TEL", "1")
        .with_parameter(Parameter::new("A", ""))
        .with_parameter(Parameter::new("TYPE", "Home"))
        .with_parameter(Parameter::new("A", "x"))
        .with_parameter(Parameter::new("TYPE", "WORK,Ünit"));
    let vcard = VCard::new(vcard::Version::V4).with_property(tel);
    let param = |name: &str, text: &str, negate: bool| {
        let mut text_match = with(text, Collation::UnicodeCasemap, MatchType::Equals);
        text_match.negate = negate;
        ParamFilter::new(name, ParamCondition::Defined(Some(text_match)))
    };
    for (params, test, expected) in [
        (vec![param("type", "home", false)], Test::AnyOf, true),
        (vec![param("TYPE", "ünit", false)], Test::AnyOf, true),
        (vec![param("TYPE", "work", false)], Test::AnyOf, true),
        (vec![param("TYPE", "office", false)], Test::AnyOf, false),
        (vec![param("TYPE", "office", true)], Test::AnyOf, true),
        (
            vec![param("a", "X", false), param("TYPE", "HOME", false)],
            Test::AllOf,
            true,
        ),
        (
            vec![param("A", "y", false), param("TYPE", "unit", false)],
            Test::AnyOf,
            false,
        ),
        (vec![param("B", "", false)], Test::AnyOf, false),
    ] {
        let mut filter = one("TEL", Vec::new(), params);
        filter.prop_filters[0].test = test;
        assert_eq!(filter.matches(&vcard), expected, "{filter:?}");
        assert_eq!(filter.prepare().matches(&vcard), expected);
    }
}
