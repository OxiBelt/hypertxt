//! `core_field`: the field value syntax of `whitetext_core::field`.
//!
//! The input is split as a list, with and without comments: elements are
//! non-empty, trimmed, and appear in order in the input. Each element is
//! parsed as `token *( OWS ";" OWS parameter )`; parameters that parse
//! write back to text that parses to the same parameters. Quoted strings
//! and comments either fail without consuming anything or consume a prefix
//! that starts and ends with their delimiters. Any bytes written as a token
//! or quoted string read back unchanged, and weights round-trip through
//! `Display`.

use whitetext_core::field::{self, Cursor, Weight};

/// The `core_field` fuzz target.
pub fn core_field(data: &[u8]) {
    for comments in [false, true] {
        let elements: Vec<&[u8]> = if comments {
            field::list_with_comments(data).collect()
        } else {
            field::list(data).collect()
        };
        let mut offset = 0;
        for element in elements {
            assert!(!element.is_empty());
            assert_eq!(field::trim_ows(element), element);
            let at = find(&data[offset..], element).expect("element out of order");
            offset += at + element.len();
            parse_element(element);
        }
    }
    quoted_and_comment(data);
    write_back(data);
    if let Ok(weight) = Weight::parse(data) {
        assert!(weight.thousandths() <= 1000);
        assert_eq!(Weight::parse(weight.to_string().as_bytes()), Ok(weight));
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_element(element: &[u8]) {
    let mut cursor = Cursor::new(element);
    if cursor.token().is_none() {
        return;
    }
    let before = cursor.position();
    let Ok(params) = cursor.parameters() else {
        assert_eq!(cursor.position(), before);
        return;
    };
    let mut text = Vec::new();
    params.write_to(&mut text).unwrap();
    let mut again = Cursor::new(&text);
    let reparsed = again.parameters().unwrap();
    assert!(again.is_empty());
    assert_eq!(reparsed, params);
    let _ = Weight::from_parameters(&params);
}

fn quoted_and_comment(data: &[u8]) {
    let mut cursor = Cursor::new(data);
    match cursor.quoted_string() {
        Ok(Some(value)) => {
            let used = &data[..cursor.position()];
            assert!(used.len() >= 2 && used[0] == b'"' && used[used.len() - 1] == b'"');
            assert!(value.len() <= used.len() - 2);
            let mut text = Vec::new();
            field::write_quoted(&value, &mut text).unwrap();
            let mut again = Cursor::new(&text);
            assert_eq!(again.quoted_string().unwrap().unwrap(), value);
        }
        Ok(None) => assert_ne!(data.first(), Some(&b'"')),
        Err(_) => assert_eq!(cursor.position(), 0),
    }
    let mut cursor = Cursor::new(data);
    match cursor.comment() {
        Ok(Some(comment)) => {
            assert_eq!(comment, &data[..cursor.position()]);
            assert!(comment[0] == b'(' && comment[comment.len() - 1] == b')');
        }
        Ok(None) => assert_ne!(data.first(), Some(&b'(')),
        Err(_) => assert_eq!(cursor.position(), 0),
    }
}

fn write_back(data: &[u8]) {
    let mut text = Vec::new();
    match field::write_token_or_quoted(data, &mut text) {
        Ok(()) => {
            let mut cursor = Cursor::new(&text);
            assert_eq!(cursor.token_or_quoted().unwrap().unwrap(), data);
            assert!(cursor.is_empty());
        }
        Err(_) => {
            assert!(text.is_empty());
            assert!(!data.iter().all(|&b| field::is_quoted_pair_char(b)));
        }
    }
}
