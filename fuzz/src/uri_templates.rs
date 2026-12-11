//! `uri_templates`: URI Templates (RFC 6570) and the `Link-Template` field
//! (RFC 9652).
//!
//! The whole input is a template and a `Link-Template` field value. An
//! accepted template expands within the length limit, and an accepted
//! field serializes to a value that parses again to equal templates, each
//! of which expands to a `Link` that serializes to a valid field value.

use hypertxt_core::link;
use hypertxt_core::link_template::{self, LinkTemplate};
use hypertxt_core::uri_template::{UriTemplate, Value, Variables};

/// The expansion limit, small enough that repeated long values reach it.
const MAX_LEN: usize = 4096;

/// The `uri_templates` fuzz target.
pub fn uri_templates(data: &[u8]) {
    let vars = variables();
    if let Ok(text) = core::str::from_utf8(data)
        && let Ok(template) = UriTemplate::parse(text)
    {
        assert_eq!(template.as_str(), text);
        let _ = template.variable_names();
        if let Ok(out) = template.expand_with_limit(&vars, MAX_LEN) {
            assert!(out.len() <= MAX_LEN);
        }
    }
    let Ok(templates) = LinkTemplate::parse_lines([data]) else {
        return;
    };
    match link_template::to_header_value(&templates) {
        Some(v) => assert_eq!(
            LinkTemplate::parse_lines([v.as_bytes()]).unwrap(),
            templates
        ),
        None => assert!(templates.is_empty()),
    }
    for t in &templates {
        if let Ok(l) = t.expand(&vars, MAX_LEN) {
            let value = link::to_header_value(core::slice::from_ref(&l));
            assert_eq!(link::Link::parse(value.as_bytes()).len(), 1);
        }
    }
}

fn variables() -> Variables {
    [
        ("var", Value::from("value")),
        ("hello", Value::from("Hello World!")),
        ("path", Value::from("/foo/bar")),
        ("empty", Value::from("")),
        ("list", Value::list(["red", "green", "blue"])),
        (
            "keys",
            Value::map([("semi", ";"), ("dot", "."), ("comma", ",")]),
        ),
        ("long", Value::from("x".repeat(1000))),
    ]
    .into_iter()
    .collect()
}
