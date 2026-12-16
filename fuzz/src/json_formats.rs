//! `json_formats`: JSON (RFC 8259) and the formats on it: problem details
//! (RFC 9457), link sets (RFC 9264, both formats) and API catalogs
//! (RFC 9727).
//!
//! The whole input is given to every parser. Accepted JSON serializes to
//! text that parses again to an equal value; problem details likewise;
//! a link set written as JSON reads back and writes the same text again;
//! a link set in the `Link` syntax reads back from its own text.

use whitetext_core::api_catalog::ApiCatalog;
use whitetext_core::json::Value;
use whitetext_core::linkset::{self, ParseError};
use whitetext_core::problem_details::ProblemDetails;

/// The `json_formats` fuzz target.
pub fn json_formats(data: &[u8]) {
    if let Ok(value) = Value::parse(data) {
        let text = value.to_json();
        let again = Value::parse(text.as_bytes()).unwrap();
        assert_eq!(again, value);
        assert_eq!(again.to_json(), text);
    }
    if let Ok(problem) = ProblemDetails::parse(data) {
        let text = problem.to_json();
        assert_eq!(ProblemDetails::parse(text.as_bytes()).unwrap(), problem);
    }
    if let Ok(links) = linkset::parse_json(data) {
        let text = linkset::to_json(&links);
        // Written as text, the links read back equal.
        assert_eq!(
            linkset::parse_text(linkset::to_text(&links).as_bytes()),
            links
        );
        match linkset::parse_json(text.as_bytes()) {
            Ok(again) => assert_eq!(linkset::to_json(&again), text),
            // Links with long shared anchors can be accepted from a large
            // document and refused from the smaller one written.
            Err(ParseError::TooLarge) => {}
            Err(e) => panic!("{e}: {text}"),
        }
    }
    let links = linkset::parse_text(data);
    assert_eq!(
        linkset::parse_text(linkset::to_text(&links).as_bytes()),
        links
    );
    if let Ok(catalog) = ApiCatalog::parse(data) {
        assert_eq!(catalog.links(), linkset::parse_json(data).unwrap());
        assert_eq!(catalog.to_json(), linkset::to_json(catalog.links()));
        if let Some(anchor) = catalog.anchor() {
            for link in catalog.apis().chain(catalog.catalogs()) {
                assert_eq!(link.anchor(), Some(anchor));
            }
        }
    }
}
