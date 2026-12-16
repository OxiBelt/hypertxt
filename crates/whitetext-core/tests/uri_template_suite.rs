//! Runs the uritemplate-test suite (`tests/data/uritemplate-test`) against
//! `whitetext_core::uri_template`: every template must expand to the
//! expected string, or one of the expected strings where the order of an
//! associative array may vary, or fail (to parse or to expand) where the
//! suite expects `false`.

// Helpers of a test harness reading trusted test files.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::fs;
use std::path::Path;

use common::{Json, Reader};
use whitetext_core::uri_template::{UriTemplate, Value, Variables};

fn scalar(json: &Json) -> String {
    match json {
        Json::String(s) => s.clone(),
        Json::Number(n) => n.clone(),
        other => panic!("unexpected scalar {other:?}"),
    }
}

fn variables(json: &Json) -> Variables {
    let Json::Object(members) = json else {
        panic!("variables must be an object");
    };
    let mut vars = Variables::new();
    for (name, value) in members {
        match value {
            Json::Null => {}
            Json::Array(items) => {
                vars.set(name.as_str(), Value::list(items.iter().map(scalar)));
            }
            Json::Object(pairs) => {
                vars.set(
                    name.as_str(),
                    Value::map(pairs.iter().map(|(k, v)| (k.clone(), scalar(v)))),
                );
            }
            other => {
                vars.set(name.as_str(), scalar(other));
            }
        }
    }
    vars
}

fn run_file(path: &Path) -> usize {
    let text = fs::read(path).unwrap();
    let Json::Object(groups) = Reader::new(&text).value() else {
        panic!("{}: not an object", path.display());
    };
    let mut count = 0;
    for (group, body) in &groups {
        let vars = variables(body.get("variables").unwrap());
        for case in body.get("testcases").unwrap().as_array().unwrap() {
            let case = case.as_array().unwrap();
            let template = case[0].as_str().unwrap();
            let name = format!("{}: {group}: {template}", path.display());
            let result = UriTemplate::parse(template)
                .map_err(|e| e.to_string())
                .and_then(|t| t.expand(&vars).map_err(|e| e.to_string()));
            match &case[1] {
                Json::Bool(false) => assert!(result.is_err(), "{name}: expanded to {result:?}"),
                Json::String(expected) => {
                    assert_eq!(result.as_deref(), Ok(expected.as_str()), "{name}")
                }
                Json::Array(options) => {
                    let result = result.unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert!(
                        options.iter().any(|o| o.as_str() == Some(result.as_str())),
                        "{name}: {result} not in {options:?}"
                    );
                }
                other => panic!("{name}: unexpected expectation {other:?}"),
            }
            count += 1;
        }
    }
    count
}

#[test]
fn uritemplate_test_suite() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/uritemplate-test");
    let mut total = 0;
    for file in [
        "spec-examples.json",
        "spec-examples-by-section.json",
        "extended-tests.json",
        "negative-tests.json",
    ] {
        total += run_file(&dir.join(file));
    }
    assert!(total >= 270, "{total} cases");
}
