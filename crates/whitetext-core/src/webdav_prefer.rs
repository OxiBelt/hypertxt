//! The `Prefer` field in WebDAV (RFC 8144), without I/O.
//!
//! RFC 8144 says what the preferences of RFC 7240 ([`crate::prefer`]) mean
//! for WebDAV requests:
//!
//! - `return=minimal` on `PROPFIND`, or on a `REPORT` answered with 207
//!   (Multi-Status), leaves out the properties that were not found
//!   ([`minimize`], §2.1); on a `PROPPATCH` whose instructions all
//!   succeeded it asks for 204 (No Content) instead of 207
//!   ([`proppatch_succeeded`], §2.2); on an extended `MKCOL` (RFC 5689)
//!   or `MKCALENDAR` that set every property it asks for 201 (Created)
//!   with an empty body (§2.3).
//! - `return=representation` on a successful `PUT`, `COPY`, `MOVE`,
//!   `PATCH` or `POST` asks for the current representation in the 200 or
//!   201 response (§3.1), and on a conditional one that fails, in the 412
//!   (Precondition Failed) response (§3.2).
//! - `depth-noroot` ([`DEPTH_NOROOT`], §4) leaves the request's own
//!   resource out of a method that takes a `Depth` of `1` or `infinity`
//!   ([`applies_noroot`]).
//!
//! A server that may apply these must list `Prefer` in `Vary` of the
//! responses they can change (RFC 7240 §2), and may report what it
//! applied in `Preference-Applied` (§3). If a request
//! carries both the non-standard `Brief` field and `Prefer`, only
//! `Prefer` counts (RFC 8144 Appendix A); this module ignores `Brief`.

use alloc::vec::Vec;

use crate::StatusCode;
use crate::prefer::{Prefer, Return};
use crate::webdav::{Depth, MultiStatus, Outcome, PropStat};

/// `depth-noroot` (RFC 8144 §4): apply the method to the members of the
/// request's collection, not to the collection itself.
pub const DEPTH_NOROOT: &str = "depth-noroot";

/// Whether the request prefers `return=minimal`.
pub fn wants_minimal(prefer: &Prefer) -> bool {
    prefer.return_() == Some(Return::Minimal)
}

/// Whether the request prefers `return=representation`.
pub fn wants_representation(prefer: &Prefer) -> bool {
    prefer.return_() == Some(Return::Representation)
}

/// Whether `depth-noroot` applies to a request with `depth`, the value of
/// its `Depth` field or the method's default when there is none: only
/// with `1` or `infinity` (RFC 8144 §4).
pub fn applies_noroot(prefer: &Prefer, depth: Depth) -> bool {
    depth != Depth::Zero && prefer.has(DEPTH_NOROOT)
}

/// Makes a `PROPFIND` or `REPORT` answer minimal (RFC 8144 §2.1): removes
/// every `DAV:propstat` with the status 404 (Not Found), and gives a
/// response left without one a `DAV:propstat` with an empty `DAV:prop`
/// and 200 (OK) instead. Only the top-level responses change: the
/// responses nested in property values by an expand-property report
/// (RFC 3253 §3.8) are kept as they are.
pub fn minimize(answer: &mut MultiStatus) {
    for response in &mut answer.responses {
        if let Outcome::PropStat(propstats) = &mut response.outcome {
            propstats.retain(|p| p.status != StatusCode::NOT_FOUND);
            if propstats.is_empty() {
                propstats.push(PropStat::new(Vec::new(), StatusCode::OK));
            }
        }
    }
}

/// Whether every instruction of a `PROPPATCH` answer succeeded, so that
/// a request that prefers `return=minimal` gets 204 (No Content) instead
/// of the 207 answer (RFC 8144 §2.2): the answer has responses, each with
/// at least one `DAV:propstat`, every `DAV:propstat` names properties
/// with 200 (OK), and nothing carries an error. An answer that does not
/// say which properties were set does not count as a success.
pub fn proppatch_succeeded(answer: &MultiStatus) -> bool {
    !answer.responses.is_empty()
        && answer.responses.iter().all(|response| {
            response.error.is_empty()
                && match &response.outcome {
                    Outcome::PropStat(propstats) => {
                        !propstats.is_empty()
                            && propstats.iter().all(|p| {
                                p.status == StatusCode::OK
                                    && p.error.is_empty()
                                    && !p.properties.is_empty()
                            })
                    }
                    Outcome::Status(_) => false,
                }
        })
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use alloc::vec;

    use super::*;
    use crate::webdav::Response;
    use crate::webdav::xml::{Element, Name};

    fn prop(local: &'static str) -> Element {
        Element::new(Name::dav(local))
    }

    #[test]
    fn preferences() {
        let prefer = Prefer::parse([&b"return=minimal, depth-noroot"[..]]);
        assert!(wants_minimal(&prefer) && !wants_representation(&prefer));
        assert!(!applies_noroot(&prefer, Depth::Zero));
        assert!(applies_noroot(&prefer, Depth::One));
        assert!(applies_noroot(&prefer, Depth::Infinity));
        let prefer = Prefer::parse([&b"return=representation"[..]]);
        assert!(wants_representation(&prefer) && !wants_minimal(&prefer));
        assert!(!applies_noroot(&prefer, Depth::One));
    }

    #[test]
    fn minimal_propfind() {
        // RFC 8144 Appendix B.1: the 404 properties go; a response with
        // only those gets an empty 200 propstat.
        let mut answer = MultiStatus {
            responses: vec![
                Response::propstat(
                    String::from("/a"),
                    vec![
                        PropStat::new(vec![prop("getetag")], StatusCode::OK),
                        PropStat::new(vec![prop("x")], StatusCode::NOT_FOUND),
                    ],
                ),
                Response::propstat(
                    String::from("/b"),
                    vec![PropStat::new(vec![prop("x")], StatusCode::NOT_FOUND)],
                ),
                Response::status(vec![String::from("/c")], StatusCode::FORBIDDEN),
                Response::propstat(
                    String::from("/d"),
                    vec![PropStat::new(vec![prop("y")], StatusCode::FORBIDDEN)],
                ),
            ],
            description: None,
        };
        minimize(&mut answer);
        let outcomes: Vec<&Outcome> = answer.responses.iter().map(|r| &r.outcome).collect();
        assert_eq!(
            outcomes,
            [
                &Outcome::PropStat(vec![PropStat::new(vec![prop("getetag")], StatusCode::OK)]),
                &Outcome::PropStat(vec![PropStat::new(vec![], StatusCode::OK)]),
                &Outcome::Status(StatusCode::FORBIDDEN),
                &Outcome::PropStat(vec![PropStat::new(vec![prop("y")], StatusCode::FORBIDDEN)]),
            ]
        );
        // It still writes as a valid body.
        let xml = answer.to_element().unwrap().to_document().unwrap();
        let limits = crate::webdav::xml::Limits::DEFAULT;
        assert_eq!(MultiStatus::parse(xml.as_bytes(), &limits), Ok(answer));
    }

    #[test]
    fn minimal_proppatch() {
        let ok = MultiStatus {
            responses: vec![Response::propstat(
                String::from("/a"),
                vec![PropStat::new(vec![prop("x"), prop("y")], StatusCode::OK)],
            )],
            description: None,
        };
        assert!(proppatch_succeeded(&ok));
        let mut failed = ok.clone();
        failed.responses[0].outcome = Outcome::PropStat(vec![
            PropStat::new(vec![prop("x")], StatusCode::FAILED_DEPENDENCY),
            PropStat::new(vec![prop("y")], StatusCode::FORBIDDEN),
        ]);
        assert!(!proppatch_succeeded(&failed));
        let mut errored = ok.clone();
        errored.responses[0].error = vec![crate::webdav::Condition::new(Name::dav("z"))];
        assert!(!proppatch_succeeded(&errored));
        // Answers that do not name the properties set are no success.
        assert!(!proppatch_succeeded(&MultiStatus::default()));
        for outcome in [
            Outcome::PropStat(vec![]),
            Outcome::PropStat(vec![PropStat::new(vec![], StatusCode::OK)]),
            Outcome::Status(StatusCode::OK),
        ] {
            let mut empty = ok.clone();
            empty.responses[0].outcome = outcome;
            assert!(!proppatch_succeeded(&empty));
        }
    }
}
