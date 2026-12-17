//! The `Prefer` field in WebDAV answers (RFC 8144): minimal `PROPFIND`,
//! `REPORT` and `PROPPATCH` answers, `depth-noroot` and the stored
//! representation after a `PUT`. Without the `webdav-prefer` feature the
//! server prefers nothing.

use whitetext_core::webdav::MultiStatus;

use crate::{Body, RequestHead, Response};

/// What the `Prefer` field of a request asks of its answer.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Wanted {
    /// `return=minimal`.
    pub(super) minimal: bool,
    /// `depth-noroot`, with a `Depth` that allows it.
    pub(super) noroot: bool,
    /// `return=representation`.
    pub(super) representation: bool,
}

impl Wanted {
    /// The preferences of `head`; `depth` is the request's depth (or the
    /// method's default) as `depth-noroot` applies only to 1 and infinity.
    #[cfg(feature = "webdav-prefer")]
    pub(super) fn of(head: &RequestHead, depth: Option<whitetext_core::webdav::Depth>) -> Self {
        use whitetext_core::prefer::Prefer;
        use whitetext_core::webdav_prefer::{applies_noroot, wants_minimal, wants_representation};

        let prefer = Prefer::parse(
            head.headers
                .get_all(crate::HeaderName::PREFER)
                .map(|value| value.as_bytes()),
        );
        Self {
            minimal: wants_minimal(&prefer),
            noroot: depth.is_some_and(|depth| applies_noroot(&prefer, depth)),
            representation: wants_representation(&prefer),
        }
    }

    /// Nothing: the server does not apply preferences.
    #[cfg(not(feature = "webdav-prefer"))]
    pub(super) fn of(head: &RequestHead, depth: Option<whitetext_core::webdav::Depth>) -> Self {
        let _ = (head, depth);
        Self::default()
    }

    /// Makes `answer` minimal if the request asked for it (RFC 8144 §2.1).
    pub(super) fn minimize(&self, answer: &mut MultiStatus) {
        #[cfg(feature = "webdav-prefer")]
        if self.minimal {
            whitetext_core::webdav_prefer::minimize(answer);
        }
        #[cfg(not(feature = "webdav-prefer"))]
        let _ = answer;
    }

    /// Whether a `PROPPATCH` answer may be 204 (No Content) instead
    /// (RFC 8144 §2.2).
    pub(super) fn minimal_proppatch(&self, answer: &MultiStatus) -> bool {
        #[cfg(feature = "webdav-prefer")]
        return self.minimal && whitetext_core::webdav_prefer::proppatch_succeeded(answer);
        #[cfg(not(feature = "webdav-prefer"))]
        {
            let _ = answer;
            false
        }
    }
}

/// Adds `Preference-Applied` (RFC 7240 §3) for the preferences in
/// `applied`, if any.
pub(super) fn applied(response: &mut Response<Body>, applied: &[(&str, Option<&str>)]) {
    #[cfg(feature = "webdav-prefer")]
    if let Ok(value) = whitetext_core::prefer::applied_value(applied)
        && let Ok(value) = crate::HeaderValue::from_vec(value)
    {
        response
            .headers_mut()
            .append(crate::HeaderName::PREFERENCE_APPLIED, value);
    }
    #[cfg(not(feature = "webdav-prefer"))]
    let _ = (response, applied);
}

/// The preferences of `wanted` that an answer to a request with a `Depth`
/// applied: `return=minimal` and `depth-noroot`.
pub(super) fn applied_to_multistatus(wanted: Wanted) -> Vec<(&'static str, Option<&'static str>)> {
    let mut list = Vec::new();
    if wanted.minimal {
        list.push(("return", Some("minimal")));
    }
    if wanted.noroot {
        list.push(("depth-noroot", None));
    }
    list
}
