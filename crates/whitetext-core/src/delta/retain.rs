//! The `retain` cache directive (RFC 3229 §10.8.1), with the `cache`
//! feature.

use super::InvalidDelta;
use crate::cache::CacheControl;

/// How long a server intends to keep an instance as a base for deltas:
/// the `retain` hint of a response (RFC 3229 §10.8.1). It is a hint, never
/// an obligation; a client that holds instances marked `retain` has no
/// use for the others as bases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retain {
    /// `retain` without an argument: for as long as the server likes.
    Unbounded,
    /// `retain=N`: for `N` seconds after the response was generated;
    /// `retain=0` asks the client not to name the instance as a base at
    /// all.
    For(u64),
}

impl Retain {
    /// Whether the instance is still worth naming in `If-None-Match` of a
    /// delta request, `age` seconds after its response was generated (its
    /// current age, RFC 9111 §4.2.3, which counts `Age`).
    pub fn is_base_at(self, age: u64) -> bool {
        match self {
            Self::Unbounded => true,
            Self::For(seconds) => age < seconds,
        }
    }
}

/// The `retain` directive of the `Cache-Control` of a response: `None`
/// without it, an error if its argument is not `delta-seconds`.
pub fn retain(control: &CacheControl) -> Option<Result<Retain, InvalidDelta>> {
    let directive = control.get("retain")?;
    if directive.argument().is_none() {
        return Some(Ok(Retain::Unbounded));
    }
    Some(
        control
            .seconds("retain")?
            .map(Retain::For)
            .map_err(|_| InvalidDelta),
    )
}
