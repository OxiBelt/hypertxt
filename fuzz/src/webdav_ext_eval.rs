//! `webdav_ext_eval`: the evaluators of the WebDAV extensions, driven by
//! programs.
//!
//! A mode byte picks one, then the rest of the input builds its values
//! and operations, with bounded sizes so that runs stay fast:
//!
//! - access control (RFC 3744): an ACL and a supported privilege set,
//!   checked for a user and resource: `Acl::check` and `check_indexed`
//!   agree with each other and with an independent §6 evaluation, and
//!   `current_user_privileges` lists exactly the supported privileges
//!   that are not abstract and that `check` grants alone;
//! - `DAV:basicsearch` (RFC 5323): a query evaluated over candidates:
//!   `DAV:not` inverts the three-valued result, a checked query fails
//!   only for `DAV:contains` the candidate cannot answer, `DAV:like`
//!   agrees with an independent matcher, and the sort is a total order
//!   (sorting twice changes nothing, and sorting the reversed candidates
//!   gives the same keys at each position);
//! - ordered collections (RFC 3648): additions, removals,
//!   synchronizations and `ORDERPATCH` requests applied to an `Ordering`
//!   and to a model, which agree on the result, the errors and the
//!   order, with each member once; `index` and `sort_by_order` follow
//!   the order;
//! - versioning (RFC 3253): checkouts, checkins, updates, labels,
//!   deletions and fork policies on a `VersionHistory` with resources
//!   and working resources: a failed operation changes nothing, every
//!   predecessor exists and is older, only the root has none, checkouts
//!   are counted exactly, labels select the version they were put on,
//!   and `is_ancestor`, `merge_kind`, `common_ancestor` and `latest_in`
//!   agree with a walk of the predecessors.

mod acl;
mod ordering;
mod search;
mod versioning;

use crate::input::Input;

/// The most operations of a program, and the most items of a list.
const MAX_OPS: usize = 64;

/// The `webdav_ext_eval` fuzz target.
pub fn webdav_ext_eval(data: &[u8]) {
    let mut input = Input::new(data);
    match input.byte() % 4 {
        0 => acl::run(&mut input),
        1 => search::run(&mut input),
        2 => ordering::run(&mut input),
        _ => versioning::run(&mut input),
    }
}
