//! Collection synchronization (RFC 6578): the `DAV:sync-collection`
//! report from the server's `SyncLog`.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::MutexGuard;
use std::time::{SystemTime, UNIX_EPOCH};

use whitetext_core::webdav::xml::Element;
use whitetext_core::webdav::{Condition, Depth, MultiStatus, PropFind, Response as DavResponse};
use whitetext_core::webdav_sync::{
    Change, Member, SyncCollection, SyncLevel, SyncResponse, VALID_SYNC_TOKEN,
};

use super::live::Parents;
use super::path::DavPath;
use super::props::response_size;
use super::report::{Answer, Target, too_many, unsupported_report};
use super::tokens::SyncState;
use super::{Found, Inner, error, status, xml};
use crate::{Body, Response, StatusCode};

/// The changes since a token, each with whether it was the removal of a
/// collection.
struct Changes {
    members: Vec<(Member, bool)>,
    sync_token: String,
    truncated: bool,
}

/// The start of this run's sync tokens: a URI under the reserved
/// `.invalid` domain with a random part, so that tokens of other runs
/// are refused (RFC 6578 §3.2, §4).
pub(super) fn token_base() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut run = String::new();
    for i in 0..2u8 {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u8(i);
        hasher.write_u128(nanos);
        hasher.write_u32(std::process::id());
        run.push_str(&format!("{:016x}", hasher.finish()));
    }
    format!("http://whitetext.invalid/sync/{run}/")
}

impl Inner {
    /// The sync log, when collections synchronize.
    pub(super) fn sync_log(&self) -> Option<MutexGuard<'_, SyncState>> {
        let log = self.ext.sync.as_ref()?;
        Some(log.lock().unwrap_or_else(|poisoned| poisoned.into_inner()))
    }

    /// `DAV:sync-collection` (RFC 6578 §3.2) on a collection: with
    /// `Depth: 0` and a `DAV:sync-level`, or without one with the level
    /// in `Depth` (Appendix A). From scratch, all the members within the
    /// level, which must fit the report limits and the request's
    /// `DAV:limit` (507 with `DAV:number-of-matches-within-limits`
    /// otherwise); from a token, the members that changed since, within
    /// the request's limit and the report limits, a truncated answer
    /// ending with a 507 response for the request URI and a token from
    /// which the client continues.
    pub(super) async fn sync_collection(
        &self,
        target: &Target,
        root: &Element,
    ) -> Result<Response<Body>, Response<Body>> {
        let request =
            SyncCollection::from_element(root).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        if !matches!(target.found, Found::Collection(_)) {
            return Err(unsupported_report());
        }
        let level = match (request.level, target.depth) {
            (Some(level), None | Some(Depth::Zero)) => level,
            (Some(_), Some(_)) => return Err(status(StatusCode::BAD_REQUEST)),
            (None, depth) => {
                SyncLevel::from_depth(depth).ok_or_else(|| status(StatusCode::BAD_REQUEST))?
            }
        };
        let limit = request
            .limit
            .map(|l| usize::try_from(l).unwrap_or(usize::MAX));
        let properties = PropFind::Prop(request.properties.clone());
        let collection = target.path.href(false);
        let mut answer = Answer::new(self);
        let mut parents = Parents::default();
        let sync_token = match &request.sync_token {
            None => {
                // Taken first: what changes while the members are read
                // is reported again next time.
                let token = self.sync_token(&target.path).unwrap_or_default();
                let members = self.sync_members(&target.path, level).await?;
                if limit.is_some_and(|limit| members.len() > limit) {
                    return Err(too_many());
                }
                for (path, metadata) in members {
                    let response = self
                        .describe_member(&path, &metadata, &properties, &mut parents)
                        .await;
                    let size = response_size(&response);
                    if answer.full(size) {
                        return Err(too_many());
                    }
                    answer.push(response, size);
                }
                token
            }
            Some(token) => {
                // At most as many changes as a report answers for, and as
                // fit its bytes; the answer is truncated past them (§3.6)
                // and the client asks again from the token returned.
                let most = limit.unwrap_or(usize::MAX).min(self.ext.max_report_results);
                let changes = self.changes(&collection, token, level, most)?;
                let mut sync_token = changes.sync_token.clone();
                let mut truncated = changes.truncated;
                for (i, member) in changes.members.iter().enumerate() {
                    let response = self
                        .describe_change(member, &properties, &mut parents)
                        .await;
                    let size = response_size(&response);
                    if i > 0 && answer.full(size) {
                        sync_token = self.token_after(
                            &collection,
                            token,
                            level,
                            &changes.members[..i],
                            &changes.sync_token,
                        );
                        truncated = true;
                        break;
                    }
                    answer.push(response, size);
                }
                if truncated {
                    answer.truncate(target.href());
                }
                sync_token
            }
        };
        let response = SyncResponse {
            multistatus: MultiStatus {
                responses: answer.responses,
                description: None,
            },
            sync_token,
        };
        match response.to_element() {
            Ok(element) => Ok(xml(StatusCode::MULTI_STATUS, &element)),
            Err(_) => Err(status(StatusCode::INTERNAL_SERVER_ERROR)),
        }
    }

    /// The changes below `collection` since `token`, at most `most`,
    /// each with whether it was the removal of a collection; 403 with
    /// `DAV:valid-sync-token` for a token the log refuses.
    fn changes(
        &self,
        collection: &str,
        token: &str,
        level: SyncLevel,
        most: usize,
    ) -> Result<Changes, Response<Body>> {
        let refused = || error(StatusCode::FORBIDDEN, &[Condition::new(VALID_SYNC_TOKEN)]);
        let state = self.sync_log().ok_or_else(refused)?;
        let changes = state
            .log
            .since(collection, token, level, Some(most))
            .map_err(|_| refused())?;
        let members = changes
            .members
            .into_iter()
            .map(|member| {
                let collection = state.removed_as_collection(&member.path);
                (member, collection)
            })
            .collect();
        Ok(Changes {
            members,
            sync_token: changes.sync_token,
            truncated: changes.truncated,
        })
    }

    /// The token after the changes `reported`, the first of those since
    /// `token`, when the answer is truncated before the others: that of
    /// the log if its first changes are still those, else `token` itself,
    /// from which the client reads them again.
    ///
    /// The members were described after `snapshot`, the token of the
    /// changes they came from, was taken; one that changed meanwhile has
    /// a later revision in the log, even if it is again among the first
    /// changes (it and those after it changed in the same order), and
    /// what was reported may be its earlier state. The log's token is
    /// taken only if no revision of the reported changes is past
    /// `snapshot`.
    fn token_after(
        &self,
        collection: &str,
        token: &str,
        level: SyncLevel,
        reported: &[(Member, bool)],
        snapshot: &str,
    ) -> String {
        let again = self.changes(collection, token, level, reported.len());
        let Ok(again) = again else {
            return token.to_owned();
        };
        let same = again.members.len() == reported.len()
            && again.members.iter().zip(reported).all(|(a, b)| a.0 == b.0);
        let unchanged = self.sync_log().is_some_and(|state| {
            match (state.revision(&again.sync_token), state.revision(snapshot)) {
                (Some(after), Some(snapshot)) => after <= snapshot,
                _ => false,
            }
        });
        if same && unchanged {
            again.sync_token
        } else {
            token.to_owned()
        }
    }

    /// The response for a member that changed: its properties, or 404
    /// (Not Found) if it is gone, with the href of a collection if the
    /// log has its removal as one.
    async fn describe_change(
        &self,
        (member, collection): &(Member, bool),
        properties: &PropFind,
        parents: &mut Parents,
    ) -> DavResponse {
        let Some(path) = DavPath::parse(&member.path) else {
            // The log holds the paths the server recorded.
            let response = DavResponse::status(vec![member.path.clone()], StatusCode::NOT_FOUND);
            return response;
        };
        let found = match member.change {
            Change::Changed => self.find(&path).await.ok(),
            Change::Removed => None,
        };
        match found {
            Some(Found::File(metadata) | Found::Collection(metadata)) => {
                self.describe_member(&path, &metadata, properties, parents)
                    .await
            }
            _ => DavResponse::status(vec![path.href(*collection)], StatusCode::NOT_FOUND),
        }
    }

    /// The members of `collection` within `level`, for a synchronization
    /// from scratch; more than the report limit allows fail with 507.
    async fn sync_members(
        &self,
        collection: &DavPath,
        level: SyncLevel,
    ) -> Result<Vec<(DavPath, std::fs::Metadata)>, Response<Body>> {
        let most = self.ext.max_report_results;
        let mut found = Vec::new();
        let mut pending = vec![collection.clone()];
        while let Some(path) = pending.pop() {
            for member in self.members(&path, true).await?.members {
                if found.len() >= most {
                    return Err(too_many());
                }
                let member_path = path.join(&member.name);
                if level == SyncLevel::Infinite && member.metadata.is_dir() {
                    pending.push(member_path.clone());
                }
                found.push((member_path, member.metadata));
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::super::FileSystem;
    use super::*;

    fn record(inner: &Inner, path: &str) {
        if let Some(mut state) = inner.sync_log() {
            state.changed(path);
        }
    }

    /// The first members of a truncated answer changed again, in the
    /// same order, while they were described: the log's first changes
    /// are the same paths, at later revisions, and the client must read
    /// them again.
    #[test]
    fn truncated_token_ignores_changes_after_the_snapshot() {
        let server = FileSystem::new(".").with_sync();
        let inner = &server.inner;
        let start = inner.sync_log().map(|state| state.token("/c/"));
        let start = start.unwrap_or_default();
        for path in ["/c/f0", "/c/f1", "/c/f2"] {
            record(inner, path);
        }
        let snapshot = inner.changes("/c/", &start, SyncLevel::One, 10);
        let Ok(snapshot) = snapshot else {
            panic!("the token is refused");
        };
        assert_eq!(snapshot.members.len(), 3);
        let reported = &snapshot.members[..1];
        let token = |inner: &Inner| {
            inner.token_after(
                "/c/",
                &start,
                SyncLevel::One,
                reported,
                &snapshot.sync_token,
            )
        };
        // Nothing changed meanwhile: the token after `f0`.
        let after = token(inner);
        assert_ne!(after, start);
        let again = inner.changes("/c/", &after, SyncLevel::One, 10);
        assert_eq!(again.map(|c| c.members.len()).ok(), Some(2));
        // `f0` and the others changed again, in the same order.
        for path in ["/c/f0", "/c/f1", "/c/f2"] {
            record(inner, path);
        }
        assert_eq!(token(inner), start);
    }
}
