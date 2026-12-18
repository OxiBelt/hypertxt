//! Collection synchronization (RFC 6578): the `DAV:sync-collection`
//! report from the server's `SyncLog`.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::MutexGuard;
use std::time::{SystemTime, UNIX_EPOCH};

use whitetext_core::webdav::xml::Element;
use whitetext_core::webdav::{Condition, Depth, MultiStatus, PropFind};
use whitetext_core::webdav_sync::{
    Change, SyncCollection, SyncLevel, SyncResponse, VALID_SYNC_TOKEN,
};

use super::live::Parents;
use super::path::DavPath;
use super::report::{Answer, Target, too_many, unsupported_report};
use super::tokens::SyncState;
use super::{Found, Inner, error, status, xml};
use crate::{Body, Response, StatusCode};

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
    /// otherwise); from a token, the members that changed since, at most
    /// the limit, a truncated answer ending with a 507 response for the
    /// request URI.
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
                    if answer.full(0) {
                        return Err(too_many());
                    }
                    answer.push(
                        self.describe_member(&path, &metadata, &properties, &mut parents)
                            .await,
                        0,
                    );
                }
                token
            }
            Some(token) => {
                let changes = self
                    .sync_log()
                    .map(|state| state.log.since(&collection, token, level, limit))
                    .and_then(Result::ok)
                    .ok_or_else(|| {
                        error(StatusCode::FORBIDDEN, &[Condition::new(VALID_SYNC_TOKEN)])
                    })?;
                for member in changes.members {
                    let Some(path) = DavPath::parse(&member.path) else {
                        continue;
                    };
                    let found = match member.change {
                        Change::Changed => self.find(&path).await.ok(),
                        Change::Removed => None,
                    };
                    match found {
                        Some(Found::File(metadata) | Found::Collection(metadata)) => {
                            let response = self
                                .describe_member(&path, &metadata, &properties, &mut parents)
                                .await;
                            answer.push(response, 0);
                        }
                        _ => answer.not_found(path.href(false)),
                    }
                }
                if changes.truncated {
                    answer.truncate(target.href());
                }
                changes.sync_token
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
