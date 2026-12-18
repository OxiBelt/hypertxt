//! `LOCK` and `UNLOCK` (RFC 4918 §9.10, §9.11), and the lock tokens a
//! changing method must submit (§7).

use std::collections::BTreeSet;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::time::{SystemTime, UNIX_EPOCH};

use whitetext_core::webdav::xml::Element;
use whitetext_core::webdav::{
    ActiveLock, Condition, Depth, IfHeader, LockDiscovery, LockError, LockInfo, NewLock,
    SupportedLock, Timeout, Write, condition, parse_lock_token, urn_uuid,
};

use super::path::DavPath;
use super::{Exchange, Found, Inner, error, io_error, status, xml};
use crate::{Body, HeaderName, HeaderValue, Response, StatusCode};

impl Inner {
    /// `LOCK`: a new lock with a `DAV:lockinfo` body, or a refresh of the
    /// lock whose token the `If` field submits without one (§9.10.2). A
    /// lock of an unmapped path creates an empty file (§7.3), but in or
    /// at the place of a scheduling Inbox or Outbox (403, Forbidden).
    pub(super) async fn lock(
        &self,
        mut exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        let depth = match exchange.single(HeaderName::DEPTH)? {
            Some(value) => match Depth::parse(value.as_bytes()) {
                Ok(Depth::One) | Err(_) => return Err(status(StatusCode::BAD_REQUEST)),
                Ok(depth) => depth,
            },
            None => Depth::Infinity,
        };
        let timeout = self.timeout(&exchange)?;
        let body = self.xml_body(exchange.take_body()).await?;
        // Held while the lock is granted, so that no write that checked
        // the locks before it changes the resource after it.
        let _writing = self.hold_writes().await;
        let found = self.find(&exchange.path).await?;
        if matches!(found, Found::Orphan) {
            return Err(status(StatusCode::CONFLICT));
        }
        let header = self.check_if(&exchange).await?;
        let path = exchange.path.clone();
        let now = self.now();
        if body.is_empty() {
            // A refresh names its lock in `If`.
            let Some(header) = header else {
                return Err(status(StatusCode::BAD_REQUEST));
            };
            if !found.exists() {
                return Err(status(StatusCode::PRECONDITION_FAILED));
            }
            let mut locks = self.locks();
            let key = path.href(false);
            let refreshed = header
                .state_tokens()
                .map(|(_, token)| token.to_owned())
                .collect::<Vec<_>>()
                .into_iter()
                .find_map(|token| {
                    locks
                        .refresh(&token, &key, grant(timeout), now)
                        .ok()
                        .map(|lock| active(lock, now))
                });
            return match refreshed {
                Some(active) => Ok(xml(
                    StatusCode::OK,
                    &LockDiscovery(vec![active]).to_lock_response(),
                )),
                None => Err(status(StatusCode::PRECONDITION_FAILED)),
            };
        }
        let info =
            LockInfo::parse(&body, &self.limits).map_err(|_| status(StatusCode::BAD_REQUEST))?;
        let created = !found.exists();
        if created {
            if path.is_root() {
                return Err(status(StatusCode::CONFLICT));
            }
            // Inboxes and Outboxes hold only what the server delivers,
            // and an unmapped one's place takes no file.
            #[cfg(feature = "caldav-scheduling")]
            self.check_mailbox_write(&path, false)?;
            // An empty file is no calendar or address object.
            #[cfg(any(feature = "caldav", feature = "carddav"))]
            if self.parent_collection(&path).await?.is_some() {
                return Err(status(StatusCode::CONFLICT));
            }
            self.check_locks(header.as_ref(), &[(&path, Write::Create)])?;
        }
        let token = new_token();
        let lock = NewLock {
            token: token.clone(),
            root: path.href(matches!(found, Found::Collection(_))),
            scope: info.scope,
            depth,
            owner: info.owner,
            principal: None,
            timeout: grant(timeout),
        };
        let active = match self.locks().lock(lock, now) {
            Ok(lock) => active(lock, now),
            Err(LockError::Conflict(roots)) => {
                let condition = Condition::with_hrefs(condition::NO_CONFLICTING_LOCK, roots);
                return Err(error(StatusCode::LOCKED, &[condition]));
            }
            Err(LockError::Full) => return Err(status(StatusCode::SERVICE_UNAVAILABLE)),
            Err(LockError::InvalidDepth) => return Err(status(StatusCode::BAD_REQUEST)),
            // The server made the token and the path.
            Err(_) => return Err(status(StatusCode::INTERNAL_SERVER_ERROR)),
        };
        if created {
            let file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path.file(&self.root))
                .await;
            if let Err(failure) = file {
                let _ = self.locks().unlock(&token, &path.href(false), now);
                return Err(io_error(failure));
            }
            self.dead().remove_tree(&path);
            self.record_changed(&path);
        }
        let code = if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        let mut response = xml(code, &LockDiscovery(vec![active]).to_lock_response());
        if let Ok(value) = HeaderValue::from_vec(format!("<{token}>").into_bytes()) {
            response.headers_mut().insert(HeaderName::LOCK_TOKEN, value);
        }
        Ok(response)
    }

    /// `UNLOCK` of the lock in `Lock-Token`, which must cover the request
    /// target (§9.11).
    pub(super) async fn unlock(
        &self,
        exchange: Exchange,
    ) -> Result<Response<Body>, Response<Body>> {
        let token = exchange
            .single(HeaderName::LOCK_TOKEN)?
            .and_then(|value| parse_lock_token(value.as_bytes()).ok())
            .ok_or_else(|| status(StatusCode::BAD_REQUEST))?;
        let now = self.now();
        match self.locks().unlock(&token, &exchange.path.href(false), now) {
            Ok(_) => Ok(status(StatusCode::NO_CONTENT)),
            Err(_) => {
                let condition = Condition::new(condition::LOCK_TOKEN_MATCHES_REQUEST_URI);
                Err(error(StatusCode::CONFLICT, &[condition]))
            }
        }
    }

    /// The timeout to grant: the first the client asks for in `Timeout`,
    /// at most the server's longest (§10.7).
    fn timeout(&self, exchange: &Exchange) -> Result<Timeout, Response<Body>> {
        let max = self.max_lock_timeout;
        let asked = exchange
            .single(HeaderName::TIMEOUT)?
            .and_then(|value| Timeout::parse_list(value.as_bytes()).ok())
            .and_then(|list| list.first().copied());
        Ok(match asked {
            Some(Timeout::Seconds(seconds)) => Timeout::Seconds(seconds.clamp(1, max)),
            _ => Timeout::Seconds(max),
        })
    }

    /// Checks that the request submits, in `header`, a token for each
    /// lock on the resources its writes change: 423 (Locked) with
    /// `DAV:lock-token-submitted` naming the roots of those that lack one
    /// (§7, §16).
    pub(super) fn check_locks(
        &self,
        header: Option<&IfHeader>,
        writes: &[(&DavPath, Write)],
    ) -> Result<(), Response<Body>> {
        let tokens: BTreeSet<&str> = header
            .into_iter()
            .flat_map(IfHeader::state_tokens)
            .map(|(_, token)| token)
            .collect();
        let now = self.now();
        let locks = self.locks();
        let mut roots = BTreeSet::new();
        for (path, write) in writes {
            let checked = locks.check_write(&path.href(false), *write, now, |lock| {
                tokens.contains(lock.token.as_str())
            });
            if let Err(missing) = checked {
                roots.extend(missing.into_iter().map(|lock| lock.root.clone()));
            }
        }
        if roots.is_empty() {
            return Ok(());
        }
        let condition =
            Condition::with_hrefs(condition::LOCK_TOKEN_SUBMITTED, roots.into_iter().collect());
        Err(error(StatusCode::LOCKED, &[condition]))
    }

    /// Forgets the locks of `path` and below, once the resources there
    /// were deleted or moved away.
    pub(super) fn drop_locks(&self, path: &DavPath) {
        self.locks().remove_tree(&path.href(false));
    }

    /// `DAV:lockdiscovery` and `DAV:supportedlock` of `path` (§15.8,
    /// §15.10).
    pub(super) fn lock_properties(&self, path: &DavPath) -> [Element; 2] {
        let now = self.now();
        let active = self
            .locks()
            .covering(&path.href(false), now)
            .map(|lock| active(lock, now))
            .collect();
        [
            LockDiscovery(active).to_element(),
            SupportedLock::all().to_element(),
        ]
    }
}

/// The timeout to give the lock table for `timeout`, one second longer:
/// the lock clock counts whole seconds since the server started, so a
/// lock granted partway through a second would otherwise end up to a
/// second early. [`active`] takes the second off again.
fn grant(timeout: Timeout) -> Timeout {
    match timeout {
        Timeout::Seconds(seconds) => Timeout::Seconds(seconds.saturating_add(1)),
        Timeout::Infinite => Timeout::Infinite,
    }
}

/// The lock as `DAV:lockdiscovery` reports it, with the time left.
fn active(lock: &whitetext_core::webdav::Lock, now: u64) -> ActiveLock {
    let mut active = lock.to_active_lock(now);
    if let Some(Timeout::Seconds(left)) = &mut active.timeout {
        *left = left.saturating_sub(1);
    }
    active
}

/// A new `urn:uuid:` lock token. The 122 random bits come from the keyed
/// hashes of the standard library, whose keys it draws from the operating
/// system, over a counter and the time: unique, and hard to guess, though
/// tokens are not secret (§6.5).
fn new_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let unique = super::unique();
    let mut bytes = [0; 16];
    for (i, half) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(unique);
        hasher.write_usize(i);
        hasher.write_u128(nanos);
        hasher.write_u32(std::process::id());
        *half = hasher.finish().to_le_bytes();
    }
    urn_uuid(bytes)
}
