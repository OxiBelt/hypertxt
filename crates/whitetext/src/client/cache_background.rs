//! Revalidating stale responses in the background (RFC 5861 §3).

use whitetext_core::cache::{CacheKey, Revalidation};
use whitetext_core::{Method, Request, RequestHead};

use super::{Hit, MemoryCache, store};
use crate::body::{Body, Frame};
use crate::client::Client;
use crate::clock;

/// How long a background revalidation may take, its response body
/// included; after that it is dropped and the stored response stays.
const BACKGROUND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Marks a stored response as being revalidated in the background until
/// dropped, also when the task is cancelled.
struct Revalidating {
    cache: MemoryCache,
    id: u64,
}

impl Drop for Revalidating {
    fn drop(&mut self) {
        self.cache.lock().revalidating.remove(&self.id);
    }
}

/// Revalidates the stored response of `hit` for `request` without
/// making the caller wait (RFC 5861 §3), unless it is being revalidated
/// already: a `304` updates it (unless `no_store`), a new response
/// replaces it if it may be stored and removes it otherwise, a `304` for
/// another response removes it, and errors (including `5xx`) and
/// revalidations that take longer than [`BACKGROUND_TIMEOUT`] leave it as
/// it is.
pub(super) fn revalidate_in_background(
    client: &Client,
    cache: &MemoryCache,
    key: CacheKey,
    mut request: RequestHead,
    body: Body,
    hit: &Hit,
    no_store: bool,
) {
    if !cache.lock().revalidating.insert(hit.id) {
        return;
    }
    // A `HEAD` served from a stored `GET` revalidates the `GET`.
    let body = if request.method == Method::HEAD {
        request.method = hit.policy.method().clone();
        Body::empty()
    } else {
        body
    };
    let (client, cache, policy, id) = (client.clone(), cache.clone(), hit.policy.clone(), hit.id);
    let marked = Revalidating {
        cache: cache.clone(),
        id,
    };
    let revalidation = async move {
        let conditional = policy.revalidation_request(&request);
        let sent = clock::now();
        let result = client
            .transmit(Request::new(conditional.clone(), body), None)
            .await;
        let received = clock::now();
        if let Ok(response) = result
            && !response.status().is_server_error()
        {
            match policy.after_revalidation(&conditional, &response.head, sent, received) {
                Revalidation::NotModified(_) if no_store => {}
                Revalidation::NotModified(updated) if updated.is_storable() => {
                    cache.update(id, updated);
                }
                Revalidation::Modified(policy) => {
                    let (response, commit) = store(&cache, key, &request, policy, response);
                    let Some(commit) = commit else {
                        // The origin replaced the stored response with one
                        // that may not be stored: neither is served.
                        cache.remove(id);
                        return;
                    };
                    commit();
                    // Read the body to its end, without keeping it, so
                    // that the copy is stored; past the largest body the
                    // cache keeps, the copy is gone and reading stops.
                    let mut body = response.body;
                    let mut read = 0usize;
                    while let Some(Ok(frame)) = body.frame().await {
                        if let Frame::Data(data) = &frame {
                            read = read.saturating_add(data.len());
                        }
                        if read > cache.max_body {
                            // Too large to keep: the origin replaced the
                            // stored response, which goes too.
                            cache.remove(id);
                            break;
                        }
                    }
                }
                _ => cache.remove(id),
            }
        }
    };
    tokio::spawn(async move {
        let _marked = marked;
        let _ = tokio::time::timeout(BACKGROUND_TIMEOUT, revalidation).await;
    });
}
