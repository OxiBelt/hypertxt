//! Revalidating stale responses in the background (RFC 5861 §3).

use whitetext_core::cache::{CacheKey, Revalidation};
use whitetext_core::{Method, Request, RequestHead};

use super::{Hit, MemoryCache, store};
use crate::body::Body;
use crate::client::Client;
use crate::clock;

/// Revalidates the stored response of `hit` for `request` without
/// making the caller wait (RFC 5861 §3), unless it is being revalidated
/// already: a `304` updates it (unless `no_store`), a new response
/// replaces it if it may be stored, a `304` for another response removes
/// it, and errors (including `5xx`) leave it as it is.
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
    tokio::spawn(async move {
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
                    if let Some(commit) = commit {
                        commit();
                    }
                    // Read the body to its end, without keeping it, so
                    // that the copy is stored.
                    let mut body = response.body;
                    while let Some(Ok(_)) = body.frame().await {}
                }
                _ => cache.remove(id),
            }
        }
        cache.lock().revalidating.remove(&id);
    });
}
