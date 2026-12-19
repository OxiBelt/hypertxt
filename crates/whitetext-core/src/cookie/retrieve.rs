//! The retrieval algorithm (§5.8.3): which stored cookies a request
//! gets, in which order, and the `cookie-string` that carries them.

use alloc::vec::Vec;

use super::host::{self, CanonicalHost};
use super::jar::Cookie;
use super::{Api, Context, Jar, SameSite, Site};
use crate::date::HttpDate;
use crate::{HeaderMap, HeaderName, HeaderValue};

impl Jar {
    /// The `cookie-string` for the request `context` describes (§5.8.3),
    /// or `None` if no cookie goes with it (or its host cannot be
    /// canonicalized). Cookies with longer paths come first, then older
    /// ones. The cookies sent get `now` as their last-access time, and
    /// expired cookies are evicted.
    pub fn cookie_string(&mut self, context: &Context<'_>, now: HttpDate) -> Option<Vec<u8>> {
        let host = host::canonicalize(context.host())?;
        let mut selected: Vec<(usize, &mut Cookie)> = Vec::new();
        let lax_unsafe = self.config.lax_allowing_unsafe_secs;
        let suffixes = self.suffixes.clone();
        let mut emptied = Vec::new();
        for (domain, cookies) in self.domains.iter_mut() {
            if !host::domain_match(&host.name, host.ip, domain) {
                continue;
            }
            let before = cookies.len();
            cookies.retain(|c| !c.is_expired(now));
            self.len -= before - cookies.len();
            if cookies.is_empty() {
                emptied.push(domain.clone());
            }
            let public = suffixes
                .as_ref()
                .is_some_and(|s| s.is_public_suffix(domain));
            for cookie in cookies.iter_mut() {
                if matches(cookie, &host, public, context, lax_unsafe, now) {
                    selected.push((cookie.path.len(), cookie));
                }
            }
        }
        // Longer paths first, then earlier creation times.
        selected.sort_by(|(a_len, a), (b_len, b)| {
            b_len
                .cmp(a_len)
                .then_with(|| (a.creation, a.order).cmp(&(b.creation, b.order)))
        });
        let mut out = Vec::new();
        for (_, cookie) in &mut selected {
            cookie.last_access = now;
            if !out.is_empty() {
                out.extend_from_slice(b"; ");
            }
            if !cookie.name.is_empty() {
                out.extend_from_slice(&cookie.name);
                out.push(b'=');
            }
            out.extend_from_slice(&cookie.value);
        }
        let found = !selected.is_empty();
        for domain in emptied {
            self.domains.remove(&domain);
        }
        found.then_some(out)
    }

    /// Adds the cookies for the request `context` describes to `headers`
    /// as one `Cookie` field line (§5.8.1), marked sensitive, unless no
    /// cookie goes with the request. Returns whether a line was added.
    pub fn add_cookie_header(
        &mut self,
        headers: &mut HeaderMap,
        context: &Context<'_>,
        now: HttpDate,
    ) -> bool {
        let Some(string) = self.cookie_string(context, now) else {
            return false;
        };
        // Stored names and values hold no NUL, CR or LF (§5.7 step 3).
        let Ok(mut value) = HeaderValue::from_vec(string) else {
            return false;
        };
        value.set_sensitive(true);
        headers.append(HeaderName::COOKIE, value);
        true
    }
}

/// Whether `cookie`, stored under a domain that `host` domain-matches,
/// goes with the retrieval (§5.8.3 step 3).
fn matches(
    cookie: &Cookie,
    host: &CanonicalHost,
    public_suffix: bool,
    context: &Context<'_>,
    lax_unsafe: Option<i64>,
    now: HttpDate,
) -> bool {
    let domain_ok = if cookie.host_only {
        cookie.domain == host.name
    } else {
        !public_suffix
    };
    if !domain_ok || !host::path_match(context.path().as_bytes(), &cookie.path) {
        return false;
    }
    if cookie.secure && !context.is_secure() {
        return false;
    }
    if cookie.http_only && context.api() == Api::NonHttp {
        return false;
    }
    if cookie.same_site == SameSite::None || context.site() == Site::SameSite {
        return true;
    }
    let recent_default = cookie.same_site == SameSite::Default
        && lax_unsafe.is_some_and(|limit| {
            now.unix_secs().saturating_sub(cookie.creation.unix_secs()) <= limit
        });
    context.api() == Api::Http
        && matches!(cookie.same_site, SameSite::Lax | SameSite::Default)
        && (context.is_safe_method() || recent_default)
        && context.is_top_level_navigation()
}
