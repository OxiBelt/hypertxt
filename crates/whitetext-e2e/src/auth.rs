//! The authentication scenarios (`tests/e2e/security.py`).
//!
//! - `auth-server <protocol> <port>`: answers `GET` of [`Scheme::path`]
//!   with [`BODY`] once the scheme's credentials check out, and with the
//!   scheme's `401 (Unauthorized)` otherwise; other paths get `404 (Not
//!   Found)`. Each scheme knows the user [`USER`] with the password
//!   [`PASSWORD`] in the realm [`REALM`], and `Bearer` the token
//!   [`TOKEN`];
//! - `auth-client <protocol> <scheme> <url> <secret>`: sends `GET <url>`
//!   with a client whose authenticator answers the scheme's challenges of
//!   [`REALM`] as [`USER`] with `secret` (the password, or the token for
//!   `bearer`), and prints the final status, a newline, the HTTP version,
//!   a newline and the body. It exits with 1 when no response comes, or
//!   when the authenticator refuses the response.
//!
//! The origin is `http`, so every authenticator needs
//! `allow_insecure_http`: the scenarios run on a Docker network of their
//! own.

use std::time::Duration;

use whitetext::client::{BasicAuthenticator, BearerAuthenticator, Client, ProtectionSpace};
use whitetext::security::bearer::{BearerChallenge, BearerToken, ErrorCode};
use whitetext::server::{BasicLogin, RequireBasic, RequireBearer, Server, Service};
use whitetext::{Body, HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode};

use crate::{BODY, H2C, MAX_BODY};

/// The realm of every scheme, on every server of the scenarios.
pub(crate) const REALM: &str = "whitetext-e2e";

/// The user the servers know.
pub(crate) const USER: &str = "e2e-user";

/// The user's password.
pub(crate) const PASSWORD: &str = "e2e-pencil";

/// The `Bearer` token the server accepts.
pub(crate) const TOKEN: &str = "e2e-token";

/// How long the client waits for the whole exchange, every round trip
/// included.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(10);

/// The authentication schemes of the scenarios.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scheme {
    /// `Basic` (RFC 7617).
    Basic,
    /// `Bearer` (RFC 6750).
    Bearer,
}

impl Scheme {
    /// The scheme of a command-line name.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "basic" => Some(Self::Basic),
            "bearer" => Some(Self::Bearer),
            _ => None,
        }
    }

    /// The path that the scheme protects, on the whitetext server and on
    /// the suites' servers.
    pub(crate) fn path(self) -> &'static str {
        match self {
            Self::Basic => "/auth/basic",
            Self::Bearer => "/auth/bearer",
        }
    }
}

/// Sends `GET url` with an authenticator of `scheme` and `secret`; the
/// final status, the HTTP version and the body.
pub(crate) async fn client(
    protocol: &str,
    scheme: Scheme,
    url: &str,
    secret: &str,
) -> Result<String, String> {
    let space = ProtectionSpace::new(origin(url)?)
        .map_err(|error| format!("invalid origin of {url}: {error}"))?
        .with_realm(REALM);
    let builder = Client::builder().http2_prior_knowledge(protocol == H2C);
    let client = match scheme {
        Scheme::Basic => builder.authenticator(
            BasicAuthenticator::new(space, USER, secret)
                .map_err(|error| format!("invalid credentials: {error}"))?
                .allow_insecure_http(true),
        ),
        Scheme::Bearer => {
            let token =
                BearerToken::new(secret).map_err(|error| format!("invalid token: {error}"))?;
            builder.authenticator(BearerAuthenticator::new(space, token).allow_insecure_http(true))
        }
    }
    .build();
    let exchange = async {
        let response = client.get(url).await?;
        let status = response.status();
        let version = response.head.version;
        let body = response.body.collect_limited(MAX_BODY).await?;
        Ok::<_, whitetext::Error>((status, version, body))
    };
    match tokio::time::timeout(CLIENT_TIMEOUT, exchange).await {
        Err(_) => Err(format!("no response within {CLIENT_TIMEOUT:?}")),
        Ok(Err(error)) => Err(format!("request failed: {error}")),
        Ok(Ok((status, version, body))) => {
            let version = version.as_str().trim_start_matches("HTTP/");
            let body = String::from_utf8_lossy(&body);
            Ok(format!("{}\n{version}\n{body}", status.as_u16()))
        }
    }
}

/// The origin of `url`: what comes before its path.
fn origin(url: &str) -> Result<&str, String> {
    let (_, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("no scheme in {url}"))?;
    let end = rest
        .find('/')
        .map_or(url.len(), |at| url.len() - rest.len() + at);
    Ok(&url[..end])
}

/// Serves the protected paths on `port` until it fails.
pub(crate) async fn server(protocol: &str, port: u16) -> Result<(), String> {
    let basic = RequireBasic::new(
        REALM,
        |login: BasicLogin| async move {
            // Both comparisons, every time.
            let user = login.user_id() == USER;
            let password = login.password_matches(PASSWORD);
            (user & password).then_some(())
        },
        protected,
    )
    .map_err(|error| format!("cannot build the Basic service: {error}"))?;
    let bearer = RequireBearer::new(
        REALM,
        |token: BearerToken| async move {
            if token.as_str() == TOKEN {
                Ok(())
            } else {
                Err(BearerChallenge::new().with_error(ErrorCode::InvalidToken))
            }
        },
        protected,
    )
    .map_err(|error| format!("cannot build the Bearer service: {error}"))?;
    let server = Server::builder()
        .http2(protocol == H2C)
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("listening on port {port} ({protocol}, authentication)");
    server
        .serve(Paths { basic, bearer })
        .await
        .map_err(|error| format!("server failed: {error}"))
}

/// The answer to an authenticated request.
async fn protected(_request: Request<Body>, (): ()) -> Response<Body> {
    let mut head = ResponseHead::new(StatusCode::OK);
    head.headers.insert(
        HeaderName::CONTENT_TYPE,
        HeaderValue::from_static("text/plain"),
    );
    Response::new(head, Body::full(BODY))
}

/// The services of the protected paths.
struct Paths<B, R> {
    basic: B,
    bearer: R,
}

impl<B: Service, R: Service> Service for Paths<B, R> {
    async fn call(&self, request: Request<Body>) -> Response<Body> {
        let path = request.head.path.as_ref().map(|p| p.path().to_owned());
        eprintln!(
            "{} {} {}",
            request.method(),
            path.as_deref().unwrap_or(""),
            request.head.version
        );
        match path.as_deref() {
            Some(path) if path == Scheme::Basic.path() => self.basic.call(request).await,
            Some(path) if path == Scheme::Bearer.path() => self.bearer.call(request).await,
            _ => Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        assert_eq!(
            origin("http://server:8080/auth/basic"),
            Ok("http://server:8080")
        );
        assert_eq!(origin("http://server:8080"), Ok("http://server:8080"));
        assert!(origin("server/auth").is_err());
    }
}
