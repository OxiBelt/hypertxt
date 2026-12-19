//! Cookie scenarios (draft-ietf-httpbis-rfc6265bis-22, which obsoletes
//! RFC 6265, RFC 2965 and RFC 2109).
//!
//! - `cookie-server <protocol> <port>` sets the cookies of [`SET`],
//!   removes `a` on [`CLEAR`] and answers [`ECHO`] with the request's
//!   cookies in [`ECHO_FIELD`] and their names, as it parsed them, in
//!   [`NAMES_FIELD`];
//! - `cookie-client <protocol> <base>` runs the client checks against a
//!   server with those three paths (the suites' servers and the cookie
//!   server) with a `client::CookieJar`, and prints a `PASS` or `FAIL`
//!   line per check; it fails when any check failed.
//!
//! [`SET`] sets `a=1; Path=/cookies`, `b=2; Path=/cookies/echo; HttpOnly`,
//! `s=3; Path=/; Secure` and `__Host-h=4; Secure; Path=/`. Over a
//! connection that is not secure (the client does not trust loopback hosts
//! here), a user agent keeps only `a` and `b`, and sends `b=2; a=1` to
//! [`ECHO`]: the longer path first.

use std::time::Duration;

use whitetext::client::{Client, CookieJar};
use whitetext::cookie::{self, SetCookie};
use whitetext::server::Server;
use whitetext::{Body, HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode};

use crate::{BODY, H2C, MAX_BODY};

/// Sets the cookies.
pub(crate) const SET: &str = "/cookies/set";
/// Removes cookie `a`.
pub(crate) const CLEAR: &str = "/cookies/clear";
/// Answers with the request's cookies.
pub(crate) const ECHO: &str = "/cookies/echo";
/// The field of [`ECHO`]'s response with the request's `Cookie` value.
pub(crate) const ECHO_FIELD: &str = "x-echo-cookie";
/// The field of [`ECHO`]'s response with the names of the request's
/// cookies, comma-separated (cookie server only).
pub(crate) const NAMES_FIELD: &str = "x-cookie-names";

/// What a user agent sends to [`ECHO`] after [`SET`], and after [`CLEAR`].
const AFTER_SET: &str = "b=2; a=1";
const AFTER_CLEAR: &str = "b=2";

/// How long the client waits for all checks.
const TIMEOUT: Duration = Duration::from_secs(30);

/// Runs the client checks against `base` (scheme and authority).
pub(crate) async fn client(protocol: &str, base: &str) -> Result<(), String> {
    let checks = async {
        // Loopback hosts would count as secure; the expectations are those
        // of a connection that is not.
        let jar = CookieJar::new().with_loopback_secure(false);
        let client = Client::builder()
            .http2_prior_knowledge(protocol == H2C)
            .cookie_jar(jar.clone())
            .build();
        let mut failed = Vec::new();
        let mut check = |name: &str, result: Result<(), String>| match result {
            Ok(()) => println!("PASS {name}"),
            Err(failure) => {
                println!("FAIL {name}: {failure}");
                failed.push(name.to_owned());
            }
        };
        check("set", get(&client, base, SET).await.map(|_| ()));
        let names: Vec<String> = jar
            .lock()
            .iter()
            .map(|c| String::from_utf8_lossy(c.name()).into_owned())
            .collect();
        check(
            "store",
            if names.len() == 2 && names.iter().all(|n| n == "a" || n == "b") {
                Ok(())
            } else {
                Err(format!("stored {names:?}, expected a and b"))
            },
        );
        check("send", echo(&client, base, AFTER_SET).await);
        check("clear", get(&client, base, CLEAR).await.map(|_| ()));
        check("send-after-clear", echo(&client, base, AFTER_CLEAR).await);
        if failed.is_empty() {
            Ok(())
        } else {
            Err(format!("checks failed: {}", failed.join(", ")))
        }
    };
    tokio::time::timeout(TIMEOUT, checks)
        .await
        .map_err(|_| format!("no result within {TIMEOUT:?}"))?
}

async fn get(client: &Client, base: &str, path: &str) -> Result<ResponseHead, String> {
    let response = client
        .get(&format!("{base}{path}"))
        .await
        .map_err(|error| format!("GET {path}: {error}"))?;
    let (head, body) = response.into_parts();
    let body = body
        .collect_limited(MAX_BODY)
        .await
        .map_err(|error| format!("GET {path}: body: {error}"))?;
    if head.status != StatusCode::OK || body != BODY.as_bytes() {
        return Err(format!(
            "GET {path}: {} with {} bytes",
            head.status,
            body.len()
        ));
    }
    Ok(head)
}

/// Checks that [`ECHO`] got `expected` as the `Cookie` value.
async fn echo(client: &Client, base: &str, expected: &str) -> Result<(), String> {
    let head = get(client, base, ECHO).await?;
    let got: Vec<&[u8]> = head
        .headers
        .get_all(ECHO_FIELD)
        .map(HeaderValue::as_bytes)
        .collect();
    match got.as_slice() {
        [value] if *value == expected.as_bytes() => Ok(()),
        _ => Err(format!(
            "{ECHO_FIELD}: {:?}, expected {expected:?}",
            got.iter()
                .map(|v| String::from_utf8_lossy(v))
                .collect::<Vec<_>>()
        )),
    }
}

/// Serves the cookie paths on `port`.
pub(crate) async fn server(protocol: &str, port: u16) -> Result<(), String> {
    let server = Server::builder()
        .http2(protocol == H2C)
        .bind(("0.0.0.0", port))
        .await
        .map_err(|error| format!("cannot listen on port {port}: {error}"))?;
    eprintln!("cookie server on port {port} ({protocol})");
    server
        .serve(answer)
        .await
        .map_err(|error| format!("server failed: {error}"))
}

async fn answer(request: Request<Body>) -> Response<Body> {
    let path = request
        .head
        .path
        .as_ref()
        .map_or("", |p| p.path())
        .to_owned();
    eprintln!("{} {path} {}", request.method(), request.head.version);
    let mut head = ResponseHead::new(StatusCode::OK);
    let result = match path.as_str() {
        SET => set_cookies(&mut head),
        CLEAR => cookie::append_set_cookie(
            &mut head.headers,
            &SetCookie::removal("a").with_path("/cookies"),
        ),
        ECHO => {
            echo_cookies(&request, &mut head);
            Ok(())
        }
        _ => return Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty()),
    };
    if let Err(error) = result {
        eprintln!("cannot set a cookie: {error}");
        head = ResponseHead::new(StatusCode::INTERNAL_SERVER_ERROR);
        return Response::new(head, Body::empty());
    }
    Response::new(head, Body::from(BODY))
}

fn set_cookies(head: &mut ResponseHead) -> Result<(), cookie::InvalidCookie> {
    let cookies = [
        SetCookie::new("a", "1").with_path("/cookies"),
        SetCookie::new("b", "2")
            .with_path("/cookies/echo")
            .with_http_only(true),
        SetCookie::new("s", "3").with_path("/").with_secure(true),
        SetCookie::new("__Host-h", "4")
            .with_secure(true)
            .with_path("/"),
    ];
    for set in &cookies {
        cookie::append_set_cookie(&mut head.headers, set)?;
    }
    Ok(())
}

/// Copies the request's cookies into [`ECHO_FIELD`] (the field lines
/// joined with `; `) and their names into [`NAMES_FIELD`].
fn echo_cookies(request: &Request<Body>, head: &mut ResponseHead) {
    let lines: Vec<&[u8]> = request
        .headers()
        .get_all(HeaderName::COOKIE)
        .map(HeaderValue::as_bytes)
        .collect();
    if !lines.is_empty()
        && let Ok(value) = HeaderValue::from_vec(lines.join(&b"; "[..]))
    {
        head.headers
            .append(HeaderName::from_static(ECHO_FIELD), value);
    }
    let names: Vec<&[u8]> = cookie::request_cookies(request.headers())
        .map(|pair| pair.name())
        .collect();
    if let Ok(value) = HeaderValue::from_vec(names.join(&b","[..])) {
        head.headers
            .append(HeaderName::from_static(NAMES_FIELD), value);
    }
}
