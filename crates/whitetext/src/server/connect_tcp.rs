//! A service that proxies TCP (CONNECT-TCP,
//! draft-ietf-httpbis-connect-tcp-18).

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::task::JoinSet;
use whitetext_core::connect_tcp::{self, Target, TargetHost, Template};
use whitetext_core::proxy_status::{self, ErrorType, Member};
use whitetext_core::{
    HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode, Version,
};

use super::{Informational, Service};
use crate::body::Body;
use crate::capsule::Accept;
use crate::connect_tcp::TcpTunnel;
use crate::error::Error;

/// How long resolving a target's name may take.
const DNS_TIMEOUT: Duration = Duration::from_secs(10);
/// The default limit on opening the TCP connection.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a connection attempt runs alone before the next address is
/// tried alongside it (Happy Eyeballs, RFC 8305 §5).
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);
/// The most addresses of a name that are tried.
const MAX_ATTEMPTS: usize = 8;

/// Which destination addresses a [`TcpProxy`] may connect to.
type Allow = Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>;

/// Wraps a [`Service`] so that CONNECT-TCP requests
/// (draft-ietf-httpbis-connect-tcp-18) are served as a TCP proxy and the
/// others reach the service.
///
/// A request for `connect-tcp`, or `connect-tcp-12` of the draft's
/// interoperability tests (§8.1.1), as an HTTP/1.1 `Upgrade` or, with
/// [`Builder::extended_connect`](super::Builder::extended_connect), an
/// `h2c` extended `CONNECT`, must match the proxy's [`Template`]: one that
/// breaks §3.2 or §3.3 gets 400, one outside the template 404 (§4.2).
/// Once a request is accepted, the proxy sends 100 (Continue) (§4.3)
/// unless [`send_continue`](Self::send_continue) turned it off, resolves
/// a DNS name within 10 seconds, keeps the addresses that
/// [`allow`](Self::allow) accepts (an IPv4-mapped IPv6 address is checked
/// and used as the IPv4 address it maps), and opens the TCP connection
/// before it answers (§3), within [`connect_timeout`](Self::connect_timeout)
/// (30 seconds by default). With several addresses it races them, a new
/// attempt every 250 milliseconds, IPv6 and IPv4 in turn (§4.1, RFC 8305);
/// no payload goes on any attempt but the one that wins. Failures get a
/// status with a `Proxy-Status` member (§4.2, §4.3): 403 with
/// `destination_ip_prohibited` when no address may be used, and the
/// recommended status of `dns_error`, `dns_timeout`, `connection_refused`,
/// `connection_timeout`, `destination_ip_unroutable` and the like. The
/// success response (101 over HTTP/1.1, 200 over HTTP/2) carries a member
/// too, without an error; requests outside the template get none, so
/// that the proxy stays as hidden as its template (§5.1). Over HTTP/1.1,
/// refusals carry `Cache-Control: no-store` where their status is
/// heuristically cacheable (§3.4.3), and close the connection.
///
/// Payload that an HTTP/2 client sends before the response waits until
/// the TCP connection is open, and is dropped if it fails (§4.1). Once the
/// response is sent, [`TcpTunnel::relay`] runs between the tunnel and the
/// TCP connection: a FIN becomes `FINAL_DATA` and back, and an RST, a
/// truncated or invalid data stream, or an
/// [`idle_timeout`](Self::idle_timeout) resets the other side (§3.5).
///
/// An open TCP proxy lets anyone reach whatever the server reaches. By
/// default it refuses loopback and link-local addresses (such as the
/// metadata service at `169.254.169.254`), but not private networks, the
/// server's other addresses, unique local IPv6 addresses (such as
/// `fd00:ec2::254`) or the shared address space (such as
/// `100.100.100.200`), where some clouds put their metadata services:
/// restrict the destinations with [`allow`](Self::allow), the clients with
/// authentication in front of it (§3.4.2, §6.2), and the number of tunnels
/// per client where they could exhaust ports or memory (§6.1).
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::connect_tcp::Template;
/// use whitetext::server::{Server, TcpProxy};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let template = Template::parse(
///     "http://proxy.example:8080/.well-known/masque/tcp/{target_host}/{target_port}/",
/// )?;
/// let proxy = TcpProxy::new(template, |_: Request<Body>| async {
///     Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty())
/// })
/// .allow(|addr| addr.port() == 443 && !addr.ip().is_loopback());
/// // HTTP/1.1 upgrades only; for h2c add `Builder::extended_connect(true)`.
/// Server::bind("0.0.0.0:8080").await?.serve(proxy).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct TcpProxy<S> {
    template: Arc<Template>,
    name: String,
    allow: Allow,
    connect_timeout: Duration,
    idle_timeout: Option<Duration>,
    send_continue: bool,
    inner: S,
}

impl<S: fmt::Debug> fmt::Debug for TcpProxy<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpProxy")
            .field("template", &self.template)
            .field("name", &self.name)
            .field("connect_timeout", &self.connect_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("send_continue", &self.send_continue)
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S> TcpProxy<S> {
    /// Serves CONNECT-TCP requests that match `template`, and passes every
    /// other request to `inner`. By default every destination but
    /// unspecified, multicast, broadcast, loopback and link-local
    /// addresses is allowed, connecting may take 30 seconds, tunnels have
    /// no idle timeout, and accepted requests get 100 (Continue).
    pub fn new(template: Template, inner: S) -> Self {
        let name = template
            .authority()
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        Self {
            template: Arc::new(template),
            name,
            allow: Arc::new(|address: SocketAddr| !is_local(address.ip())),
            connect_timeout: CONNECT_TIMEOUT,
            idle_timeout: None,
            send_continue: true,
            inner,
        }
    }

    /// The name of the proxy in `Proxy-Status` members (RFC 9209 §2).
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Which destinations tunnels may go to, replacing the default, which
    /// refuses loopback and link-local addresses. The unspecified,
    /// broadcast and multicast addresses are always refused. `allow` gets
    /// IPv4 addresses as such, never mapped into IPv6.
    pub fn allow(mut self, allow: impl Fn(SocketAddr) -> bool + Send + Sync + 'static) -> Self {
        self.allow = Arc::new(allow);
        self
    }

    /// How long opening the TCP connection may take, every address
    /// included, before the request fails with 504 and
    /// `connection_timeout`.
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Closes a tunnel abruptly after `timeout` without payload either way
    /// (§7.2): a local timeout counts as an abrupt closure (§3.5), so the
    /// TCP connection is reset and the tunnel aborted. Use it cautiously:
    /// connections that are quiet but alive end too.
    pub fn idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Whether an accepted request gets 100 (Continue) before the TCP
    /// connection is open, as §4.3 recommends: `true` by default. Turn it
    /// off behind a gateway that takes a 100 response to a request
    /// without `Expect: 100-continue` for the final response, such as
    /// nginx 1.31, which then never passes the upgrade on.
    pub fn send_continue(mut self, send: bool) -> Self {
        self.send_continue = send;
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Service> Service for TcpProxy<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let route = if connect_tcp::is_connect_tcp(&request.head) {
            Err(request)
        } else {
            Ok(self.inner.call(request))
        };
        let proxy = Proxy {
            template: Arc::clone(&self.template),
            name: self.name.clone(),
            allow: Arc::clone(&self.allow),
            connect_timeout: self.connect_timeout,
            idle_timeout: self.idle_timeout,
            send_continue: self.send_continue,
        };
        async move {
            match route {
                Ok(answer) => answer.await,
                Err(request) => proxy.serve(request).await,
            }
        }
    }
}

/// The settings of a [`TcpProxy`] that a request needs.
struct Proxy {
    template: Arc<Template>,
    name: String,
    allow: Allow,
    connect_timeout: Duration,
    idle_timeout: Option<Duration>,
    send_continue: bool,
}

impl Proxy {
    /// Answers a CONNECT-TCP request and starts its relay.
    async fn serve(self, request: Request<Body>) -> Response<Body> {
        let version = request.head.version;
        let accepted = match connect_tcp::check_request(&request.head, &self.template) {
            Ok(accepted) => accepted,
            Err(error) => {
                let status = error.status();
                // Outside the template the proxy does not show itself.
                let member = (status != StatusCode::NOT_FOUND)
                    .then(|| self.member(Some(ErrorType::HttpRequestError)))
                    .flatten();
                return refuse(status, member, version);
            }
        };
        if self.send_continue
            && let Some(informational) = Informational::for_request(&request)
        {
            // Advisory: a failure is ignored.
            let _ = informational.send_continue().await;
        }
        let tcp = match self.open(&accepted.target).await {
            Ok(tcp) => tcp,
            Err(error) => {
                let status = match error {
                    ErrorType::DestinationIpProhibited => StatusCode::FORBIDDEN,
                    _ => error
                        .recommended_status()
                        .unwrap_or(StatusCode::BAD_GATEWAY),
                };
                return refuse(status, self.member(Some(error)), version);
            }
        };
        let accept = match Accept::read(request, accepted.token.as_str()) {
            Ok(accept) => accept,
            Err(refusal) => return refusal,
        };
        let (mut response, upgrade) = accept.accept();
        if let Some(member) = self.member(None) {
            let _ = proxy_status::append(response.headers_mut(), &member);
        }
        let idle = self.idle_timeout;
        tokio::spawn(async move {
            let Ok(transport) = upgrade.transport().await else {
                return;
            };
            let _ = crate::connect_tcp::relay(TcpTunnel::new(transport), tcp, idle).await;
        });
        response
    }

    /// The proxy's `Proxy-Status` member, with `error` if any; `None` for
    /// a name that cannot be one.
    fn member(&self, error: Option<ErrorType>) -> Option<Member> {
        let member = Member::new(&self.name).ok()?;
        Some(match error {
            Some(error) => member.with_error(error),
            None => member,
        })
    }

    /// Resolves the target and connects to it, or the proxy error type of
    /// the failure.
    async fn open(&self, target: &Target) -> Result<TcpStream, ErrorType> {
        let addresses = match tokio::time::timeout(DNS_TIMEOUT, resolve(target)).await {
            Ok(Ok(addresses)) if !addresses.is_empty() => addresses,
            Ok(_) => return Err(ErrorType::DnsError),
            Err(_) => return Err(ErrorType::DnsTimeout),
        };
        let mut allowed: Vec<SocketAddr> = Vec::new();
        for address in addresses {
            let address = SocketAddr::new(address.ip().to_canonical(), address.port());
            if is_unicast(&address) && (self.allow)(address) && !allowed.contains(&address) {
                allowed.push(address);
            }
        }
        if allowed.is_empty() {
            return Err(ErrorType::DestinationIpProhibited);
        }
        match tokio::time::timeout(self.connect_timeout, race(interleave(allowed))).await {
            Ok(Ok(tcp)) => Ok(tcp),
            Ok(Err(error)) => Err(crate::proxy_status::error_type(&Error::from(error))),
            Err(_) => Err(ErrorType::ConnectionTimeout),
        }
    }
}

async fn resolve(target: &Target) -> io::Result<Vec<SocketAddr>> {
    if let Some(address) = target.socket_addr() {
        return Ok(vec![address]);
    }
    let TargetHost::Name(host) = &target.host else {
        return Ok(Vec::new());
    };
    Ok(tokio::net::lookup_host((host.as_str(), target.port))
        .await?
        .collect())
}

/// The addresses in the order to try them: IPv6 and IPv4 in turn, starting
/// with the family of the first (RFC 8305 §4), at most [`MAX_ATTEMPTS`].
fn interleave(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first_v6 = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let (mut first, mut second): (Vec<_>, Vec<_>) =
        addresses.into_iter().partition(|a| a.is_ipv6() == first_v6);
    first.reverse();
    second.reverse();
    let mut ordered = Vec::new();
    while ordered.len() < MAX_ATTEMPTS {
        match (first.pop(), second.pop()) {
            (None, None) => break,
            (a, b) => ordered.extend(a.into_iter().chain(b)),
        }
    }
    ordered.truncate(MAX_ATTEMPTS);
    ordered
}

/// Connects to the first of `addresses` that answers: each attempt starts
/// [`ATTEMPT_DELAY`] after the one before, or as soon as it failed, and
/// the others are dropped once one succeeds (RFC 8305 §5). The error of
/// the last attempt when none does.
async fn race(addresses: Vec<SocketAddr>) -> io::Result<TcpStream> {
    let mut attempts = JoinSet::new();
    let mut next = addresses.into_iter();
    let mut last_error = io::Error::from(io::ErrorKind::NotConnected);
    loop {
        if attempts.is_empty() {
            match next.next() {
                Some(address) => {
                    attempts.spawn(TcpStream::connect(address));
                }
                None => return Err(last_error),
            }
        }
        tokio::select! {
            done = attempts.join_next() => match done {
                Some(Ok(Ok(tcp))) => return Ok(tcp),
                Some(Ok(Err(error))) => {
                    last_error = error;
                    // A failure starts the next attempt at once.
                    if let Some(address) = next.next() {
                        attempts.spawn(TcpStream::connect(address));
                    }
                }
                Some(Err(_)) | None => {}
            },
            () = tokio::time::sleep(ATTEMPT_DELAY), if next.len() > 0 => {
                if let Some(address) = next.next() {
                    attempts.spawn(TcpStream::connect(address));
                }
            }
        }
    }
}

/// Whether `ip` is a loopback or link-local address of the server's own.
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unicast_link_local(),
    }
}

/// Whether `address` can be a TCP destination.
fn is_unicast(address: &SocketAddr) -> bool {
    let ip = address.ip();
    !ip.is_unspecified()
        && !ip.is_multicast()
        && match address {
            SocketAddr::V4(v4) => !v4.ip().is_broadcast(),
            SocketAddr::V6(_) => true,
        }
}

/// `status` with no content and `member` in `Proxy-Status`: kept out of
/// caches over HTTP/1.x (§3.4.3), whose connection it closes, so that
/// bytes a client sent after its request are never read as a request.
fn refuse(status: StatusCode, member: Option<Member>, version: Version) -> Response<Body> {
    let mut head = ResponseHead::new(status);
    head.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
    if matches!(version, Version::Http10 | Version::Http11) {
        head.headers
            .append(HeaderName::CONNECTION, HeaderValue::from_static("close"));
    }
    connect_tcp::prepare_response(&mut head, version);
    if let Some(member) = member {
        let _ = proxy_status::append(&mut head.headers, &member);
    }
    Response::new(head, Body::empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn families_take_turns() {
        let ordered = interleave(vec![
            addr("[2001:db8::1]:80"),
            addr("[2001:db8::2]:80"),
            addr("192.0.2.1:80"),
            addr("[2001:db8::3]:80"),
            addr("192.0.2.2:80"),
        ]);
        assert_eq!(
            ordered,
            vec![
                addr("[2001:db8::1]:80"),
                addr("192.0.2.1:80"),
                addr("[2001:db8::2]:80"),
                addr("192.0.2.2:80"),
                addr("[2001:db8::3]:80"),
            ]
        );
        let many = (1..=20).map(|i| addr(&format!("192.0.2.{i}:80"))).collect();
        assert_eq!(interleave(many).len(), MAX_ATTEMPTS);
    }

    #[test]
    fn destinations() {
        assert!(is_local("127.0.0.1".parse().unwrap()));
        assert!(is_local("169.254.169.254".parse().unwrap()));
        assert!(is_local("fe80::1".parse().unwrap()));
        assert!(!is_local("10.0.0.1".parse().unwrap()));
        assert!(!is_unicast(&addr("0.0.0.0:80")));
        assert!(!is_unicast(&addr("255.255.255.255:80")));
        assert!(!is_unicast(&addr("[ff02::1]:80")));
        assert!(is_unicast(&addr("192.0.2.1:80")));
    }
}
