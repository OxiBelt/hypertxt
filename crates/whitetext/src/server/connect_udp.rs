//! A service that proxies UDP (RFC 9298).

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep_until};
use whitetext_core::connect_udp::{self, Target, TargetHost, Template, UPGRADE_TOKEN};
use whitetext_core::proxy_status::{self, ErrorType, Member};
use whitetext_core::{
    HeaderName, HeaderValue, Request, Response, ResponseHead, StatusCode, Version,
};

use super::Service;
use crate::body::Body;
use crate::capsule::{Accept, Config, Upgrade};
use crate::connect_udp::UdpTunnel;

/// The largest UDP payload a proxy reads from its target.
const MAX_PAYLOAD: usize = connect_udp::MAX_UDP_PAYLOAD;
/// How long resolving a target's name may take.
const DNS_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a relay that is ending waits for a payload it is writing to
/// the client, before it aborts the stream instead.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(10);

/// Which destination addresses a [`UdpProxy`] may send to.
type Allow = Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>;

/// Wraps a [`Service`] so that `connect-udp` requests (RFC 9298) are
/// served as a UDP proxy and the others reach the service.
///
/// A request for `connect-udp` (an HTTP/1.1 `Upgrade` or, with
/// [`Builder::extended_connect`](super::Builder::extended_connect), an
/// `h2c` extended `CONNECT`) must match the proxy's [`Template`]: one
/// that breaks §3.2 or §3.4 gets 400, one outside the template 404. The
/// proxy resolves a DNS name before it answers (§3.1), within 10 seconds,
/// takes the first address that [`allow`](Self::allow) accepts (an
/// IPv4-mapped IPv6 address is checked and used as the IPv4 address it
/// maps), and opens a connected UDP socket to it, so that the kernel
/// passes on only packets from the target. Failures get the recommended
/// status with a `Proxy-Status` member (`dns_error`, `dns_timeout`,
/// `destination_ip_prohibited`, `destination_ip_unroutable`), named after
/// the template's host unless [`name`](Self::name) says otherwise. Over
/// HTTP/1.1, every refusal closes the connection, so that bytes a client
/// sent after its request are never read as a request.
///
/// Once the response is sent, the proxy relays UDP payloads both ways,
/// each direction on its own so that a client slow to read does not hold
/// up what it sends, until the client ends its stream, the socket fails
/// (an ICMP error, say, §3.1), or the tunnel is idle for
/// [`idle_timeout`](Self::idle_timeout) if one is set; then it ends the
/// response stream, once a payload it is writing to the client is written
/// (within 10 seconds, or the stream is aborted instead). Payloads too
/// large for the socket are dropped (§3.1), and so are those that arrive
/// from the target while the client has not read the earlier ones and the
/// socket's buffer is full. The socket's
/// don't-fragment bit is the operating system's default, which on Linux is
/// set for UDP when path MTU discovery is on.
///
/// An open UDP proxy lets anyone reach whatever the server reaches. By
/// default it refuses the server's own loopback and link-local addresses
/// (which include cloud metadata services), but not private networks:
/// restrict the destinations with [`allow`](Self::allow) and the clients
/// with authentication in front of it.
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::connect_udp::Template;
/// use whitetext::server::{Server, UdpProxy};
/// use whitetext::{Body, Request, Response, ResponseHead, StatusCode};
///
/// let template = Template::parse(
///     "http://proxy.example:8080/.well-known/masque/udp/{target_host}/{target_port}/",
/// )?;
/// let proxy = UdpProxy::new(template, |_: Request<Body>| async {
///     Response::new(ResponseHead::new(StatusCode::NOT_FOUND), Body::empty())
/// })
/// .allow(|addr| addr.port() == 53 && !addr.ip().is_loopback());
/// // HTTP/1.1 upgrades only; for h2c add `Builder::extended_connect(true)`.
/// Server::bind("0.0.0.0:8080").await?.serve(proxy).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct UdpProxy<S> {
    template: Arc<Template>,
    name: String,
    allow: Allow,
    idle_timeout: Option<Duration>,
    config: Config,
    inner: S,
}

impl<S: fmt::Debug> fmt::Debug for UdpProxy<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UdpProxy")
            .field("template", &self.template)
            .field("name", &self.name)
            .field("idle_timeout", &self.idle_timeout)
            .field("config", &self.config)
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S> UdpProxy<S> {
    /// Serves `connect-udp` requests that match `template`, and passes
    /// every other request to `inner`. By default every destination but
    /// unspecified, broadcast, multicast, loopback and link-local
    /// addresses is allowed, and tunnels have no idle timeout.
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
            idle_timeout: None,
            config: Config::default(),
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

    /// Closes a tunnel after `timeout` without a payload either way. RFC
    /// 9298 §3.1 asks for at least two minutes; shorter values are taken
    /// as two minutes.
    pub fn idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout.map(|t| t.max(Duration::from_secs(120)));
        self
    }

    /// The limits of the tunnels' capsules.
    pub fn config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// The wrapped service.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Service> Service for UdpProxy<S> {
    fn call(&self, request: Request<Body>) -> impl Future<Output = Response<Body>> + Send {
        let route = if connect_udp::is_connect_udp(&request.head) {
            Err(request)
        } else {
            Ok(self.inner.call(request))
        };
        let template = Arc::clone(&self.template);
        let name = self.name.clone();
        let allow = Arc::clone(&self.allow);
        let idle = self.idle_timeout;
        let config = self.config;
        async move {
            match route {
                Ok(answer) => answer.await,
                Err(request) => proxy(request, &template, &name, &allow, idle, config).await,
            }
        }
    }
}

/// Answers a `connect-udp` request and starts its relay.
async fn proxy(
    request: Request<Body>,
    template: &Template,
    name: &str,
    allow: &Allow,
    idle: Option<Duration>,
    config: Config,
) -> Response<Body> {
    let version = request.head.version;
    let target = match connect_udp::check_request(&request.head, template) {
        Ok(target) => target,
        Err(error) => return refuse(error.status(), version),
    };
    let addresses = match tokio::time::timeout(DNS_TIMEOUT, resolve(&target)).await {
        Ok(Ok(addresses)) if !addresses.is_empty() => addresses,
        Ok(_) => return failure(name, ErrorType::DnsError, version),
        Err(_) => return failure(name, ErrorType::DnsTimeout, version),
    };
    let Some(address) = addresses
        .into_iter()
        .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
        .find(|a| is_unicast(a) && allow(*a))
    else {
        return failure(name, ErrorType::DestinationIpProhibited, version);
    };
    let socket = match open(address).await {
        Ok(socket) => socket,
        Err(_) => return failure(name, ErrorType::DestinationIpUnroutable, version),
    };
    let accept = match Accept::read(request, UPGRADE_TOKEN) {
        Ok(accept) => accept.config(config),
        Err(refusal) => return refusal,
    };
    let (response, upgrade) = accept.accept();
    tokio::spawn(relay(upgrade, socket, idle));
    response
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

/// Whether `ip` is a loopback or link-local address of the server's own.
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unicast_link_local(),
    }
}

/// Whether `address` can be a UDP tunnel's single peer.
fn is_unicast(address: &SocketAddr) -> bool {
    let ip = address.ip();
    !ip.is_unspecified()
        && !ip.is_multicast()
        && match address {
            SocketAddr::V4(v4) => !v4.ip().is_broadcast(),
            SocketAddr::V6(_) => true,
        }
}

/// A UDP socket connected to `address`.
async fn open(address: SocketAddr) -> io::Result<UdpSocket> {
    let local = match address {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(address).await?;
    Ok(socket)
}

/// Relays UDP payloads between the tunnel and the socket, each direction
/// on its own, until either ends or the tunnel is idle for `idle`.
async fn relay(upgrade: Upgrade, socket: UdpSocket, idle: Option<Duration>) {
    let Ok(tunnel) = upgrade.await else {
        return;
    };
    let (mut sender, mut receiver) = UdpTunnel::new(tunnel).split();
    let start = Instant::now();
    // The time of the last payload either way, in milliseconds from
    // `start`.
    let last = AtomicU64::new(0);
    let touch = || {
        let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        last.store(elapsed, Ordering::Relaxed);
    };
    // Whether a payload is being written to the client, and whether the
    // relay is ending: a write cut short would leave part of a capsule on
    // the stream, which must then be aborted rather than finished.
    let sending = AtomicBool::new(false);
    let stop = AtomicBool::new(false);
    let end = {
        let outgoing = async {
            loop {
                match receiver.recv().await {
                    Some(Ok(payload)) => {
                        touch();
                        if let Err(error) = socket.send(&payload).await
                            && is_fatal(&error)
                        {
                            return End::Finish;
                        }
                    }
                    // The client ended its stream.
                    None => return End::Finish,
                    // A malformed stream: abort it (RFC 9298 §5).
                    Some(Err(_)) => return End::Abort,
                }
            }
        };
        let incoming = async {
            let mut buf = vec![0; MAX_PAYLOAD];
            loop {
                match socket.recv(&mut buf).await {
                    Ok(n) => {
                        touch();
                        sending.store(true, Ordering::Relaxed);
                        let sent = sender.send(&buf[..n]).await;
                        sending.store(false, Ordering::Relaxed);
                        if sent.is_err() {
                            return End::Abort;
                        }
                        touch();
                        if stop.load(Ordering::Relaxed) {
                            return End::Finish;
                        }
                    }
                    Err(error) if is_fatal(&error) => return End::Finish,
                    Err(_) => {}
                }
            }
        };
        let expiry = async {
            let Some(idle) = idle else {
                return std::future::pending().await;
            };
            loop {
                let since = Duration::from_millis(last.load(Ordering::Relaxed));
                // A deadline past what `Instant` holds never comes.
                let Some(at) = start.checked_add(since).and_then(|t| t.checked_add(idle)) else {
                    return std::future::pending().await;
                };
                if Instant::now() >= at {
                    return End::Finish;
                }
                sleep_until(at).await;
            }
        };
        tokio::pin!(outgoing, incoming, expiry);
        let end = tokio::select! {
            end = &mut outgoing => end,
            end = &mut incoming => end,
            end = &mut expiry => end,
        };
        // `incoming` is still running unless it ended the relay. If it is
        // writing, let that write complete before finishing.
        if end == End::Finish && sending.load(Ordering::Relaxed) {
            stop.store(true, Ordering::Relaxed);
            tokio::time::timeout(FLUSH_TIMEOUT, &mut incoming)
                .await
                .unwrap_or(End::Abort)
        } else {
            end
        }
    };
    // The socket is no longer usable, or the tunnel is done: close the
    // request stream (§3.1).
    if end == End::Finish {
        let _ = sender.finish().await;
    }
}

/// How a relay ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// Close the response stream.
    Finish,
    /// Drop it without closing, which aborts it.
    Abort,
}

/// Whether a socket error means the socket is no longer usable (§3.1),
/// rather than that one datagram was not sent (too large, say).
fn is_fatal(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NotConnected
    )
}

/// `status` with no content, closing an HTTP/1.x connection.
fn refuse(status: StatusCode, version: Version) -> Response<Body> {
    let mut head = ResponseHead::new(status);
    head.headers
        .append(HeaderName::CONTENT_LENGTH, HeaderValue::from_u64(0));
    if matches!(version, Version::Http10 | Version::Http11) {
        head.headers
            .append(HeaderName::CONNECTION, HeaderValue::from_static("close"));
    }
    Response::new(head, Body::empty())
}

/// The recommended status of `error`, with its `Proxy-Status` member.
fn failure(name: &str, error: ErrorType, version: Version) -> Response<Body> {
    let mut response = refuse(
        error
            .recommended_status()
            .unwrap_or(StatusCode::BAD_GATEWAY),
        version,
    );
    if let Ok(member) = Member::new(name) {
        let _ = proxy_status::append(response.headers_mut(), &member.with_error(error));
    }
    response
}
