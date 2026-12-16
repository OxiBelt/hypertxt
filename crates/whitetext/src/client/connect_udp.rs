//! Opening UDP tunnels through proxies (RFC 9298).

use whitetext_core::connect_udp::{Target, Template, UPGRADE_TOKEN};
use whitetext_core::{Method, RequestHead};

use super::Client;
use crate::capsule::Config;
use crate::connect_udp::UdpTunnel;
use crate::error::{Error, ErrorKind};

impl Client {
    /// Opens a UDP tunnel to `target` through the UDP proxy of `template`
    /// (RFC 9298): the template expanded for the target is the URI of a
    /// `connect-udp` request that
    /// [`open_tunnel`](Self::open_tunnel) sends, over HTTP/1.1 or, with
    /// HTTP/2 prior knowledge, `h2c` extended `CONNECT`. No datagram is
    /// sent before the proxy accepted the request. A template whose
    /// scheme is not `http` fails with [`ErrorKind::UnsupportedScheme`]
    /// until TLS support arrives; a refusal fails with
    /// [`ErrorKind::TunnelRefused`], whose response may carry
    /// `Proxy-Status`.
    pub async fn connect_udp(
        &self,
        template: &Template,
        target: &Target,
    ) -> Result<UdpTunnel, Error> {
        let uri = template
            .expand(target)
            .map_err(|_| Error::new(ErrorKind::InvalidUri))?;
        let head = RequestHead::from_uri(Method::GET, uri);
        let (tunnel, _) = self
            .open_tunnel(head, UPGRADE_TOKEN, Config::default())
            .await?;
        Ok(UdpTunnel::new(tunnel))
    }
}
