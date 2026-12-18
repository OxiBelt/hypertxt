//! Opening TCP tunnels through proxies (draft-ietf-httpbis-connect-tcp-18).

use whitetext_core::connect_tcp::{Target, Template, Token};
use whitetext_core::{Method, RequestHead};

use super::Client;
use crate::connect_tcp::TcpTunnel;
use crate::error::{Error, ErrorKind};

impl Client {
    /// Opens a TCP connection to `target` through the CONNECT-TCP proxy of
    /// `template`: the template expanded for the target is the URI of a
    /// `connect-tcp` request that [`open_tunnel`](Self::open_tunnel)
    /// sends, over HTTP/1.1 or, with HTTP/2 prior knowledge, `h2c`
    /// extended `CONNECT` (§3.2, §3.3). The proxy opens the TCP
    /// connection before it answers; no payload is sent before its
    /// success response (§4.1). A template whose scheme is not `http`
    /// fails with [`ErrorKind::UnsupportedScheme`] until TLS support
    /// arrives; a refusal fails with [`ErrorKind::TunnelRefused`], whose
    /// response may carry `Proxy-Status` (§4.2, §4.3).
    pub async fn connect_tcp(
        &self,
        template: &Template,
        target: &Target,
    ) -> Result<TcpTunnel, Error> {
        self.connect_tcp_with(template, target, Token::ConnectTcp)
            .await
    }

    /// Like [`connect_tcp`](Self::connect_tcp), with the upgrade `token`:
    /// [`Token::Interop`] (`connect-tcp-12`) for the interoperability
    /// tests of this draft (§8.1.1).
    pub async fn connect_tcp_with(
        &self,
        template: &Template,
        target: &Target,
        token: Token,
    ) -> Result<TcpTunnel, Error> {
        let uri = template
            .expand(target)
            .map_err(|_| Error::new(ErrorKind::InvalidUri))?;
        let head = RequestHead::from_uri(Method::GET, uri);
        let (transport, _) = self.open_transport(head, token.as_str()).await?;
        Ok(TcpTunnel::new(transport))
    }
}
