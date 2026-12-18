//! Template-driven TCP proxying (CONNECT-TCP,
//! draft-ietf-httpbis-connect-tcp-18), and with `h1` TCP tunnels on Tokio.
//!
//! This module holds everything of `whitetext_core::connect_tcp` and, with
//! `h1`, a `TcpTunnel`: TCP payload in `DATA` and `FINAL_DATA` capsules
//! over a `connect-tcp` tunnel. The client opens one with
//! `Client::connect_tcp`; a server proxies TCP with `server::TcpProxy`;
//! `TcpTunnel::relay` joins a tunnel to a TCP connection.

#[doc(inline)]
pub use whitetext_core::connect_tcp::*;

#[cfg(feature = "h1")]
mod relay;
#[cfg(feature = "h1")]
mod tunnel;

#[cfg(feature = "h1")]
pub(crate) use relay::relay;
#[cfg(feature = "h1")]
pub use tunnel::{TcpReceiver, TcpSender, TcpTunnel};
