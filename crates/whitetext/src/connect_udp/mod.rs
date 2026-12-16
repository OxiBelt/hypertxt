//! Proxying UDP in HTTP (RFC 9298), and with `h1` UDP tunnels on Tokio.
//!
//! This module holds everything of `whitetext_core::connect_udp` and, with
//! `h1`, a `UdpTunnel`: UDP payloads in HTTP Datagrams over a `connect-udp`
//! tunnel. The client opens one with `Client::connect_udp`; a server
//! proxies UDP with `server::UdpProxy`.

#[doc(inline)]
pub use whitetext_core::connect_udp::*;

#[cfg(feature = "h1")]
mod tunnel;

#[cfg(feature = "h1")]
pub use tunnel::{UdpReceiver, UdpSender, UdpTunnel};
