//! The Capsule Protocol and HTTP Datagrams (RFC 9297), and with `h1`
//! tunnels that carry capsules on Tokio.
//!
//! This module holds everything of `whitetext_core::capsule` and, with
//! `h1`, tunnels that carry capsules on Tokio: a `Tunnel` is the data
//! stream of a request that switched to an upgrade token using the
//! Capsule Protocol, opened by `Client::open_tunnel` and accepted by a
//! server's service with `Accept`; see `Tunnel`.

#[doc(inline)]
pub use whitetext_core::capsule::*;

#[cfg(feature = "h1")]
mod accept;
#[cfg(feature = "h1")]
mod stream;

#[cfg(feature = "h1")]
pub use accept::{Accept, Upgrade};
#[cfg(feature = "h1")]
pub use stream::{Receiver, Sender, Tunnel};

/// The default [`Config::max_value_len`]: a 64 KiB value and room for a
/// context ID, so that every UDP payload (RFC 9298) and IP packet
/// (RFC 9484) fits.
#[cfg(feature = "h1")]
pub const DEFAULT_MAX_VALUE_LEN: usize = 64 * 1024 + 8;

/// The limits of a [`Tunnel`].
#[cfg(feature = "h1")]
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Config {
    /// The longest capsule value that is received whole; longer capsules
    /// arrive as [`Event::Skipped`].
    pub max_value_len: usize,
}

#[cfg(feature = "h1")]
impl Default for Config {
    fn default() -> Self {
        Self {
            max_value_len: DEFAULT_MAX_VALUE_LEN,
        }
    }
}

#[cfg(feature = "h1")]
impl Config {
    /// The longest capsule value that is received whole.
    pub fn max_value_len(mut self, max_value_len: usize) -> Self {
        self.max_value_len = max_value_len;
        self
    }
}
