//! The random octets of a client: the nonce of `Sec-WebSocket-Key`
//! (§4.1) and the masking keys of its frames (§5.3), which RFC 6455 asks
//! to come from a strong source of entropy that the server and proxies
//! cannot predict (§10.3).
//!
//! Both come from the operating system through `getrandom`. A key that
//! cannot be drawn fails the handshake, and so does the first batch of
//! masking keys, drawn before the connection starts (over HTTP/2, before
//! the request). If a later batch still fails, the connection goes on
//! with keys from SipHash, keyed with the random keys of the standard
//! library's `RandomState`, over a counter, rather than stop
//! mid-connection.

use std::hash::{BuildHasher, RandomState};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use whitetext_ws::conn::{Config, Connection};

use crate::error::Error;

/// Masking keys drawn at once: 64 keys of 4 octets.
const MASK_BATCH: usize = 256;

/// 16 octets for a `Sec-WebSocket-Key` (§4.1), from the operating system.
pub(crate) fn key_nonce() -> Result<[u8; 16], Error> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(io_error)?;
    Ok(nonce)
}

fn io_error(error: getrandom::Error) -> std::io::Error {
    std::io::Error::other(error.to_string())
}

/// A client connection, which masks its frames with keys from the
/// operating system (§5.3). Fails if the first batch cannot be drawn.
pub(crate) fn client_connection(config: Config) -> Result<Connection, Error> {
    let mut masks = Masks::new()?;
    Ok(Connection::client(config, move || masks.next()))
}

/// Masking keys from a batch of random octets.
struct Masks {
    batch: Box<[u8; MASK_BATCH]>,
    used: usize,
}

impl Masks {
    /// The first batch, from the operating system.
    fn new() -> Result<Self, Error> {
        let mut batch = Box::new([0; MASK_BATCH]);
        getrandom::fill(&mut batch[..]).map_err(io_error)?;
        Ok(Self { batch, used: 0 })
    }

    fn next(&mut self) -> [u8; 4] {
        if self.used == MASK_BATCH {
            if getrandom::fill(&mut self.batch[..]).is_err() {
                for chunk in self.batch.as_chunks_mut::<8>().0 {
                    *chunk = fallback();
                }
            }
            self.used = 0;
        }
        let mut key = [0; 4];
        key.copy_from_slice(&self.batch[self.used..self.used + 4]);
        // Each key is used once.
        self.batch[self.used..self.used + 4].fill(0);
        self.used += 4;
        key
    }
}

/// 8 octets from SipHash over a counter, keyed with the operating-system
/// randomness of `RandomState`, for when `getrandom` fails.
fn fallback() -> [u8; 8] {
    static STATE: OnceLock<RandomState> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let state = STATE.get_or_init(RandomState::new);
    state
        .hash_one(COUNTER.fetch_add(1, Ordering::Relaxed))
        .to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonces_differ() {
        let a = key_nonce().unwrap();
        let b = key_nonce().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn masks_come_from_fresh_batches() {
        let mut masks = Masks::new().unwrap();
        let keys: Vec<[u8; 4]> = (0..3 * MASK_BATCH / 4).map(|_| masks.next()).collect();
        // 192 keys over three batches (two refills); equal ones among
        // 2^32 values are most unlikely, and all-zero keys would show an
        // unfilled batch.
        let distinct: std::collections::HashSet<_> = keys.iter().collect();
        assert!(distinct.len() > keys.len() - 2);
        assert!(keys.iter().filter(|k| **k == [0; 4]).count() < 2);
    }

    #[test]
    fn fallback_octets_differ() {
        assert_ne!(fallback(), fallback());
    }
}
