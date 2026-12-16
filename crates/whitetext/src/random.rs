//! Unpredictable bytes for identifiers that must not be guessed.

use std::hash::{BuildHasher, RandomState};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// 16 bytes from SipHash, keyed with the random keys of
/// [`std::hash::RandomState`], over a counter: a pseudorandom function
/// that a peer cannot predict without the keys, as the WebSocket client
/// uses for its masks. The standard library draws the keys from the
/// operating system but promises neither the algorithm nor keys of
/// cryptographic quality; nothing that needs cryptographic strength may
/// use them.
pub(crate) fn bytes() -> [u8; 16] {
    static STATE: OnceLock<RandomState> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let state = STATE.get_or_init(RandomState::new);
    let mut out = [0; 16];
    for half in out.as_chunks_mut::<8>().0 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        *half = state.hash_one(n).to_le_bytes();
    }
    out
}
