//! The nonce number window of a server session (RFC 8120 §6, §11).

use alloc::vec;
use alloc::vec::Vec;

/// The largest `nc-window` a [`Server`](super::Server) keeps: 4096 nonce
/// numbers, 512 octets of bitmap per session.
pub const MAX_NC_WINDOW: u32 = 4096;

/// The nonce numbers received in a session: the largest one, and which
/// of the `size - 1` numbers below it were received.
#[derive(Clone, Debug)]
pub(super) struct NcWindow {
    largest: u64,
    /// Bit `i` (bit `i % 64` of word `i / 64`) is `largest - i`.
    seen: Vec<u64>,
    size: u32,
}

/// Why a nonce number is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NcError {
    /// At or below `largest - size`: possibly received, no longer known.
    TooOld,
    /// Received before.
    Repeated,
}

impl NcWindow {
    /// An empty window of `size` numbers (1 to [`MAX_NC_WINDOW`]), with
    /// the largest number at zero, as §11 initializes it.
    pub(super) fn new(size: u32) -> Self {
        let size = size.clamp(1, MAX_NC_WINDOW);
        Self {
            largest: 0,
            seen: vec![0; size.div_ceil(64) as usize],
            size,
        }
    }

    /// Checks `nc` without recording it.
    pub(super) fn check(&self, nc: u64) -> Result<(), NcError> {
        if nc > self.largest {
            return Ok(());
        }
        let back = self.largest - nc;
        if back >= u64::from(self.size) {
            return Err(NcError::TooOld);
        }
        if self.bit(back) {
            return Err(NcError::Repeated);
        }
        Ok(())
    }

    /// Records `nc`, which [`check`](Self::check) accepted.
    pub(super) fn record(&mut self, nc: u64) {
        if nc > self.largest {
            self.shift(nc - self.largest);
            self.largest = nc;
            self.set(0);
        } else {
            let back = self.largest - nc;
            if back < u64::from(self.size) {
                self.set(back);
            }
        }
    }

    fn bit(&self, i: u64) -> bool {
        let (word, bit) = ((i / 64) as usize, i % 64);
        self.seen.get(word).is_some_and(|w| w & (1 << bit) != 0)
    }

    fn set(&mut self, i: u64) {
        let (word, bit) = ((i / 64) as usize, i % 64);
        if let Some(w) = self.seen.get_mut(word) {
            *w |= 1 << bit;
        }
    }

    /// Moves every bit `by` places up (towards older numbers), dropping
    /// those past the window.
    fn shift(&mut self, by: u64) {
        if by >= u64::from(self.size) {
            self.seen.iter_mut().for_each(|w| *w = 0);
            return;
        }
        let (words, bits) = ((by / 64) as usize, (by % 64) as u32);
        let len = self.seen.len();
        for i in (0..len).rev() {
            let low = i
                .checked_sub(words)
                .and_then(|j| self.seen.get(j))
                .copied()
                .unwrap_or(0);
            let lower = i
                .checked_sub(words + 1)
                .and_then(|j| self.seen.get(j))
                .copied()
                .unwrap_or(0);
            let value = if bits == 0 {
                low
            } else {
                (low << bits) | (lower >> (64 - bits))
            };
            if let Some(w) = self.seen.get_mut(i) {
                *w = value;
            }
        }
        // Clear the bits past the window in the last word.
        let excess = len as u32 * 64 - self.size;
        if excess > 0
            && let Some(last) = self.seen.last_mut()
        {
            *last &= u64::MAX >> excess;
        }
    }
}
