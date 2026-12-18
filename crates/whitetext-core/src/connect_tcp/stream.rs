//! TCP payloads in the `DATA` and `FINAL_DATA` capsules of a CONNECT-TCP
//! data stream (draft-ietf-httpbis-connect-tcp-18 §3.1, §3.5).

use alloc::vec::Vec;
use core::fmt;

use crate::capsule::{self, Capsule, varint};

/// The `DATA` capsule type (§3.1, §8.3): TCP payload.
pub const DATA: u64 = 0x08;

/// The `FINAL_DATA` capsule type (§3.1, §8.3): the last TCP payload,
/// after which the sender closed its direction, as a TCP FIN does.
pub const FINAL_DATA: u64 = 0x09;

/// What a [`Decoder`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// TCP payload: a piece of the value of a `DATA` or `FINAL_DATA`
    /// capsule, never empty. Pieces come as their bytes arrive, without
    /// waiting for the whole capsule (§3.1), and their boundaries mean
    /// nothing.
    Data(&'a [u8]),
    /// The end of the `FINAL_DATA` capsule, after its payload: the peer
    /// closed its direction, which the recipient passes on as a TCP FIN
    /// (§3.5).
    Fin,
    /// A whole capsule of another type, which an extension may define
    /// (§3.1, RFC 9297 §3.2).
    Capsule(Capsule),
    /// A capsule of another type whose value is longer than the decoder's
    /// maximum: it is skipped as it arrives, without being buffered.
    Skipped {
        /// The capsule type.
        capsule_type: u64,
        /// The length of the value.
        length: u64,
    },
}

/// Why a data stream is invalid (§3.5.1). An endpoint treats it as an
/// abrupt closure of the stream: it sends a TCP RST where it can.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StreamError {
    /// A `DATA` or `FINAL_DATA` capsule after `FINAL_DATA`.
    DataAfterFin,
    /// The data stream ended inside a capsule.
    Truncated,
    /// The data stream ended without a `FINAL_DATA` capsule, so the TCP
    /// payload may be cut short (§3.5).
    Unfinished,
    /// A payload or capsule type too large for a variable-length integer.
    TooLarge,
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DataAfterFin => "DATA or FINAL_DATA capsule after FINAL_DATA",
            Self::Truncated => "data stream ended inside a capsule",
            Self::Unfinished => "data stream ended without FINAL_DATA",
            Self::TooLarge => "capsule type or length too large",
        })
    }
}

impl core::error::Error for StreamError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Between capsules.
    Header,
    /// Inside the value of a `DATA` (`last` false) or `FINAL_DATA` capsule.
    Payload { remaining: u64, last: bool },
    /// The `FINAL_DATA` payload is over; [`Event::Fin`] is next.
    Fin,
    /// Inside the value of a skipped capsule.
    Skip { remaining: u64 },
    /// The stream was invalid.
    Failed(StreamError),
}

/// Decodes the capsules of a CONNECT-TCP data stream as its bytes arrive,
/// without copying TCP payload.
///
/// [`decode`](Self::decode) reads from the front of the bytes received
/// and not yet consumed. It returns how many it consumed and what they
/// held; when it consumes nothing and finds nothing, it needs more bytes.
/// The caller keeps the bytes it did not consume. A capsule of another
/// type is returned whole once it all arrived, so the caller buffers up
/// to the decoder's maximum for it; a longer one is skipped as it arrives.
///
/// ```
/// use whitetext_core::connect_tcp::{Decoder, Encoder, Event};
///
/// let mut stream = Vec::new();
/// let mut encoder = Encoder::new();
/// encoder.encode_data(b"GET / HTTP/1.1\r\n", &mut stream)?;
/// encoder.encode_final_data(b"\r\n", &mut stream)?;
///
/// let mut decoder = Decoder::new(1024);
/// let mut payload = Vec::new();
/// let mut input = &stream[..];
/// loop {
///     let (n, event) = decoder.decode(input)?;
///     input = &input[n..];
///     match event {
///         Some(Event::Data(bytes)) => payload.extend_from_slice(bytes),
///         Some(Event::Fin) => break,
///         Some(_) => {}
///         None if n == 0 => break,
///         None => {}
///     }
/// }
/// assert_eq!(payload, b"GET / HTTP/1.1\r\n\r\n");
/// decoder.finish(input.len())?; // after FINAL_DATA: a clean end
/// # Ok::<(), whitetext_core::connect_tcp::StreamError>(())
/// ```
#[derive(Clone, Debug)]
pub struct Decoder {
    state: State,
    /// Whether `FINAL_DATA` arrived whole.
    finished: bool,
    max_value_len: usize,
}

impl Decoder {
    /// A decoder that returns capsules of other types with values of at
    /// most `max_value_len` bytes and skips longer ones. `DATA` and
    /// `FINAL_DATA` capsules have no limit: they are decoded piece by
    /// piece (§3.5.1).
    ///
    /// `max_value_len` also bounds what the caller buffers: a capsule of
    /// another type is returned only once all of it arrived, so a limit
    /// beyond what the caller can hold lets a peer make it buffer without
    /// end. Skipped capsules are never buffered; `0` skips them all.
    pub fn new(max_value_len: usize) -> Self {
        Self {
            state: State::Header,
            finished: false,
            max_value_len,
        }
    }

    /// Decodes from the front of `input`: how many bytes it consumed, and
    /// what they held. `(0, None)` means that more bytes are needed.
    /// After an error, every call fails with it.
    ///
    /// [`Event::Fin`] for a `FINAL_DATA` that carries payload comes from
    /// the call after its last [`Event::Data`], which consumes nothing:
    /// keep calling until a call returns `(0, None)`, even when no input
    /// is left. [`finish`](Self::finish) accepts the stream either way.
    pub fn decode<'a>(
        &mut self,
        input: &'a [u8],
    ) -> Result<(usize, Option<Event<'a>>), StreamError> {
        match self.state {
            State::Failed(error) => Err(error),
            State::Fin => {
                self.state = State::Header;
                self.finished = true;
                Ok((0, Some(Event::Fin)))
            }
            State::Payload { remaining, last } => {
                if input.is_empty() {
                    return Ok((0, None));
                }
                let n = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .min(input.len());
                let left = remaining - n as u64;
                self.state = match (left, last) {
                    (0, true) => State::Fin,
                    (0, false) => State::Header,
                    _ => State::Payload {
                        remaining: left,
                        last,
                    },
                };
                Ok((n, Some(Event::Data(&input[..n]))))
            }
            State::Skip { remaining } => {
                let n = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .min(input.len());
                let left = remaining - n as u64;
                if left == 0 {
                    self.state = State::Header;
                } else {
                    self.state = State::Skip { remaining: left };
                }
                Ok((n, None))
            }
            State::Header => self.header(input),
        }
    }

    fn header<'a>(&mut self, input: &'a [u8]) -> Result<(usize, Option<Event<'a>>), StreamError> {
        let Some((capsule_type, a)) = varint::decode(input) else {
            return Ok((0, None));
        };
        let Some((length, b)) = varint::decode(&input[a..]) else {
            return Ok((0, None));
        };
        let start = a + b;
        if capsule_type == DATA || capsule_type == FINAL_DATA {
            if self.finished {
                return Err(self.fail(StreamError::DataAfterFin));
            }
            let last = capsule_type == FINAL_DATA;
            if length == 0 && last {
                self.finished = true;
                return Ok((start, Some(Event::Fin)));
            }
            if length > 0 {
                self.state = State::Payload {
                    remaining: length,
                    last,
                };
            }
            return Ok((start, None));
        }
        if length > self.max_value_len as u64 {
            self.state = State::Skip { remaining: length };
            return Ok((
                start,
                Some(Event::Skipped {
                    capsule_type,
                    length,
                }),
            ));
        }
        // Not above `max_value_len`, so it fits in usize.
        let Ok(length) = usize::try_from(length) else {
            return Ok((0, None));
        };
        let Some(value) = start
            .checked_add(length)
            .and_then(|end| input.get(start..end))
        else {
            return Ok((0, None));
        };
        let capsule = Capsule::new(capsule_type, value.to_vec());
        Ok((start + length, Some(Event::Capsule(capsule))))
    }

    fn fail(&mut self, error: StreamError) -> StreamError {
        self.state = State::Failed(error);
        error
    }

    /// Whether the whole `FINAL_DATA` capsule arrived and its
    /// [`Event::Fin`] was returned.
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Checks, at the end of the data stream, that it ended cleanly:
    /// after the whole `FINAL_DATA`, even if its [`Event::Fin`] was not
    /// taken yet, and not inside a capsule, given `unconsumed`
    /// bytes received and not consumed. Fails with
    /// [`StreamError::Truncated`] or [`StreamError::Unfinished`]
    /// otherwise, which the endpoint treats as an abrupt closure (§3.5).
    pub fn finish(&self, unconsumed: usize) -> Result<(), StreamError> {
        match self.state {
            State::Failed(error) => Err(error),
            State::Header if unconsumed == 0 && self.finished => Ok(()),
            State::Header if unconsumed == 0 => Err(StreamError::Unfinished),
            // All of `FINAL_DATA` arrived; its `Fin` was not returned yet.
            State::Fin if unconsumed == 0 => Ok(()),
            _ => Err(StreamError::Truncated),
        }
    }
}

/// Encodes the `DATA` and `FINAL_DATA` capsules of a CONNECT-TCP data
/// stream, refusing any after `FINAL_DATA` (§3.1).
#[derive(Clone, Debug, Default)]
pub struct Encoder {
    finished: bool,
}

impl Encoder {
    /// An encoder that has sent nothing.
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends the type and length of a `DATA` capsule, or `FINAL_DATA`
    /// when `last`, whose `len` bytes of TCP payload the caller writes
    /// next, for sending payload without copying it. Fails, appending
    /// nothing, after `FINAL_DATA`.
    pub fn encode_header(
        &mut self,
        len: usize,
        last: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), StreamError> {
        if self.finished {
            return Err(StreamError::DataAfterFin);
        }
        let capsule_type = if last { FINAL_DATA } else { DATA };
        // The only failure: a length above the largest varint.
        capsule::encode_header(capsule_type, len, out).map_err(|_| StreamError::TooLarge)?;
        self.finished = last;
        Ok(())
    }

    /// Appends a `DATA` capsule holding `payload`, which may be empty.
    pub fn encode_data(&mut self, payload: &[u8], out: &mut Vec<u8>) -> Result<(), StreamError> {
        self.encode_header(payload.len(), false, out)?;
        out.extend_from_slice(payload);
        Ok(())
    }

    /// Appends a `FINAL_DATA` capsule holding `payload`, which may be
    /// empty: the sender closed its direction, as a TCP FIN does (§3.5).
    pub fn encode_final_data(
        &mut self,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), StreamError> {
        self.encode_header(payload.len(), true, out)?;
        out.extend_from_slice(payload);
        Ok(())
    }

    /// Whether `FINAL_DATA` was encoded.
    pub fn is_finished(&self) -> bool {
        self.finished
    }
}
