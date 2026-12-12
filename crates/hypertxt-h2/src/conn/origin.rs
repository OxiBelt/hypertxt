//! The Origin Set (RFC 8336) on a connection: `ORIGIN` frames, which a
//! client given an initial origin processes and a server sends.

use super::{Connection, ConnectionError, Role, SendError};
use crate::frame::{self, FrameError, OriginFrame, Unknown};
use crate::origin::{OriginSet, parse};

impl Connection {
    /// Handles an `ORIGIN` frame (RFC 8336 §2.2). A server ignores it, and
    /// so does a client without an Origin Set: over `h2c`, where the frame
    /// MUST be ignored, and from a proxy. So does a client on a stream
    /// other than 0, or with a reserved flag. A malformed frame is a
    /// connection error only for a client that processes it.
    pub(super) fn on_origin(&mut self, u: Unknown<'_>) -> Result<(), ConnectionError> {
        if self.role == Role::Server || self.origin_set.is_none() {
            return Ok(());
        }
        match OriginFrame::decode(&u) {
            None => Ok(()),
            Some(Ok(frame)) => {
                if let Some(set) = &mut self.origin_set {
                    set.receive(&frame);
                }
                Ok(())
            }
            Some(Err(FrameError::Connection { code, reason })) => Err(self.fail(code, reason)),
            // `decode` reports no stream errors.
            Some(Err(_)) => Ok(()),
        }
    }

    /// The Origin Set of a client given
    /// [`Config::initial_origin`](super::Config::initial_origin), `None`
    /// otherwise. It changes as `ORIGIN` frames arrive with the input.
    pub fn origin_set(&self) -> Option<&OriginSet> {
        self.origin_set.as_ref()
    }

    /// Removes `origin`, that of a request answered with 421 (Misdirected
    /// Request), from the Origin Set (RFC 8336 §2.3), as a client MUST.
    /// Whether it was there; see [`OriginSet::misdirected`].
    pub fn origin_misdirected(&mut self, origin: &str) -> bool {
        self.origin_set
            .as_mut()
            .is_some_and(|set| set.misdirected(origin))
    }

    /// Sends an `ORIGIN` frame listing `origins` (server only, RFC 8336
    /// §2), each normalized like [`crate::origin::serialize`]. Clients
    /// process it only on `h2` connections, so a server sends it only
    /// there, ideally before any response (Appendix B); an empty list
    /// limits the connection to its initial origin.
    ///
    /// Fails with [`SendError::InvalidOrigin`] for an entry that is not an
    /// `http` or `https` origin, or a frame larger than the client's
    /// `SETTINGS_MAX_FRAME_SIZE`.
    pub fn send_origin(&mut self, origins: &[&str]) -> Result<(), SendError> {
        if self.role != Role::Server {
            return Err(SendError::WrongRole);
        }
        if self.error.is_some() || self.state == super::State::Closed {
            return Err(SendError::Closed);
        }
        let origins = origins
            .iter()
            .map(|o| parse(o.as_bytes()).ok_or(SendError::InvalidOrigin))
            .collect::<Result<Vec<_>, _>>()?;
        let len: usize = origins.iter().map(|o| 2 + o.len()).sum();
        if len > self.peer.max_frame_size as usize {
            return Err(SendError::InvalidOrigin);
        }
        let entries: Vec<&[u8]> = origins.iter().map(String::as_bytes).collect();
        frame::encode_origin(&mut self.send_buf, &entries).map_err(|_| SendError::InvalidOrigin)
    }
}
