//! Alternative services (RFC 7838) on a connection: `ALTSVC` frames, which
//! a client receives as [`Event::AltSvc`] and a server sends.

use hypertxt_core::alt_svc::{self, AltSvc, Cache};
use hypertxt_core::{Authority, Scheme};

use super::stream::Half;
use super::{Connection, ConnectionError, Event, Role, SendError};
use crate::frame::{self, AltSvcFrame, FrameError, StreamId, Unknown};

impl Connection {
    /// Handles an `ALTSVC` frame (RFC 7838 §4). A server ignores it. A
    /// client ignores one on stream 0 without an origin, one on another
    /// stream with an origin, one for a stream that is not open (reset,
    /// or with its response complete), and one whose origin or field value
    /// does not parse. The event keeps the first alternatives, as many as
    /// a [`Cache`] keeps, so a queued event costs at most that many
    /// alternatives, whatever the size of the frame.
    pub(super) fn on_altsvc(&mut self, u: Unknown<'_>) -> Result<(), ConnectionError> {
        if self.role == Role::Server {
            return Ok(());
        }
        let stream_id = u.header.stream_id;
        // A stream whose response ended is done with, even while its data
        // waits to be released: nothing after it may reset it (RFC 9113
        // §5.1) or add to it.
        let open = !stream_id.is_zero()
            && self
                .streams
                .get(&stream_id)
                .is_some_and(|s| !s.reset && s.recv != Half::Closed);
        let frame = match AltSvcFrame::decode(&u) {
            None => return Ok(()),
            Some(Ok(frame)) => frame,
            Some(Err(FrameError::Connection { code, reason })) => {
                return Err(self.fail(code, reason));
            }
            // A stream that is not open is not reset again.
            Some(Err(FrameError::Stream { .. })) if !open => return Ok(()),
            Some(Err(FrameError::Stream {
                stream_id, code, ..
            })) => {
                return self.stream_error(stream_id, code);
            }
        };
        let origin = if stream_id.is_zero() {
            match parse_origin(frame.origin) {
                Some(origin) => Some(origin),
                None => return Ok(()),
            }
        } else if frame.origin.is_empty() && open {
            None
        } else {
            return Ok(());
        };
        if let Ok(mut alt_svc) = AltSvc::parse(frame.field_value) {
            if let AltSvc::Alternatives(list) = &mut alt_svc {
                list.truncate(Cache::MAX_ALTERNATIVES);
                list.shrink_to_fit();
            }
            self.push_event(Event::AltSvc {
                stream_id,
                origin,
                alt_svc,
            });
        }
        Ok(())
    }

    /// Advertises `alt_svc` with an `ALTSVC` frame (server only, RFC 7838
    /// §4): on stream 0 for `origin`, or on `stream_id`, a request still
    /// being answered, for the origin of that request (`origin` is then
    /// `None`). The origin is sent in its ASCII serialization
    /// ([`alt_svc::origin`]).
    ///
    /// Fails with [`SendError::InvalidAltSvc`] if the origin is missing,
    /// not `http` or `https` `://host[:port]` with a port other than 0, or
    /// given on another stream, if
    /// `alt_svc` is an empty list, or if the frame would exceed the
    /// client's `SETTINGS_MAX_FRAME_SIZE`.
    pub fn send_altsvc(
        &mut self,
        stream_id: StreamId,
        origin: Option<&str>,
        alt_svc: &AltSvc,
    ) -> Result<(), SendError> {
        if self.role != Role::Server {
            return Err(SendError::WrongRole);
        }
        if self.error.is_some() || self.state == super::State::Closed {
            return Err(SendError::Closed);
        }
        let origin = if stream_id.is_zero() {
            origin
                .and_then(|o| parse_origin(o.as_bytes()))
                .ok_or(SendError::InvalidAltSvc)?
        } else if origin.is_some() {
            return Err(SendError::InvalidAltSvc);
        } else {
            let open = self
                .streams
                .get(&stream_id)
                .is_some_and(|s| !s.reset && s.send != Half::Closed);
            if !open {
                return Err(SendError::InvalidStream);
            }
            String::new()
        };
        let value = alt_svc.serialize().map_err(|_| SendError::InvalidAltSvc)?;
        let len = 2 + origin.len() + value.len();
        if len > self.peer.max_frame_size as usize {
            return Err(SendError::InvalidAltSvc);
        }
        frame::encode_altsvc(
            &mut self.send_buf,
            stream_id,
            origin.as_bytes(),
            value.as_bytes(),
        )
        .map_err(|_| SendError::InvalidAltSvc)
    }
}

/// The ASCII serialization of the HTTP origin in `bytes`, `http://` or
/// `https://` and a host with an optional port other than 0, normalized
/// like [`alt_svc::origin`], or `None`.
fn parse_origin(bytes: &[u8]) -> Option<String> {
    let at = bytes.windows(3).position(|w| w == b"://")?;
    let scheme = Scheme::from_bytes(&bytes[..at]).ok()?;
    let name = scheme.as_str();
    if !(name.eq_ignore_ascii_case("http") || name.eq_ignore_ascii_case("https")) {
        return None;
    }
    let authority = Authority::from_bytes(&bytes[at + 3..]).ok()?;
    if authority.port() == Some(0) {
        return None;
    }
    Some(alt_svc::origin(&scheme, &authority))
}
