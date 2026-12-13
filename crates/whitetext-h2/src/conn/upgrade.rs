//! Starting a connection from an HTTP/1.1 upgrade to `h2c` (RFC 7540
//! §3.2).
//!
//! RFC 9113 §3.1 deprecates this mechanism; it remains for peers that
//! still use it, such as `curl --http2` over cleartext. The upgrade request
//! travels over HTTP/1.1 with `Upgrade: h2c` and an `HTTP2-Settings` field
//! holding the client's settings; a server that accepts it answers 101
//! (Switching Protocols), and both ends continue in HTTP/2, where the
//! request is stream 1, already sent and half closed.

use std::fmt;

use whitetext_core::{Method, RequestHead};

use super::stream::{Half, Stream};
use super::{Config, Connection, Event, Role, fields};
use crate::frame::{SettingsFrame, StreamId};

/// Why an upgrade request cannot be taken over by HTTP/2. The server then
/// answers it in HTTP/1.1, ignoring the upgrade.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UpgradeError {
    /// `HTTP2-Settings` is not base64url, too long, or not a valid
    /// `SETTINGS` payload.
    InvalidSettings,
    /// The request cannot be carried in HTTP/2.
    InvalidRequest(&'static str),
}

impl fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSettings => f.write_str("invalid HTTP2-Settings field"),
            Self::InvalidRequest(why) => write!(f, "request cannot be upgraded: {why}"),
        }
    }
}

impl std::error::Error for UpgradeError {}

/// The longest `HTTP2-Settings` value accepted: 128 parameters.
const MAX_SETTINGS_FIELD: usize = 1024;

/// The stream of the upgrade request.
const UPGRADE_STREAM: StreamId = match StreamId::new(1) {
    Some(id) => id,
    None => StreamId::ZERO,
};

impl Config {
    /// The value of the `HTTP2-Settings` field of an upgrade request sent
    /// by a client with this configuration: its settings, as the client
    /// preface of [`Connection::client_upgraded`] repeats them, in
    /// base64url without padding.
    pub fn upgrade_settings(&self) -> String {
        let mut payload = Vec::new();
        for setting in self.clone().clamped().settings(Role::Client) {
            payload.extend_from_slice(&setting.encode());
        }
        base64url_encode(&payload)
    }
}

impl Connection {
    /// A client connection after the server accepted the upgrade of
    /// `request` with 101 (Switching Protocols). The request is stream 1,
    /// sent and half closed; its response arrives as events of stream 1.
    /// The client preface and settings are queued at once, and the next
    /// request opens stream 3.
    pub fn client_upgraded(config: Config, request: &RequestHead) -> Self {
        let mut conn = Self::client(config);
        let mut stream = Stream::new(conn.peer.initial_window_size, conn.recv_initial_window);
        stream.send = Half::Closed;
        stream.no_content = request.method == Method::HEAD;
        conn.streams.insert(UPGRADE_STREAM, stream);
        conn.next_local_id = 3;
        conn
    }

    /// A server connection taking over an HTTP/1.1 request that asks for
    /// an upgrade to `h2c`, before answering it with 101 (Switching
    /// Protocols).
    ///
    /// The request must be HTTP/1.1, have `h2c` in `upgrade`, `upgrade`
    /// and `http2-settings` in `connection`, exactly one `HTTP2-Settings`
    /// field, and no content (a `content-length` above 0 or any
    /// `transfer-encoding`): RFC 7540 §3.2 would have the content read in
    /// HTTP/1.1 first, which this crate does not do. Otherwise, the error
    /// tells the server to answer in HTTP/1.1, ignoring the upgrade.
    ///
    /// The client's settings apply at once, without an acknowledgement.
    /// The request comes out of [`poll_event`](Self::poll_event) as an
    /// [`Event::Request`] of stream 1 that ends the stream, converted to
    /// HTTP/2: the authority comes from `host` when the target has none,
    /// the scheme is `http` when absent, and connection-specific fields,
    /// those that `connection` names and `HTTP2-Settings` are dropped.
    ///
    /// The connection then expects the client preface, which follows the
    /// 101 response; its own settings are queued, to be sent after the
    /// 101 response as the server preface.
    pub fn server_upgraded(config: Config, request: RequestHead) -> Result<Self, UpgradeError> {
        let http2_settings = fields::upgrade_request(&request)
            .map_err(UpgradeError::InvalidRequest)?
            .ok_or(UpgradeError::InvalidSettings)?;
        if http2_settings.len() > MAX_SETTINGS_FIELD {
            return Err(UpgradeError::InvalidSettings);
        }
        let payload = base64url_decode(http2_settings).ok_or(UpgradeError::InvalidSettings)?;
        let settings =
            SettingsFrame::from_payload(&payload).map_err(|_| UpgradeError::InvalidSettings)?;
        let head = fields::upgraded_request_head(request).map_err(UpgradeError::InvalidRequest)?;
        let mut conn = Self::server(config);
        conn.apply_peer_settings(settings)
            .map_err(|_| UpgradeError::InvalidSettings)?;
        let mut stream = Stream::new(conn.peer.initial_window_size, conn.recv_initial_window);
        stream.recv = Half::Closed;
        stream.head_request = head.method == Method::HEAD;
        conn.streams.insert(UPGRADE_STREAM, stream);
        conn.last_peer_id = UPGRADE_STREAM;
        #[cfg(feature = "priority")]
        conn.init_priority(
            UPGRADE_STREAM,
            whitetext_core::priority::Priority::of_request(&head.headers),
            None,
        );
        conn.push_event(Event::Request {
            stream_id: UPGRADE_STREAM,
            head,
            end_stream: true,
        });
        Ok(conn)
    }
}

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// Decodes base64url (RFC 4648 §5). The `token68` of `HTTP2-Settings`
/// omits the padding; padding is accepted too.
fn base64url_decode(text: &[u8]) -> Option<Vec<u8>> {
    let text = match text.iter().position(|&c| c == b'=') {
        // Padding completes the last group of four, with one or two `=`.
        Some(at)
            if text[at..].iter().all(|&c| c == b'=')
                && text.len().is_multiple_of(4)
                && text.len() - at <= 2 =>
        {
            &text[..at]
        }
        Some(_) => return None,
        None => text,
    };
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    for chunk in text.chunks(4) {
        let mut n = 0u32;
        for &c in chunk {
            let v = ALPHABET.iter().position(|&a| a == c)?;
            n = (n << 6) | v as u32;
        }
        n <<= 6 * (4 - chunk.len() as u32);
        let bytes = n.to_be_bytes();
        let len = chunk.len() - 1;
        // Bits beyond the last octet must be zero (RFC 4648 §3.5).
        if bytes[1 + len..].iter().any(|&b| b != 0) {
            return None;
        }
        out.extend_from_slice(&bytes[1..1 + len]);
    }
    Some(out)
}

#[cfg(test)]
pub(super) mod tests_support {
    pub(in crate::conn) fn encode(data: &[u8]) -> String {
        super::base64url_encode(data)
    }

    pub(in crate::conn) fn decode(text: &[u8]) -> Option<Vec<u8>> {
        super::base64url_decode(text)
    }
}

#[cfg(test)]
mod tests {
    use super::{base64url_decode, base64url_encode};

    #[test]
    fn base64url() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let text = base64url_encode(data);
            assert!(!text.contains('='));
            assert_eq!(base64url_decode(text.as_bytes()).as_deref(), Some(data));
        }
        assert_eq!(base64url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(base64url_decode(b"Zm9vYg==").as_deref(), Some(&b"foob"[..]));
        assert_eq!(base64url_decode(b"Zm9vYg="), None);
        assert_eq!(base64url_decode(b"Zm9vY"), None);
        assert_eq!(base64url_decode(b"Zm+v"), None);
        assert_eq!(base64url_decode(b"Zh"), None, "non-zero trailing bits");
        assert_eq!(base64url_decode(b"Zg=a"), None);
        assert_eq!(base64url_decode(b"===="), None);
        assert_eq!(base64url_decode(b"AAMAAABk===="), None);
        assert_eq!(base64url_decode(b"Zm8=").as_deref(), Some(&b"fo"[..]));
    }
}
