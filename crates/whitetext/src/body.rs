//! Message bodies of the high-level API.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::{Notify, mpsc};
use whitetext_core::{HeaderMap, ResponseHead};

use crate::error::{Error, ErrorKind};

/// A piece of a body: data, or the trailer section that ends it.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    /// Body data.
    Data(Vec<u8>),
    /// The trailer section (RFC 9110 §6.5), after all data.
    Trailers(HeaderMap),
}

/// A request or response body: empty, held in memory, or streamed.
///
/// A streamed body is fed through a [`BodySender`] (see
/// [`Body::channel`]); bodies received by the client and the server are
/// streamed this way by the connection, which reads more from the peer as
/// the body is consumed. Read a body with [`frame`](Self::frame),
/// [`data`](Self::data) or [`collect`](Self::collect).
pub struct Body {
    inner: Inner,
    length: Option<u64>,
    trailers: Option<HeaderMap>,
    /// On a request body the server made: where the service sends interim
    /// responses (`server::Informational`).
    #[cfg_attr(not(feature = "h1"), allow(dead_code))]
    informational: Option<mpsc::Sender<ResponseHead>>,
    /// Where an HTTP/1.1 server connection goes once this body's response
    /// switched protocols.
    upgrade: Option<Claim>,
}

/// Takes over a server connection after the 101 response that a
/// `websocket::Accept` or a `capsule::Accept` made.
#[cfg(all(feature = "h1", any(feature = "ws", feature = "capsule")))]
pub(crate) type Claim = crate::tunnel::Claim;
#[cfg(not(all(feature = "h1", any(feature = "ws", feature = "capsule"))))]
pub(crate) type Claim = std::convert::Infallible;

enum Inner {
    /// Shared, so that keeping a copy for sending the request again (after
    /// a stale connection, a challenge or a redirect) does not copy the
    /// data; reading it copies it while a copy is kept.
    Full(Option<Arc<Vec<u8>>>),
    Channel {
        rx: mpsc::Receiver<Result<Frame, Error>>,
        finished: Arc<AtomicBool>,
        /// Signals the sender once, at the first read.
        demand: Option<Arc<Notify>>,
    },
}

impl Body {
    /// An empty body.
    pub fn empty() -> Self {
        Self::full(Vec::new())
    }

    /// A body holding `data`.
    pub fn full(data: impl Into<Vec<u8>>) -> Self {
        let data = data.into();
        Self {
            length: Some(data.len() as u64),
            inner: Inner::Full((!data.is_empty()).then(|| Arc::new(data))),
            trailers: None,
            informational: None,
            upgrade: None,
        }
    }

    /// A body holding `data` and ending with `trailers`, of unknown
    /// length so that HTTP/1.1 sends it chunked, with the trailers.
    #[cfg(feature = "bhttp")]
    pub(crate) fn with_trailers(data: Vec<u8>, trailers: HeaderMap) -> Self {
        if trailers.is_empty() {
            return Self::full(data);
        }
        let (sender, body) = Self::channel(2);
        // Room for both frames: neither send can fail.
        if !data.is_empty() {
            let _ = sender.tx.try_send(Ok(Frame::Data(data)));
        }
        let _ = sender.tx.try_send(Ok(Frame::Trailers(trailers)));
        sender.finish();
        body
    }

    /// An empty body whose response hands the connection to `claim` once
    /// it switched protocols.
    #[cfg(all(feature = "h1", any(feature = "ws", feature = "capsule")))]
    pub(crate) fn upgrade(claim: Claim) -> Self {
        let mut body = Self::empty();
        body.upgrade = Some(claim);
        body
    }

    /// Where the connection goes after a protocol switch, if anywhere.
    #[cfg_attr(not(feature = "h1"), allow(dead_code))]
    pub(crate) fn take_upgrade(&mut self) -> Option<Claim> {
        self.upgrade.take()
    }

    /// A streamed body of unknown length and the sender that feeds it. The
    /// sender waits while `capacity` frames are unread.
    pub fn channel(capacity: usize) -> (BodySender, Self) {
        Self::channel_with_length(capacity, None)
    }

    /// A streamed body of `length` bytes, or of unknown length.
    pub(crate) fn channel_with_length(capacity: usize, length: Option<u64>) -> (BodySender, Self) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let finished = Arc::new(AtomicBool::new(false));
        let demand = Arc::new(Notify::new());
        let sender = BodySender {
            tx,
            finished: Arc::clone(&finished),
            demand: Arc::clone(&demand),
        };
        let body = Self {
            inner: Inner::Channel {
                rx,
                finished,
                demand: Some(demand),
            },
            length,
            trailers: None,
            informational: None,
            upgrade: None,
        };
        (sender, body)
    }

    /// Lets the service of this request send interim responses through
    /// `sender`.
    #[cfg(feature = "h1")]
    pub(crate) fn set_informational(&mut self, sender: mpsc::Sender<ResponseHead>) {
        self.informational = Some(sender);
    }

    /// Where interim responses to this request go, on a request body the
    /// server made.
    #[cfg(feature = "h1")]
    pub(crate) fn informational(&self) -> Option<&mpsc::Sender<ResponseHead>> {
        self.informational.as_ref()
    }

    /// A copy of a body held in memory, for retrying a request. The data
    /// is shared, not copied.
    #[cfg_attr(not(feature = "h1"), allow(dead_code))]
    pub(crate) fn try_clone(&self) -> Option<Self> {
        match &self.inner {
            Inner::Full(data) => Some(Self {
                inner: Inner::Full(data.clone()),
                length: self.length,
                trailers: None,
                informational: None,
                upgrade: None,
            }),
            Inner::Channel { .. } => None,
        }
    }

    /// The data of a body held in memory and not read yet, or `None` for
    /// a streamed one or one whose data was already taken.
    #[cfg(all(feature = "h1", feature = "cache"))]
    pub(crate) fn in_memory(&self) -> Option<&[u8]> {
        let Inner::Full(data) = &self.inner else {
            return None;
        };
        let data = data.as_deref().map_or(&[][..], Vec::as_slice);
        (self.length == Some(data.len() as u64)).then_some(data)
    }

    /// The data of a body held in memory and not read yet, or `None` for
    /// a streamed one or one whose data was already taken: what
    /// `integrity` digests without streaming.
    #[cfg(feature = "unencoded-digest")]
    pub(crate) fn full_data(&self) -> Option<&[u8]> {
        let Inner::Full(data) = &self.inner else {
            return None;
        };
        let data = data.as_deref().map_or(&[][..], Vec::as_slice);
        (self.length == Some(data.len() as u64)).then_some(data)
    }

    /// A body sharing `data`, which reading copies.
    #[cfg(all(feature = "h1", feature = "cache"))]
    pub(crate) fn shared(data: Arc<Vec<u8>>) -> Self {
        Self {
            length: Some(data.len() as u64),
            inner: Inner::Full((!data.is_empty()).then_some(data)),
            trailers: None,
            informational: None,
            upgrade: None,
        }
    }

    /// Sets the exact length of a streamed body, which the connection then
    /// sends as `Content-Length` instead of using the chunked coding. The
    /// sender must send exactly that many bytes.
    pub fn with_length(mut self, length: u64) -> Self {
        if matches!(self.inner, Inner::Channel { .. }) {
            self.length = Some(length);
        }
        self
    }

    /// The exact length, when known.
    pub fn length(&self) -> Option<u64> {
        self.length
    }

    /// Whether the body is known to be empty.
    pub fn is_empty(&self) -> bool {
        self.length == Some(0)
    }

    /// The next frame, or `None` at the end of the body.
    pub async fn frame(&mut self) -> Option<Result<Frame, Error>> {
        match &mut self.inner {
            // The last holder takes the data; others copy it.
            Inner::Full(data) => data.take().map(|d| {
                Ok(Frame::Data(
                    Arc::try_unwrap(d).unwrap_or_else(|d| (*d).clone()),
                ))
            }),
            Inner::Channel {
                rx,
                finished,
                demand,
            } => {
                if let Some(demand) = demand.take() {
                    demand.notify_one();
                }
                match rx.recv().await {
                    Some(frame) => Some(frame),
                    None if finished.load(Ordering::Acquire) => None,
                    None => {
                        // Report the truncation once.
                        finished.store(true, Ordering::Release);
                        Some(Err(Error::new(ErrorKind::BodyIncomplete)))
                    }
                }
            }
        }
    }

    /// The next piece of data, or `None` at the end of the body. Trailers
    /// are kept for [`trailers`](Self::trailers).
    pub async fn data(&mut self) -> Option<Result<Vec<u8>, Error>> {
        loop {
            match self.frame().await? {
                Ok(Frame::Data(data)) if data.is_empty() => {}
                Ok(Frame::Data(data)) => return Some(Ok(data)),
                Ok(Frame::Trailers(trailers)) => self.trailers = Some(trailers),
                Err(error) => return Some(Err(error)),
            }
        }
    }

    /// The trailer section, once [`data`](Self::data) returned `None`.
    pub fn trailers(&self) -> Option<&HeaderMap> {
        self.trailers.as_ref()
    }

    /// Reads the whole body into memory.
    pub async fn collect(self) -> Result<Vec<u8>, Error> {
        self.collect_limited(usize::MAX).await
    }

    /// Reads the whole body into memory, failing with
    /// [`ErrorKind::BodyTooLarge`] beyond `limit` bytes.
    pub async fn collect_limited(mut self, limit: usize) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        while let Some(data) = self.data().await {
            let data = data?;
            if data.len() > limit - out.len() {
                return Err(Error::new(ErrorKind::BodyTooLarge));
            }
            out.extend_from_slice(&data);
        }
        Ok(out)
    }
}

impl Default for Body {
    fn default() -> Self {
        Self::empty()
    }
}

impl From<Vec<u8>> for Body {
    fn from(data: Vec<u8>) -> Self {
        Self::full(data)
    }
}

impl From<&'static [u8]> for Body {
    fn from(data: &'static [u8]) -> Self {
        Self::full(data)
    }
}

impl From<String> for Body {
    fn from(text: String) -> Self {
        Self::full(text)
    }
}

impl From<&'static str> for Body {
    fn from(text: &'static str) -> Self {
        Self::full(text)
    }
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.inner {
            Inner::Full(_) => "Full",
            Inner::Channel { .. } => "Streamed",
        };
        f.debug_struct("Body")
            .field("kind", &kind)
            .field("length", &self.length)
            .finish()
    }
}

/// The sending side of a streamed [`Body`].
///
/// Call [`finish`](Self::finish) after the last frame: a body whose sender
/// is dropped without finishing ends with [`ErrorKind::BodyIncomplete`],
/// so that a truncated body is never taken for a complete one.
#[derive(Debug)]
pub struct BodySender {
    tx: mpsc::Sender<Result<Frame, Error>>,
    finished: Arc<AtomicBool>,
    demand: Arc<Notify>,
}

impl BodySender {
    /// Sends data, waiting while the body's buffer is full. Fails with
    /// [`ErrorKind::BodyIncomplete`] when the body was dropped.
    pub async fn send_data(&mut self, data: impl Into<Vec<u8>>) -> Result<(), Error> {
        self.send(Ok(Frame::Data(data.into()))).await
    }

    /// Sends the trailer section and finishes the body.
    pub async fn send_trailers(mut self, trailers: HeaderMap) -> Result<(), Error> {
        self.send(Ok(Frame::Trailers(trailers))).await?;
        self.finish();
        Ok(())
    }

    /// Ends the body with an error.
    pub async fn abort(mut self, error: Error) {
        let _ = self.send(Err(error)).await;
        self.finished.store(true, Ordering::Release);
    }

    /// Ends the body with an error without waiting: if its buffer is
    /// full, the reader sees [`ErrorKind::BodyIncomplete`] instead.
    #[cfg_attr(not(feature = "h1"), allow(dead_code))]
    pub(crate) fn fail(self, error: Error) {
        if self.tx.try_send(Err(error)).is_ok() {
            self.finished.store(true, Ordering::Release);
        }
    }

    /// Marks the body complete.
    pub fn finish(self) {
        self.finished.store(true, Ordering::Release);
    }

    /// Waits until the body is first read.
    pub async fn demanded(&self) {
        self.demand.notified().await;
    }

    /// Whether the body was dropped by its reader.
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    /// The channel, for connection drivers that reserve room before
    /// taking a frame out of the connection (a cancel-safe send).
    #[cfg_attr(not(feature = "h1"), allow(dead_code))]
    pub(crate) fn channel_sender(&self) -> &mpsc::Sender<Result<Frame, Error>> {
        &self.tx
    }

    async fn send(&mut self, frame: Result<Frame, Error>) -> Result<(), Error> {
        self.tx
            .send(frame)
            .await
            .map_err(|_| Error::new(ErrorKind::BodyIncomplete))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn full_bodies() {
        let mut body = Body::from("hello");
        assert_eq!(body.length(), Some(5));
        assert_eq!(body.data().await.unwrap().unwrap(), b"hello");
        assert!(body.data().await.is_none());
        assert!(Body::empty().is_empty());
        assert!(Body::empty().collect().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn streamed_bodies() {
        let (mut tx, body) = Body::channel(1);
        let task = tokio::spawn(async move {
            tx.send_data("a").await.unwrap();
            tx.send_data("b").await.unwrap();
            let mut trailers = HeaderMap::new();
            trailers.append(
                whitetext_core::HeaderName::from_static("x"),
                whitetext_core::HeaderValue::from_static("1"),
            );
            tx.send_trailers(trailers).await.unwrap();
        });
        let mut body = body;
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            data.extend(chunk.unwrap());
        }
        task.await.unwrap();
        assert_eq!(data, b"ab");
        assert_eq!(body.trailers().unwrap().get("x").unwrap(), "1");
    }

    #[tokio::test]
    async fn dropped_sender_is_an_error() {
        let (mut tx, body) = Body::channel(4);
        tx.send_data("partial").await.unwrap();
        drop(tx);
        let error = body.collect().await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::BodyIncomplete));
    }

    #[tokio::test]
    async fn collect_limit() {
        let error = Body::from("toolong").collect_limited(3).await.unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::BodyTooLarge));
        assert_eq!(Body::from("ok").collect_limited(2).await.unwrap(), b"ok");
    }
}
