//! UDP payloads over a `connect-udp` tunnel.

use whitetext_core::capsule::{DATAGRAM, Event};
use whitetext_core::connect_udp::{
    Datagram, DatagramError, MAX_UDP_PAYLOAD, decode_datagram, encode_udp_payload,
};

use crate::capsule::{Receiver, Sender, Tunnel};
use crate::error::Error;

/// A UDP tunnel through a proxy (RFC 9298): UDP payloads in HTTP
/// Datagrams with Context ID 0, carried in `DATAGRAM` capsules.
///
/// The client opens one with
/// [`Client::connect_udp`](crate::client::Client::connect_udp); the
/// proxy side is [`server::UdpProxy`](crate::server::UdpProxy). Capsules
/// of other types and datagrams of other contexts, which extensions
/// define, are dropped (RFC 9297 §3.2, RFC 9298 §5).
///
/// ```no_run
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// use whitetext::client::Client;
/// use whitetext::connect_udp::{Target, Template};
///
/// let template = Template::parse(
///     "http://proxy.example:8080/.well-known/masque/udp/{target_host}/{target_port}/",
/// )?;
/// let target: Target = "192.0.2.53:53".parse()?;
/// let mut tunnel = Client::new().connect_udp(&template, &target).await?;
/// tunnel.send(b"a DNS query").await?;
/// if let Some(answer) = tunnel.recv().await {
///     println!("{} bytes", answer?.len());
/// }
/// tunnel.finish().await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct UdpTunnel {
    sender: UdpSender,
    receiver: UdpReceiver,
}

impl UdpTunnel {
    /// The tunnel over the capsules of `tunnel`.
    pub fn new(tunnel: Tunnel) -> Self {
        let (sender, receiver) = tunnel.split();
        Self {
            sender: UdpSender { inner: sender },
            receiver: UdpReceiver {
                inner: receiver,
                failed: false,
            },
        }
    }

    /// Sends a UDP payload: see [`UdpSender::send`].
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.sender.send(payload).await
    }

    /// The next UDP payload: see [`UdpReceiver::recv`].
    pub async fn recv(&mut self) -> Option<Result<Vec<u8>, Error>> {
        self.receiver.recv().await
    }

    /// Ends this direction of the tunnel: see [`Sender::finish`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.sender.finish().await
    }

    /// The sending and the receiving half, for separate tasks.
    pub fn split(self) -> (UdpSender, UdpReceiver) {
        (self.sender, self.receiver)
    }
}

/// The sending half of a [`UdpTunnel`].
#[derive(Debug)]
pub struct UdpSender {
    inner: Sender,
}

impl UdpSender {
    /// Sends a UDP payload, which may be empty, in an HTTP Datagram with
    /// Context ID 0. A payload longer than 65,527 bytes fails with
    /// [`ErrorKind::Datagram`](crate::ErrorKind::Datagram) and is not
    /// sent; otherwise as [`Sender::send`].
    pub async fn send(&mut self, payload: &[u8]) -> Result<(), Error> {
        let mut datagram = Vec::with_capacity(1 + payload.len());
        encode_udp_payload(payload, &mut datagram)?;
        self.inner.send_datagram(&datagram).await
    }

    /// Ends this direction of the tunnel: see [`Sender::finish`].
    pub async fn finish(&mut self) -> Result<(), Error> {
        self.inner.finish().await
    }
}

/// The receiving half of a [`UdpTunnel`].
#[derive(Debug)]
pub struct UdpReceiver {
    inner: Receiver,
    failed: bool,
}

impl UdpReceiver {
    /// The next UDP payload, or `None` once the peer ended the tunnel.
    ///
    /// A UDP payload longer than 65,527 bytes fails with
    /// [`ErrorKind::Datagram`](crate::ErrorKind::Datagram): the stream
    /// must then be aborted (RFC 9298 §5), so drop the tunnel without
    /// finishing it. A `DATAGRAM` capsule longer than the tunnel's
    /// [`max_value_len`](crate::capsule::Config::max_value_len) is
    /// skipped without being read, so its context is unknown: one that
    /// could hold a UDP payload is dropped, a longer one fails as above.
    /// Otherwise it fails as [`Receiver::recv`] does. After an error it
    /// returns `None`. It is cancel safe.
    pub async fn recv(&mut self) -> Option<Result<Vec<u8>, Error>> {
        if self.failed {
            return None;
        }
        loop {
            let event = match self.inner.recv().await? {
                Ok(event) => event,
                Err(error) => return Some(Err(self.fail(error))),
            };
            match event {
                Event::Capsule(capsule) if capsule.capsule_type == DATAGRAM => {
                    match decode_datagram(&capsule.value) {
                        Ok(Datagram::Udp(payload)) => return Some(Ok(payload.to_vec())),
                        // Unknown contexts and empty datagrams are dropped.
                        Ok(Datagram::Other { .. }) | Err(DatagramError::Truncated) => {}
                        Err(error) => return Some(Err(self.fail(error.into()))),
                    }
                }
                // A skipped `DATAGRAM` capsule was not buffered, so its
                // context is unknown. One too long for any UDP payload of
                // context 0 is taken as one (no extension contexts are
                // known), which aborts the stream (RFC 9298 §5); a
                // shorter one is dropped, as datagrams may be.
                Event::Skipped {
                    capsule_type: DATAGRAM,
                    length,
                } if length > 1 + MAX_UDP_PAYLOAD as u64 => {
                    return Some(Err(self.fail(DatagramError::TooLong.into())));
                }
                // Capsules of other types (§3.2 of RFC 9297).
                _ => {}
            }
        }
    }

    fn fail(&mut self, error: Error) -> Error {
        self.failed = true;
        error
    }
}
