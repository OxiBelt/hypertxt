//! Relaying between a CONNECT-TCP tunnel and a TCP connection
//! (draft-ietf-httpbis-connect-tcp-18 §3.5).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until};

use super::TcpTunnel;
use crate::error::{Error, ErrorKind};

/// How much is read from the TCP connection at once.
const READ_BUF: usize = 16 * 1024;

/// Relays between `tunnel` and `tcp` until both sides closed cleanly, a
/// side closed abruptly, or nothing moved either way for `idle`.
///
/// A TCP FIN becomes `FINAL_DATA` and `FINAL_DATA` a TCP FIN; once both
/// went both ways the tunnel closes cleanly. Anything else is an abrupt
/// closure, passed on: the TCP connection is reset and the tunnel aborted
/// (§3.5). An idle timeout is a local timeout, which counts as abrupt.
///
/// A side that closed its direction is still watched while the other
/// direction is open, so that an abrupt closure after a FIN (Figure 9) is
/// passed on at once: a TCP RST after the TCP FIN, and a reset of the
/// data stream or payload after `FINAL_DATA` (§3.5.1). On Windows the
/// socket reports no error for an RST after a FIN, which then shows only
/// when the other direction writes to it.
pub(crate) async fn relay(
    tunnel: TcpTunnel,
    tcp: TcpStream,
    idle: Option<Duration>,
) -> Result<(), Error> {
    let (mut sender, mut receiver) = tunnel.split();
    let (mut tcp_read, mut tcp_write) = tcp.into_split();
    let start = Instant::now();
    // The time of the last payload either way, in milliseconds from
    // `start`.
    let last = AtomicU64::new(0);
    let touch = || {
        let elapsed = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        last.store(elapsed, Ordering::Relaxed);
    };
    // Which direction is over: each future checks the other's flag when
    // its own direction ends, so that the second one to end completes.
    let (sent, received) = (AtomicBool::new(false), AtomicBool::new(false));
    let result = {
        // The target or local side to the tunnel; completes once both
        // directions are over.
        let outgoing = async {
            let mut buf = vec![0; READ_BUF];
            loop {
                match tcp_read.read(&mut buf).await? {
                    // A TCP FIN.
                    0 => break,
                    n => {
                        touch();
                        sender.send(&buf[..n]).await?;
                    }
                }
            }
            sender.finish().await?;
            sent.store(true, Ordering::Relaxed);
            if received.load(Ordering::Relaxed) {
                return Ok(());
            }
            // Reading again would return the FIN at once: wait for an
            // error, such as an RST, instead. Windows reports none, so
            // there this waits for the other direction.
            let tcp = tcp_read.as_ref();
            tcp.ready(Interest::ERROR).await?;
            Err::<(), Error>(match tcp.take_error()? {
                Some(error) => error.into(),
                None => std::io::Error::from(std::io::ErrorKind::ConnectionReset).into(),
            })
        };
        // The tunnel to the target or local side; completes once both
        // directions are over.
        let incoming = async {
            loop {
                match receiver.recv().await {
                    Some(Ok(payload)) => {
                        touch();
                        tcp_write.write_all(&payload).await?;
                    }
                    // `FINAL_DATA`.
                    None => break,
                    Some(Err(error)) => return Err(error),
                }
            }
            tcp_write.shutdown().await?;
            received.store(true, Ordering::Relaxed);
            if sent.load(Ordering::Relaxed) {
                return Ok::<(), Error>(());
            }
            // A clean end of the data stream leaves our direction open.
            receiver.closed().await?;
            std::future::pending().await
        };
        let expiry = async {
            let Some(idle) = idle else {
                return std::future::pending().await;
            };
            loop {
                let since = Duration::from_millis(last.load(Ordering::Relaxed));
                // A deadline past what `Instant` holds never comes.
                let Some(at) = start.checked_add(since).and_then(|t| t.checked_add(idle)) else {
                    return std::future::pending().await;
                };
                if Instant::now() >= at {
                    return Error::new(ErrorKind::Timeout);
                }
                sleep_until(at).await;
            }
        };
        tokio::select! {
            end = outgoing => end,
            end = incoming => end,
            error = expiry => Err(error),
        }
    };
    if result.is_err() {
        // Reset the TCP connection (§3.5): with a zero linger, closing the
        // socket sends an RST.
        let _ = tcp_write.as_ref().set_zero_linger();
        tcp_write.forget();
        drop(tcp_read);
        sender.abort();
        drop(receiver);
    }
    result
}
