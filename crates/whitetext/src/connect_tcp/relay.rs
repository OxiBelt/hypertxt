//! Relaying between a CONNECT-TCP tunnel and a TCP connection
//! (draft-ietf-httpbis-connect-tcp-18 §3.5).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    let result = {
        // The target or local side to the tunnel.
        let outgoing = async {
            let mut buf = vec![0; READ_BUF];
            loop {
                match tcp_read.read(&mut buf).await? {
                    // A TCP FIN.
                    0 => return sender.finish().await,
                    n => {
                        touch();
                        sender.send(&buf[..n]).await?;
                    }
                }
            }
        };
        // The tunnel to the target or local side.
        let incoming = async {
            loop {
                match receiver.recv().await {
                    Some(Ok(payload)) => {
                        touch();
                        tcp_write.write_all(&payload).await?;
                    }
                    // `FINAL_DATA`.
                    None => {
                        tcp_write.shutdown().await?;
                        return Ok::<(), Error>(());
                    }
                    Some(Err(error)) => return Err(error),
                }
            }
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
        tokio::pin!(outgoing, incoming, expiry);
        let (mut sent, mut received) = (false, false);
        loop {
            tokio::select! {
                end = &mut outgoing, if !sent => match end {
                    Ok(()) => sent = true,
                    Err(error) => break Err(error),
                },
                end = &mut incoming, if !received => match end {
                    Ok(()) => received = true,
                    Err(error) => break Err(error),
                },
                error = &mut expiry => break Err(error),
            }
            if sent && received {
                break Ok(());
            }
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
