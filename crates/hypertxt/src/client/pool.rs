//! The pool of idle persistent connections.

use std::collections::HashMap;
use std::sync::{Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use whitetext_h1::conn::ClientConnection;

/// A host and port.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct Key {
    pub(super) host: String,
    pub(super) port: u16,
}

/// A connection with its transport.
#[derive(Debug)]
pub(super) struct Pooled {
    pub(super) io: TcpStream,
    pub(super) conn: ClientConnection,
}

#[derive(Debug)]
pub(super) struct Pool {
    idle: Mutex<HashMap<Key, Vec<(Pooled, Instant)>>>,
    max_per_host: usize,
    timeout: Duration,
}

impl Pool {
    pub(super) fn new(max_per_host: usize, timeout: Duration) -> Self {
        Self {
            idle: Mutex::new(HashMap::new()),
            max_per_host,
            timeout,
        }
    }

    /// The most recently idle connection to `key` that is still fresh.
    pub(super) fn take(&self, key: &Key) -> Option<Pooled> {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let list = idle.get_mut(key)?;
        let now = Instant::now();
        list.retain(|(_, since)| now.duration_since(*since) < self.timeout);
        let found = list.pop().map(|(pooled, _)| pooled);
        if list.is_empty() {
            idle.remove(key);
        }
        found
    }

    fn put(&self, key: Key, pooled: Pooled) {
        if self.max_per_host == 0 {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        let list = idle.entry(key).or_default();
        if list.len() >= self.max_per_host {
            list.remove(0);
        }
        list.push((pooled, Instant::now()));
    }
}

/// Where an exchange returns its connection when it persists.
#[derive(Debug)]
pub(super) struct Slot {
    client: Weak<super::Inner>,
    key: Key,
}

impl Slot {
    pub(super) fn new(client: Weak<super::Inner>, key: Key) -> Self {
        Self { client, key }
    }

    pub(super) fn put(self, pooled: Pooled) {
        if let Some(client) = self.client.upgrade() {
            client.pool.put(self.key, pooled);
        }
    }
}
