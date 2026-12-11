# hypertxt-h1

The HTTP/1.1 low-level connection layer of hypertxt (RFC 9112): message
syntax, body framing, persistent connections and `Upgrade`. Applications
normally use it as `hypertxt::h1` through the
[`hypertxt`](https://crates.io/crates/hypertxt) crate.

The crate does no I/O. It parses and writes request and response heads and
trailer sections (`parse`, `write`), determines the body length of a
received message while refusing ambiguous framings (`framing`), and codes
chunked bodies (`chunked`), with configurable `Limits` on what a peer can
make it buffer. On top of these, `conn::ServerConnection` and
`conn::ClientConnection` are connection state machines driven with the
bytes of any transport: persistent connections, `Expect: 100-continue`,
and protocol switches (`Upgrade`, `CONNECT`) that hand the remaining bytes
back. See the
[project README](https://github.com/OxiBelt/hypertxt#readme).

Rust 1.100.0 or newer is required. Licensed under
[Apache-2.0](https://github.com/OxiBelt/hypertxt/blob/main/LICENSE).
