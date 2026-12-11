# hypertxt-h2

The HTTP/2 low-level connection layer of hypertxt (RFC 9113): framing,
HPACK (RFC 7541), streams, flow control and settings, for `h2` (over TLS,
selected with ALPN) and `h2c` (over cleartext TCP with prior knowledge, or
after an HTTP/1.1 `Upgrade`). Applications normally use it as
`hypertxt::h2` through the [`hypertxt`](https://crates.io/crates/hypertxt)
crate.

The crate is sans-I/O: the caller moves the bytes between the network and
its types. It has the framing layer (`frame`), HPACK (`hpack`) and the
connection state machine (`conn`) for clients and servers. See the
[project README](https://github.com/OxiBelt/hypertxt#readme).

Rust 1.100.0 or newer is required. Licensed under
[Apache-2.0](https://github.com/OxiBelt/hypertxt/blob/main/LICENSE).
