# hypertxt-h2

The HTTP/2 low-level connection layer of hypertxt (RFC 9113): framing,
HPACK (RFC 7541), streams, flow control and settings, for `h2` (over TLS,
selected with ALPN) and `h2c` (over cleartext TCP with prior knowledge).
Applications normally use it as `hypertxt::h2` through the
[`hypertxt`](https://crates.io/crates/hypertxt) crate.

The crate is a scaffold and has no items yet. See the
[project README](https://github.com/OxiBelt/hypertxt#readme).

Rust 1.100.0 or newer is required. Licensed under
[Apache-2.0](https://github.com/OxiBelt/hypertxt/blob/main/LICENSE).
