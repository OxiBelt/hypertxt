# whitetext-h2

The HTTP/2 low-level connection layer of whitetext (RFC 9113): framing,
HPACK (RFC 7541), streams, flow control and settings, for `h2` (over TLS,
selected with ALPN) and `h2c` (over cleartext TCP with prior knowledge, or
after an HTTP/1.1 `Upgrade`). Applications normally use it as
`whitetext::h2` through the [`whitetext`](https://crates.io/crates/whitetext)
crate.

The crate is sans-I/O: the caller moves the bytes between the network and
its types. It has the framing layer (`frame`), HPACK (`hpack`) and the
connection state machine (`conn`) for clients and servers. HTTP/2
extensions are cargo features, off by default: `extended-connect`
(RFC 8441, extended `CONNECT` and the `:protocol` pseudo-header field),
`priority` (RFC 9218, `PRIORITY_UPDATE` and stream priorities),
`alt-svc` (RFC 7838, the `ALTSVC` frame) and `origin-frame` (RFC 8336,
the `ORIGIN` frame and the Origin Set, for `h2` connections).
See the
[project README](https://github.com/OxiBelt/whitetext#readme).

On x86-64, the x86-64-v3 CPU level is required (AVX2, BMI2 and FMA, among
others; Intel Haswell, AMD Excavator and later): the crates do not compile
for x86-64 below it. Add `-C target-cpu=x86-64-v3` to the rustc flags of
x86-64 builds, for example in the application's `.cargo/config.toml`:

```toml
[target.'cfg(target_arch = "x86_64")']
rustflags = ["-C", "target-cpu=x86-64-v3"]
```

Rust 1.100.0 or newer is required. Licensed under
[Apache-2.0](https://github.com/OxiBelt/whitetext/blob/main/LICENSE).
