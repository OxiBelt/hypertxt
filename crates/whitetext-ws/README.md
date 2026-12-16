# whitetext-ws

The WebSocket Protocol (RFC 6455) of whitetext, without I/O. Applications
normally use it through the
[`whitetext`](https://crates.io/crates/whitetext) crate.

The crate does no I/O. It builds and checks the opening handshake, over
HTTP/1.1 `Upgrade` and over an HTTP/2 extended `CONNECT` (RFC 8441), on
the request and response heads of `whitetext-core` (`handshake`), codes
frame headers, masking and close frames (`frame`), and runs a connection
after the handshake (`conn`): messages, fragments, control frames, UTF-8
checks, limits and the closing handshake. It also parses `ws` and `wss`
URIs, with their well-known URIs (RFC 8307) (`uri`). `wss` waits for TLS
support, and no extension (such as `permessage-deflate` compression, RFC
7692) is negotiated. See the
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
