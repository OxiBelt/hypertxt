# whitetext-h1

The HTTP/1.1 low-level connection layer of whitetext (RFC 9112): message
syntax, body framing, persistent connections and `Upgrade`. Applications
normally use it as `whitetext::h1` through the
[`whitetext`](https://crates.io/crates/whitetext) crate.

The crate does no I/O. It parses and writes request and response heads and
trailer sections (`parse`, `write`), determines the body length of a
received message while refusing ambiguous framings (`framing`), and codes
chunked bodies (`chunked`), with configurable `Limits` on what a peer can
make it buffer. On top of these, `conn::ServerConnection` and
`conn::ClientConnection` are connection state machines driven with the
bytes of any transport: persistent connections, `Expect: 100-continue`,
and protocol switches (`Upgrade`, `CONNECT`) that hand the remaining bytes
back. See the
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
