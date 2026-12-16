# whitetext

An HTTP library written in Rust with high-level and low-level APIs for
HTTP/1.1, HTTP/2 (`h2` over TLS and `h2c` over cleartext TCP) and, later,
HTTP/3.

whitetext is in initial development. HTTP/1.1 is implemented, without TLS:
the shared types, the low-level layer and the high-level client and server
on Tokio. HTTP/2 over cleartext (`h2c`) is implemented in the same layers,
and HTTPS and `h2` wait for the TLS integration.

- `crates/whitetext`: the crate applications depend on. It holds the
  high-level client and server API and re-exports the low-level protocol
  crates as `whitetext::h1` and `whitetext::h2` (features `h1` and `h2`, both
  on by default) ([README](crates/whitetext/README.md)).
- `crates/whitetext-core`: protocol-independent HTTP types shared by every
  layer ([README](crates/whitetext-core/README.md)).
- `crates/whitetext-h1`: the HTTP/1.1 low-level connection layer
  ([README](crates/whitetext-h1/README.md)).
- `crates/whitetext-h2`: the HTTP/2 low-level connection layer, for `h2` and
  `h2c` ([README](crates/whitetext-h2/README.md)).
- `crates/whitetext-security`: the sans-I/O HTTP security mechanisms
  (authentication schemes, message signatures, digests and encrypted
  content coding), as `whitetext::security` with the `security` feature
  ([README](crates/whitetext-security/README.md)).
- `crates/whitetext-ws`: the WebSocket Protocol (RFC 6455) without I/O
  ([README](crates/whitetext-ws/README.md)).
- `crates/whitetext-e2e`: the unpublished HTTP peer of the
  [Docker end-to-end tests](tests/e2e/README.md).
- `crates/whitetext-h3`: a placeholder for HTTP/3, unpublished. HTTP/3 runs
  over QUIC and will be implemented once the QUIC library it builds on exists
  ([README](crates/whitetext-h3/README.md)).

See [Architecture](docs/Architecture.md) for the design and
[Roadmap](docs/Roadmap.md) for the milestones. There are no published
releases or production-readiness claims.

Rust 1.100.0 is required (the MSRV, pinned in `rust-toolchain.toml`).
On x86-64, whitetext requires the x86-64-v3 CPU level (AVX2 and BMI2,
among others) and does not compile below it: builds pass
`-C target-cpu=x86-64-v3`, which this repository's `.cargo/config.toml`
does ([CPU baseline](docs/Maintenance.md#cpu-baseline)).

## Contributing

- [Contributor workflow and checks](CONTRIBUTING.md)
- [Agent guidance](AGENTS.md)
- [Maintenance and releases](docs/Maintenance.md)
- [Security policy and private reporting](SECURITY.md)

The repository layout and contributor workflow follow
[browntls](https://github.com/OxiBelt/browntls), adapted to an HTTP library.

## License

[Apache-2.0](LICENSE).
