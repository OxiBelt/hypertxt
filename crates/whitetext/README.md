# whitetext

An HTTP library with high-level and low-level APIs for HTTP/1.1 and HTTP/2
(`h2` over TLS and `h2c` over cleartext TCP). HTTP/3 will follow once the
QUIC library it builds on exists.

This is the crate applications depend on. Its root holds the shared HTTP
types and the high-level API on Tokio: `client::Client`, with a pool of
persistent connections, `server::Server`, which answers requests with a
`server::Service`, and `Body`, in memory or streamed. The high-level API
speaks HTTP/1.1 and HTTP/2 over cleartext (`h2c`; the client with prior
knowledge) over TCP; HTTPS waits for the TLS integration.

```rust
let client = whitetext::client::Client::new();
let response = client.get("http://example.com/").await?;
let body = response.body.collect().await?;
```

Each protocol is also a feature that adds its low-level crate as a module,
for applications that drive the I/O themselves:

| Feature | Module | Crate | Protocol |
|---|---|---|---|
| `h1` (default) | `whitetext::h1` | `whitetext-h1` | HTTP/1.1 |
| `h2` (default) | `whitetext::h2` | `whitetext-h2` | HTTP/2 (`h2`, `h2c`) |
| `ws` | `whitetext::ws` | `whitetext-ws` | WebSocket (RFC 6455) |

With `ws` and `h1`, `whitetext::websocket` adds WebSocket connections to the
client (`ws://`) and the server, over HTTP/1.1 and, with `extended-connect`,
over `h2c` (RFC 8441).

The `security` feature adds the HTTP security mechanisms of
`whitetext-security` as `whitetext::security`, with the cryptography provider
of the `rustcrypto` feature (on by default). Each mechanism is a feature
of the same name that turns `security` on: `basic`, `bearer`,
`digest-auth`, `digest-fields`, `ece`, `hoba`, `mutual`, `precis`, `scram`
and `signatures`. With `h1`, `basic`, `bearer`, `digest-auth`, `scram`
and `mutual` add authenticators to the client
(`client::BasicAuthenticator`, `client::BearerAuthenticator`,
`client::DigestAuthenticator`, `client::ScramAuthenticator`,
`client::MutualAuthenticator`) and wrappers that require the scheme to the
server (`server::RequireBasic`, `server::RequireBearer`,
`server::RequireDigest`, `server::RequireScram`,
`server::RequireMutual`).

See the [project README](https://github.com/OxiBelt/whitetext#readme).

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
