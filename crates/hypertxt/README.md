# hypertxt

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
let client = hypertxt::client::Client::new();
let response = client.get("http://example.com/").await?;
let body = response.body.collect().await?;
```

Each protocol is also a feature that adds its low-level crate as a module,
for applications that drive the I/O themselves:

| Feature | Module | Crate | Protocol |
|---|---|---|---|
| `h1` (default) | `hypertxt::h1` | `hypertxt-h1` | HTTP/1.1 |
| `h2` (default) | `hypertxt::h2` | `hypertxt-h2` | HTTP/2 (`h2`, `h2c`) |

See the [project README](https://github.com/OxiBelt/hypertxt#readme).

Rust 1.100.0 or newer is required. Licensed under
[Apache-2.0](https://github.com/OxiBelt/hypertxt/blob/main/LICENSE).
