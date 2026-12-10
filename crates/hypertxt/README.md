# hypertxt

An HTTP library with high-level and low-level APIs for HTTP/1.1 and HTTP/2
(`h2` over TLS and `h2c` over cleartext TCP). HTTP/3 will follow once the
QUIC library it builds on exists.

This is the crate applications depend on. Each protocol is a feature that
adds its low-level crate as a module:

| Feature | Module | Crate | Protocol |
|---|---|---|---|
| `h1` (default) | `hypertxt::h1` | `hypertxt-h1` | HTTP/1.1 |
| `h2` (default) | `hypertxt::h2` | `hypertxt-h2` | HTTP/2 (`h2`, `h2c`) |

The workspace is a scaffold and has no functionality yet. See the
[project README](https://github.com/OxiBelt/hypertxt#readme).

Rust 1.100.0 or newer is required. Licensed under
[Apache-2.0](https://github.com/OxiBelt/hypertxt/blob/main/LICENSE).
