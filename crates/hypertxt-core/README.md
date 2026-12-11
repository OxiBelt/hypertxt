# hypertxt-core

Protocol-independent HTTP types (RFC 9110 semantics) shared by the hypertxt
crates. Applications normally use them through the
[`hypertxt`](https://crates.io/crates/hypertxt) crate.

It holds `Method`, `StatusCode`, `Version`, the field types `HeaderName`,
`HeaderValue` and `HeaderMap`, the target URI components `Scheme`,
`Authority`, `PathAndQuery` and `Uri`, and the `RequestHead` and
`ResponseHead` of a message. The types validate what every HTTP version
shares; each protocol layer adds its own wire rules. The crate is `no_std`
(it needs `alloc`) and has no dependencies. See the
[project README](https://github.com/OxiBelt/hypertxt#readme).

Rust 1.100.0 or newer is required. Licensed under
[Apache-2.0](https://github.com/OxiBelt/hypertxt/blob/main/LICENSE).
