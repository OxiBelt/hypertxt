# whitetext-security

The sans-I/O HTTP security mechanisms of whitetext, landing one at a time:
HTTP authentication schemes, HTTP Message Signatures, Digest Fields and the
`aes128gcm` encrypted content coding. In place so far: the cryptography
interface they share, the PRECIS username and password profiles
(`precis`), the `Basic`, `Bearer`, `Digest`, SCRAM, HOBA and Mutual
authentication schemes (`basic`, `bearer`, `digest_auth`, `scram`,
`hoba`, `mutual`), the `aes128gcm` content coding (`ece`), Digest Fields
(`digest_fields`) and HTTP Message Signatures (`signatures`).
Applications normally use it as `whitetext::security` through the
[`whitetext`](https://crates.io/crates/whitetext) crate.

The crate is sans-I/O: it builds and checks header field values and
transforms bytes, and the caller moves them between the network and its
types. Its cryptography sits behind a provider interface
(`crypto::CryptoProvider`), like that of browntls; the `rustcrypto` feature
(on by default) provides one built on the RustCrypto crates. Each mechanism
is a feature that adds its module. See the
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
