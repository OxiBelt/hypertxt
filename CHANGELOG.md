# Changelog

Release notes are maintained here. Each version section (`## X.Y.Z` or
`## X.Y.Z-beta.N`) is used verbatim for its GitHub release and covers every
published crate of the workspace (docs/Maintenance.md#releases).

## Unreleased

- `hypertxt-security`: Mutual authentication (RFC 8120) in the `mutual`
  module (feature `mutual`), with the KAM3 algorithms of RFC 8121
  (`iso-kam3-dl-2048-sha256`, `iso-kam3-dl-4096-sha512`,
  `iso-kam3-ec-p256-sha256`, `iso-kam3-ec-p521-sha512`): the 401-INIT,
  401-STALE, req-KEX-C1, 401-KEX-S1, req-VFY-C and 200-VFY-S messages and
  `Optional-WWW-Authenticate` (RFC 8053) with strict parsing of every
  value type and bounds, RFC 8187 extended parameters, PRECIS usernames
  and passwords (RFC 8265), client and server state machines, server
  credentials stored as `J(pi)`, fake sessions for unknown users, a
  bounded nonce number window, constant-time verifier checks, and the
  `host` validation method; `tls-server-end-point` and `tls-unique` take
  caller-given channel binding data until the TLS integration. The crypto
  provider gains a table of KAM3 groups (`crypto::pake::KamGroup`) whose
  RustCrypto implementation checks every received element (range and
  subgroup of the MODP groups, curve points) and refuses identity
  results; it adds the `p521` and `crypto-bigint` dependencies.
- `hypertxt-security`: Digest access authentication (RFC 7616) in the
  `digest_auth` module (feature `digest-auth`): `MD5`, `SHA-256`,
  `SHA-512-256` and their `-sess` variants through the crypto provider,
  `qop` `auth` and `auth-int` (with an incremental entity digest),
  `userhash`, `username*` (RFC 8187), the PRECIS profiles under
  `charset=UTF-8`, `stale`, `opaque` and `domain`. The client picks the
  strongest challenge, refuses a new challenge in the session with a
  weaker algorithm, without the `userhash` it had or without the
  `auth-int` it used, keeps the nonce count, checks the `rspauth` of
  `Authentication-Info` in constant time, and takes its `nextnonce` only
  after a successful check;
  the server builds challenges, verifies credentials against a password
  or a stored `H(A1)` with the same work for unknown users and a caller
  hook for nonce freshness and replays, builds `Authentication-Info`, and
  offers stateless HMAC-SHA-256 nonces with a timestamp and a small
  clock-skew allowance. Parameter counts and sizes are bounded.
- `hypertxt-security`: the `Basic` authentication scheme (RFC 7617) in
  the `basic` module (feature `basic`): challenges with `realm` and
  `charset="UTF-8"`, client credentials with the PRECIS
  UsernameCasePreserved and OpaqueString profiles (RFC 8265) under
  `charset="UTF-8"`, and strict decoding of received credentials, bounded
  to 4096 octets by default, with a constant-time password comparison.
- `hypertxt-security`: `Bearer` tokens (RFC 6750 as updated by RFC 9700)
  in the `bearer` module (feature `bearer`): `b64token` checks,
  `Authorization: Bearer` credentials, the `access_token` of form bodies
  (refused with a body that is not ASCII or with `GET`, `HEAD`, `DELETE`,
  `TRACE` or `CONNECT`, whose content has no defined semantics, RFC 6750
  §2.2),
  the URI query only by an explicit server opt-in (clients must not send
  it, RFC 9700 §4.3.2), one method per request, and `WWW-Authenticate`
  challenges with `realm`, `scope`, `error`, `error_description` and
  `error_uri` and the status code of each error.
- `hypertxt-security`: HTTP Origin-Bound Authentication (RFC 7486) in the
  `hoba` module (feature `hoba`): the `challenge`, `max-age` and `realm`
  parameters of the challenge, the to-be-signed blob of RFC 7486 §2, the
  `kid.challenge.nonce.sig` client result in the `result` parameter,
  signing with a client key and verification against the registered key,
  the server's origin (normalized as RFC 6454 serializes origins, with
  IPv6 literals in the form of RFC 5952) and the challenge's age
  (RSA-SHA256 and RSA-SHA1 through the provider), challenges that a
  server issues into a state that is not `Clone`, with a consuming
  verification of the issued challenge that spends a `max-age=0`
  challenge and bounds its life by a server-chosen lifetime, the
  `Hobareg` field and the fresh challenge body, with bounds on every
  field. Registration, logout and HOBA-js are
  left to applications.
- `hypertxt-security`: SCRAM authentication (RFC 7804) in the `scram`
  module (feature `scram`): SCRAM-SHA-256 and the legacy SCRAM-SHA-1,
  client and server state machines over the messages of RFC 5802
  without channel binding (a GS2 header other than `n` is refused, as
  RFC 7804 §5 requires), a check of the mechanism and `sid` of
  credentials that does not spend the server's session, stored
  credentials derived from a password,
  the `realm`, `sid`, `data`, `sr`, `ttl` and `stale` parameters of
  `WWW-Authenticate`, `Authorization` and `Authentication-Info`, PRECIS
  profiles for usernames and passwords (RFC 8265), constant-time
  checks, and bounds on message sizes and iteration counts.
- `hypertxt-security`: HTTP Message Signatures (RFC 9421) in the
  `signatures` module (feature `signatures`): derived and field component
  values (`sf`, `key`, `bs`, `tr`, `req`), signature bases,
  `Signature-Input`, `Signature` and `Accept-Signature`, signing with the
  provider's algorithms or HMAC-SHA256, and verification against a policy
  (required components, algorithms, age and expiry against a time the
  caller gives, tag) with bounds on labels, components and base size.
- `hypertxt-security`: digital signatures in the crypto provider: the
  `SignatureScheme` table of `CryptoProvider` (RSASSA-PSS with SHA-512,
  RSASSA-PKCS1-v1_5 with SHA-256 and SHA-1, ECDSA P-256 and P-384 with
  fixed-length `r || s` signatures, Ed25519), with keys loaded from
  PKCS #8, PKCS #1, SEC 1, SPKI and raw encodings, and the RustCrypto
  implementation on `rsa`, `p256`, `p384` and `ed25519-dalek`.
- `hypertxt-security`: Digest Fields (RFC 9530) in the `digest_fields`
  module, behind the `digest-fields` feature: parsing of `Content-Digest`,
  `Repr-Digest` and their `Want-*` preference fields, incremental
  `sha-256` and `sha-512` digests with the crypto provider, canonical
  field values, constant-time verification and the choice of algorithm
  from a preference field. The deprecated algorithms of the registry are
  recognized but never computed nor accepted.
- `hypertxt-security`: a new sans-I/O crate for the HTTP security
  mechanisms, re-exported as `hypertxt::security` with the `security`
  feature. Its `crypto` module holds the `CryptoProvider` interface
  (hashes, AES-128-GCM, random numbers), HMAC, HKDF, PBKDF2 and
  constant-time comparison, and the RustCrypto provider (feature
  `rustcrypto`, on by default).
- `hypertxt-security`: the `precis` module (feature `precis`), with the
  PRECIS username and password profiles of RFC 8265
  (`UsernameCaseMapped`, `UsernameCasePreserved`, `OpaqueString`) over
  the string classes of RFC 8264, on Unicode 18.0 tables generated by
  `scripts/unicode/generate_tables.py`.
- `hypertxt-security`: the `aes128gcm` encrypted content coding (RFC 8188)
  as the sans-I/O `ece` module (feature `ece`): a streaming `Encoder` and
  `Decoder` with key lookup by key ID, `encrypt` and `decrypt`, and a
  record size limit for the decoder (1 MiB by default).
- `hypertxt-core`: extended parameter values (RFC 8187) in the
  `ext_value` module, behind the `ext-value` feature (on by default in
  `hypertxt`): decoding of UTF-8 and ISO-8859-1 values with their language
  tag, and UTF-8 encoding.
- `hypertxt-core`: Structured Field Values for HTTP (RFC 9651) in the
  `sf` module, behind the `sf` feature (on by default in `hypertxt`, which
  re-exports it as `hypertxt::sf`): parsing of Items, Lists and
  Dictionaries, also from several field lines, and canonical
  serialization, tested against the HTTP working group's
  structured-field-tests.
- `hypertxt-core`: the authentication framework of RFC 9110 §11 (`auth`,
  feature `auth`): challenges, credentials, `token68` and authentication
  parameters, with secrets kept out of `Debug`.
- `hypertxt`: the `auth` feature, with `client::Authenticator` (given
  the request, the `401` head and its challenges) for sending a request
  again with credentials.
- `hypertxt-core`: HTTP dates (`date::HttpDate`) in the three formats of
  RFC 9110 §5.6.7 with two-digit years read relative to a given time,
  `Retry-After` values, media types (`media_type::MediaType`) and entity
  tags with their strong and weak comparisons (`etag::EntityTag`).
- `hypertxt`: `clock` converts between `HttpDate` and `SystemTime`; the
  server's `Date` field uses it.
- `hypertxt-core`: the common field value syntax of RFC 9110 §5.6
  (`field`): comma-separated lists, tokens, quoted strings, comments,
  parameters and weights; and the field names of RFC 9110 and RFC 9111 as
  `HeaderName` constants.
- `hypertxt-core`: the RFC 4648 data encodings (`encoding`): base64,
  base64url, base32, base32hex and base16, with and without padding, and
  strict canonical decoding.
- x86-64 builds of the repository (tests, CI and the Docker end-to-end
  image) target x86-64-v3 as their minimum CPU through
  `.cargo/config.toml`.
- The crates require the x86-64-v3 CPU level on x86-64: `hypertxt-core`
  does not compile for x86-64 without its target features, so
  applications build with `-C target-cpu=x86-64-v3`.
- Repository foundation: workspace and crate layout, MSRV 1.100.0, CI,
  Docker end-to-end matrix and crates.io release automation. No library
  functionality yet.
- `hypertxt-core`: the shared HTTP types (`Method`, `StatusCode`,
  `Version`, `HeaderName`, `HeaderValue`, `HeaderMap`, `Scheme`,
  `Authority`, `PathAndQuery`, `Uri`, `RequestHead`, `ResponseHead`,
  `Request` and `Response`), re-exported at the root of `hypertxt`.
- `hypertxt-h1`: HTTP/1.1 message syntax without I/O: request and response
  heads, trailer sections, body framing that refuses ambiguous
  `Content-Length` and `Transfer-Encoding` combinations, the chunked
  transfer coding and limits on peer-controlled input; and the
  `ServerConnection` and `ClientConnection` state machines (persistent
  connections, pipelined requests answered in order, `100-continue`,
  `Upgrade` and `CONNECT`).
- `hypertxt`: the high-level HTTP/1.1 API on Tokio: `client::Client` with
  a connection pool, `server::Server` and `server::serve_connection` with
  `server::Service`, streamed `Body`, time limits against idle and slow
  peers, and an upgrade hook.
- Docker end-to-end tests: `hypertxt-e2e` runs HTTP/1.1 as a client
  against nginx and Apache httpd and as a server for curl.
- `hypertxt-h2`: the HTTP/2 framing layer (`frame`): decoding and encoding
  of every RFC 9113 frame type with the checks a frame needs on its own.
- `hypertxt-h2`: HPACK field compression (`hpack`, RFC 7541) with bounded
  decoding of untrusted field blocks.
- `hypertxt-h2`: the sans-I/O connection state machine (`conn`) for
  clients and servers, mapping messages onto the `hypertxt-core` heads,
  with flow control driven by the application and limits against abusive
  peers. Server push is not supported.
- `hypertxt-h2`: starting a connection from an HTTP/1.1 `Upgrade: h2c`
  (`Connection::client_upgraded`, `Connection::server_upgraded`,
  `Config::upgrade_settings`).
- `hypertxt`: the server speaks HTTP/2 over cleartext (`h2c`) with prior
  knowledge or after `Upgrade: h2c`, with concurrent streams, flow
  control following the service's reads, and `Builder::http2` and
  `Builder::http2_config`. `ErrorKind` gains `Http2`, `Http2Stream` and
  `Http2Send`.
- `hypertxt`: the client speaks HTTP/2 over cleartext with prior
  knowledge (`client::Builder::http2_prior_knowledge`), with one shared
  connection per host; requests a closing connection did not send go to
  a new one, and small in-memory requests the server refused unprocessed
  are sent once more.
- Fuzzing: a cargo-fuzz project (`fuzz/`, outside the workspace) with
  property-checking targets for the `hypertxt-core` parsers, the HTTP/1.1
  heads, chunked coding and connection state machines, and the HTTP/2
  frames, HPACK and connection state machine; a Fuzz workflow that fuzzes
  changed targets on pull requests and every target weekly, sealing
  findings to the maintainers' certificate; and a stable-toolchain check
  of the harnesses in the Rust workflow.
- Docker end-to-end tests: `hypertxt-e2e` also runs `h2c` with prior
  knowledge as a client against nginx and Apache httpd and as a server
  for curl.
