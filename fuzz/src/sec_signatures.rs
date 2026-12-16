//! `sec_signatures`: HTTP Message Signatures of
//! `whitetext_security::signatures` (RFC 9421).
//!
//! The input describes a message, then signature fields, a key, the
//! signature parameters and the verifier's policy:
//!
//! - flags (a response or a request; HMAC-SHA256 or, with two bits set,
//!   Ed25519 with a fixed key; the context's scheme, trailers, request
//!   target and authority), a method, a request target, an authority, a
//!   status code, the `name: value` lines of the request, of the response
//!   and of the trailers;
//! - a `Signature-Input` and a `Signature` field value, added to the
//!   message;
//! - an HMAC key, a configuration selector (a base length limit, a
//!   component limit, a Structured Field type for the first field), the
//!   verification and fulfilment times of the fuzzed fields, a label,
//!   components to cover (pairs of a kind and an index), parameter flags
//!   and a value for `nonce`, `keyid` and `tag`;
//! - the verification time, `created` and `expires` offsets, the policy
//!   and a tampering selector.
//!
//! The fields and the signature bases they describe are checked in
//! [`fields`], signing and verifying in [`round_trip`].

mod fields;
mod round_trip;
mod seeds;

use std::sync::OnceLock;

use crate::input::Input;
use whitetext_core::{
    Authority, HeaderMap, HeaderName, HeaderValue, Method, PathAndQuery, RequestHead, ResponseHead,
    Scheme, StatusCode, Uri,
};
use whitetext_security::crypto::rustcrypto;
use whitetext_security::crypto::{
    HashAlgorithm, HmacKey, PrivateKeyFormat, SignatureAlgorithm, SigningKey, VerifyingKey,
};
use whitetext_security::signatures::{
    Config, KeyLookup, Message, RequestContext, ResponseContext, SIGNATURE, SIGNATURE_INPUT,
    StructuredType, VerifyKey,
};

pub(crate) use seeds::seeds;

/// The `sec_signatures` fuzz target.
pub fn sec_signatures(data: &[u8]) {
    let mut input = Input::new(data);
    let msg = Msg::read(&mut input);
    let signature_input = input.field();
    let signature = input.field();
    let hmac_key = input.short_field();
    let config_selector = input.byte();
    let config = config(config_selector, &msg);
    let keys = Keys::new(msg.ed25519, hmac_key);

    // The message as received, with the fuzzed signature fields.
    let mut received = msg.clone();
    for (name, value) in [(SIGNATURE_INPUT, signature_input), (SIGNATURE, signature)] {
        if let Ok(value) = HeaderValue::from_bytes(value)
            && !value.as_bytes().is_empty()
        {
            received.headers_mut().append(name, value);
        }
    }
    let first = fields::check(
        &received,
        signature_input,
        signature,
        &config,
        &keys,
        &mut input,
    );
    round_trip::check(&msg, first, &config, &keys, &mut input);
}

/// The configuration: the defaults, a small base length limit, or a
/// Structured Field type for the first field of the message.
fn config(selector: u8, msg: &Msg) -> Config {
    let mut config = Config::new();
    if selector & 1 != 0 {
        config = config.with_max_base_len(usize::from(selector) * 4);
    }
    if selector & 2 != 0 {
        config = config.with_max_components(usize::from(selector >> 4));
    }
    if let Some((name, _)) = msg.headers().iter().next() {
        let ty = match (selector >> 2) & 3 {
            0 => return config,
            1 => StructuredType::Item,
            2 => StructuredType::List,
            _ => StructuredType::Dictionary,
        };
        config = config.with_structured_field(name.as_str(), ty);
    }
    config
}

/// The `name: value` lines of `bytes`; lines that are not a valid field
/// are skipped.
fn header_lines(bytes: &[u8]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for line in bytes.split(|&b| b == b'\n') {
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let value = &line[colon + 1..];
        let value = value.strip_prefix(b" ").unwrap_or(value);
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(&line[..colon]),
            HeaderValue::from_bytes(value),
        ) {
            map.append(name, value);
        }
    }
    map
}

/// A message, as the signer and the verifier see it.
#[derive(Clone, Debug)]
struct Msg {
    request: RequestHead,
    /// The response, when it is the target message.
    response: Option<ResponseHead>,
    trailers: Option<HeaderMap>,
    scheme: Option<Scheme>,
    authority: Option<Authority>,
    target: Option<String>,
    ed25519: bool,
}

impl Msg {
    fn read(input: &mut Input<'_>) -> Self {
        let flags = input.byte();
        let method = Method::from_bytes(input.short_field()).unwrap_or(Method::GET);
        let target = input.short_field();
        let authority = input.short_field();
        let status = StatusCode::from_u16(input.u16() % 1000).unwrap_or(StatusCode::OK);
        let request_lines = input.field();
        let response_lines = input.field();
        let trailer_lines = input.field();

        let mut request = match Uri::from_bytes(target) {
            Ok(uri) if uri.scheme().is_some() => RequestHead::from_uri(method, uri),
            _ => {
                let path = PathAndQuery::from_bytes(target)
                    .unwrap_or_else(|_| PathAndQuery::from_bytes(b"/").unwrap());
                RequestHead::new(method, path)
            }
        };
        request.headers = header_lines(request_lines);
        let response = (flags & 1 != 0).then(|| {
            let mut response = ResponseHead::new(status);
            response.headers = header_lines(response_lines);
            response
        });
        let scheme = match (flags >> 2) & 3 {
            1 => Scheme::from_bytes(b"https").ok(),
            2 => Scheme::from_bytes(b"http").ok(),
            _ => None,
        };
        Self {
            request,
            response,
            trailers: (flags & 0x10 != 0).then(|| header_lines(trailer_lines)),
            scheme,
            authority: (flags & 0x40 != 0)
                .then(|| Authority::from_bytes(authority).ok())
                .flatten(),
            target: (flags & 0x20 != 0)
                .then(|| String::from_utf8(target.to_vec()).ok())
                .flatten(),
            ed25519: flags & 0x82 == 0x82,
        }
    }

    fn request_context(&self) -> RequestContext<'_> {
        let mut cx = RequestContext::new(&self.request);
        if let Some(scheme) = &self.scheme {
            cx = cx.with_scheme(scheme);
        }
        if let Some(authority) = &self.authority {
            cx = cx.with_authority(authority);
        }
        if let Some(target) = &self.target {
            cx = cx.with_request_target(target);
        }
        if let Some(trailers) = &self.trailers {
            cx = cx.with_trailers(trailers);
        }
        cx
    }

    fn message(&self) -> Message<'_> {
        let request = self.request_context();
        match &self.response {
            None => request.into(),
            Some(response) => {
                let mut cx = ResponseContext::new(response).with_request(request);
                if let Some(trailers) = &self.trailers {
                    cx = cx.with_trailers(trailers);
                }
                cx.into()
            }
        }
    }

    /// The header section of the target message.
    fn headers(&self) -> &HeaderMap {
        match &self.response {
            Some(response) => &response.headers,
            None => &self.request.headers,
        }
    }

    fn headers_mut(&mut self) -> &mut HeaderMap {
        match &mut self.response {
            Some(response) => &mut response.headers,
            None => &mut self.request.headers,
        }
    }
}

/// The Ed25519 key of a fixed seed, made once.
fn ed25519() -> &'static (Box<dyn SigningKey>, Box<dyn VerifyingKey>) {
    static KEY: OnceLock<(Box<dyn SigningKey>, Box<dyn VerifyingKey>)> = OnceLock::new();
    KEY.get_or_init(|| {
        let scheme = rustcrypto::provider()
            .signature(SignatureAlgorithm::Ed25519)
            .unwrap();
        let key = scheme
            .signing_key(PrivateKeyFormat::Raw, &[0x5a; 32])
            .unwrap();
        let public = key.verifying_key();
        (key, public)
    })
}

/// An HMAC-SHA256 key.
fn hmac(key: &[u8]) -> HmacKey {
    let sha256 = rustcrypto::provider().hash(HashAlgorithm::Sha256).unwrap();
    HmacKey::new(sha256, key)
}

/// The verifier's key, for any `keyid`, or for one `keyid` only.
struct Keys {
    hmac: HmacKey,
    hmac_bytes: Vec<u8>,
    ed25519: bool,
    keyid: Option<Option<String>>,
}

impl Keys {
    fn new(ed25519: bool, key: &[u8]) -> Self {
        Self {
            hmac: hmac(key),
            hmac_bytes: key.to_vec(),
            ed25519,
            keyid: None,
        }
    }

    /// The same key, found only for `keyid`.
    fn only(&self, keyid: Option<&str>) -> Self {
        Self {
            hmac: hmac(&self.hmac_bytes),
            hmac_bytes: self.hmac_bytes.clone(),
            ed25519: self.ed25519,
            keyid: Some(keyid.map(String::from)),
        }
    }

    fn verify_key(&self) -> VerifyKey<'_> {
        if self.ed25519 {
            VerifyKey::Asymmetric(&*ed25519().1)
        } else {
            VerifyKey::Hmac(&self.hmac)
        }
    }

    /// Whether `signature` is the signature of `base` with this key,
    /// checked without the library's verification: Ed25519 signatures are
    /// deterministic (RFC 8032 §5.1.6), so the key signs `base` again.
    fn signs(&self, base: &str, signature: &[u8]) -> bool {
        if self.ed25519 {
            ed25519().0.sign(base.as_bytes()).unwrap() == signature
        } else {
            self.hmac.sign(&[base.as_bytes()]).as_bytes() == signature
        }
    }
}

impl KeyLookup for Keys {
    fn lookup(
        &self,
        keyid: Option<&str>,
        _: Option<whitetext_security::signatures::Algorithm>,
    ) -> Option<VerifyKey<'_>> {
        match &self.keyid {
            Some(expected) if expected.as_deref() != keyid => None,
            _ => Some(self.verify_key()),
        }
    }
}
