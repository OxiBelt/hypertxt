//! Signing and verifying (RFC 9421 §3.1, §3.2).
//!
//! The covered components come from the input (a kind and an index each:
//! a derived component, possibly with `req`, or a field of the message
//! with `sf`, `bs`, `key`, `tr` or `req`), or else from the first label of
//! the fuzzed `Signature-Input`; the parameters add `created`, `expires`,
//! `nonce`, `keyid`, `tag` and `alg`.
//!
//! - `sign` succeeds exactly when `alg` names the key's algorithm (or is
//!   absent) and the base can be built, and gives the key's signature of
//!   that base; its fields parse back to the same parameters and
//!   signature.
//! - `verify_with_fields`, with and without the label, and `verify` from
//!   the message's own fields succeed exactly when the policy allows the
//!   parameters at the verification time (required components, `tag`,
//!   `created` within the skew and the maximum age, `expires` not passed,
//!   the algorithm allowed), at the fuzzed time and at each boundary of
//!   `created` and `expires`; a failure is then a policy error.
//! - Once it verifies: a key the lookup does not know, another key, a
//!   changed or shortened signature and changed parameters fail; a field
//!   that no component covers changes nothing; and after a change to a
//!   covered component (a field line added, another method, status,
//!   scheme, authority or target) the signature verifies exactly when the
//!   signature base is unchanged, which it never is for the method, the
//!   status, the scheme or a field without `sf` or `key`.
//!
//! With Ed25519, which is slower, the checks are signing, verifying at the
//! fuzzed time, the changed and shortened signatures and the changed
//! component; the others run with HMAC.

use super::fields::check_base;
use super::{Keys, Msg};
use crate::input::Input;
use whitetext_core::sf::{Dictionary, Key};
use whitetext_core::{
    Authority, HeaderName, HeaderValue, Method, PathAndQuery, Scheme, StatusCode,
};
use whitetext_security::signatures::{
    self, Algorithm, ComponentId, Config, Derived, Error, SignKey, SignatureField,
    SignatureInputField, SignatureParams, VerifyPolicy,
};

/// The verifier's policy, at any time.
struct Policy {
    config: Config,
    allowed: Vec<Algorithm>,
    required: Vec<ComponentId>,
    require_created: bool,
    max_age: Option<u64>,
    max_skew: u64,
    tag: Option<String>,
}

impl Policy {
    fn at(&self, now: i64) -> VerifyPolicy {
        let mut policy = VerifyPolicy::new(now)
            .with_config(self.config.clone())
            .with_algorithms(&self.allowed)
            .with_max_skew(self.max_skew);
        for id in &self.required {
            policy = policy.with_required(id.clone());
        }
        if self.require_created {
            policy = policy.with_created_required();
        }
        if let Some(max) = self.max_age {
            policy = policy.with_max_age(max);
        }
        if let Some(tag) = &self.tag {
            policy = policy.with_tag(tag);
        }
        policy
    }

    /// Whether the policy accepts `params`, signed with `algorithm`, at
    /// `now`, as `VerifyPolicy` documents it.
    fn accepts(&self, params: &SignatureParams, algorithm: Algorithm, now: i64) -> bool {
        let now = i128::from(now);
        let created = match params.created() {
            Some(c) => {
                let c = i128::from(c);
                c <= now + i128::from(self.max_skew)
                    && self.max_age.is_none_or(|max| now - c <= i128::from(max))
            }
            None => !self.require_created && self.max_age.is_none(),
        };
        self.required
            .iter()
            .all(|id| params.components().contains(id))
            && self
                .tag
                .as_deref()
                .is_none_or(|tag| params.tag() == Some(tag))
            && created
            && params.expires().is_none_or(|e| now <= i128::from(e))
            && self.allowed.contains(&algorithm)
    }
}

/// Whether `e` is one of the errors of the policy checks.
fn is_policy_error(e: &Error) -> bool {
    matches!(
        e,
        Error::MissingRequiredComponent(_)
            | Error::TagMismatch
            | Error::MissingCreated
            | Error::CreatedInFuture
            | Error::TooOld
            | Error::Expired
            | Error::AlgorithmNotAllowed
    )
}

/// The field names of the message, the target's first.
fn field_names(msg: &Msg) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let sections = [
        Some(msg.headers()),
        Some(&msg.request.headers),
        msg.trailers.as_ref(),
    ];
    for (name, _) in sections.into_iter().flatten().flat_map(|s| s.iter()) {
        if !names.iter().any(|n| n == name.as_str()) {
            names.push(name.as_str().to_owned());
        }
    }
    names
}

/// The covered components of `spec`: a kind and an index each.
fn components(msg: &Msg, spec: &[u8]) -> Vec<ComponentId> {
    let names = field_names(msg);
    let query = msg
        .request
        .path
        .as_ref()
        .and_then(|p| p.query())
        .unwrap_or_default();
    let params: Vec<&str> = query.split('&').filter(|s| !s.is_empty()).collect();
    spec.chunks(2)
        .map(|pair| {
            let kind = pair[0] % 16;
            let index = usize::from(pair.get(1).copied().unwrap_or(0));
            let name = names
                .get(index % names.len().max(1))
                .map_or("x-absent", String::as_str);
            let id = match kind {
                7 => {
                    let param = params.get(index % params.len().max(1)).unwrap_or(&"a");
                    ComponentId::query_param(param.split('=').next().unwrap_or_default())
                }
                0..=8 => ComponentId::derived(Derived::ALL[usize::from(kind)]),
                9 => ComponentId::field(name),
                10 => ComponentId::field(name).with_sf(),
                11 => ComponentId::field(name).with_bs(),
                12 => {
                    let member = msg
                        .headers()
                        .get_all(name)
                        .next()
                        .and_then(|v| Dictionary::parse(v.as_bytes()).ok())
                        .and_then(|d| d.keys().nth(index >> 4).map(|k| k.as_str().to_owned()))
                        .unwrap_or_else(|| "a".into());
                    ComponentId::field(name).with_key(&member)
                }
                13 => ComponentId::field(name).with_tr(),
                14 => ComponentId::field(name).with_req(),
                _ => ComponentId::field(name).with_req().with_tr(),
            };
            if pair[0] & 0x80 != 0 && kind <= 8 {
                id.with_req()
            } else {
                id
            }
        })
        .collect()
}

pub(super) fn check(
    msg: &Msg,
    first: Option<SignatureParams>,
    config: &Config,
    keys: &Keys,
    input: &mut Input<'_>,
) {
    let label = Key::new(String::from_utf8_lossy(input.short_field()).into_owned())
        .unwrap_or_else(|_| Key::new("sig1").unwrap());
    let spec = input.short_field();
    let flags = input.byte();
    let value = String::from_utf8_lossy(input.short_field()).into_owned();
    let mut now = i64::from(input.u32());
    let created_delta = i64::from(input.u16() as i16);
    let expires_delta = i64::from(input.u16() as i16);
    let policy_flags = input.byte();
    let max_age = u64::from(input.byte()) * 4;
    let max_skew = u64::from(input.byte());
    let tamper = input.byte();
    let corrupt = input.u16();
    let mut created = now + created_delta;
    if flags & 0x80 != 0 {
        created = i64::from_be_bytes(input.array());
        now = i64::from_be_bytes(input.array());
    }
    let expires = created.saturating_add(expires_delta);

    let key_algorithm = if keys.ed25519 {
        Algorithm::Ed25519
    } else {
        Algorithm::HmacSha256
    };
    let other_algorithm = if keys.ed25519 {
        Algorithm::HmacSha256
    } else {
        Algorithm::Ed25519
    };
    let mut params = match first {
        Some(first) if spec.is_empty() => first,
        _ => SignatureParams::new(components(msg, spec)),
    };
    if flags & 1 != 0 {
        params = params.with_created(created);
    }
    if flags & 2 != 0 {
        params = params.with_expires(expires);
    }
    if flags & 4 != 0 {
        params = params.with_nonce(&value);
    }
    if flags & 8 != 0 {
        params = params.with_keyid(&value);
    }
    if flags & 0x10 != 0 {
        params = params.with_tag(&value);
    }
    if flags & 0x20 != 0 {
        params = params.with_alg(key_algorithm);
    }
    if flags & 0x40 != 0 {
        params = params.with_alg(other_algorithm);
    }

    let message = msg.message();
    let base = check_base(&message, &params, config);
    let ed25519 = super::ed25519();
    let sign_key = if keys.ed25519 {
        SignKey::Asymmetric(&*ed25519.0)
    } else {
        SignKey::Hmac(&keys.hmac)
    };
    assert_eq!(sign_key.algorithm(), Ok(key_algorithm));
    let signed = signatures::sign(&message, label.clone(), params.clone(), sign_key, config);
    let alg_error = match params.algorithm() {
        Err(e) => Some(e),
        Ok(Some(alg)) if alg != key_algorithm => Some(Error::AlgorithmMismatch),
        Ok(_) => None,
    };
    let signed = match (signed, alg_error, &base) {
        (Err(e), Some(expected), _) => return assert_eq!(e, expected),
        (Err(e), None, Err(expected)) => return assert_eq!(&e, expected),
        (Ok(signed), None, Ok(base)) => {
            assert!(keys.signs(base, signed.signature_bytes()));
            signed
        }
        (signed, alg, base) => panic!("{signed:?} with {alg:?} and {base:?}"),
    };
    let base = base.unwrap();
    assert_eq!(signed.label(), &label);
    assert_eq!(signed.params(), &params);

    // The fields parse back to the same parameters and signature.
    let input_value = signed.signature_input().unwrap();
    let signature_value = signed.signature().unwrap();
    let inputs = SignatureInputField::parse_lines(
        [input_value.as_bytes()],
        config.max_labels(),
        config.max_components(),
    )
    .unwrap();
    let sigs = SignatureField::parse_lines([signature_value.as_bytes()], 1).unwrap();
    assert_eq!(inputs.get(label.as_str()), Some(&params));
    assert_eq!(sigs.get(label.as_str()), Some(signed.signature_bytes()));

    let policy = Policy {
        config: config.clone(),
        allowed: if policy_flags & 0x40 != 0 {
            vec![other_algorithm]
        } else {
            Algorithm::ALL.to_vec()
        },
        required: [
            (policy_flags & 8 != 0)
                .then(|| params.components().first().cloned())
                .flatten(),
            (policy_flags & 0x10 != 0).then(|| ComponentId::derived(Derived::Method)),
        ]
        .into_iter()
        .flatten()
        .collect(),
        require_created: policy_flags & 2 != 0,
        max_age: (policy_flags & 1 != 0).then_some(max_age),
        max_skew: if policy_flags & 0x20 != 0 {
            max_skew
        } else {
            VerifyPolicy::DEFAULT_MAX_SKEW
        },
        tag: (policy_flags & 4 != 0).then(|| value.clone()),
    };
    let found = keys.only(params.keyid());
    let verify = |m: &Msg, inputs: &SignatureInputField, sigs: &SignatureField, now: i64| {
        signatures::verify_with_fields(
            &m.message(),
            inputs,
            sigs,
            Some(label.as_str()),
            &found,
            &policy.at(now),
        )
    };

    // At the fuzzed time and, with HMAC (Ed25519 is slower, and the
    // policy does not depend on the algorithm), at the boundaries of
    // `created` and `expires`, without the label and from the message's
    // own fields.
    let thorough = !keys.ed25519;
    let mut times = vec![now];
    let c = params.created().map(i128::from);
    let e = params.expires().map(i128::from);
    let skew = i128::from(policy.max_skew);
    let age = policy.max_age.map(i128::from);
    let boundaries = [
        c.map(|c| c - skew),
        c.map(|c| c - skew - 1),
        c.zip(age).map(|(c, a)| c + a),
        c.zip(age).map(|(c, a)| c + a + 1),
        e,
        e.map(|e| e + 1),
    ];
    if thorough {
        times.extend(
            boundaries
                .into_iter()
                .flatten()
                .filter_map(|t| i64::try_from(t).ok()),
        );
    }
    let results: Vec<_> = times
        .iter()
        .map(|&t| {
            let result = verify(msg, &inputs, &sigs, t);
            match &result {
                Ok(verified) => {
                    assert!(policy.accepts(&params, key_algorithm, t));
                    assert_eq!(verified.label(), &label);
                    assert_eq!(verified.params(), &params);
                    assert_eq!(verified.algorithm(), key_algorithm);
                }
                Err(e) => {
                    assert!(!policy.accepts(&params, key_algorithm, t), "{e:?}");
                    assert!(is_policy_error(e), "{e:?}");
                }
            }
            result
        })
        .collect();
    let result = results[0].clone();
    if thorough {
        let without_label =
            signatures::verify_with_fields(&message, &inputs, &sigs, None, &found, &policy.at(now));
        assert_eq!(without_label, result);
    }

    // From the message's own fields, when no component covers them.
    let covered = |name: &str| params.components().iter().any(|id| id.name() == name);
    if thorough && !covered("signature") && !covered("signature-input") {
        let mut signed_msg = msg.clone();
        let headers = signed_msg.headers_mut();
        headers.remove("signature");
        headers.remove("signature-input");
        headers.append(signatures::SIGNATURE_INPUT, input_value.clone());
        headers.append(signatures::SIGNATURE, signature_value.clone());
        let policy = policy.at(now);
        let message = signed_msg.message();
        for label in [Some(label.as_str()), None] {
            assert_eq!(signatures::verify(&message, label, &found, &policy), result);
        }
    }
    if result.is_err() {
        return;
    }

    // A key the lookup does not know, and another key.
    let unknown = keys.only(Some(&format!("{}-other", params.keyid().unwrap_or("fz"))));
    let policy_now = policy.at(now);
    assert_eq!(
        signatures::verify_with_fields(&message, &inputs, &sigs, None, &unknown, &policy_now),
        Err(Error::UnknownKey)
    );
    let mut other_key = keys.hmac_bytes.clone();
    other_key.push(1);
    let other = super::Keys::new(false, &other_key).only(params.keyid());
    assert!(
        signatures::verify_with_fields(&message, &inputs, &sigs, None, &other, &policy_now)
            .is_err()
    );

    // A changed or shortened signature.
    let bytes = signed.signature_bytes();
    let mut changed = bytes.to_vec();
    changed[usize::from(corrupt) % bytes.len()] ^= 1 << (corrupt >> 13);
    for bad in [changed, bytes[..bytes.len() - 1].to_vec()] {
        let mut field = SignatureField::new();
        field.insert(label.clone(), bad);
        assert_eq!(verify(msg, &inputs, &field, now), Err(Error::BadSignature));
    }

    // Changed parameters and an uncovered field (with HMAC only, which
    // keeps the Ed25519 inputs fast).
    if thorough {
        // Changed parameters.
        let nonce = format!("{}x", params.nonce().unwrap_or_default());
        let mut changed = SignatureInputField::new();
        changed.insert(label.clone(), params.clone().with_nonce(&nonce));
        // The longer parameters can exceed the base length limit.
        let other_params = verify(msg, &changed, &sigs, now);
        assert!(
            matches!(other_params, Err(Error::BadSignature | Error::BaseTooLong)),
            "{other_params:?}"
        );
        let mut list = params.to_inner_list();
        if list.items.pop().is_some() {
            let fewer = SignatureParams::from_inner_list(&list, config.max_components()).unwrap();
            let mut changed = SignatureInputField::new();
            changed.insert(label.clone(), fewer);
            assert!(verify(msg, &changed, &sigs, now).is_err());
        }

        // A field that no component covers.
        if !covered("x-fz-uncovered") {
            let mut more = msg.clone();
            let name = HeaderName::from_static("x-fz-uncovered");
            more.headers_mut()
                .append(name.clone(), HeaderValue::from_static("1"));
            more.request
                .headers
                .append(name.clone(), HeaderValue::from_static("2"));
            if let Some(trailers) = &mut more.trailers {
                trailers.append(name, HeaderValue::from_static("3"));
            }
            assert_eq!(verify(&more, &inputs, &sigs, now), result);
        }
    }

    // A covered component changed.
    if params.components().is_empty() {
        return;
    }
    let id = &params.components()[usize::from(tamper) % params.components().len()];
    let (tampered, must_change) = tamper_with(msg, id);
    let new_base = signatures::signature_base(&tampered.message(), &params, config);
    let verified = verify(&tampered, &inputs, &sigs, now);
    let same = new_base.as_ref() == Ok(&base);
    assert_eq!(verified.is_ok(), same, "{id}: {verified:?}");
    if must_change {
        assert!(!same, "{id} unchanged");
    }
}

/// A copy of `msg` with the value of the covered component `id` changed,
/// and whether that change always changes the component's value.
fn tamper_with(msg: &Msg, id: &ComponentId) -> (Msg, bool) {
    let mut t = msg.clone();
    let flag = |name: &str| id.params().get(name).is_some();
    let Some(derived) = id.derived_component() else {
        let Ok(name) = HeaderName::from_bytes(id.name().as_bytes()) else {
            return (t, false);
        };
        let section = match (flag("tr"), flag("req")) {
            (true, _) => t.trailers.as_mut(),
            (false, true) => Some(&mut t.request.headers),
            (false, false) => Some(t.headers_mut()),
        };
        let Some(section) = section else {
            return (t, false);
        };
        section.append(name, HeaderValue::from_static("fz-tampered"));
        return (t, !flag("sf") && !flag("key"));
    };
    match derived {
        Derived::Method => {
            t.request.method = if t.request.method == Method::GET {
                Method::POST
            } else {
                Method::GET
            };
            (t, true)
        }
        Derived::Status => {
            if let Some(response) = &mut t.response {
                response.status = if response.status == StatusCode::OK {
                    StatusCode::from_u16(201).unwrap()
                } else {
                    StatusCode::OK
                };
            }
            (t, true)
        }
        Derived::Scheme => {
            let https = t.request_context().scheme().map(Scheme::as_str) == Some("https");
            let other: &[u8] = if https { b"http" } else { b"https" };
            t.scheme = Scheme::from_bytes(other).ok();
            (t, true)
        }
        Derived::Authority => {
            t.authority = Authority::from_bytes(b"fz-tampered.example").ok();
            (t, false)
        }
        _ => {
            let old = t.request.path.as_ref().map_or("/", |p| p.as_str());
            let separator = if old.contains('?') { "&" } else { "?" };
            let new = format!("/fz-tampered{old}{separator}fz");
            if let Ok(path) = PathAndQuery::from_bytes(new.as_bytes()) {
                t.request.path = Some(path);
            }
            (t, false)
        }
    }
}
