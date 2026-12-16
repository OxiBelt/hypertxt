//! The `Signature-Input`, `Signature` and `Accept-Signature` fields and
//! the signature bases they describe.
//!
//! - Each field that parses holds at most the configured number of labels
//!   (and components) and writes back to a value that parses equal.
//! - A signature base that can be built has one line per covered
//!   component, in order, each starting with the serialized identifier,
//!   then the `@signature-params` line with the serialized parameters; it
//!   is ASCII without CR, within the length limit, and each line is the
//!   line of the base of that component alone (without a length limit).
//!   A base that cannot be built fails with the error of its first
//!   failing component, a repeated component or a limit.
//! - A signature of the fuzzed fields that verifies with the fuzzed key is
//!   that key's signature of the base of its parameters.

use super::{Keys, Msg};
use crate::input::Input;
use whitetext_core::sf::{Dictionary, Item};
use whitetext_security::signatures::{
    self, AcceptSignatureField, ComponentId, Config, Error, Message, SignatureField,
    SignatureInputField, SignatureParams, VerifyPolicy,
};

/// Checks the fields and the bases of their signatures; returns the
/// parameters of the first label, if any.
pub(super) fn check(
    received: &Msg,
    signature_input: &[u8],
    signature: &[u8],
    config: &Config,
    keys: &Keys,
    input: &mut Input<'_>,
) -> Option<SignatureParams> {
    let now = i64::from(input.u32());
    let created = i64::from(input.u32());
    let message = received.message();
    let max_labels = config.max_labels();
    let max_components = config.max_components();

    let lines = [signature_input];
    let dict = Dictionary::parse(signature_input);
    let parsed = SignatureInputField::parse_lines(lines, max_labels, max_components);
    let mut first = None;
    match &parsed {
        Ok(field) => {
            assert!(field.len() <= max_labels);
            assert_eq!(Some(field.len()), dict.as_ref().ok().map(Dictionary::len));
            let value = field.serialize().unwrap();
            assert_eq!(
                SignatureInputField::parse_lines([&value], max_labels, max_components).as_ref(),
                Ok(field)
            );
            match field.to_header_value() {
                Ok(header) => assert_eq!(header.as_bytes(), value.as_bytes()),
                Err(_) => assert!(field.is_empty()),
            }
            for (label, params) in field.iter() {
                assert_eq!(field.get(label.as_str()), Some(params));
                assert!(params.components().len() <= max_components);
                let _ = check_base(&message, params, config);
            }
            first = field.iter().next().map(|(_, p)| p.clone());
        }
        Err(Error::Parse(_)) => assert!(dict.is_err()),
        Err(Error::TooManyLabels) => assert!(dict.unwrap().len() > max_labels),
        Err(_) => assert!(dict.is_ok()),
    }

    let parsed = SignatureField::parse_lines([signature], max_labels);
    if let Ok(field) = &parsed {
        assert!(field.len() <= max_labels);
        let value = field.serialize().unwrap();
        assert_eq!(
            SignatureField::parse_lines([&value], max_labels).as_ref(),
            Ok(field)
        );
    }

    // The `Signature-Input` value read as an `Accept-Signature` field.
    if let Ok(field) =
        AcceptSignatureField::parse_lines([signature_input], max_labels, max_components)
    {
        let value = field.serialize().unwrap();
        assert_eq!(
            AcceptSignatureField::parse_lines([&value], max_labels, max_components).as_ref(),
            Ok(&field)
        );
        for (_, request) in field.iter() {
            let expires = created.checked_add(300);
            let times = (created & 1 != 0).then_some(created);
            match request.fulfill(times, expires) {
                Ok(params) => {
                    assert!(times.is_some() || !request.wants_created());
                    assert_eq!(params.components(), request.components());
                    assert_eq!(params.created(), times);
                    assert_eq!(params.expires(), expires);
                    assert_eq!(params.nonce(), request.nonce());
                    assert_eq!(params.alg(), request.alg());
                    assert_eq!(params.keyid(), request.keyid());
                    assert_eq!(params.tag(), request.tag());
                }
                Err(e) => {
                    assert!(matches!(e, Error::InvalidParams(_)));
                    assert!(times.is_none() && request.wants_created());
                }
            }
        }
    }

    // A signature that verifies is the key's signature of its base.
    let policy = VerifyPolicy::new(now).with_config(config.clone());
    if let Ok(verified) = signatures::verify(&message, None, keys, &policy) {
        let label = verified.label().as_str();
        let field = Dictionary::parse_lines(message.headers().get_all("signature")).unwrap();
        let signature = field.get(label).unwrap().as_item().unwrap();
        let signature = signature.bare_item.as_byte_sequence().unwrap();
        let base = signatures::signature_base(&message, verified.params(), config).unwrap();
        assert!(keys.signs(&base, signature));
        let input = SignatureInputField::parse_lines(
            message.headers().get_all("signature-input"),
            max_labels,
            max_components,
        );
        if let Ok(input) = input {
            assert_eq!(input.get(label), Some(verified.params()));
        }
    }
    first
}

/// Checks the signature base of `params` over `message`, as the module
/// documentation describes it, and returns it.
pub(super) fn check_base(
    message: &Message<'_>,
    params: &SignatureParams,
    config: &Config,
) -> Result<String, Error> {
    let components = params.components();
    let result = signatures::signature_base(message, params, config);
    // Each component alone, without a length limit: a line that fits in
    // the whole base can exceed the limit with its own parameters line.
    let alone_config = config.clone().with_max_base_len(usize::MAX);
    let alone = |id: &ComponentId| {
        signatures::signature_base(message, &SignatureParams::new([id.clone()]), &alone_config)
    };
    match &result {
        Ok(base) => {
            assert!(base.is_ascii());
            assert!(!base.contains('\r'));
            assert!(base.len() <= config.max_base_len());
            assert!(components.len() <= config.max_components());
            let lines: Vec<&str> = base.split('\n').collect();
            assert_eq!(lines.len(), components.len() + 1);
            for (i, id) in components.iter().enumerate() {
                assert!(!components[..i].contains(id));
                let serialized = id.serialize().unwrap();
                let prefix = format!("{serialized}: ");
                assert!(lines[i].starts_with(&prefix), "{:?}", lines[i]);
                let item = Item::parse(serialized.as_bytes()).unwrap();
                assert_eq!(&ComponentId::from_item(&item).unwrap(), id);
                if i < 8 {
                    let single = alone(id).unwrap();
                    assert_eq!(single.split('\n').next(), Some(lines[i]));
                }
            }
            let last = format!("\"@signature-params\": {}", params.serialize().unwrap());
            assert_eq!(lines[components.len()], last);
            // The length limit holds exactly.
            let tight = config.clone().with_max_base_len(base.len());
            assert_eq!(
                signatures::signature_base(message, params, &tight).as_ref(),
                Ok(base)
            );
            let short = config.clone().with_max_base_len(base.len() - 1);
            assert_eq!(
                signatures::signature_base(message, params, &short),
                Err(Error::BaseTooLong)
            );
        }
        Err(Error::TooManyComponents) => assert!(components.len() > config.max_components()),
        Err(Error::DuplicateComponent(_)) => {
            let repeated = components
                .iter()
                .enumerate()
                .any(|(i, id)| components[..i].contains(id));
            assert!(repeated);
        }
        Err(Error::BaseTooLong) => {}
        Err(e) => {
            let failing = components.iter().map(alone).find_map(Result::err);
            match (e, failing) {
                (_, Some(failing)) => assert_eq!(&failing, e),
                (Error::Serialize(_) | Error::InvalidParams(_), None) => {}
                (_, None) => panic!("{e:?} with every component valid alone"),
            }
        }
    }
    result
}
