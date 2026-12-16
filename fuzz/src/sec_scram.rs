//! `sec_scram`: SCRAM authentication of `whitetext_security::scram` (RFC
//! 7804 over RFC 5802, with SCRAM-SHA-256 of RFC 7677 and SCRAM-SHA-1).
//!
//! The first byte chooses the mode.
//!
//! - Parsing: a limits selector and a mechanism, then bytes read as a
//!   `WWW-Authenticate` challenge list, `Authorization` credentials and
//!   `Authentication-Info` parameters, and as each of the four SCRAM
//!   messages. Fields that parse write values that parse equal, with
//!   `data` within the message limit (up to the rounding of its base64
//!   length); a client-first-message is refused unless its GS2 header
//!   starts with `n` (RFC 7804 §5), with
//!   `ChannelBindingNotSupported` for `p=`; a message over the limit is
//!   `TooLong`; a username that is read is enforced already and makes a
//!   client whose first message reads back to it; a server-first-message
//!   a client takes extends the client's nonce and has an iteration count
//!   within its limits; a client-final-message never verifies against
//!   stored keys nobody knows the password of, and a server-final-message
//!   verifies only when it carries the server signature.
//! - Exchange: a mechanism, an iteration count of 1 to 32, the client's
//!   iteration and size limits, flags and a tamper selector, then a salt,
//!   a username, a password, a second password, the nonces and the `sid`.
//!   The messages travel through the header fields. The client and the
//!   server agree exactly when the passwords are equal under
//!   OpaqueString; the proof and the server signature match an
//!   independent computation of RFC 5802 §3; a changed nonce, channel
//!   binding, proof, `sid`, mechanism or any single octet of the
//!   client-final-message fails on the server, and a changed server
//!   signature or octet of the server-final-message on the client; the
//!   iteration count and message size limits hold. A session is checked
//!   without being spent, and verifying spends it (by value).

use crate::input::{Input, put_short_field};
use whitetext_core::auth::{Challenge, Credentials};
use whitetext_core::encoding::BASE64;
use whitetext_core::field::is_token;
use whitetext_security::crypto::HmacKey;
use whitetext_security::crypto::rustcrypto::provider;
use whitetext_security::precis::{OpaqueString, UsernameCasePreserved};
use whitetext_security::scram::{
    Client, ClientFinal, ClientFirst, Error, Limits, Mechanism, ScramChallenge, ScramCredentials,
    ScramInfo, ServerFinal, ServerFirst, StoredCredentials,
};

/// The client nonce of the parsing mode.
const NONCE: &str = "fyko+d2lbbFgONRv9qkxdawL";
/// The largest iteration count the harness lets a client accept.
const MAX_ITERATIONS: u32 = 32;

/// The `sec_scram` fuzz target.
pub fn sec_scram(data: &[u8]) {
    let mut input = Input::new(data);
    if input.bool() {
        exchange(&mut input);
    } else {
        parse(&mut input);
    }
}

/// Limits with small iteration counts, and a small message size when the
/// selector's high bit is set.
fn limits(selector: u8) -> Limits {
    let mut limits = Limits::DEFAULT;
    limits.min_iterations = 1;
    limits.max_iterations = MAX_ITERATIONS;
    if selector & 0x80 != 0 {
        limits.max_message_len = usize::from(selector & 0x7f);
    }
    limits
}

/// Whether `s` is a SCRAM nonce: printable ASCII without `,`.
fn is_printable(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| matches!(b, 0x21..=0x2b | 0x2d..=0x7e))
}

/// UsernameCasePreserved on each userpart (RFC 8265 §3.1), as the module
/// documents.
fn enforce_userparts(name: &str) -> Option<String> {
    if name.is_empty() || name.starts_with(' ') || name.ends_with(' ') {
        return None;
    }
    let parts: Option<Vec<String>> = name
        .split(' ')
        .map(|part| match part {
            "" => Some(String::new()),
            part => UsernameCasePreserved.enforce(part).ok(),
        })
        .collect();
    Some(parts?.join(" "))
}

/// Whether `data` of a parsed field is within the limit, as far as the
/// base64 length that is checked before decoding tells.
fn within(data: &[u8], limits: &Limits) -> bool {
    !data.is_empty() && BASE64.encoded_len(data.len()) <= BASE64.encoded_len(limits.max_message_len)
}

fn parse(input: &mut Input<'_>) {
    let limits = limits(input.byte());
    let mechanism = *input.pick(Mechanism::ALL);
    let data = input.rest();
    fields(data, &limits);
    client_first(mechanism, data, &limits);
    server_first(mechanism, data, &limits);
    finals(mechanism, data, &limits);
}

/// The `WWW-Authenticate`, `Authorization` and `Authentication-Info`
/// parameters.
fn fields(data: &[u8], limits: &Limits) {
    for challenge in Challenge::parse_list(data).unwrap_or_default() {
        match ScramChallenge::parse(&challenge, limits) {
            Ok(parsed) => {
                assert!(
                    parsed
                        .mechanism
                        .scheme()
                        .eq_ignore_ascii_case(challenge.scheme())
                );
                if let Some(data) = &parsed.data {
                    assert!(within(data, limits));
                }
                let value = parsed.to_challenge().unwrap().to_header_value();
                let again = Challenge::parse_list(value.as_bytes()).unwrap();
                assert_eq!(again.len(), 1);
                assert_eq!(ScramChallenge::parse(&again[0], limits), Ok(parsed));
            }
            Err(e) if Mechanism::from_scheme(challenge.scheme()).is_none() => {
                assert_eq!(e, Error::UnsupportedMechanism);
            }
            Err(_) => {}
        }
    }
    if let Ok(credentials) = Credentials::parse(data)
        && let Ok(parsed) = ScramCredentials::parse(&credentials, limits)
    {
        assert!(within(&parsed.data, limits));
        let value = parsed.to_credentials().unwrap().to_header_value();
        let again = Credentials::parse(value.as_bytes()).unwrap();
        assert_eq!(ScramCredentials::parse(&again, limits), Ok(parsed));
    }
    if let Ok(info) = ScramInfo::parse(data, limits) {
        assert!(within(&info.data, limits));
        let value = info.to_header_value().unwrap();
        assert_eq!(ScramInfo::parse(value.as_bytes(), limits), Ok(info));
    }
}

/// The error every message parser gives before looking at the syntax,
/// if any.
fn text_error(data: &[u8], limits: &Limits) -> Option<Error> {
    if data.len() > limits.max_message_len {
        Some(Error::TooLong)
    } else if std::str::from_utf8(data).map_or(true, |t| t.contains('\0')) {
        Some(Error::Malformed)
    } else {
        None
    }
}

fn client_first(mechanism: Mechanism, data: &[u8], limits: &Limits) {
    let first = ClientFirst::parse(mechanism, data, limits);
    if let Some(e) = text_error(data, limits) {
        assert_eq!(first.err(), Some(e));
        return;
    }
    if data.starts_with(b"p=") {
        assert_eq!(first.err(), Some(Error::ChannelBindingNotSupported));
        return;
    }
    // RFC 7804 §5: the GS2 header starts with `n`, or authentication fails.
    if !data.starts_with(b"n,") {
        assert_eq!(first.err(), Some(Error::Malformed));
        return;
    }
    let Ok(first) = first else { return };
    assert_eq!(first.mechanism(), mechanism);
    assert_eq!(first.authzid().is_some(), data.starts_with(b"n,a="));
    let name = first.username();
    assert_eq!(enforce_userparts(name).as_deref(), Some(name));
    // A client with that name sends a first message that reads back to it.
    let client = Client::with_nonce(provider(), mechanism, name, "pencil", NONCE).unwrap();
    let sent = client.client_first();
    assert!(sent.starts_with("n,,n="));
    let again = ClientFirst::parse(mechanism, sent.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(again.username(), name);
    assert_eq!(again.authzid(), None);
}

fn server_first(mechanism: Mechanism, data: &[u8], limits: &Limits) {
    let client = Client::with_nonce(provider(), mechanism, "user", "pencil", NONCE).unwrap();
    let result = client.with_limits(*limits).handle_server_first(data);
    if let Some(e) = text_error(data, limits) {
        assert_eq!(result.err(), Some(e));
        return;
    }
    let Ok(client) = result else { return };
    let text = std::str::from_utf8(data).unwrap();
    let mut attrs = text.split(',');
    let nonce = attrs.next().unwrap().strip_prefix("r=").unwrap();
    assert!(nonce.len() > NONCE.len() && nonce.starts_with(NONCE));
    assert!(attrs.next().unwrap().starts_with("s="));
    let count: u32 = attrs
        .next()
        .unwrap()
        .strip_prefix("i=")
        .unwrap()
        .parse()
        .unwrap();
    assert!((limits.min_iterations..=limits.max_iterations).contains(&count));
    let proof = client
        .client_final()
        .strip_prefix(&format!("c=biws,r={nonce},p="))
        .unwrap();
    let proof = BASE64.decode(proof.as_bytes()).unwrap();
    assert_eq!(proof.len(), mechanism.hash().output_len());
}

/// A client-final-message and a server-final-message against an exchange
/// with fixed credentials.
fn finals(mechanism: Mechanism, data: &[u8], limits: &Limits) {
    let len = mechanism.hash().output_len();
    let stored =
        StoredCredentials::from_parts(mechanism, b"salt", 1, &vec![0x11; len], &vec![0x22; len])
            .unwrap();
    let message = format!("n,,n=user,r={NONCE}");
    let first = ClientFirst::parse(mechanism, message.as_bytes(), limits)
        .or_else(|_| ClientFirst::parse(mechanism, message.as_bytes(), &Limits::DEFAULT))
        .unwrap();
    let server = ServerFirst::with_nonce(provider(), &first, &stored, "srv", "sid").unwrap();
    // No password gives a client key whose hash is the stored key.
    let result = server.verify_client_final(data);
    match text_error(data, &first_limits(limits, message.len())) {
        Some(e) => assert_eq!(result.err(), Some(e)),
        None => assert!(result.is_err()),
    }

    // A client that ran an exchange with a server of the same password.
    let stored = StoredCredentials::derive(provider(), mechanism, "pencil", b"salt", 1).unwrap();
    let client = Client::with_nonce(provider(), mechanism, "user", "pencil", NONCE).unwrap();
    let first = ClientFirst::parse(mechanism, message.as_bytes(), &Limits::DEFAULT).unwrap();
    let server = ServerFirst::with_nonce(provider(), &first, &stored, "srv", "sid").unwrap();
    let client = client
        .with_limits(*limits)
        .handle_server_first(server.server_first().as_bytes());
    let Ok(client) = client else {
        assert!(server.server_first().len() > limits.max_message_len);
        return;
    };
    let done = server
        .verify_client_final(client.client_final().as_bytes())
        .unwrap();
    let expected = done.server_final();
    match client.verify_server_final(data) {
        Ok(()) => assert!(data.starts_with(expected.as_bytes())),
        Err(Error::ServerError(value)) => {
            assert!(data.starts_with(format!("e={value}").as_bytes()));
        }
        Err(e) => match text_error(data, limits) {
            Some(text) => assert_eq!(e, text),
            None => assert_ne!(data, expected.as_bytes()),
        },
    }
}

/// The limits a server session keeps: those of its first message.
fn first_limits(limits: &Limits, first_len: usize) -> Limits {
    if first_len <= limits.max_message_len {
        *limits
    } else {
        Limits::DEFAULT
    }
}

/// The other mechanism.
fn other(mechanism: Mechanism) -> Mechanism {
    match mechanism {
        Mechanism::ScramSha256 => Mechanism::ScramSha1,
        _ => Mechanism::ScramSha256,
    }
}

/// The strings of an exchange.
struct Strings {
    username: String,
    password: String,
    wrong: String,
    client_nonce: String,
    server_nonce: String,
    sid: String,
}

fn exchange(input: &mut Input<'_>) {
    let mechanism = *input.pick(Mechanism::ALL);
    let iterations = u32::from(input.byte()) % MAX_ITERATIONS + 1;
    let mut client_limits = limits(input.byte());
    client_limits.min_iterations = u32::from(input.byte()) % MAX_ITERATIONS + 1;
    client_limits.max_iterations =
        client_limits.min_iterations + u32::from(input.byte()) % MAX_ITERATIONS;
    let server_limits = limits(input.byte());
    let flags = input.byte();
    let tamper = input.u16();
    let salt = input.short_field();
    let mut text = || String::from_utf8_lossy(input.short_field()).into_owned();
    let s = Strings {
        username: text(),
        password: text(),
        wrong: text(),
        client_nonce: text(),
        server_nonce: text(),
        sid: text(),
    };
    let stored =
        match StoredCredentials::derive(provider(), mechanism, &s.password, salt, iterations) {
            Ok(stored) => stored,
            Err(e) => {
                if salt.is_empty() {
                    assert_eq!(e, Error::Malformed);
                } else {
                    assert_eq!(e, Error::InvalidPassword);
                    assert!(OpaqueString.enforce(&s.password).is_err());
                }
                return;
            }
        };
    check_stored(&stored, mechanism, salt, iterations);
    let password = if flags & 1 != 0 {
        &s.wrong
    } else {
        &s.password
    };
    let same = OpaqueString.compare(&s.password, password) == Ok(true);
    let new_client = || {
        Client::with_nonce(
            provider(),
            mechanism,
            &s.username,
            password,
            &s.client_nonce,
        )
        .map(|c| c.with_limits(client_limits))
    };
    let client = match new_client() {
        Ok(client) => client,
        Err(e) => {
            let expected = if !is_printable(&s.client_nonce) {
                Error::Malformed
            } else if enforce_userparts(&s.username).is_none() {
                Error::InvalidUsername
            } else {
                assert!(OpaqueString.enforce(password).is_err());
                Error::InvalidPassword
            };
            assert_eq!(e, expected);
            return;
        }
    };
    assert_eq!(client.mechanism(), mechanism);

    // req 1: the client-first-message, with a realm when the flag says so.
    let realm = (flags & 2 != 0).then_some(&b"realm@example.com"[..]);
    let creds = wire_credentials(&client.credentials(realm).unwrap());
    let sent = client.client_first();
    assert_eq!(creds.data, sent.as_bytes());
    assert_eq!((creds.mechanism, creds.sid.as_deref()), (mechanism, None));
    assert_eq!(creds.realm.as_deref(), realm);
    gs2_headers(mechanism, &sent);
    let first = match ClientFirst::parse(mechanism, &creds.data, &server_limits) {
        Ok(first) => first,
        Err(e) => {
            assert!(sent.len() > server_limits.max_message_len);
            assert_eq!(e, Error::TooLong);
            return;
        }
    };
    assert_eq!(
        Some(first.username()),
        enforce_userparts(&s.username).as_deref()
    );
    assert_eq!(first.authzid(), None);

    // 401: the server-first-message.
    let new_server =
        || ServerFirst::with_nonce(provider(), &first, &stored, &s.server_nonce, &s.sid);
    let server = match new_server() {
        Ok(server) => server,
        Err(e) => {
            assert_eq!(e, Error::Malformed);
            assert!(!is_printable(&s.server_nonce) || !is_token(s.sid.as_bytes()));
            return;
        }
    };
    let other_len = other(mechanism).hash().output_len();
    let other_stored = StoredCredentials::from_parts(
        other(mechanism),
        salt,
        1,
        &vec![1; other_len],
        &[2; 64][..other_len],
    )
    .unwrap();
    let mismatch =
        ServerFirst::with_nonce(provider(), &first, &other_stored, &s.server_nonce, &s.sid);
    assert_eq!(mismatch.err(), Some(Error::UnsupportedMechanism));
    let server_first = String::from(server.server_first());
    let nonce = format!("{}{}", s.client_nonce, s.server_nonce);
    let expected = format!("r={nonce},s={},i={iterations}", BASE64.encode(salt));
    assert_eq!(server_first, expected);
    assert_eq!(
        (server.sid(), server.mechanism()),
        (s.sid.as_str(), mechanism)
    );
    let challenge = wire_challenge(&server.challenge().unwrap());
    assert_eq!(challenge.data.as_deref(), Some(server_first.as_bytes()));
    assert_eq!(challenge.sid.as_deref(), Some(s.sid.as_str()));

    // req 2: the client-final-message, if the server's message is within
    // the client's limits.
    let in_bounds =
        (client_limits.min_iterations..=client_limits.max_iterations).contains(&iterations);
    let client = match new_client()
        .unwrap()
        .handle_server_first(server_first.as_bytes())
    {
        Ok(client) => client,
        Err(e) => {
            if server_first.len() > client_limits.max_message_len {
                assert_eq!(e, Error::TooLong);
            } else {
                assert!(!in_bounds);
                assert_eq!(e, Error::IterationCount);
            }
            return;
        }
    };
    assert!(server_first.len() <= client_limits.max_message_len && in_bounds);
    // A server nonce that does not extend the client's.
    let rest = &server_first[2 + nonce.len()..];
    let other_char = if nonce.starts_with('~') { '!' } else { '~' };
    for forged in [
        format!("r={}{rest}", s.client_nonce),
        format!("r={other_char}{}{rest}", &nonce[1..]),
    ] {
        let result = new_client().unwrap().handle_server_first(forged.as_bytes());
        if forged.len() <= client_limits.max_message_len {
            assert_eq!(result.err(), Some(Error::NonceMismatch));
        }
    }
    let server_max = first_limits(&server_limits, sent.len()).max_message_len;
    let verify = |message: &[u8]| {
        let result = new_server().unwrap().verify_client_final(message);
        if message.len() > server_max {
            assert_eq!(result.as_ref().err(), Some(&Error::TooLong));
            return None;
        }
        Some(result)
    };
    let message = String::from(client.client_final());
    let auth_message = format!("{},{server_first},c=biws,r={nonce}", &sent[3..]);
    let proof = check_proof(&stored, &message, &nonce, &auth_message, same);
    tamper_client_final(&verify, &message, &nonce, &proof, tamper);
    let creds = wire_credentials(&client.credentials(Some(&s.sid)).unwrap());
    assert_eq!(creds.data, message.as_bytes());
    // Credentials of another session are refused without spending it.
    for (sid, mech) in [
        (Some(format!("{}x", s.sid)), mechanism),
        (None, mechanism),
        (Some(s.sid.clone()), other(mechanism)),
    ] {
        let mut forged = creds.clone();
        forged.sid = sid;
        forged.mechanism = mech;
        assert_eq!(server.check_session(&forged), Err(Error::SessionMismatch));
        let spent = new_server().unwrap().verify_credentials(&forged);
        assert_eq!(spent.err(), Some(Error::SessionMismatch));
    }
    assert_eq!(server.check_session(&creds), Ok(()));
    let done = match server.verify_credentials(&creds) {
        Ok(done) => {
            assert!(same && message.len() <= server_max);
            done
        }
        Err(e) => {
            if message.len() > server_max {
                assert_eq!(e, Error::TooLong);
            } else {
                assert!(!same);
                assert_eq!(e, Error::InvalidProof);
            }
            return;
        }
    };

    // 200: the server-final-message.
    assert_eq!((done.sid(), done.mechanism()), (s.sid.as_str(), mechanism));
    let server_final = String::from(done.server_final());
    let hash = provider().hash(mechanism.hash()).unwrap();
    let signature = HmacKey::new(hash, stored.server_key()).sign(&[auth_message.as_bytes()]);
    assert_eq!(
        server_final,
        format!("v={}", BASE64.encode(signature.as_bytes()))
    );
    let info = done.authentication_info().unwrap();
    let info = ScramInfo::parse(info.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(info.sid.as_deref(), Some(s.sid.as_str()));
    assert_eq!(info.data, server_final.as_bytes());
    if server_final.len() > client_limits.max_message_len {
        let result = client.verify_server_final(server_final.as_bytes());
        assert_eq!(result, Err(Error::TooLong));
        return;
    }
    assert_eq!(client.verify_server_final(server_final.as_bytes()), Ok(()));
    tamper_server_final(
        &client,
        &server_final,
        signature.as_bytes(),
        tamper,
        &client_limits,
    );
}

/// Stored credentials hold what they were derived from and come back
/// unchanged from their parts.
fn check_stored(stored: &StoredCredentials, mechanism: Mechanism, salt: &[u8], iterations: u32) {
    let len = mechanism.hash().output_len();
    assert_eq!(stored.mechanism(), mechanism);
    assert_eq!((stored.salt(), stored.iterations()), (salt, iterations));
    assert_eq!(
        (stored.stored_key().len(), stored.server_key().len()),
        (len, len)
    );
    let parts = StoredCredentials::from_parts(
        mechanism,
        salt,
        iterations,
        stored.stored_key(),
        stored.server_key(),
    )
    .unwrap();
    assert_eq!(parts.stored_key(), stored.stored_key());
    assert_eq!(parts.server_key(), stored.server_key());
    let short = StoredCredentials::from_parts(mechanism, salt, iterations, &[0; 16], &[0; 16]);
    assert!(matches!(short, Err(Error::Crypto(_))));
    let zero =
        StoredCredentials::from_parts(mechanism, salt, 0, stored.stored_key(), stored.server_key());
    assert!(matches!(zero, Err(Error::IterationCount)));
}

/// The client-first-message with another GS2 header is refused (RFC 7804
/// §5).
fn gs2_headers(mechanism: Mechanism, sent: &str) {
    let bare = &sent[3..];
    for (header, expected) in [
        ("y,,", Error::Malformed),
        ("p=tls-unique,,", Error::ChannelBindingNotSupported),
        ("N,,", Error::Malformed),
        (",,", Error::Malformed),
    ] {
        let message = format!("{header}{bare}");
        let result = ClientFirst::parse(mechanism, message.as_bytes(), &Limits::DEFAULT);
        assert_eq!(result.err(), Some(expected));
    }
}

/// The proof of the client-final-message: `ClientKey XOR
/// HMAC(StoredKey, AuthMessage)`, whose hash is the stored key exactly
/// when the passwords agree (RFC 5802 §3).
fn check_proof(
    stored: &StoredCredentials,
    message: &str,
    nonce: &str,
    auth_message: &str,
    same: bool,
) -> Vec<u8> {
    let proof = message
        .strip_prefix(&format!("c=biws,r={nonce},p="))
        .unwrap();
    let proof = BASE64.decode(proof.as_bytes()).unwrap();
    let hash = provider().hash(stored.mechanism().hash()).unwrap();
    assert_eq!(proof.len(), hash.algorithm().output_len());
    let signature = HmacKey::new(hash, stored.stored_key()).sign(&[auth_message.as_bytes()]);
    let client_key: Vec<u8> = proof
        .iter()
        .zip(signature.as_bytes())
        .map(|(a, b)| a ^ b)
        .collect();
    assert_eq!(
        hash.hash(&client_key).as_bytes() == stored.stored_key(),
        same
    );
    proof
}

/// A server's verification of a client-final-message; `None` when the
/// message is over the size limit (and `TooLong` was checked).
type Verify<'a> = dyn Fn(&[u8]) -> Option<Result<ServerFinal, Error>> + 'a;

/// Changed client-final-messages fail.
fn tamper_client_final(verify: &Verify<'_>, message: &str, nonce: &str, proof: &[u8], tamper: u16) {
    let p = BASE64.encode(proof);
    // `None` stands for a message over the size limit.
    let wrong = |m: String| verify(m.as_bytes()).map(|r| r.err().unwrap());
    assert_matches(
        wrong(format!("c=biws,r={nonce}x,p={p}")),
        Error::NonceMismatch,
    );
    // `y,,` and `n,a=x,` are not the GS2 header of the first message.
    for binding in ["eSws", "bixhPXgs"] {
        let result = wrong(format!("c={binding},r={nonce},p={p}"));
        assert_matches(result, Error::ChannelBindingMismatch);
    }
    let mut changed = proof.to_vec();
    let i = usize::from(tamper) % changed.len();
    changed[i] ^= 1 << (tamper >> 13);
    let changed = BASE64.encode(&changed);
    assert_matches(
        wrong(format!("c=biws,r={nonce},p={changed}")),
        Error::InvalidProof,
    );
    let short = BASE64.encode(&proof[1..]);
    assert_matches(
        wrong(format!("c=biws,r={nonce},p={short}")),
        Error::InvalidProof,
    );
    // An extension changes the AuthMessage; a mandatory one is refused.
    assert_matches(
        wrong(format!("c=biws,r={nonce},x=y,p={p}")),
        Error::InvalidProof,
    );
    let m = wrong(format!("c=biws,r={nonce},m=y,p={p}"));
    assert_matches(m, Error::ExtensionsNotSupported);
    // Any one octet changed.
    let mut bytes = message.as_bytes().to_vec();
    let i = usize::from(tamper) % bytes.len();
    bytes[i] ^= (tamper >> 8) as u8 | 1;
    if let Some(result) = verify(&bytes) {
        assert!(result.is_err());
    }
}

/// `result` is `expected`, unless the message was over the size limit.
fn assert_matches(result: Option<Error>, expected: Error) {
    if let Some(e) = result {
        assert_eq!(e, expected);
    }
}

/// Changed server-final-messages fail on the client.
fn tamper_server_final(
    client: &ClientFinal,
    server_final: &str,
    signature: &[u8],
    tamper: u16,
    limits: &Limits,
) {
    let check = |m: &str| {
        let result = client.verify_server_final(m.as_bytes());
        if m.len() > limits.max_message_len {
            assert_eq!(result, Err(Error::TooLong));
            None
        } else {
            Some(result)
        }
    };
    let mut changed = signature.to_vec();
    let i = usize::from(tamper) % changed.len();
    changed[i] ^= 1 << (tamper >> 13);
    let forged = format!("v={}", BASE64.encode(&changed));
    if let Some(result) = check(&forged) {
        assert_eq!(result, Err(Error::InvalidServerSignature));
    }
    let mut bytes = server_final.as_bytes().to_vec();
    let i = usize::from(tamper) % bytes.len();
    bytes[i] ^= (tamper >> 8) as u8 | 1;
    assert!(client.verify_server_final(&bytes).is_err());
    if let Some(result) = check("e=invalid-proof") {
        assert_eq!(
            result,
            Err(Error::ServerError(String::from("invalid-proof")))
        );
    }
    // Optional extensions are ignored; a mandatory one is refused.
    if let Some(result) = check(&format!("{server_final},x=y")) {
        assert_eq!(result, Ok(()));
    }
    if let Some(result) = check(&format!("{server_final},m=y")) {
        assert_eq!(result, Err(Error::ExtensionsNotSupported));
    }
}

fn wire_credentials(credentials: &Credentials) -> ScramCredentials {
    let value = credentials.to_header_value();
    let credentials = Credentials::parse(value.as_bytes()).unwrap();
    ScramCredentials::parse(&credentials, &Limits::DEFAULT).unwrap()
}

fn wire_challenge(challenge: &Challenge) -> ScramChallenge {
    let value = challenge.to_header_value();
    let list = Challenge::parse_list(value.as_bytes()).unwrap();
    assert_eq!(list.len(), 1);
    ScramChallenge::parse(&list[0], &Limits::DEFAULT).unwrap()
}

/// Seeds: fields and messages of RFC 5802 §5, RFC 7677 §3 and RFC 7804
/// §5, refused GS2 headers, and exchanges with each mechanism, right and
/// wrong passwords, small limits and odd names.
pub(crate) fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for (selector, mechanism, text) in [
        (0u8, 0u8, &b"SCRAM-SHA-256 realm=\"testrealm@example.com\""[..]),
        (
            0,
            0,
            b"SCRAM-SHA-256 sid=AAAABBBBCCCCDDDD, data=\"cj1yT3ByTkdmd0ViZVJXZ2JORWtxTyVodllEcFd\
              VYTJSYVRDQWZ1eEZJbGopaE5sRiRrMCxzPVcyMlphSjBTTlk3c29Fc1VFamI2Z1E9PSxpPTQwOTY=\"",
        ),
        (0, 0, b"SCRAM-SHA-1 data=biwsbj11c2VyLHI9ZnlrbytkMmxiYkZnT05Sdjlxa3hkYXdM"),
        (0, 0, b"sid=AAAABBBBCCCCDDDD, data=\"dj02cnJpVFJCaTIzV3BSUi93dHVwK21NaFVaVW4vZEI1bkxUSlJzamw5NUc0PQ==\""),
        (0, 0, b"SCRAM-SHA-256 sr=abc, ttl=300, stale=TRUE, realm=x"),
        (0, 1, b"n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL"),
        (0, 0, b"n,a=adm=2Cin,n=us=3Der=2C,r=abc,x=ext"),
        (0, 0, b"y,,n=user,r=abc"),
        (0, 0, b"p=tls-unique,,n=user,r=abc"),
        (0x90, 0, b"n,,n=user,r=abcdefghijklmnopqrstuvwxyz"),
        (0, 1, b"r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=7"),
        (0, 0, b"r=fyko+d2lbbFgONRv9qkxdawLsrv,s=c2FsdA==,i=1,e=x"),
        (0, 0, b"r=fyko+d2lbbFgONRv9qkxdawL,s=c2FsdA==,i=1"),
        (0, 0, b"c=biws,r=fyko+d2lbbFgONRv9qkxdawLsrv,p=dHI4Fdm8F1DwhAOBNqbpgMR+wwrqF4p1NlqIdBlWWFI="),
        (0, 0, b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="),
        (0, 0, b"e=invalid-proof"),
        (0, 0, b"m=x"),
    ] {
        let mut seed = vec![0, selector, mechanism];
        seed.extend_from_slice(text);
        seeds.push(seed);
    }
    for (mechanism, flags, limits, names) in [
        (
            0u8,
            0u8,
            [5u8, 1, 31, 0],
            [
                "user",
                "pencil",
                "pencil",
                "rOprNGfwEbeRWgbNEkqO",
                "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
                "AAAABBBBCCCCDDDD",
            ],
        ),
        (
            1,
            3,
            [3, 2, 2, 0],
            [
                "user",
                "pencil",
                "pencil",
                "fyko+d2lbbFgONRv9qkxdawL",
                "3rfcNHYJY1ZVvWVs7j",
                "sid",
            ],
        ),
        (
            0,
            1,
            [1, 1, 0, 0],
            [
                "J\u{e4}s\u{f8}n Doe",
                "correct horse",
                "Correct horse",
                "n,=",
                "s",
                "s-1",
            ],
        ),
        (
            1,
            1,
            [2, 1, 3, 0],
            ["us,er=", "\u{2163}", "\u{2163}", "abc", "def", "x"],
        ),
        (
            0,
            0,
            [9, 1, 1, 0x88],
            ["user", "pencil", "pencil", "abc", "def", "x"],
        ),
        (
            0,
            0,
            [4, 1, 3, 0],
            ["", "pencil", "pencil", "abc", "def", "x"],
        ),
        (
            0,
            0,
            [4, 10, 3, 0],
            ["user", "pencil", "pencil", "abc", "def", "x"],
        ),
        (
            0,
            0,
            [4, 1, 3, 0],
            ["user", "pencil", "pencil", "abc", "def", "a b"],
        ),
    ] {
        let mut seed = vec![
            1, mechanism, limits[0], 0, limits[1], limits[2], limits[3], flags,
        ];
        seed.extend_from_slice(&0x1234u16.to_be_bytes());
        put_short_field(&mut seed, b"QSXCR+Q6sek8bf92");
        for name in names {
            put_short_field(&mut seed, name.as_bytes());
        }
        seeds.push(seed);
    }
    seeds
}
