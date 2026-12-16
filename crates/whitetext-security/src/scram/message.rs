//! The syntax of the four SCRAM messages (RFC 5802 §7).
//!
//! The parsers borrow from the message; each attribute is `ALPHA "="
//! value`, separated by commas that never occur in values. Optional
//! extension attributes are checked for this syntax and ignored, and a
//! mandatory extension (`m=`) anywhere fails the exchange (RFC 5802 §5.1).

use alloc::string::String;
use alloc::vec::Vec;
use core::str::Split;

use whitetext_core::encoding::BASE64;

use super::{Error, Limits, is_printable, unescape_saslname};

/// The text of a received message: at most `limits.max_message_len`
/// octets of UTF-8 without NUL (`value-char`).
pub(super) fn text<'a>(data: &'a [u8], limits: &Limits) -> Result<&'a str, Error> {
    if data.len() > limits.max_message_len {
        return Err(Error::TooLong);
    }
    let text = core::str::from_utf8(data).map_err(|_| Error::Malformed)?;
    if text.contains('\0') {
        return Err(Error::Malformed);
    }
    Ok(text)
}

/// Splits `attr-val` into its name and value.
fn attr(s: &str) -> Result<(u8, &str), Error> {
    match s.as_bytes() {
        [name, b'=', _, ..] if name.is_ascii_alphabetic() => {
            let value = s.get(2..).ok_or(Error::Malformed)?;
            if *name == b'm' {
                return Err(Error::ExtensionsNotSupported);
            }
            Ok((*name, value))
        }
        _ => Err(Error::Malformed),
    }
}

/// The value of the next attribute, which must be `name`.
fn expect<'a>(attrs: &mut Split<'a, char>, name: u8) -> Result<&'a str, Error> {
    let (n, value) = attr(attrs.next().ok_or(Error::Malformed)?)?;
    if n != name {
        return Err(Error::Malformed);
    }
    Ok(value)
}

/// Checks the remaining attributes as extensions, which are ignored.
fn extensions(attrs: Split<'_, char>) -> Result<(), Error> {
    for a in attrs {
        attr(a)?;
    }
    Ok(())
}

/// Decodes canonical base64 without whitespace (RFC 7804 §2.1).
fn base64(value: &str) -> Result<Vec<u8>, Error> {
    BASE64
        .decode(value.as_bytes())
        .map_err(|_| Error::Malformed)
}

/// A nonce attribute value: printable ASCII except `,`.
fn nonce(value: &str) -> Result<&str, Error> {
    if is_printable(value) {
        Ok(value)
    } else {
        Err(Error::Malformed)
    }
}

/// A client-first-message, as the server reads it.
#[derive(Debug)]
pub(super) struct ClientFirstMessage<'a> {
    /// The GS2 header, both commas included.
    pub(super) gs2_header: &'a str,
    /// The authorization identity, unescaped.
    pub(super) authzid: Option<String>,
    /// The username, unescaped.
    pub(super) username: String,
    /// The client nonce.
    pub(super) nonce: &'a str,
    /// The client-first-message-bare.
    pub(super) bare: &'a str,
}

/// Parses `gs2-header client-first-message-bare`.
pub(super) fn parse_client_first(msg: &str) -> Result<ClientFirstMessage<'_>, Error> {
    if msg.starts_with("p=") {
        return Err(Error::ChannelBindingNotSupported);
    }
    // RFC 7804 §5: the GS2 header always starts with `n`; otherwise the
    // message is invalid. RFC 5802 §5 also allowed `y`, but the newer RFC
    // wins.
    let after_flag = msg.strip_prefix("n,").ok_or(Error::Malformed)?;
    let (authzid, bare) = after_flag.split_once(',').ok_or(Error::Malformed)?;
    let authzid = match authzid {
        "" => None,
        a => Some(unescape_saslname(
            a.strip_prefix("a=").ok_or(Error::Malformed)?,
        )?),
    };
    let gs2_header = msg.get(..msg.len() - bare.len()).ok_or(Error::Malformed)?;
    let mut attrs = bare.split(',');
    let username = unescape_saslname(expect(&mut attrs, b'n')?)?;
    let nonce = nonce(expect(&mut attrs, b'r')?)?;
    extensions(attrs)?;
    Ok(ClientFirstMessage {
        gs2_header,
        authzid,
        username,
        nonce,
        bare,
    })
}

/// A server-first-message, as the client reads it.
#[derive(Debug)]
pub(super) struct ServerFirstMessage<'a> {
    pub(super) nonce: &'a str,
    pub(super) salt: Vec<u8>,
    pub(super) iterations: u32,
}

/// Parses `nonce "," salt "," iteration-count ["," extensions]`, with the
/// iteration count within `limits`.
pub(super) fn parse_server_first<'a>(
    msg: &'a str,
    limits: &Limits,
) -> Result<ServerFirstMessage<'a>, Error> {
    let mut attrs = msg.split(',');
    let nonce = nonce(expect(&mut attrs, b'r')?)?;
    let salt = base64(expect(&mut attrs, b's')?)?;
    if salt.is_empty() {
        return Err(Error::Malformed);
    }
    let iterations = iteration_count(expect(&mut attrs, b'i')?, limits)?;
    extensions(attrs)?;
    Ok(ServerFirstMessage {
        nonce,
        salt,
        iterations,
    })
}

/// Reads a `posit-number` and checks it against `limits`.
fn iteration_count(value: &str, limits: &Limits) -> Result<u32, Error> {
    let bytes = value.as_bytes();
    if !bytes.iter().all(u8::is_ascii_digit) || bytes.first() == Some(&b'0') {
        return Err(Error::Malformed);
    }
    // Every digit is checked, so the only failure left is overflow.
    let count: u32 = value.parse().map_err(|_| Error::IterationCount)?;
    if count < limits.min_iterations || count > limits.max_iterations {
        return Err(Error::IterationCount);
    }
    Ok(count)
}

/// A client-final-message, as the server reads it.
#[derive(Debug)]
pub(super) struct ClientFinalMessage<'a> {
    pub(super) channel_binding: Vec<u8>,
    pub(super) nonce: &'a str,
    pub(super) without_proof: &'a str,
    pub(super) proof: Vec<u8>,
}

/// Parses `channel-binding "," nonce ["," extensions] "," proof`.
pub(super) fn parse_client_final(msg: &str) -> Result<ClientFinalMessage<'_>, Error> {
    let (without_proof, proof) = msg.rsplit_once(',').ok_or(Error::Malformed)?;
    let proof = match attr(proof)? {
        (b'p', value) => base64(value)?,
        _ => return Err(Error::Malformed),
    };
    let mut attrs = without_proof.split(',');
    let channel_binding = base64(expect(&mut attrs, b'c')?)?;
    let nonce = nonce(expect(&mut attrs, b'r')?)?;
    extensions(attrs)?;
    Ok(ClientFinalMessage {
        channel_binding,
        nonce,
        without_proof,
        proof,
    })
}

/// A server-final-message, as the client reads it.
#[derive(Debug)]
pub(super) enum ServerFinalMessage {
    /// The ServerSignature (`v=`).
    Verifier(Vec<u8>),
    /// A `server-error-value` (`e=`).
    Error(String),
}

/// Parses `(server-error / verifier) ["," extensions]`.
pub(super) fn parse_server_final(msg: &str) -> Result<ServerFinalMessage, Error> {
    let mut attrs = msg.split(',');
    let result = match attr(attrs.next().ok_or(Error::Malformed)?)? {
        (b'v', value) => ServerFinalMessage::Verifier(base64(value)?),
        (b'e', value) => ServerFinalMessage::Error(String::from(value)),
        _ => return Err(Error::Malformed),
    };
    extensions(attrs)?;
    Ok(result)
}
