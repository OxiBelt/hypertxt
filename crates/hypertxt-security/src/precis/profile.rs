//! The username and password profiles of RFC 8265.

use alloc::string::String;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::unicode::{self, Chars};
use super::{Error, StringClass, bidi};
use crate::crypto::constant_time_eq;

/// How many times enforcement is reapplied, at most, to reach a stable
/// string (RFC 8264 §7, RFC 8265 §5).
const REAPPLICATIONS: usize = 3;

/// The rules of a profile (RFC 8265 §3.3.1, §3.4.1, §4.2.2).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rules {
    UsernameCaseMapped,
    UsernameCasePreserved,
    OpaqueString,
}

impl Rules {
    fn class(self) -> StringClass {
        match self {
            Self::UsernameCaseMapped | Self::UsernameCasePreserved => StringClass::Identifier,
            Self::OpaqueString => StringClass::Freeform,
        }
    }

    fn is_username(self) -> bool {
        self != Self::OpaqueString
    }

    /// Preparation: the width mapping rule (usernames), then every code
    /// point must be allowed by the string class.
    fn prepare(self, input: impl Iterator<Item = char>, len: usize) -> Result<Chars, Error> {
        let class = self.class();
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        for (position, c) in input.enumerate() {
            let c = if self.is_username() {
                unicode::width_map(c)
            } else {
                c
            };
            class.check_code_point(c, position)?;
            out.push(c);
        }
        Ok(out)
    }

    /// One application of preparation and the rules of enforcement, in
    /// the order of RFC 8264 §7.
    fn enforce_once(self, input: impl Iterator<Item = char>, len: usize) -> Result<Chars, Error> {
        let mut chars = self.prepare(input, len)?;
        // The additional mapping rule: non-ASCII spaces to U+0020.
        if self == Self::OpaqueString {
            for c in chars.iter_mut() {
                if unicode::non_ascii_space(*c) {
                    *c = ' ';
                }
            }
        }
        if self == Self::UsernameCaseMapped {
            chars = unicode::to_lowercase(&chars);
        }
        let chars = unicode::nfc(&chars);
        if self.is_username() && !bidi::satisfies(&chars) {
            return Err(Error::BidiRule);
        }
        self.class().check_chars(&chars)?;
        if chars.is_empty() {
            return Err(Error::Empty);
        }
        Ok(chars)
    }

    /// Enforcement, reapplied until the string is stable (RFC 8264 §7).
    fn enforce(self, input: &str) -> Result<Zeroizing<String>, Error> {
        let mut out = self.enforce_once(input.chars(), input.chars().count())?;
        for _ in 0..REAPPLICATIONS {
            let again = self.enforce_once(out.iter().copied(), out.len())?;
            if again == out {
                return Ok(to_string(&out));
            }
            out = again;
        }
        Err(Error::Unstable)
    }

    fn prepare_str(self, input: &str) -> Result<String, Error> {
        let chars = self.prepare(input.chars(), input.chars().count())?;
        Ok(core::mem::take(&mut *to_string(&chars)))
    }

    fn compare(self, a: &str, b: &str) -> Result<bool, Error> {
        let a = self.enforce(a)?;
        let b = self.enforce(b)?;
        Ok(constant_time_eq(a.as_bytes(), b.as_bytes()))
    }
}

/// The UTF-8 string of `chars`, allocated once.
fn to_string(chars: &[char]) -> Zeroizing<String> {
    let len = chars.iter().map(|c| c.len_utf8()).sum();
    let mut out = Zeroizing::new(String::with_capacity(len));
    out.extend(chars.iter());
    out
}

macro_rules! profile {
    ($(#[$doc:meta])* $name:ident, $prepare:literal, $enforce:literal, $compare:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
        pub struct $name;

        impl $name {
            #[doc = concat!(
                "Prepares `input` (RFC 8265 §", $prepare, "; RFC 8264 §3).\n\n",
                "Preparation checks only that the code points are allowed by ",
                "the string class (after the width mapping, for a username ",
                "profile); its result is not yet a conforming string. ",
                "Use [`Self::enforce`] for that."
            )]
            pub fn prepare(&self, input: &str) -> Result<String, Error> {
                Rules::$name.prepare_str(input)
            }

            #[doc = concat!(
                "Enforces the profile on `input` (RFC 8265 §", $enforce, "): ",
                "preparation, then the rules of the profile in the order of ",
                "RFC 8264 §7, then the behavioural rules of the string class, ",
                "and the result must not be empty. Enforcement is reapplied ",
                "to its result until it is stable, at most three more times ",
                "(RFC 8264 §7), and fails with [`Error::Unstable`] if not.\n\n",
                "The result is the string to use in the protocol: to store, ",
                "look up, or feed to a hash function."
            )]
            pub fn enforce(&self, input: &str) -> Result<String, Error> {
                Rules::$name
                    .enforce(input)
                    .map(|mut s| core::mem::take(&mut *s))
            }

            #[doc = concat!(
                "Compares two strings (RFC 8265 §", $compare, "): both are ",
                "enforced, then compared octet for octet. Only the final ",
                "comparison takes time that depends on the lengths alone: ",
                "enforcement takes time that depends on the contents. To ",
                "check a password, store and compare a hashed or derived ",
                "form, not the password (RFC 8265 §8.2).\n\n",
                "Fails if either string cannot be enforced: such a string is ",
                "not equivalent to anything."
            )]
            pub fn compare(&self, a: &str, b: &str) -> Result<bool, Error> {
                Rules::$name.compare(a, b)
            }
        }
    };
}

profile!(
    /// The UsernameCaseMapped profile of the IdentifierClass (RFC 8265
    /// §3.3): width mapping, case mapping to lowercase (the Unicode
    /// toLowerCase() operation), normalisation form C and the Bidi Rule.
    ///
    /// RFC 8265 §3.2 recommends mapping case as late as possible, such as
    /// when looking a username up or comparing it.
    UsernameCaseMapped,
    "3.3.2",
    "3.3.3",
    "3.3.4"
);

profile!(
    /// The UsernameCasePreserved profile of the IdentifierClass (RFC 8265
    /// §3.4): width mapping, normalisation form C and the Bidi Rule; case
    /// is kept.
    UsernameCasePreserved,
    "3.4.2",
    "3.4.3",
    "3.4.4"
);

profile!(
    /// The OpaqueString profile of the FreeformClass (RFC 8265 §4.2), for
    /// passwords and other secrets: non-ASCII spaces become U+0020 and the
    /// string is normalised to form C; no width or case mapping and no
    /// directionality rule.
    OpaqueString,
    "4.2.1",
    "4.2.2",
    "4.2.3"
);
