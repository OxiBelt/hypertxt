//! Pieces shared by the client and server connections.

use hypertxt_core::{HeaderMap, HeaderName, HeaderValue, Version};

use crate::chunked::{ChunkedDecoder, Decoded, encode_chunk, encode_end};
use crate::error::{Error, ErrorKind, UserError};
use crate::framing::{content_length, transfer_encoding};
use crate::limits::Limits;
use crate::parse::trim_ows;

/// Bytes received and not consumed yet.
#[derive(Debug, Default)]
pub(super) struct Input {
    buf: Vec<u8>,
    start: usize,
    pub(super) eof: bool,
}

impl Input {
    pub(super) fn push(&mut self, bytes: &[u8]) {
        if self.start > 0 && self.start >= self.buf.len() / 2 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.buf[self.start..]
    }

    pub(super) fn consume(&mut self, n: usize) {
        self.start += n;
        if self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        }
    }

    pub(super) fn len(&self) -> usize {
        self.buf.len() - self.start
    }

    pub(super) fn take(&mut self) -> Vec<u8> {
        let rest = self.bytes().to_vec();
        self.buf.clear();
        self.start = 0;
        rest
    }
}

/// A body being received.
#[derive(Debug)]
pub(super) enum BodyReader {
    Length(u64),
    Chunked(ChunkedDecoder),
    Close,
}

/// What a body reader produced.
pub(super) enum Read {
    Data(Vec<u8>),
    End(HeaderMap),
    NeedMore,
}

impl BodyReader {
    /// Reads the next piece of the body from `input`.
    pub(super) fn read(&mut self, input: &mut Input) -> Result<Read, Error> {
        match self {
            Self::Length(remaining) => {
                if *remaining == 0 {
                    return Ok(Read::End(HeaderMap::new()));
                }
                let available = input.bytes();
                if available.is_empty() {
                    return eof_or_more(input);
                }
                let n = usize::try_from(*remaining)
                    .unwrap_or(usize::MAX)
                    .min(available.len());
                let data = available[..n].to_vec();
                input.consume(n);
                *remaining -= n as u64;
                Ok(Read::Data(data))
            }
            Self::Chunked(decoder) => {
                let (n, decoded) = decoder.decode(input.bytes())?;
                let read = match decoded {
                    Decoded::Data(data) => Read::Data(data.to_vec()),
                    Decoded::End(trailers) => Read::End(trailers),
                    Decoded::NeedMore => {
                        input.consume(n);
                        return eof_or_more(input);
                    }
                };
                input.consume(n);
                Ok(read)
            }
            Self::Close => {
                if input.len() > 0 {
                    Ok(Read::Data(input.take()))
                } else if input.eof {
                    Ok(Read::End(HeaderMap::new()))
                } else {
                    Ok(Read::NeedMore)
                }
            }
        }
    }
}

fn eof_or_more(input: &Input) -> Result<Read, Error> {
    if input.eof {
        Err(ErrorKind::UnexpectedEof.into())
    } else {
        Ok(Read::NeedMore)
    }
}

/// A body being sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyWriter {
    /// The message has no body.
    Empty,
    Length(u64),
    Chunked,
    /// The body ends when the connection closes.
    Close,
}

impl BodyWriter {
    /// The writer for an outgoing message whose fields are `fields`, when
    /// it can have a body; `None` when the fields ask for neither
    /// `Content-Length` nor `Transfer-Encoding`.
    pub(super) fn from_fields(fields: &HeaderMap, version: Version) -> Result<Option<Self>, Error> {
        let invalid = |_| Error::user(UserError::InvalidHead);
        let chunked = transfer_encoding(fields, version).map_err(invalid)?;
        let length = content_length(fields).map_err(invalid)?;
        Ok(match (chunked, length) {
            (true, Some(_)) => return Err(Error::user(UserError::InvalidHead)),
            (true, None) => Some(Self::Chunked),
            (false, Some(n)) => Some(Self::Length(n)),
            (false, None) => None,
        })
    }

    pub(super) fn write(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        match self {
            Self::Empty if data.is_empty() => {}
            Self::Empty => return Err(Error::user(UserError::BodyNotAllowed)),
            Self::Length(remaining) => {
                let n = data.len() as u64;
                if n > *remaining {
                    return Err(Error::user(UserError::BodyTooLong));
                }
                *remaining -= n;
                out.extend_from_slice(data);
            }
            Self::Chunked => encode_chunk(data, out),
            Self::Close => out.extend_from_slice(data),
        }
        Ok(())
    }

    pub(super) fn finish(&self, trailers: &HeaderMap, out: &mut Vec<u8>) -> Result<(), Error> {
        if !trailers.is_empty() && *self != Self::Chunked {
            return Err(Error::user(UserError::TrailersNotAllowed));
        }
        match self {
            Self::Length(remaining) if *remaining > 0 => Err(Error::user(UserError::BodyTooShort)),
            Self::Chunked => {
                encode_end(trailers, out);
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// Whether a `Connection` field of `fields` lists `option`
/// (case-insensitively, RFC 9110 §7.6.1).
pub(super) fn has_connection_option(fields: &HeaderMap, option: &str) -> bool {
    fields.get_all(HeaderName::CONNECTION).any(|value| {
        value
            .as_bytes()
            .split(|&b| b == b',')
            .any(|o| trim_ows(o).eq_ignore_ascii_case(option.as_bytes()))
    })
}

/// Whether a message with `version` and `fields` lets the connection
/// persist (RFC 9112 §9.3).
pub(super) fn wants_keep_alive(version: Version, fields: &HeaderMap) -> bool {
    match version {
        Version::Http11 => !has_connection_option(fields, "close"),
        _ => has_connection_option(fields, "keep-alive") && !has_connection_option(fields, "close"),
    }
}

pub(super) fn append_connection_option(fields: &mut HeaderMap, option: &'static str) {
    fields.append(HeaderName::CONNECTION, HeaderValue::from_static(option));
}

/// Whether the input buffer has room for more peer bytes.
pub(super) fn input_has_room(input: &Input, limits: &Limits) -> bool {
    input.len() < limits.max_head_size
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_options() {
        let mut fields = HeaderMap::new();
        assert!(wants_keep_alive(Version::Http11, &fields));
        assert!(!wants_keep_alive(Version::Http10, &fields));
        fields.append(
            HeaderName::CONNECTION,
            HeaderValue::from_static("Keep-Alive, x"),
        );
        assert!(wants_keep_alive(Version::Http10, &fields));
        fields.append(HeaderName::CONNECTION, HeaderValue::from_static(" CLOSE "));
        assert!(!wants_keep_alive(Version::Http11, &fields));
        assert!(!wants_keep_alive(Version::Http10, &fields));
    }

    #[test]
    fn writers() {
        let mut out = Vec::new();
        let mut writer = BodyWriter::Length(3);
        writer.write(b"ab", &mut out).unwrap();
        assert_eq!(
            writer
                .finish(&HeaderMap::new(), &mut out)
                .unwrap_err()
                .kind(),
            ErrorKind::User(UserError::BodyTooShort)
        );
        assert_eq!(
            writer.write(b"cd", &mut out).unwrap_err().kind(),
            ErrorKind::User(UserError::BodyTooLong)
        );
        writer.write(b"c", &mut out).unwrap();
        writer.finish(&HeaderMap::new(), &mut out).unwrap();
        assert_eq!(out, b"abc");
        let mut empty = BodyWriter::Empty;
        empty.write(b"", &mut out).unwrap();
        assert!(empty.write(b"x", &mut out).is_err());
    }
}
