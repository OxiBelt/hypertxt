//! The chunked transfer coding (RFC 9112 §7.1).

use whitetext_core::{HeaderMap, HeaderName};

use crate::error::{Error, ErrorKind};
use crate::limits::Limits;
use crate::parse::{is_field_byte, parse_trailers};

/// An incremental decoder of a chunked body.
///
/// Chunk extensions are checked and dropped. The chunk-size line, with its
/// extensions, is limited to [`Limits::max_chunk_line`] and the trailer
/// section to [`Limits::max_head_size`] and [`Limits::max_fields`].
///
/// The trailer section is returned as received, including fields that
/// cannot be trailers, such as `Content-Length` (RFC 9110 §6.5.1): keep it
/// apart from the header section.
#[derive(Clone, Debug)]
pub struct ChunkedDecoder {
    state: State,
    limits: Limits,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Size,
    Data(u64),
    DataEnd,
    Trailers,
    Done,
}

/// What [`ChunkedDecoder::decode`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Decoded<'a> {
    /// Body data, a slice of the input.
    Data(&'a [u8]),
    /// The end of the body, with its trailer section.
    End(HeaderMap),
    /// The input holds no complete element: more is needed.
    NeedMore,
}

impl ChunkedDecoder {
    /// A decoder at the start of a body.
    pub fn new(limits: Limits) -> Self {
        Self {
            state: State::Size,
            limits,
        }
    }

    /// Whether the whole body has been decoded.
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Decodes from the start of `input`, which holds the bytes received
    /// and not consumed yet, and returns how many bytes were consumed with
    /// what they held. Call again with the rest of the input until it
    /// returns [`Decoded::NeedMore`] or [`Decoded::End`].
    pub fn decode<'a>(&mut self, input: &'a [u8]) -> Result<(usize, Decoded<'a>), Error> {
        let mut consumed = 0;
        loop {
            let rest = &input[consumed..];
            match self.state {
                State::Size => {
                    let Some((size, len)) = self.size_line(rest)? else {
                        return Ok((consumed, Decoded::NeedMore));
                    };
                    consumed += len;
                    self.state = if size == 0 {
                        State::Trailers
                    } else {
                        State::Data(size)
                    };
                }
                State::Data(remaining) => {
                    if rest.is_empty() {
                        return Ok((consumed, Decoded::NeedMore));
                    }
                    let n = usize::try_from(remaining)
                        .unwrap_or(usize::MAX)
                        .min(rest.len());
                    self.state = match remaining - n as u64 {
                        0 => State::DataEnd,
                        left => State::Data(left),
                    };
                    return Ok((consumed + n, Decoded::Data(&rest[..n])));
                }
                State::DataEnd => match rest {
                    [b'\r', b'\n', ..] => {
                        consumed += 2;
                        self.state = State::Size;
                    }
                    [] | [b'\r'] => return Ok((consumed, Decoded::NeedMore)),
                    _ => return Err(ErrorKind::Chunk.into()),
                },
                State::Trailers => {
                    let Some((trailers, len)) = parse_trailers(rest, &self.limits)? else {
                        return Ok((consumed, Decoded::NeedMore));
                    };
                    self.state = State::Done;
                    return Ok((consumed + len, Decoded::End(trailers)));
                }
                State::Done => return Ok((consumed, Decoded::NeedMore)),
            }
        }
    }

    /// Parses `chunk-size [ chunk-ext ] CRLF`.
    fn size_line(&self, input: &[u8]) -> Result<Option<(u64, usize)>, Error> {
        let window = &input[..input.len().min(self.limits.max_chunk_line)];
        let Some(lf) = window.iter().position(|&b| b == b'\n') else {
            if input.len() >= self.limits.max_chunk_line {
                return Err(ErrorKind::ChunkExtensionTooLarge.into());
            }
            // Fail early on what can never become a valid line.
            check_size_prefix(window)?;
            return Ok(None);
        };
        if lf == 0 || window[lf - 1] != b'\r' {
            return Err(ErrorKind::Chunk.into());
        }
        let line = &window[..lf - 1];
        let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
        if digits == 0 || digits > 16 {
            return Err(ErrorKind::Chunk.into());
        }
        let mut size: u64 = 0;
        for &d in &line[..digits] {
            // At most 16 hex digits: no overflow.
            let value = match d {
                b'0'..=b'9' => d - b'0',
                b'a'..=b'f' => d - b'a' + 10,
                _ => d - b'A' + 10,
            };
            size = size << 4 | u64::from(value);
        }
        check_extensions(&line[digits..])?;
        Ok(Some((size, lf + 1)))
    }
}

/// Checks the start of a size line that has no LF yet.
fn check_size_prefix(bytes: &[u8]) -> Result<(), Error> {
    let digits = bytes.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    if digits > 16 {
        return Err(ErrorKind::Chunk.into());
    }
    let rest = &bytes[digits..];
    match rest.first() {
        None => Ok(()),
        Some(_) if digits == 0 => Err(ErrorKind::Chunk.into()),
        Some(b';' | b' ' | b'\t' | b'\r') => Ok(()),
        Some(_) => Err(ErrorKind::Chunk.into()),
    }
}

/// `*( BWS ";" BWS ext-name [ BWS "=" BWS ext-val ] )` (RFC 9112 §7.1.1),
/// checked loosely: it starts with `;` after optional whitespace and holds
/// no control characters. The extensions are not interpreted.
fn check_extensions(bytes: &[u8]) -> Result<(), Error> {
    let rest = crate::parse::trim_ows(bytes);
    if rest.is_empty() && bytes.is_empty() {
        return Ok(());
    }
    if rest.first() != Some(&b';') || !bytes.iter().all(|&b| is_field_byte(b)) {
        return Err(ErrorKind::Chunk.into());
    }
    Ok(())
}

/// Appends a chunk holding `data` to `out`. Empty data appends nothing,
/// since an empty chunk would end the body.
pub fn encode_chunk(data: &[u8], out: &mut Vec<u8>) {
    if data.is_empty() {
        return;
    }
    out.reserve(data.len() + 20);
    out.extend_from_slice(format!("{:X}\r\n", data.len()).as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
}

/// Appends the last chunk and the trailer section to `out`. Nothing is
/// appended when a trailer value is one HTTP/1.1 cannot carry
/// ([`check_fields`](crate::write::check_fields)), or when the trailers
/// hold a field that frames or routes the message (`Content-Length`,
/// `Transfer-Encoding`, `Host`, `Connection`, `Trailer`, `TE`, `Upgrade`),
/// which a trailer section must not carry (RFC 9110 §6.5.1).
pub fn encode_end(trailers: &HeaderMap, out: &mut Vec<u8>) -> Result<(), Error> {
    crate::write::check_fields(trailers)?;
    const FORBIDDEN: [HeaderName; 7] = [
        HeaderName::CONTENT_LENGTH,
        HeaderName::TRANSFER_ENCODING,
        HeaderName::HOST,
        HeaderName::CONNECTION,
        HeaderName::TRAILER,
        HeaderName::TE,
        HeaderName::UPGRADE,
    ];
    if trailers.iter().any(|(name, _)| FORBIDDEN.contains(name)) {
        return Err(Error::user(crate::UserError::InvalidHead));
    }
    out.extend_from_slice(b"0\r\n");
    crate::write::write_fields(trailers, out);
    out.extend_from_slice(b"\r\n");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decodes `input` fed in pieces of `step` bytes.
    fn decode_all(input: &[u8], step: usize) -> Result<(Vec<u8>, HeaderMap), ErrorKind> {
        let mut decoder = ChunkedDecoder::new(Limits::DEFAULT);
        let mut buffered = Vec::new();
        let mut body = Vec::new();
        for piece in input.chunks(step) {
            buffered.extend_from_slice(piece);
            loop {
                let (n, decoded) = decoder.decode(&buffered).map_err(|e| e.kind())?;
                let done = match decoded {
                    Decoded::Data(data) => {
                        body.extend_from_slice(data);
                        false
                    }
                    Decoded::End(trailers) => {
                        buffered.drain(..n);
                        assert!(decoder.is_done());
                        return Ok((body, trailers));
                    }
                    Decoded::NeedMore => true,
                };
                buffered.drain(..n);
                if done {
                    break;
                }
            }
        }
        Err(ErrorKind::UnexpectedEof)
    }

    #[test]
    fn decodes_in_any_pieces() {
        let input = b"5\r\nhello\r\n1;a=b ; c=\"d\"\r\n \r\nA\r\n0123456789\r\n0\r\nX-T: 1\r\n\r\n";
        for step in 1..input.len() {
            let (body, trailers) = decode_all(input, step).unwrap();
            assert_eq!(body, b"hello 0123456789");
            assert_eq!(trailers.get("x-t").unwrap(), "1");
        }
    }

    #[test]
    fn rejects_malformed_chunks() {
        for bad in [
            &b"x\r\n"[..],
            b"\r\n",
            b"5\nhello\r\n0\r\n\r\n",
            b"5\r\nhelloX\r\n0\r\n\r\n",
            b"5 x\r\nhello\r\n0\r\n\r\n",
            b"-5\r\n",
            b"5;a\x01\r\nhello\r\n0\r\n\r\n",
            b"10000000000000000\r\n",
            b"0\r\nX-T 1\r\n\r\n",
            b"0\r\n\n",
        ] {
            for step in [1, bad.len()] {
                let result = decode_all(bad, step);
                assert!(
                    matches!(
                        result,
                        Err(ErrorKind::Chunk | ErrorKind::Field | ErrorKind::LineEnding)
                    ),
                    "{bad:?} {step}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn largest_size_does_not_overflow() {
        let mut decoder = ChunkedDecoder::new(Limits::DEFAULT);
        let (n, decoded) = decoder.decode(b"FFFFFFFFFFFFFFFF\r\nab").unwrap();
        assert_eq!((n, decoded), (20, Decoded::Data(b"ab")));
    }

    #[test]
    fn chunk_line_limit() {
        let limits = Limits {
            max_chunk_line: 8,
            ..Limits::DEFAULT
        };
        let mut decoder = ChunkedDecoder::new(limits);
        let err = decoder.decode(b"1;aaaaaaaaaa\r\n").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::ChunkExtensionTooLarge);
    }

    #[test]
    fn encodes() {
        let mut out = Vec::new();
        encode_chunk(b"", &mut out);
        encode_chunk(b"hello world, hi!", &mut out);
        let mut trailers = HeaderMap::new();
        trailers.append(
            HeaderName::from_static("x-t"),
            whitetext_core::HeaderValue::from_static("1"),
        );
        encode_end(&trailers, &mut out).unwrap();
        assert_eq!(out, b"10\r\nhello world, hi!\r\n0\r\nx-t: 1\r\n\r\n");
        let mut framing = HeaderMap::new();
        framing.append(
            HeaderName::CONTENT_LENGTH,
            whitetext_core::HeaderValue::from_u64(5),
        );
        let mut refused = Vec::new();
        assert!(encode_end(&framing, &mut refused).is_err());
        assert!(refused.is_empty());
        let (body, decoded) = decode_all(&out, 3).unwrap();
        assert_eq!(
            (body.as_slice(), decoded),
            (&b"hello world, hi!"[..], trailers)
        );
    }
}
