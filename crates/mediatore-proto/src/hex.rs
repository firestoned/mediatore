// Copyright (c) 2026 Erick Bourgeois, mediatore (the changes to the copy)
// SPDX-License-Identifier: Apache-2.0 AND MIT
//
// Copied from hex 0.4.3 (MIT OR Apache-2.0, taken under MIT), src/lib.rs and src/error.rs, under ADR-0090.
// Copyright (c) 2013-2014 The Rust Project Developers.
// Copyright (c) 2015-2020 The rust-hex Developers.
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of this
// software and associated documentation files (the "Software"), to deal in the Software
// without restriction, including without limitation the rights to use, copy, modify, merge,
// publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons
// to whom the Software is furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all copies or
// substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
// INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
// PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE
// FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
// OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
// DEALINGS IN THE SOFTWARE.
//
// Trimmed to what the workspace calls: `encode` (lowercase) and `decode` to a `Vec<u8>`,
// with the error type. The `ToHex` and `FromHex` traits, the uppercase table, the slice and
// array forms and the serde module are not copied.

//! Hexadecimal encoding and decoding, copied from the `hex` crate (ADR-0090).

use std::fmt;

const HEX_CHARS_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Why a string is not hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FromHexError {
    /// A character that is not a hex digit, at `index` in the input.
    InvalidHexCharacter {
        /// The character.
        c: char,
        /// Its position in the input.
        index: usize,
    },
    /// An odd number of digits.
    OddLength,
}

impl std::error::Error for FromHexError {}

impl fmt::Display for FromHexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            FromHexError::InvalidHexCharacter { c, index } => {
                write!(f, "Invalid character {c:?} at position {index}")
            }
            FromHexError::OddLength => write!(f, "Odd number of digits"),
        }
    }
}

/// `data` as lowercase hex, two digits per byte.
#[must_use]
pub fn encode<T: AsRef<[u8]>>(data: T) -> String {
    let data = data.as_ref();
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push(char::from(HEX_CHARS_LOWER[usize::from(byte >> 4)]));
        out.push(char::from(HEX_CHARS_LOWER[usize::from(byte & 0x0f)]));
    }
    out
}

fn val(c: u8, idx: usize) -> Result<u8, FromHexError> {
    match c {
        b'A'..=b'F' => Ok(c - b'A' + 10),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'0'..=b'9' => Ok(c - b'0'),
        _ => Err(FromHexError::InvalidHexCharacter {
            c: char::from(c),
            index: idx,
        }),
    }
}

/// The bytes `data` spells in hex, either case.
///
/// # Errors
///
/// An odd number of digits, or a character that is not a hex digit.
pub fn decode<T: AsRef<[u8]>>(data: T) -> Result<Vec<u8>, FromHexError> {
    let hex = data.as_ref();
    if hex.len() % 2 != 0 {
        return Err(FromHexError::OddLength);
    }
    hex.chunks(2)
        .enumerate()
        .map(|(i, pair)| Ok((val(pair[0], 2 * i)? << 4) | val(pair[1], 2 * i + 1)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Upstream's tests for what was kept (`test_encode`, `test_decode`, the `from_hex`
    // cases on `Vec<u8>`, `test_display`).

    #[test]
    fn test_encode() {
        assert_eq!(encode("foobar"), "666f6f626172");
        assert_eq!(encode([0x00_u8, 0x0f, 0xf0, 0xff]), "000ff0ff");
    }

    #[test]
    fn test_decode() {
        assert_eq!(decode("666f6f626172"), Ok(b"foobar".to_vec()));
        assert_eq!(decode("666F6F626172"), Ok(b"foobar".to_vec()));
        assert_eq!(decode(b"666f6f626172"), Ok(b"foobar".to_vec()));
    }

    #[test]
    fn test_invalid_length() {
        assert_eq!(decode("1"), Err(FromHexError::OddLength));
        assert_eq!(decode("666f6f6261721"), Err(FromHexError::OddLength));
    }

    #[test]
    fn test_invalid_char() {
        assert_eq!(
            decode("66ag"),
            Err(FromHexError::InvalidHexCharacter { c: 'g', index: 3 })
        );
    }

    #[test]
    fn test_empty() {
        assert_eq!(decode(""), Ok(Vec::new()));
        assert_eq!(encode(""), "");
    }

    #[test]
    fn test_from_hex_whitespace() {
        assert_eq!(
            decode("666f 6f62617"),
            Err(FromHexError::InvalidHexCharacter { c: ' ', index: 4 })
        );
    }

    #[test]
    fn test_display() {
        assert_eq!(
            FromHexError::InvalidHexCharacter { c: '\n', index: 5 }.to_string(),
            "Invalid character '\\n' at position 5"
        );
        assert_eq!(FromHexError::OddLength.to_string(), "Odd number of digits");
    }

    /// Not upstream's: every byte round-trips, so the copy agrees with what it replaced
    /// over the whole domain, not only the examples.
    #[test]
    fn every_byte_round_trips() {
        let all: Vec<u8> = (0..=u8::MAX).collect();
        let text = encode(&all);
        assert_eq!(text.len(), 512);
        assert!(text.bytes().all(|b| HEX_CHARS_LOWER.contains(&b)));
        assert_eq!(decode(&text), Ok(all.clone()));
        assert_eq!(decode(text.to_uppercase()), Ok(all));
    }
}
