//! Fixed-length byte values as lower-case hex in the JSON of the messages.

use std::fmt::Write as _;

use serde::{Deserialize as _, Deserializer, Serializer, de::Error as _};

const DIGITS_PER_BYTE: usize = 2;
const RADIX: u32 = 16;

pub(crate) fn serialize<const N: usize, S: Serializer>(
    bytes: &[u8; N],
    s: S,
) -> Result<S::Ok, S::Error> {
    let mut text = String::new();
    for b in bytes {
        // Writing to a String does not fail.
        let _written = write!(text, "{b:02x}").is_ok();
    }
    s.serialize_str(&text)
}

pub(crate) fn deserialize<'de, const N: usize, D: Deserializer<'de>>(
    d: D,
) -> Result<[u8; N], D::Error> {
    let text = String::deserialize(d)?;
    parse(&text).ok_or_else(|| D::Error::custom("not a lower-case hex value of the right length"))
}

fn parse<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N * DIGITS_PER_BYTE {
        return None;
    }
    let mut out = [u8::MIN; N];
    let mut digits = text.chars().map(|c| {
        c.to_digit(RADIX)
            .filter(|_| !c.is_ascii_uppercase())
            .and_then(|d| u8::try_from(d).ok())
    });
    for b in &mut out {
        for _ in u8::MIN..DIGITS_PER_BYTE as u8 {
            *b = b.wrapping_mul(RADIX as u8) | digits.next()??;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_lower_case_of_the_right_length_is_read() {
        assert_eq!(parse::<2>("0aff"), Some([0x0a, 0xff]));
        for bad in ["0AFF", "0af", "0afff", "0agf", "\u{e9}ff"] {
            assert_eq!(parse::<2>(bad), None, "{bad}");
        }
    }
}
