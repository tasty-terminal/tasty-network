//! RFC 4648 §6 Base32 without padding: written in upper case, read in either case.

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// The bits of one letter.
const LETTER_BITS: u32 = 5;
const LETTER_MASK: u32 = (1 << LETTER_BITS) - 1;

pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut held = u32::MIN;
    let mut bits = u32::MIN;
    let letter = |v: u32| char::from(ALPHABET[(v & LETTER_MASK) as usize]);
    for b in bytes {
        held = (held << u8::BITS) | u32::from(*b);
        bits += u8::BITS;
        while bits >= LETTER_BITS {
            bits -= LETTER_BITS;
            out.push(letter(held >> bits));
        }
        held &= (1 << bits) - 1;
    }
    if bits != u32::MIN {
        out.push(letter(held << (LETTER_BITS - bits)));
    }
    out
}

/// The bytes of `text`. None for a letter outside the alphabet, for a length no encoding has,
/// and for bits left over that are not zero, so every value has one text (but for the case).
pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut held = u32::MIN;
    let mut bits = u32::MIN;
    for c in text.bytes() {
        let v = ALPHABET.iter().position(|a| *a == c.to_ascii_uppercase())?;
        held = (held << LETTER_BITS) | u32::try_from(v).ok()?;
        bits += LETTER_BITS;
        if bits >= u8::BITS {
            bits -= u8::BITS;
            out.push(u8::try_from(held >> bits).ok()?);
            held &= (1 << bits) - 1;
        }
    }
    (bits < LETTER_BITS && held == u32::MIN).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_4648_vectors() {
        for (plain, text) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(encode(plain.as_bytes()), text);
            assert_eq!(decode(text).as_deref(), Some(plain.as_bytes()));
            assert_eq!(
                decode(&text.to_lowercase()).as_deref(),
                Some(plain.as_bytes())
            );
        }
    }

    #[test]
    fn a_text_no_encoding_has_is_refused() {
        // Bits left over, impossible lengths, padding and letters outside the alphabet.
        for bad in ["MZ", "M", "MZX", "MY======", "M1", "M Y", "\u{e9}Y"] {
            assert_eq!(decode(bad), None, "{bad}");
        }
    }
}
