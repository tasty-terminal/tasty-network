//! This end's secrets kept out of the texts a peer fills (docs/design/transport.md "상대 글의
//! 비밀 가림").
//!
//! A dialer sends the connection token in message 1 and the bulk credential in every bulk
//! channel's message 1. The peer answers with texts of its own: the refusal's `error`, `ext`
//! and unknown `reason` code, the `ext` of a success, its `instance_id` and capability names,
//! a request's `error` value. A peer that puts a secret it received into one of them would get
//! it into this end's errors, causes, events, peer values, connection list and `Debug` texts.
//! The accepting end masks the same way the token it expects and, on a bulk channel, the
//! credential shown: a dialer that knows them could put them into its instance ID, capability
//! names or `ext`, which the accepting end shows in its links, its connection list and its
//! `Debug` texts. Its domain check gets them as sent.
//! Every such text goes through [`Secrets`] before it leaves the handshake, the request
//! reader or the read and write errors of a framed channel (a transport can put the peer's
//! words in its error texts): each secret's hex form in any letter case, and its bytes
//! themselves when they are valid UTF-8 (a peer can decode the hex and send the bytes as
//! text), becomes a fixed mark.
//! A peer that encodes a secret some other way is not caught; the masking keeps a returned
//! secret out of logs and screens, it does not make a peer trustworthy.
//!
//! Only the texts that leave this end are masked. The checks, and what the consumer gets for
//! its own checks (a peer's instance ID and capability names, the domain check's input), keep
//! the texts as sent; [`PeerInfo`] keeps the masked forms beside them for what is shown.

use std::io;

use serde_json::Value;
use tasty_net_identity::ConnectionToken;

use crate::hex;
use crate::link::{PeerInfo, ShownPeer};
use crate::reject::{HandshakeError, RejectReason};
use crate::transport::{ConnectError, DialAuth};
#[cfg(feature = "p2p")]
use tasty_net_p2p::P2pError;

/// An I/O error as a debug event of a handshake or its clean-up shows it: its kind and OS
/// code, not its text, which can carry the peer's words and so this end's secrets
/// (docs/design/transport.md "상대 글의 비밀 가림").
pub(crate) fn logged_io(error: &io::Error) -> String {
    format!("{:?} (os error {:?})", error.kind(), error.raw_os_error())
}

/// A connect error as [`logged_io`] shows it: the kind and OS code of an I/O error, and
/// otherwise a fixed text.
#[cfg(feature = "p2p")]
pub(crate) fn logged_connect(error: &ConnectError) -> String {
    match error {
        ConnectError::Io(e) | ConnectError::P2p(P2pError::Io(e)) => logged_io(e),
        ConnectError::Cancelled => "cancelled".to_string(),
        _ => "not an I/O error".to_string(),
    }
}

/// A P2P error as [`logged_io`] shows it: the kind and OS code of an I/O error, and otherwise
/// its fixed kind (a connect error carries texts from the network).
#[cfg(feature = "p2p")]
pub(crate) fn logged_p2p(error: &P2pError) -> String {
    match error {
        P2pError::Io(e) => logged_io(e),
        other => format!("{:?}", crate::connection_table::P2pFailureKind::from(other)),
    }
}

/// What a connection token becomes in a masked text.
pub(crate) const TOKEN_MASK: &str = "[token]";

/// What a bulk credential becomes in a masked text.
pub(crate) const CREDENTIAL_MASK: &str = "[bulk_credential]";

/// One secret's text forms and its mark.
#[derive(Clone)]
struct Needle {
    /// The hex form in lowercase, matched in any letter case.
    hex: String,
    /// The bytes as text when they are valid UTF-8, matched exactly.
    raw: Option<String>,
    mask: &'static str,
}

/// The secrets one attempt (or one link) sent. `Debug` shows only how many there are.
#[derive(Clone, Default)]
pub(crate) struct Secrets(Vec<Needle>);

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secrets({})", self.0.len())
    }
}

impl Secrets {
    /// The token of `auth`, when it is a token.
    pub(crate) fn of_auth(auth: &DialAuth) -> Self {
        match auth {
            DialAuth::Token(token) => Self::of_token(Some(token)),
            DialAuth::P2p { .. } => Self::default(),
        }
    }

    /// `token`: the one a dialer sends, or the one an accepting end expects.
    pub(crate) fn of_token(token: Option<&ConnectionToken>) -> Self {
        let mut secrets = Self::default();
        if let Some(token) = token {
            secrets.push(token.expose_hex().to_ascii_lowercase(), TOKEN_MASK);
        }
        secrets
    }

    /// These secrets and the bulk `credential`.
    pub(crate) fn with_credential(mut self, credential: &[u8; 32]) -> Self {
        self.push(hex::encode(credential), CREDENTIAL_MASK);
        self
    }

    fn push(&mut self, hex: String, mask: &'static str) {
        debug_assert!(
            hex.len() / 2 >= SHORTEST_SECRET,
            "a secret of at least 32 bytes"
        );
        let raw = hex_bytes(&hex)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|text| !text.is_empty());
        self.0.push(Needle { hex, raw, mask });
    }

    /// `text` with every secret replaced by its mark. Every match of every secret is found in
    /// the text first, overlapping ones included; matches that overlap or touch become one
    /// span, replaced by the marks of the secrets in it, once. A mark and its neighbours can
    /// form a secret again (a secret's bytes may hold a mark), so this repeats on its result
    /// until nothing matches. Each round shortens the text (a match is at least 32 bytes, the
    /// marks of one span at most [`LONGEST_MARKS`]), so it ends.
    pub(crate) fn text(&self, text: &str) -> String {
        let mut out = text.to_string();
        loop {
            let spans = self.spans(&out);
            if spans.is_empty() {
                return out;
            }
            let mut next = String::with_capacity(out.len());
            let mut at = 0;
            for span in &spans {
                next.push_str(&out[at..span.start]);
                for (needle, _) in self.0.iter().zip(&span.secrets).filter(|(_, hit)| **hit) {
                    next.push_str(needle.mask);
                }
                at = span.end;
            }
            next.push_str(&out[at..]);
            debug_assert!(next.len() < out.len(), "a masking round shortens the text");
            out = next;
        }
    }

    /// Every match in `text`, merged where matches overlap or touch, in order.
    fn spans(&self, text: &str) -> Vec<Span> {
        let lower = text.to_ascii_lowercase();
        let mut matches: Vec<(usize, usize, usize)> = Vec::new();
        for (n, needle) in self.0.iter().enumerate() {
            // ASCII lowercasing keeps every byte offset, so a match in `lower` is a match in
            // `text` at the same offsets, on character boundaries (the hex is ASCII).
            for start in match_starts(&lower, &needle.hex) {
                matches.push((start, start + needle.hex.len(), n));
            }
            if let Some(raw) = &needle.raw {
                for start in match_starts(text, raw) {
                    matches.push((start, start + raw.len(), n));
                }
            }
        }
        matches.sort_unstable();
        let mut spans: Vec<Span> = Vec::new();
        for (start, end, n) in matches {
            match spans.last_mut() {
                Some(last) if start <= last.end => last.end = last.end.max(end),
                _ => spans.push(Span {
                    start,
                    end,
                    secrets: vec![false; self.0.len()],
                }),
            }
            if let Some(last) = spans.last_mut() {
                last.secrets[n] = true;
            }
        }
        spans
    }

    /// [`Secrets::text`] on an optional text.
    pub(crate) fn opt(&self, text: Option<String>) -> Option<String> {
        text.map(|t| self.text(&t))
    }

    /// A reason with an unknown code masked; the known reasons have fixed codes.
    pub(crate) fn reason(&self, reason: RejectReason) -> RejectReason {
        match reason {
            RejectReason::Unknown(code) => RejectReason::Unknown(self.text(&code)),
            known => known,
        }
    }

    /// The peer's error with the texts it filled masked: a refusal's reason, sentence and
    /// `ext`, and the text of an I/O error (a transport can put the peer's words in it); every
    /// other error carries no peer text.
    pub(crate) fn error(&self, error: HandshakeError) -> HandshakeError {
        match error {
            HandshakeError::Rejected { reason, error, ext } => HandshakeError::Rejected {
                reason: self.reason(reason),
                error: self.text(&error),
                ext: self.opt(ext),
            },
            HandshakeError::Io(e) => HandshakeError::Io(self.io(e)),
            HandshakeError::Connect(e) => HandshakeError::Connect(self.connect(e)),
            other => other,
        }
    }

    /// An opening error with the text of its I/O error masked, also inside a P2P error (a
    /// transport can put the peer's words in the text of a failed opening); the other kinds
    /// carry no peer text.
    pub(crate) fn connect(&self, error: ConnectError) -> ConnectError {
        match error {
            ConnectError::Io(e) => ConnectError::Io(self.io(e)),
            #[cfg(feature = "p2p")]
            ConnectError::P2p(P2pError::Io(e)) => ConnectError::P2p(P2pError::Io(self.io(e))),
            other => other,
        }
    }

    /// A new error of the same kind whose text is `error`'s text masked. The inner error is
    /// not kept, also when the text held no secret: its `Debug` and its sources could hold
    /// the peer's words that its text does not show.
    fn io(&self, error: io::Error) -> io::Error {
        io::Error::new(error.kind(), self.text(&error.to_string()))
    }

    /// A read or write error of a framed channel, masked as [`Secrets::io`] does, except an
    /// error of the OS: it holds only its code and the OS's text, no peer words, and it keeps
    /// the code.
    pub(crate) fn channel_io(&self, error: io::Error) -> io::Error {
        if error.raw_os_error().is_some() {
            return error;
        }
        self.io(error)
    }

    /// The peer with the shown forms of its instance ID and capability names masked; its own
    /// values stay for the checks.
    pub(crate) fn peer(&self, peer: PeerInfo) -> PeerInfo {
        let instance_id = self.text(&peer.instance_id);
        let caps: Vec<String> = peer.caps.iter().map(|c| self.text(c)).collect();
        let shown = (instance_id != peer.instance_id || caps != peer.caps)
            .then(|| Box::new(ShownPeer { instance_id, caps }));
        PeerInfo { shown, ..peer }
    }

    /// A JSON value with every string and every object key masked.
    pub(crate) fn value(&self, value: Value) -> Value {
        if self.0.is_empty() {
            return value;
        }
        match value {
            Value::String(s) => Value::String(self.text(&s)),
            Value::Array(items) => Value::Array(items.into_iter().map(|v| self.value(v)).collect()),
            Value::Object(map) => Value::Object(
                map.into_iter()
                    .map(|(k, v)| (self.text(&k), self.value(v)))
                    .collect(),
            ),
            other => other,
        }
    }
}

/// The bytes of a hex text, or none when it is not hex of whole bytes.
fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| Some((digit(pair[0])? << 4) | digit(pair[1])?))
        .collect()
}

/// One run of the text to replace: overlapping or touching matches, and which secrets (by
/// their place in [`Secrets`]) matched in it.
struct Span {
    start: usize,
    end: usize,
    secrets: Vec<bool>,
}

/// The longest the marks of one span can be: every mark once.
const LONGEST_MARKS: usize = TOKEN_MASK.len() + CREDENTIAL_MASK.len();

/// The shortest a secret's text form is: the bytes of a 32-byte secret as text (its hex is
/// twice as long). Longer than [`LONGEST_MARKS`], which ends [`Secrets::text`].
const SHORTEST_SECRET: usize = 32;

const _: () = assert!(SHORTEST_SECRET > LONGEST_MARKS);

/// Every byte offset where `needle` starts in `text`, overlapping matches included. An empty
/// needle has none.
fn match_starts<'a>(text: &'a str, needle: &'a str) -> impl Iterator<Item = usize> + 'a {
    text.char_indices()
        .map(|(at, _)| at)
        .filter(move |&at| !needle.is_empty() && text[at..].starts_with(needle))
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use serde_json::json;
    use tasty_net_identity::ConnectionToken;

    use super::*;

    fn token(hex: &str) -> Secrets {
        Secrets::of_auth(&DialAuth::Token(
            ConnectionToken::from_str(hex).expect("token"),
        ))
    }

    /// The logged form of an I/O error or a P2P error has its kind and code, not its text: a
    /// transport's error text can carry the peer's words.
    #[test]
    fn a_logged_error_has_no_peer_words() {
        let words = format!("closed by peer: revoked {}", "AB".repeat(32));
        let io = io::Error::new(io::ErrorKind::ConnectionReset, words.clone());
        assert_eq!(logged_io(&io), "ConnectionReset (os error None)");
        #[cfg(feature = "p2p")]
        {
            assert_eq!(
                logged_p2p(&P2pError::Io(io)),
                "ConnectionReset (os error None)"
            );
            assert_eq!(logged_p2p(&P2pError::Closed), "Closed");
        }
        let reset = io::Error::from_raw_os_error(104);
        assert_eq!(
            logged_io(&reset),
            format!("{:?} (os error Some(104))", reset.kind())
        );
    }

    #[test]
    fn every_case_and_the_bytes_of_a_secret_are_masked() {
        let secrets = token(&"5e".repeat(32));
        assert_eq!(
            secrets.text(&format!("a {} b {}", "5E".repeat(32), "5e".repeat(32))),
            "a [token] b [token]"
        );
        // The token's bytes are `^` 32 times, valid UTF-8.
        assert_eq!(
            secrets.text(&format!("é {}!", "^".repeat(32))),
            "é [token]!"
        );
        assert_eq!(secrets.text("none"), "none");
        // Bytes that are not UTF-8 have no text form; their hex is still masked.
        let other = token(&"c7".repeat(32));
        assert_eq!(other.text(&"C7".repeat(32)), TOKEN_MASK);
        assert!(other.0[0].raw.is_none());
    }

    #[test]
    fn a_bulk_credential_has_its_own_mark() {
        let secrets = token(&"ab".repeat(32)).with_credential(&[0x5e; 32]);
        assert_eq!(
            secrets.text(&format!(
                "{} {} {}",
                "ab".repeat(32),
                "5E".repeat(32),
                "^".repeat(32)
            )),
            "[token] [bulk_credential] [bulk_credential]"
        );
        let p2p = Secrets::of_auth(&DialAuth::P2p {
            remote_id: tasty_net_identity::DeviceKey::from_seed([1; 32]).id(),
        })
        .with_credential(&[0xab; 32]);
        assert_eq!(p2p.text(&"ab".repeat(32)), CREDENTIAL_MASK);
    }

    #[test]
    fn a_json_value_has_its_strings_and_keys_masked() {
        let secrets = token(&"ab".repeat(32));
        let hex = "ab".repeat(32);
        let value = json!({ hex.clone(): [hex.to_uppercase(), 5, {"k": hex}] });
        assert_eq!(
            secrets.value(value),
            json!({ "[token]": ["[token]", 5, {"k": "[token]"}] })
        );
        assert_eq!(
            secrets.reason(RejectReason::Unknown(format!("bad_{}", "ab".repeat(32)))),
            RejectReason::Unknown("bad_[token]".into())
        );
        assert_eq!(secrets.reason(RejectReason::Busy), RejectReason::Busy);
    }

    /// Two matches of one secret that share a character are one run: no part of the second is
    /// left.
    #[test]
    fn matches_that_overlap_are_masked_whole() {
        let hex = format!("a1{}ca", "b2".repeat(30));
        let secrets = token(&hex);
        assert_eq!(secrets.text(&format!("{hex}{}", &hex[1..])), TOKEN_MASK);
        assert_eq!(
            secrets.text(&format!("<{hex}{}>", &hex[1..].to_uppercase())),
            format!("<{TOKEN_MASK}>")
        );
    }

    /// A secret whose bytes hold a mark: masking it once between the right neighbours forms
    /// it again, and the result has it masked too.
    #[test]
    fn a_secret_a_mark_forms_again_is_masked() {
        let raw = format!("{}{TOKEN_MASK}{}", "a".repeat(12), "b".repeat(13));
        assert_eq!(raw.len(), 32);
        let secrets = token(&crate::hex::encode(raw.as_bytes()));
        let text = format!("{}{raw}{}", "a".repeat(12), "b".repeat(13));
        let masked = secrets.text(&text);
        assert!(!masked.contains(&raw), "{masked}");
        assert_eq!(masked, TOKEN_MASK);
    }

    /// The token's hex runs into the bulk credential's: the run gets both marks and neither
    /// secret's hex is left in part.
    #[test]
    fn two_secrets_that_overlap_are_masked_whole() {
        let token_hex = format!("{}ab", "11".repeat(31));
        let mut credential = [0x22_u8; 32];
        credential[0] = 0xab;
        let credential_hex = crate::hex::encode(&credential);
        let secrets = token(&token_hex).with_credential(&credential);
        let text = format!("x {token_hex}{} y", &credential_hex[2..]);
        assert_eq!(
            secrets.text(&text),
            format!("x {TOKEN_MASK}{CREDENTIAL_MASK} y")
        );
    }

    #[test]
    fn hex_bytes_takes_only_whole_hex_bytes() {
        assert_eq!(hex_bytes("5e41"), Some(b"^A".to_vec()));
        assert_eq!(hex_bytes("5E4"), None);
        assert_eq!(hex_bytes("zz"), None);
    }
}

#[cfg(test)]
mod flow_tests;
