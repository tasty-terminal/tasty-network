//! The access credential a device sends to its rendezvous server (docs/design/rendezvous.md
//! "기기 인증").

use std::fmt;

use tasty_net_rendezvous::wire::message::{CREDENTIAL_MAX_BYTES, credential_is_valid};

/// An opaque text the server's access policy judges at every registration. The server reads
/// it, so it must be issued for that server only. It is 1 to [`CREDENTIAL_MAX_BYTES`] bytes of
/// visible ASCII (0x21-0x7E). Its `Debug` form hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerCredential(String);

/// The text is empty, longer than the wire format takes, or has a byte outside visible ASCII.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidCredential;

impl fmt::Display for InvalidCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the server credential is not 1 to {CREDENTIAL_MAX_BYTES} bytes of visible ASCII \
             (0x21-0x7E)"
        )
    }
}

impl std::error::Error for InvalidCredential {}

impl ServerCredential {
    /// The credential `text`, which must be in the range of [`credential_is_valid`].
    pub fn new(text: impl Into<String>) -> Result<Self, InvalidCredential> {
        let text = text.into();
        if !credential_is_valid(&text) {
            return Err(InvalidCredential);
        }
        Ok(ServerCredential(text))
    }

    /// The text, for the `hello` message.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ServerCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerCredential(<hidden>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_is_bounded_and_hidden() {
        assert_eq!(ServerCredential::new(""), Err(InvalidCredential));
        assert!(ServerCredential::new("x".repeat(CREDENTIAL_MAX_BYTES)).is_ok());
        assert_eq!(
            ServerCredential::new("x".repeat(CREDENTIAL_MAX_BYTES + 1)),
            Err(InvalidCredential)
        );
        for text in ["\"", "\\"] {
            assert!(ServerCredential::new(text.repeat(CREDENTIAL_MAX_BYTES)).is_ok());
        }
        for text in [" ", "a b", "a\n", "\u{1}", "\u{7f}", "\u{e9}"] {
            assert_eq!(
                ServerCredential::new(text),
                Err(InvalidCredential),
                "{text:?}"
            );
        }
        let shown = format!("{:?}", ServerCredential::new("s3cret"));
        assert!(!shown.contains("s3cret"), "{shown}");
    }
}
