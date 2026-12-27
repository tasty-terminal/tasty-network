//! The errors of this crate.

use std::fmt;
use std::io;

use crate::message::RefusalReason;

/// Why a text is not an invitation this device can use. Nothing was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum InvitationError {
    /// The text is not a Tasty invitation.
    NotAnInvitation,
    /// The text was damaged on its way.
    Corrupt,
    /// An invitation of a version this device does not know.
    UnsupportedVersion(u8),
    /// It holds a flag or an extension this device must know and does not.
    UnsupportedField,
    /// The text is whole, and a value in it is not allowed.
    Malformed,
    /// It ran out, by this device's clock.
    Expired,
    /// This device made it.
    SelfInvitation,
}

impl fmt::Display for InvitationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAnInvitation => f.write_str("the text is not a Tasty pairing invitation"),
            Self::Corrupt => f.write_str("the pairing invitation is damaged; scan it again"),
            Self::UnsupportedVersion(v) => write!(
                f,
                "the pairing invitation has version {v}, which this version does not support"
            ),
            Self::UnsupportedField => {
                f.write_str("the pairing invitation needs a feature this version does not support")
            }
            Self::Malformed => f.write_str("the pairing invitation holds an invalid value"),
            Self::Expired => f.write_str("the pairing invitation has expired"),
            Self::SelfInvitation => f.write_str("the pairing invitation is this device's own"),
        }
    }
}

impl std::error::Error for InvitationError {}

/// Why a pairing did not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PairError {
    /// The invitation cannot be used.
    Invitation(InvitationError),
    /// The inviting device refused. On that device: what it answered.
    Refused(RefusalReason),
    /// The inviting device's proof is wrong: the two devices hold different invitations.
    Tampered,
    /// This device could not show the confirmation code, so nobody could compare it.
    CodeNotShown,
    /// The peer sent something that is not the pairing protocol.
    Protocol,
    /// The peer did not answer in time.
    Timeout,
    /// The stream failed, or a record could not be stored.
    Io(io::ErrorKind),
}

impl fmt::Display for PairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invitation(e) => e.fmt(f),
            Self::Refused(r) => write!(f, "the pairing was refused: {r}"),
            Self::Tampered => f.write_str("the pairing invitation was changed on its way"),
            Self::CodeNotShown => f.write_str("the pairing code could not be shown"),
            Self::Protocol => f.write_str("the peer broke the pairing protocol"),
            Self::Timeout => f.write_str("the peer did not answer the pairing in time"),
            Self::Io(kind) => write!(f, "the pairing failed: {kind}"),
        }
    }
}

impl std::error::Error for PairError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invitation(e) => Some(e),
            _ => None,
        }
    }
}

impl From<InvitationError> for PairError {
    fn from(e: InvitationError) -> Self {
        Self::Invitation(e)
    }
}

impl From<io::Error> for PairError {
    /// A read or write limit that passed is [`PairError::Timeout`].
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::Timeout,
            kind => Self::Io(kind),
        }
    }
}

/// The host or the port of a rendezvous server is not one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidServer;

impl fmt::Display for InvalidServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "the server is not a DNS name, an IPv4 or an IPv6 address with a port other than 0",
        )
    }
}

impl std::error::Error for InvalidServer {}

/// Why a stored record was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordError {
    /// A record of a version this device does not know.
    UnsupportedVersion(u64),
    /// Not a record.
    Malformed,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(
                f,
                "the paired device record has version {v}, which this version does not support"
            ),
            Self::Malformed => f.write_str("the paired device record is not valid"),
        }
    }
}

impl std::error::Error for RecordError {}
