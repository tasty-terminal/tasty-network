//! Pairing for the device that scans (docs/design/mobile.md "바인딩 API (페어링)",
//! docs/design/pairing.md). The device that makes the invitation uses the Rust API.

use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tasty_net_identity::DeviceId;
use tasty_net_p2p::{
    P2pCancel, P2pCloseReason, P2pConnectError, P2pConnection, P2pEndpoint, P2pError, P2pStream,
};
use tasty_net_pairing::settings::PairingSettings;
use tasty_net_pairing::{
    Invitation, InvitationError, Joiner, PairError, PairedPeer, RefusalReason, run_joiner,
};
use tasty_net_transport::{AttemptCancel, Cancellable, Cancelled};

use crate::error::{P2pConnectFailure, P2pFailureKind};

/// What an invitation says. Its secret is not here.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct InvitationRecord {
    /// The device that made it.
    pub host_device_id: String,
    /// The rendezvous server's DNS name or IP address. The app resolves it for
    /// `P2pSetup::server_addr`.
    pub server_host: String,
    /// The server's UDP port.
    pub server_port: u16,
    /// The server's public key, for `P2pSetup::server_key`.
    pub server_key: String,
    /// Whether the server asks for an access credential (`P2pSetup::server_credential`).
    pub credential_required: bool,
    /// When the invitation ends, in Unix seconds.
    pub expires_unix: u64,
}

/// A device this one paired with. The app keeps `record_json` and gives `device_id` back in
/// `P2pSetup::paired_devices` when it starts again.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PairedPeerRecord {
    /// The peer's device ID, for `TastyNet::open_attach`.
    pub device_id: String,
    /// The name the peer gave itself, for the screen only.
    pub name: String,
    /// The rendezvous server's DNS name or IP address.
    pub server_host: String,
    /// The server's UDP port.
    pub server_port: u16,
    /// The server's public key.
    pub server_key: String,
    /// Whether the server asks for an access credential.
    pub credential_required: bool,
    /// When the devices were paired, in Unix seconds.
    pub paired_at_unix: u64,
    /// The whole record as JSON text.
    pub record_json: String,
}

impl From<&PairedPeer> for PairedPeerRecord {
    fn from(peer: &PairedPeer) -> Self {
        Self {
            device_id: peer.device_id.to_string(),
            name: peer.name.clone(),
            server_host: peer.server.host().to_string(),
            server_port: peer.server.port(),
            server_key: peer.server.key().to_string(),
            credential_required: peer.server.credential_required(),
            paired_at_unix: peer.paired_at,
            record_json: peer.to_json(),
        }
    }
}

/// Why a text is not an invitation this device can use (`InvitationError`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum InvitationFailureKind {
    /// Not a Tasty invitation.
    NotAnInvitation,
    /// Damaged on its way; scan it again.
    Corrupt,
    /// Made by a newer version.
    UnsupportedVersion,
    /// It needs a feature this version does not have.
    UnsupportedField,
    /// It holds an invalid value.
    Malformed,
    /// It ran out, by this device's clock.
    Expired,
    /// This device's own.
    SelfInvitation,
    /// A failure this version does not know.
    Other,
}

impl From<InvitationError> for InvitationFailureKind {
    fn from(error: InvitationError) -> Self {
        match error {
            InvitationError::NotAnInvitation => Self::NotAnInvitation,
            InvitationError::Corrupt => Self::Corrupt,
            InvitationError::UnsupportedVersion(_) => Self::UnsupportedVersion,
            InvitationError::UnsupportedField => Self::UnsupportedField,
            InvitationError::Malformed => Self::Malformed,
            InvitationError::Expired => Self::Expired,
            InvitationError::SelfInvitation => Self::SelfInvitation,
            _ => Self::Other,
        }
    }
}

/// Why the inviting device refused (`RefusalReason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PairingRefusal {
    /// The person refused.
    Rejected,
    /// The invitation ran out.
    Expired,
    /// The invitation was used already.
    Consumed,
    /// The invitation was changed on its way.
    Tampered,
    /// The invitation is no longer open.
    UnknownInvitation,
    /// The invitation took too many requests.
    Busy,
    /// The inviting device does not know this version.
    UnsupportedVersion,
    /// Nobody approved in time.
    ApprovalTimeout,
}

impl From<RefusalReason> for PairingRefusal {
    fn from(reason: RefusalReason) -> Self {
        match reason {
            RefusalReason::Rejected => Self::Rejected,
            RefusalReason::Expired => Self::Expired,
            RefusalReason::Consumed => Self::Consumed,
            RefusalReason::Tampered => Self::Tampered,
            RefusalReason::UnknownInvitation => Self::UnknownInvitation,
            RefusalReason::Busy => Self::Busy,
            RefusalReason::UnsupportedVersion => Self::UnsupportedVersion,
            RefusalReason::ApprovalTimeout => Self::ApprovalTimeout,
        }
    }
}

/// Why a pairing did not succeed.
#[uniffi::export(Display)]
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Error)]
pub enum PairingFailure {
    /// The text is not an invitation this device can use. Nothing was sent.
    Invitation {
        /// Why.
        kind: InvitationFailureKind,
    },
    /// The inviting device refused.
    Refused {
        /// Why.
        reason: PairingRefusal,
    },
    /// The inviting device holds another invitation than the one scanned.
    Tampered,
    /// The app's `PairingCodeListener` failed, so nobody could compare the code. This device
    /// closed the connection and did not put the peer on its allow list.
    CodeNotShown,
    /// No connection to the inviting device. `Declined`: its invitation is closed.
    /// `RendezvousUnavailable` with a stop cause: the server refused this device or its
    /// credential.
    Connect {
        /// Why.
        failure: P2pConnectFailure,
    },
    /// This `TastyNet` has no P2P setup.
    NoP2p,
    /// The invitation names another server than this `TastyNet` registers on. Open one with the
    /// invitation's server.
    OtherServer,
    /// The P2P endpoint cannot be used.
    Unavailable {
        /// Which failure.
        kind: P2pFailureKind,
    },
    /// The inviting device broke the pairing protocol.
    /// Swift does not allow `Protocol` as the name of a case without associated values.
    ProtocolViolation,
    /// The inviting device did not answer in time.
    Timeout,
    /// The connection failed during the exchange.
    Io {
        /// The kind of the I/O error.
        detail: String,
    },
    /// The app cancelled.
    Cancelled,
}

impl fmt::Display for PairingFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invitation { kind } => {
                write!(f, "the pairing invitation cannot be used: {kind:?}")
            }
            Self::Refused { reason } => write!(f, "the pairing was refused: {reason:?}"),
            Self::Tampered => PairError::Tampered.fmt(f),
            Self::CodeNotShown => PairError::CodeNotShown.fmt(f),
            Self::Connect { failure } => {
                write!(f, "no connection to the inviting device: {failure:?}")
            }
            Self::NoP2p => f.write_str("P2P is not set up on this device"),
            Self::OtherServer => {
                f.write_str("the pairing invitation names another rendezvous server")
            }
            Self::Unavailable { kind } => write!(f, "P2P cannot be used: {kind:?}"),
            Self::ProtocolViolation => PairError::Protocol.fmt(f),
            Self::Timeout => PairError::Timeout.fmt(f),
            Self::Io { detail } => write!(f, "the pairing failed: {detail}"),
            Self::Cancelled => f.write_str("the pairing was cancelled"),
        }
    }
}

impl std::error::Error for PairingFailure {}

impl From<InvitationError> for PairingFailure {
    fn from(error: InvitationError) -> Self {
        Self::Invitation { kind: error.into() }
    }
}

impl From<Cancelled> for PairingFailure {
    fn from(_: Cancelled) -> Self {
        Self::Cancelled
    }
}

impl From<PairError> for PairingFailure {
    fn from(error: PairError) -> Self {
        match error {
            PairError::Invitation(e) => e.into(),
            PairError::Refused(reason) => Self::Refused {
                reason: reason.into(),
            },
            PairError::Tampered => Self::Tampered,
            PairError::CodeNotShown => Self::CodeNotShown,
            PairError::Protocol => Self::ProtocolViolation,
            PairError::Timeout => Self::Timeout,
            PairError::Io(kind) => Self::Io {
                detail: kind.to_string(),
            },
            other => Self::Io {
                detail: other.to_string(),
            },
        }
    }
}

impl From<&P2pError> for PairingFailure {
    fn from(error: &P2pError) -> Self {
        match error {
            P2pError::Connect(P2pConnectError::Cancelled) => Self::Cancelled,
            P2pError::Connect(e) => Self::Connect { failure: e.into() },
            other => Self::Unavailable { kind: other.into() },
        }
    }
}

/// Why the app did not show the code. The library keeps no part of it.
#[derive(Debug, uniffi::Error)]
pub enum PairingCodeError {
    /// The app's listener failed.
    Failed {
        /// The app's error text. The library does not show or keep it.
        reason: String,
    },
}

impl fmt::Display for PairingCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed { .. } => f.write_str("the app did not show the pairing code"),
        }
    }
}

impl std::error::Error for PairingCodeError {}

impl From<uniffi::UnexpectedUniFFICallbackError> for PairingCodeError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        // The text of an unexpected foreign exception is its stack trace: not kept.
        Self::Failed {
            reason: String::new(),
        }
    }
}

/// Shows the confirmation code of a pairing.
#[uniffi::export(with_foreign)]
pub trait PairingCodeListener: Send + Sync {
    /// Show `code`, the six digits the other device shows too, and `host_name`, the name it
    /// gave itself. It is called once, on the thread that called `TastyNet::pair`, and must
    /// return at once: the call goes on waiting for the approval at the other device. An error,
    /// also an unexpected exception, ends the pairing with `PairingFailure::CodeNotShown`: the
    /// person has nothing to compare, so an approval at the other device does not count here.
    fn on_code(&self, code: String, host_name: String) -> Result<(), PairingCodeError>;
}

/// Reads the text of a QR code without the network. `now_unix` is this device's time in Unix
/// seconds; an invitation that ran out is `Expired`.
#[uniffi::export]
pub fn parse_invitation(text: String, now_unix: u64) -> Result<InvitationRecord, PairingFailure> {
    let invitation = fresh(&text, now_unix)?;
    let server = invitation.server();
    Ok(InvitationRecord {
        host_device_id: invitation.host_id().to_string(),
        server_host: server.host().to_string(),
        server_port: server.port(),
        server_key: server.key().to_string(),
        credential_required: server.credential_required(),
        expires_unix: invitation.expires_unix(),
    })
}

fn fresh(text: &str, now_unix: u64) -> Result<Invitation, InvitationError> {
    let invitation = Invitation::parse(text)?;
    invitation.check_fresh(now_unix, PairingSettings::new().clock_skew())?;
    Ok(invitation)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct PunchCancel(P2pCancel);

impl Cancellable for PunchCancel {
    fn cancel(&self) {
        self.0.cancel();
    }
}

/// The pairing connection. It is of this one exchange, so its end, also by a cancel, closes it.
struct PairingConnection(P2pConnection);

impl Cancellable for PairingConnection {
    fn cancel(&self) {
        self.0.close(P2pCloseReason::Closed);
    }
}

/// Scan to record: checks the invitation, connects to its device, runs the exchange and puts
/// the peer on the allow list with `store`.
pub(crate) fn pair(
    endpoint: Option<(&P2pEndpoint, DeviceId)>,
    own_id: DeviceId,
    text: &str,
    device_name: &str,
    listener: &dyn PairingCodeListener,
    cancel: &AttemptCancel,
    store: impl FnOnce(DeviceId),
) -> Result<PairedPeerRecord, PairingFailure> {
    let invitation = fresh(text, now_unix())?;
    let host = invitation.host_id();
    let server_key = invitation.server().key();
    let joiner = Joiner::new(invitation, own_id, device_name)?;
    let (endpoint, own_server) = endpoint.ok_or(PairingFailure::NoP2p)?;
    if own_server != server_key {
        return Err(PairingFailure::OtherServer);
    }
    let punch = P2pCancel::new();
    let punching = cancel.register(Arc::new(PunchCancel(punch.clone())))?;
    let conn = endpoint
        .connect_with_cancel(host, &punch)
        .map_err(|e| PairingFailure::from(&e))?;
    let conn = Arc::new(PairingConnection(conn));
    let connected = cancel.register(conn.clone());
    let paired = connected
        .map_err(PairingFailure::from)
        .and_then(|registered| {
            let paired = exchange(&conn.0, &punch, joiner, listener);
            if paired.is_ok() {
                // From here a cancel comes too late: the other device has this one listed.
                registered.release()?;
            }
            paired
        });
    drop(punching);
    if let Ok(peer) = &paired {
        store(peer.device_id);
    }
    let left = conn.0.close_reason();
    conn.0.close(P2pCloseReason::Closed);
    match paired {
        Ok(peer) => Ok(PairedPeerRecord::from(&peer)),
        Err(_) if cancel.is_cancelled() => Err(PairingFailure::Cancelled),
        // This device ended it, whatever the other one did meanwhile.
        Err(PairingFailure::CodeNotShown) => Err(PairingFailure::CodeNotShown),
        // The invitation closed between the punch and the first line.
        Err(_) if left == Some(P2pCloseReason::NotPaired) => Err(PairingFailure::Connect {
            failure: P2pConnectFailure::Declined,
        }),
        Err(e) => Err(e),
    }
}

fn exchange(
    conn: &P2pConnection,
    cancel: &P2pCancel,
    joiner: Joiner,
    listener: &dyn PairingCodeListener,
) -> Result<PairedPeer, PairingFailure> {
    let settings = PairingSettings::new();
    let stream = conn
        .open_bi_with_cancel(Some(settings.message_timeout()), cancel)
        .map_err(PairError::from)?;
    let set_limit = |s: &mut P2pStream, limit: Duration| -> io::Result<()> {
        s.set_read_timeout(Some(limit));
        s.set_write_timeout(Some(limit));
        Ok(())
    };
    let on_code = |code: tasty_net_pairing::Code, host_name: &str| {
        // The app's error text is not kept.
        listener
            .on_code(code.to_string(), host_name.to_string())
            .map_err(|_| io::ErrorKind::Other.into())
    };
    Ok(run_joiner(
        stream, joiner, &settings, set_limit, now_unix, on_code,
    )?)
}
