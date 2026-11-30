//! The SSH failures the bindings carry (docs/design/mobile.md "바인딩 API (2단계, SSH)").
//!
//! [`SshFailure`] copies every public field of the core `SshBackendError`, so an app branches
//! on the variant, and its `Display` makes the core's sentence again from those fields. It is shared
//! by the handshake, exec and SFTP errors. No variant carries a password, a passphrase, a key
//! or a connection token: the core values carry none.

use std::fmt;
use std::time::Duration;

use tasty_net_ssh::{
    ConfigNote, EffectiveTarget, HostKeyReason, HostKeyRefusal, PortDiscoveryFailureKind,
    RefusalNote, SshBackendError, SshBackendKind, TunnelError, UnavailableReason,
};

use crate::records::SshBackendKindRecord;

/// Why the chosen backend cannot serve a target (`UnavailableReason`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
#[non_exhaustive]
pub enum UnavailableReasonKind {
    /// The target has memory keys; the system backend does not write them to a file for `ssh`.
    MemoryKey,
    /// A reason this version does not know.
    Other {
        /// The core's name of the reason.
        name: String,
    },
}

impl From<UnavailableReason> for UnavailableReasonKind {
    fn from(reason: UnavailableReason) -> Self {
        match reason {
            UnavailableReason::MemoryKey => Self::MemoryKey,
            other => Self::Other {
                name: other.name().to_string(),
            },
        }
    }
}

/// Why the embedded backend's resolution refused a target (`RefusalNote`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RefusalRecord {
    /// The kind (`config_error`, `unknown_keyword`, `security_not_implemented`,
    /// `refuse_connection`, `undeterminable`).
    pub kind: String,
    /// The keyword, when one is the cause.
    pub keyword: Option<String>,
    /// Where it is written, when known.
    pub origin: Option<String>,
    /// The message. It can quote a configuration line the app gave.
    pub message: String,
}

impl From<&RefusalNote> for RefusalRecord {
    fn from(note: &RefusalNote) -> Self {
        Self {
            kind: note.kind.to_string(),
            keyword: note.keyword.clone(),
            origin: note.origin.clone(),
            message: note.message.clone(),
        }
    }
}

/// A note about a directive or a file of the SSH configuration (`ConfigNote`). It carries no
/// value, only the keyword, where it is written, what was done and the kind.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ConfigNoteRecord {
    /// The keyword.
    pub keyword: String,
    /// Where it is written: `file:<path>:<line>`, a command-line label or `default`.
    pub origin: String,
    /// The file, when the note is about a file line or a file.
    pub file: Option<String>,
    /// The line, from 1, when the note is about a file line.
    pub line: Option<u64>,
    /// What was done (`shown`, `refused`, `ignored`).
    pub action: String,
    /// The kind (`unknown_keyword`, ...).
    pub class: String,
}

impl From<&ConfigNote> for ConfigNoteRecord {
    fn from(note: &ConfigNote) -> Self {
        Self {
            keyword: note.keyword.clone(),
            origin: note.origin.clone(),
            file: note.file.as_ref().map(|f| f.display().to_string()),
            line: note.line.map(|l| l as u64),
            action: note.action.name().to_string(),
            class: note.class.name().to_string(),
        }
    }
}

pub(crate) fn notes(notes: &[ConfigNote]) -> Vec<ConfigNoteRecord> {
    notes.iter().map(ConfigNoteRecord::from).collect()
}

/// Why a host key was not accepted (`HostKeyReason`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
#[non_exhaustive]
pub enum HostKeyReasonKind {
    /// A known_hosts line names the host with another key.
    Changed {
        /// The file of that line.
        file: String,
        /// The line.
        line: u64,
    },
    /// The key is revoked.
    Revoked {
        /// The file.
        file: String,
        /// The line, when a known_hosts line is the cause.
        line: Option<u64>,
    },
    /// The host is not known and was not accepted.
    Unknown,
    /// A `RevokedHostKeys` file is missing or cannot be read.
    RevokedListUnreadable {
        /// The file.
        file: String,
    },
    /// An RSA host key smaller than `RequiredRSASize`.
    RsaTooSmall {
        /// The key's size.
        bits: u32,
        /// `RequiredRSASize`.
        required: u32,
    },
    /// A reason this version does not know.
    Other {
        /// The core sentence of the refusal.
        detail: String,
    },
}

fn host_key_reason(refusal: &HostKeyRefusal) -> HostKeyReasonKind {
    match &refusal.reason {
        HostKeyReason::Changed { file, line } => HostKeyReasonKind::Changed {
            file: file.display().to_string(),
            line: *line as u64,
        },
        HostKeyReason::Revoked { file, line } => HostKeyReasonKind::Revoked {
            file: file.display().to_string(),
            line: line.map(|l| l as u64),
        },
        HostKeyReason::Unknown => HostKeyReasonKind::Unknown,
        HostKeyReason::RevokedListUnreadable { file } => HostKeyReasonKind::RevokedListUnreadable {
            file: file.display().to_string(),
        },
        HostKeyReason::RsaTooSmall { bits, required } => HostKeyReasonKind::RsaTooSmall {
            bits: *bits,
            required: *required,
        },
        _ => HostKeyReasonKind::Other {
            detail: refusal.to_string(),
        },
    }
}

/// Why an SSH operation did not get through a backend (`SshBackendError`), with every public
/// field of the core error.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
#[non_exhaustive]
pub enum SshFailure {
    /// No backend: the ssh program was not found.
    NotFound {
        /// The files looked at, in order.
        searched: Vec<String>,
    },
    /// The backend chosen for the target cannot serve it, so nothing started: the system
    /// backend and a target with memory keys. Nothing falls back to the other backend. The
    /// bindings choose the embedded backend, so this comes only from a build that also has the
    /// system one.
    BackendUnavailable {
        /// The backend that was chosen.
        backend: SshBackendKindRecord,
        /// Why it cannot serve the target.
        reason: UnavailableReasonKind,
    },
    /// The effective target of one purpose could not be read.
    TargetUnresolved {
        /// `tunnel` or `discovery`.
        purpose: String,
        /// What failed.
        detail: String,
    },
    /// The embedded backend's configuration resolution refused the target. Nothing reached
    /// the network; the same configuration refuses again.
    ConfigRefused {
        /// Why.
        refusal: RefusalRecord,
        /// The notes of the resolution up to the refusal.
        notes: Vec<ConfigNoteRecord>,
    },
    /// No remote user is given.
    UserRequired {
        /// The host.
        host: String,
    },
    /// The TCP connection could not be made.
    Connect {
        /// The host.
        host: String,
        /// The port.
        port: u16,
        /// What failed.
        detail: String,
    },
    /// The connection did not get through within `ConnectTimeout`.
    TimedOut {
        /// The host.
        host: String,
        /// How long it waited.
        waited: Duration,
    },
    /// The host key was not accepted. The fingerprint is in the `SshPrompt` question, not
    /// here: the core refusal has none.
    HostKey {
        /// The name the key was looked up under.
        host: String,
        /// The key type the server offered.
        key_type: String,
        /// Why.
        reason: HostKeyReasonKind,
    },
    /// No authentication method the server allows succeeded.
    AuthFailed {
        /// The remote user.
        user: String,
        /// The host.
        host: String,
        /// The methods tried, in order.
        tried: Vec<String>,
        /// The notes of the session up to the failure.
        notes: Vec<ConfigNoteRecord>,
    },
    /// The app's local network check refused a connection of the embedded backend to the local network, or did not answer within
    /// `embedded.local_network_check_timeout`: no socket was opened. It is not retried.
    LocalNetworkDenied {
        /// The host of the first hop (its effective `HostName`).
        host: String,
    },
    /// Android blocked the embedded backend's connection to `addr` for the local network
    /// permission. It is not retried.
    LocalNetworkBlocked {
        /// The host of the first hop (its effective `HostName`).
        host: String,
        /// The address the socket connected to (IPv4 dotted, IPv6 compressed).
        addr: String,
    },
    /// The SSH session failed after it was set up.
    Session {
        /// What failed.
        detail: String,
    },
    /// A failure this version does not know.
    Other {
        /// The core sentence.
        detail: String,
    },
}

impl From<&SshBackendError> for SshFailure {
    fn from(error: &SshBackendError) -> Self {
        match error {
            SshBackendError::NotFound { searched } => Self::NotFound {
                searched: searched.iter().map(|p| p.display().to_string()).collect(),
            },
            SshBackendError::BackendUnavailable { backend, reason } => Self::BackendUnavailable {
                backend: SshBackendKindRecord::from(*backend),
                reason: UnavailableReasonKind::from(*reason),
            },
            SshBackendError::TargetUnresolved { purpose, detail } => Self::TargetUnresolved {
                purpose: (*purpose).to_string(),
                detail: detail.clone(),
            },
            SshBackendError::ConfigRefused { refusal, notes: n } => Self::ConfigRefused {
                refusal: RefusalRecord::from(refusal.as_ref()),
                notes: notes(n),
            },
            SshBackendError::UserRequired { host } => Self::UserRequired { host: host.clone() },
            SshBackendError::Connect { host, port, detail } => Self::Connect {
                host: host.clone(),
                port: *port,
                detail: detail.clone(),
            },
            SshBackendError::TimedOut { host, waited } => Self::TimedOut {
                host: host.clone(),
                waited: *waited,
            },
            SshBackendError::HostKey(refusal) => Self::HostKey {
                host: refusal.host.clone(),
                key_type: refusal.key_type.clone(),
                reason: host_key_reason(refusal),
            },
            SshBackendError::AuthFailed {
                user,
                host,
                tried,
                notes: n,
            } => Self::AuthFailed {
                user: user.clone(),
                host: host.clone(),
                tried: tried.clone(),
                notes: notes(n),
            },
            SshBackendError::LocalNetworkDenied { host } => {
                Self::LocalNetworkDenied { host: host.clone() }
            }
            SshBackendError::LocalNetworkBlocked { host, addr } => Self::LocalNetworkBlocked {
                host: host.clone(),
                addr: addr.to_string(),
            },
            SshBackendError::Session { detail } => Self::Session {
                detail: detail.clone(),
            },
            other => Self::Other {
                detail: other.to_string(),
            },
        }
    }
}

impl fmt::Display for SshFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { searched } => {
                f.write_str("No SSH backend: the ssh program was not found")?;
                match searched.as_slice() {
                    [] => {}
                    [only] => write!(f, " (looked at {only})")?,
                    [first, rest @ ..] => {
                        write!(f, " (looked at {first} and {} more)", rest.len())?
                    }
                }
                f.write_str(".")
            }
            Self::BackendUnavailable { backend, reason } => {
                let backend = SshBackendKind::from(*backend);
                match reason {
                    UnavailableReasonKind::MemoryKey => write!(
                        f,
                        "The {backend} SSH backend cannot use the memory keys of this target; the embedded backend can."
                    ),
                    UnavailableReasonKind::Other { name } => {
                        write!(
                            f,
                            "The {backend} SSH backend cannot serve this target ({name})."
                        )
                    }
                }
            }
            Self::TargetUnresolved { purpose, detail } => write!(
                f,
                "Could not read the effective SSH target of the {purpose}: {detail}"
            ),
            Self::ConfigRefused { refusal, .. } => {
                f.write_str("The SSH configuration was refused: ")?;
                match &refusal.origin {
                    Some(o) => write!(f, "{o}: {}", refusal.message),
                    None => f.write_str(&refusal.message),
                }
            }
            Self::UserRequired { host } => write!(
                f,
                "No remote user for {host}: give one in the target, the SSH configuration or embedded.local_user."
            ),
            Self::Connect { host, port, detail } => {
                write!(f, "Could not connect to {host} port {port}: {detail}")
            }
            Self::TimedOut { host, waited } => {
                write!(
                    f,
                    "The SSH connection to {host} timed out after {waited:?}."
                )
            }
            Self::HostKey {
                host,
                key_type: key,
                reason,
            } => match reason {
                HostKeyReasonKind::Changed { file, line } => write!(
                    f,
                    "The {key} host key of {host} is not the one known at {file}:{line}; the host key may have changed or the connection may be intercepted."
                ),
                HostKeyReasonKind::Revoked { file, line } => {
                    write!(f, "The {key} host key of {host} is revoked in {file}")?;
                    match line {
                        Some(line) => write!(f, ":{line}."),
                        None => f.write_str("."),
                    }
                }
                HostKeyReasonKind::Unknown => write!(
                    f,
                    "The {key} host key of {host} is not known and was not accepted."
                ),
                HostKeyReasonKind::RevokedListUnreadable { file } => write!(
                    f,
                    "The revoked host key list {file} cannot be read, so the host key of {host} cannot be checked."
                ),
                HostKeyReasonKind::RsaTooSmall { bits, required } => write!(
                    f,
                    "The RSA host key of {host} has {bits} bits; at least {required} are required."
                ),
                HostKeyReasonKind::Other { detail } => f.write_str(detail),
            },
            Self::AuthFailed {
                user,
                host,
                tried,
                notes,
            } => {
                write!(
                    f,
                    "SSH authentication of {user} on {host} failed (tried: {}).",
                    tried.join(", ")
                )?;
                for note in notes {
                    write!(f, " {} at {}: {}.", note.keyword, note.origin, note.class)?;
                }
                Ok(())
            }
            Self::LocalNetworkDenied { host } => write!(
                f,
                "The connection to {host} on the local network was not allowed."
            ),
            Self::LocalNetworkBlocked { host, addr } => write!(
                f,
                "The connection to {host} ({addr}) was blocked for the local network permission."
            ),
            Self::Session { detail } => write!(f, "The SSH session failed: {detail}"),
            Self::Other { detail } => f.write_str(detail),
        }
    }
}

/// The kind of a port discovery failure (`PortDiscoveryFailureKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
#[non_exhaustive]
pub enum DiscoveryFailureKind {
    /// The SSH connection or authentication failed.
    SshConnectionFailed,
    /// No instance appears to be running on the remote host.
    RemoteInstanceNotRunning,
    /// The remote instance exited; its record was left behind.
    RemoteInstanceExited,
    /// The remote record could not be parsed.
    PortParseFailed,
    /// The remote host did not answer in time.
    TimedOut,
    /// The lookup was stopped.
    Cancelled,
}

impl From<PortDiscoveryFailureKind> for DiscoveryFailureKind {
    fn from(kind: PortDiscoveryFailureKind) -> Self {
        match kind {
            PortDiscoveryFailureKind::SshConnectionFailed => Self::SshConnectionFailed,
            PortDiscoveryFailureKind::RemoteInstanceNotRunning => Self::RemoteInstanceNotRunning,
            PortDiscoveryFailureKind::RemoteInstanceExited => Self::RemoteInstanceExited,
            PortDiscoveryFailureKind::PortParseFailed => Self::PortParseFailed,
            PortDiscoveryFailureKind::TimedOut => Self::TimedOut,
            PortDiscoveryFailureKind::Cancelled => Self::Cancelled,
        }
    }
}

/// Why the SSH tunnel did not come up (`TunnelError`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
#[non_exhaustive]
pub enum TunnelFailure {
    /// No local port could be reserved for the forward.
    LocalPort {
        /// The I/O error's text.
        detail: String,
    },
    /// The tunnel was not ready in time.
    ReadyTimeout {
        /// The local port.
        local_port: u16,
        /// How long it waited.
        waited: Duration,
    },
    /// No backend could open it.
    Ssh {
        /// Why.
        failure: SshFailure,
    },
    /// A failure of the system backend or one this version does not know.
    Other {
        /// The core sentence.
        detail: String,
    },
}

impl From<&TunnelError> for TunnelFailure {
    fn from(error: &TunnelError) -> Self {
        match error {
            TunnelError::LocalPort(e) => Self::LocalPort {
                detail: e.to_string(),
            },
            TunnelError::ReadyTimeout { local_port, waited } => Self::ReadyTimeout {
                local_port: *local_port,
                waited: *waited,
            },
            TunnelError::Backend(e) => Self::Ssh { failure: e.into() },
            other => Self::Other {
                detail: other.to_string(),
            },
        }
    }
}

/// The effective destination of one purpose (`EffectiveTarget`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EffectiveTargetRecord {
    /// The host connected to.
    pub hostname: String,
    /// The port.
    pub port: u16,
    /// The remote user.
    pub user: String,
    /// The jump hosts as text, empty when there is none.
    pub jump: String,
}

impl From<&EffectiveTarget> for EffectiveTargetRecord {
    fn from(target: &EffectiveTarget) -> Self {
        Self {
            hostname: target.hostname.clone(),
            port: target.port,
            user: target.user.clone(),
            jump: target.jump.clone(),
        }
    }
}

impl EffectiveTargetRecord {
    /// `user@host:port`, with ` via <jump>` when there are jump hosts (the core's text).
    pub(crate) fn text(&self) -> String {
        let mut text = format!("{}@{}:{}", self.user, self.hostname, self.port);
        if !self.jump.is_empty() {
            text.push_str(" via ");
            text.push_str(&self.jump);
        }
        text
    }
}
