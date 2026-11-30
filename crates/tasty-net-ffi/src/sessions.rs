//! The SSH session list of [`TastyNet`](crate::TastyNet) (android #6b, docs/design/mobile.md
//! "바인딩 API (2단계, SSH)"): the core's sessions as records, with the same cause shape as the
//! connection list.

use tasty_net_ssh::{
    SshSessionCause, SshSessionEvent, SshSessionHandles, SshSessionInfo, SshSessionState,
};

use crate::records::SshBackendKindRecord;

/// The handles open on a session, by kind (`SshSessionHandles`). Port discovery gives no
/// handle and is not counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct SshSessionHandlesRecord {
    /// Tunnels.
    pub tunnels: u32,
    /// Exec channels.
    pub execs: u32,
    /// SFTP sessions.
    pub sftp: u32,
    /// Interactive shells. There are none yet.
    pub shells: u32,
}

impl From<SshSessionHandles> for SshSessionHandlesRecord {
    fn from(handles: SshSessionHandles) -> Self {
        Self {
            tunnels: handles.tunnels,
            execs: handles.execs,
            sftp: handles.sftp,
            shells: handles.shells,
        }
    }
}

/// Whether a session is open (`SshSessionState`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SshSessionStateKind {
    /// The session is open.
    Open,
    /// The session ended; its `cause` says why.
    Closed,
}

impl From<SshSessionState> for SshSessionStateKind {
    fn from(state: SshSessionState) -> Self {
        match state {
            SshSessionState::Open => Self::Open,
            SshSessionState::Closed => Self::Closed,
        }
    }
}

/// The kind of a session's close (`SshSessionCause`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
#[non_exhaustive]
pub enum SshSessionCauseKind {
    /// It was let go here: the last handle on the session went while its connection was up.
    Released,
    /// The connection ended while the session was in use: the server or the network ended it.
    Lost {
        /// What ended it, as the backend saw it: the server's disconnect message or the
        /// connection's error, as they came.
        detail: String,
    },
    /// A cause this version does not know. Read `code` and `text`.
    Other,
}

/// Why a session closed: the kind, with the core code, text and retry answer, as
/// [`ConnectionCause`](crate::ConnectionCause) has them.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SshSessionCauseRecord {
    /// The kind.
    pub kind: SshSessionCauseKind,
    /// The core code (`released`, `lost`), for logs.
    pub code: String,
    /// The core's English text.
    pub text: String,
    /// Whether opening the session again can give another result (the core's
    /// `is_retryable()`).
    pub retryable: bool,
}

impl From<&SshSessionCause> for SshSessionCauseRecord {
    fn from(cause: &SshSessionCause) -> Self {
        let kind = match cause {
            SshSessionCause::Released => SshSessionCauseKind::Released,
            SshSessionCause::Lost { detail } => SshSessionCauseKind::Lost {
                detail: detail.clone(),
            },
            _ => SshSessionCauseKind::Other,
        };
        Self {
            kind,
            code: cause.name().to_string(),
            text: cause.to_string(),
            retryable: cause.is_retryable(),
        }
    }
}

/// One SSH session the [`TastyNet`](crate::TastyNet) opened (`SshSessionInfo`): its tunnels,
/// exec channels and SFTP sessions to one target together. A connection entry's
/// `ssh.session_id` is the `id` of its session.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SshSessionRecord {
    /// The session's number, in the order the sessions opened.
    pub id: u64,
    /// The backend.
    pub backend: SshBackendKindRecord,
    /// The host connected to (the resolved `HostName`).
    pub host: String,
    /// The port.
    pub port: Option<u16>,
    /// The remote user.
    pub user: Option<String>,
    /// The handles on it now (at the close, for a closed one).
    pub handles: SshSessionHandlesRecord,
    /// Open or closed.
    pub state: SshSessionStateKind,
    /// Why it closed; none while it is open.
    pub cause: Option<SshSessionCauseRecord>,
}

impl From<&SshSessionInfo> for SshSessionRecord {
    fn from(info: &SshSessionInfo) -> Self {
        Self {
            id: info.id,
            backend: info.backend.into(),
            host: info.host.clone(),
            port: info.port,
            user: info.user.clone(),
            handles: info.handles.into(),
            state: info.state.into(),
            cause: info.cause.as_ref().map(SshSessionCauseRecord::from),
        }
    }
}

/// A change of the SSH session list (`SshSessionEvent`), in
/// [`NetEvent::SshSession`](crate::NetEvent::SshSession).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
#[non_exhaustive]
pub enum SshSessionEventRecord {
    /// A session opened.
    Opened {
        /// The session.
        session: SshSessionRecord,
    },
    /// The handles on an open session changed.
    HandlesChanged {
        /// The session.
        id: u64,
        /// The handles now.
        handles: SshSessionHandlesRecord,
    },
    /// A session closed. A closed session that later leaves the list (past
    /// `sessions.keep_closed`) has no event: read the session list again to follow it.
    Closed {
        /// The session.
        id: u64,
        /// Why.
        cause: SshSessionCauseRecord,
    },
    /// This many session events were dropped (`sessions.event_queue_limit`) since the last
    /// read: read the session list again.
    Lagged {
        /// How many.
        dropped: u64,
    },
    /// An event this version does not know. Read the session list again.
    Other,
}

impl From<&SshSessionEvent> for SshSessionEventRecord {
    fn from(event: &SshSessionEvent) -> Self {
        match event {
            SshSessionEvent::Opened(info) => Self::Opened {
                session: info.into(),
            },
            SshSessionEvent::HandlesChanged { id, handles } => Self::HandlesChanged {
                id: *id,
                handles: (*handles).into(),
            },
            SshSessionEvent::Closed { id, cause } => Self::Closed {
                id: *id,
                cause: cause.into(),
            },
            SshSessionEvent::Lagged { dropped } => Self::Lagged { dropped: *dropped },
            _ => Self::Other,
        }
    }
}
