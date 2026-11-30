//! The SSH session list: the sessions a connector opened, open and recently closed, with
//! the handles on each and their events (docs/design/ssh-backends.md "SSH 세션 목록").
//!
//! One entry is one SSH session the connector opened: an embedded SSH session (its tunnels,
//! exec channels and SFTP channels together), or one `ssh` child of the system backend. The
//! entries open with the session and close once, with a cause. The list keeps every open entry
//! (each is a live session) and the last `sessions.keep_closed` closed ones; the events wait in
//! one queue of `sessions.event_queue_limit`, and past it the oldest go and the next read gives
//! [`SshSessionEvent::Lagged`] first.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::backend::SshBackendKind;
use crate::cancel::recover_mutex;
use crate::settings::SshSettings;

/// The handles open on a session, by kind. A handle is what the connector gave the caller:
/// an [`crate::SshTunnel`], an [`crate::SshExec`] or an SFTP client. Port discovery gives no
/// handle and is not counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SshSessionHandles {
    /// Tunnels.
    pub tunnels: u32,
    /// Exec channels.
    pub execs: u32,
    /// SFTP clients.
    pub sftp: u32,
    /// Interactive shells. There are none yet; the field is here so the record does not
    /// change when they come.
    pub shells: u32,
}

impl SshSessionHandles {
    /// The handles of every kind.
    pub fn total(&self) -> u32 {
        self.tunnels
            .saturating_add(self.execs)
            .saturating_add(self.sftp)
            .saturating_add(self.shells)
    }

    fn of(&mut self, kind: HandleKind) -> &mut u32 {
        match kind {
            HandleKind::Tunnel => &mut self.tunnels,
            HandleKind::Exec => &mut self.execs,
            #[cfg(feature = "embedded-ssh")]
            HandleKind::Sftp => &mut self.sftp,
        }
    }
}

/// Whether a session is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SshSessionState {
    /// The session is open.
    Open,
    /// The session ended; [`SshSessionInfo::cause`] says why.
    Closed,
}

/// Why a session closed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SshSessionCause {
    /// It was let go here: the last handle on the embedded session went while its connection
    /// was up, or the system backend's handle of the child went.
    Released,
    /// The embedded session's connection ended while it was in use: the server or the
    /// network ended it, or `SessionControl::disconnect` (`embedded-ssh`).
    Lost {
        /// What ended it, as the backend saw it (the server's disconnect message, or the
        /// connection's error).
        detail: String,
    },
}

impl SshSessionCause {
    /// `released` or `lost`.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Released => "released",
            Self::Lost { .. } => "lost",
        }
    }

    /// Whether opening the session again can give another result: a lost one can, one let go
    /// here was not a failure.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Released => false,
            Self::Lost { .. } => true,
        }
    }
}

impl fmt::Display for SshSessionCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Released => f.write_str("released"),
            Self::Lost { detail } => write!(f, "lost: {detail}"),
        }
    }
}

/// One entry of the session list.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SshSessionInfo {
    /// The session's number within its connector: the `session_id` of a tunnel's connection
    /// info ([`crate::SshTunnel::session_id`]).
    pub id: u64,
    /// The backend.
    pub backend: SshBackendKind,
    /// The host connected to: the embedded backend's resolved `HostName`; for the system
    /// backend, the target's host unless the tunnel's effective target was read.
    pub host: String,
    /// The port: resolved, or the target's when the system backend did not read one.
    pub port: Option<u16>,
    /// The remote user: resolved, or the target's when the system backend did not read one.
    pub user: Option<String>,
    /// The handles on it now (at the close, for a closed one).
    pub handles: SshSessionHandles,
    /// Open or closed.
    pub state: SshSessionState,
    /// Why it closed; `None` while it is open.
    pub cause: Option<SshSessionCause>,
}

impl SshSessionInfo {
    /// Whether the session closed for a cause that opening it again can change
    /// ([`SshSessionCause::is_retryable`]); `false` while it is open.
    pub fn is_retryable(&self) -> bool {
        self.cause
            .as_ref()
            .is_some_and(SshSessionCause::is_retryable)
    }
}

/// A change of the session list.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SshSessionEvent {
    /// A session opened.
    Opened(SshSessionInfo),
    /// The handles on an open session changed.
    HandlesChanged {
        /// The session.
        id: u64,
        /// The handles now.
        handles: SshSessionHandles,
    },
    /// A session closed.
    Closed {
        /// The session.
        id: u64,
        /// Why.
        cause: SshSessionCause,
    },
    /// This many events were dropped (`sessions.event_queue_limit`) since the last read: read
    /// [`crate::SshConnector::sessions`] again.
    Lagged {
        /// How many.
        dropped: u64,
    },
}

/// The kind of a handle on a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HandleKind {
    Tunnel,
    Exec,
    #[cfg(feature = "embedded-ssh")]
    Sftp,
}

/// What a new entry shows.
pub(crate) struct NewSession {
    pub(crate) id: u64,
    pub(crate) backend: SshBackendKind,
    pub(crate) host: String,
    pub(crate) port: Option<u16>,
    pub(crate) user: Option<String>,
}

/// The session list of a connector and its clones.
#[derive(Clone)]
pub(crate) struct SessionList {
    shared: Arc<Shared>,
}

struct Shared {
    state: Mutex<State>,
    /// Woken when an event is queued or the last connector goes.
    ready: Condvar,
    keep_closed: usize,
    queue_limit: usize,
    poison_reported: AtomicBool,
}

#[derive(Default)]
struct State {
    entries: BTreeMap<u64, SshSessionInfo>,
    /// The closed entries, oldest first.
    closed: VecDeque<u64>,
    events: VecDeque<SshSessionEvent>,
    /// Events dropped since the last read.
    lagged: u64,
    /// The last connector of the list went: no event is waited for any more.
    owners_gone: bool,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        recover_mutex(self.state.lock(), "SSH session list", &self.poison_reported)
    }
}

impl State {
    fn push(&mut self, limit: usize, event: SshSessionEvent) {
        if self.events.len() >= limit {
            self.events.pop_front();
            self.lagged = self.lagged.saturating_add(1);
        }
        self.events.push_back(event);
    }
}

impl SessionList {
    /// An empty list with the bounds of `settings`.
    pub(crate) fn new(settings: &SshSettings) -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State::default()),
                ready: Condvar::new(),
                keep_closed: settings.sessions_keep_closed(),
                queue_limit: settings.sessions_event_queue_limit(),
                poison_reported: AtomicBool::new(false),
            }),
        }
    }

    /// Every entry, oldest first.
    pub(crate) fn sessions(&self) -> Vec<SshSessionInfo> {
        self.shared.state().entries.values().cloned().collect()
    }

    /// The events of the list.
    pub(crate) fn events(&self) -> SshSessionEvents {
        SshSessionEvents {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Adds an open entry; its owner closes it ([`Record::close`]).
    pub(crate) fn open(&self, new: NewSession) -> Arc<Record> {
        let info = SshSessionInfo {
            id: new.id,
            backend: new.backend,
            host: new.host,
            port: new.port,
            user: new.user,
            handles: SshSessionHandles::default(),
            state: SshSessionState::Open,
            cause: None,
        };
        {
            let mut state = self.shared.state();
            state.entries.insert(new.id, info.clone());
            state.push(self.shared.queue_limit, SshSessionEvent::Opened(info));
        }
        self.shared.ready.notify_all();
        Arc::new(Record {
            shared: Arc::clone(&self.shared),
            id: new.id,
        })
    }
}

/// Ends the list's wait for events when the last connector that shares it goes.
pub(crate) struct ListOwner(pub(crate) SessionList);

impl Drop for ListOwner {
    fn drop(&mut self) {
        self.0.shared.state().owners_gone = true;
        self.0.shared.ready.notify_all();
    }
}

/// One entry of the list, as its session sees it.
pub(crate) struct Record {
    shared: Arc<Shared>,
    id: u64,
}

impl Record {
    /// A handle of `kind` on the session, counted until it is dropped.
    pub(crate) fn hold(self: &Arc<Self>, kind: HandleKind) -> Hold {
        self.change(kind, true);
        Hold {
            record: Arc::clone(self),
            kind,
        }
    }

    /// Closes the entry with `cause`. Only the first close counts.
    pub(crate) fn close(&self, cause: SshSessionCause) {
        {
            let mut state = self.shared.state();
            Self::close_in(&self.shared, &mut state, self.id, cause);
        }
        self.shared.ready.notify_all();
    }

    fn close_in(shared: &Shared, state: &mut State, id: u64, cause: SshSessionCause) {
        let Some(entry) = state.entries.get_mut(&id) else {
            return;
        };
        if entry.state == SshSessionState::Closed {
            return;
        }
        entry.state = SshSessionState::Closed;
        entry.cause = Some(cause.clone());
        state.push(shared.queue_limit, SshSessionEvent::Closed { id, cause });
        state.closed.push_back(id);
        while state.closed.len() > shared.keep_closed {
            if let Some(old) = state.closed.pop_front() {
                state.entries.remove(&old);
            }
        }
    }

    /// Counts a handle of `kind` in (`add`) or out. A closed entry keeps the handles it closed
    /// with.
    fn change(&self, kind: HandleKind, add: bool) {
        {
            let mut state = self.shared.state();
            let Some(entry) = state.entries.get_mut(&self.id) else {
                return;
            };
            if entry.state == SshSessionState::Closed {
                return;
            }
            let count = entry.handles.of(kind);
            *count = if add {
                count.saturating_add(1)
            } else {
                count.saturating_sub(1)
            };
            let handles = entry.handles;
            state.push(
                self.shared.queue_limit,
                SshSessionEvent::HandlesChanged {
                    id: self.id,
                    handles,
                },
            );
        }
        self.shared.ready.notify_all();
    }
}

/// A handle counted on its session's entry until it is dropped.
pub(crate) struct Hold {
    record: Arc<Record>,
    kind: HandleKind,
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.record.change(self.kind, false);
    }
}

/// The place in the list of one handle the connector gave: its count on its session and, for
/// a session of its own (the system backend's `ssh` child), the close of that session as
/// released when the handle goes.
pub(crate) struct Listed {
    hold: Option<Hold>,
    own: Option<Arc<Record>>,
}

impl Listed {
    /// A handle on a shared session (the embedded backend's): the session closes itself.
    #[cfg(feature = "embedded-ssh")]
    pub(crate) fn on(record: &Arc<Record>, kind: HandleKind) -> Self {
        Self {
            hold: Some(record.hold(kind)),
            own: None,
        }
    }

    /// The one handle of a session of its own: the session closes as released when it goes.
    #[cfg(feature = "system-ssh")]
    pub(crate) fn alone(record: Arc<Record>, kind: HandleKind) -> Self {
        Self {
            hold: Some(record.hold(kind)),
            own: Some(record),
        }
    }
}

impl Drop for Listed {
    fn drop(&mut self) {
        drop(self.hold.take());
        if let Some(record) = self.own.take() {
            record.close(SshSessionCause::Released);
        }
    }
}

impl fmt::Debug for Listed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Listed")
            .field("hold", &self.hold)
            .field("own", &self.own.is_some())
            .finish()
    }
}

impl fmt::Debug for Hold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hold")
            .field("session", &self.record.id)
            .field("kind", &self.kind)
            .finish()
    }
}

/// The events of a connector's session list ([`crate::SshConnector::session_events`]). Every
/// clone, and every value the connector gives, reads the one queue of the list: an event is
/// read once.
#[derive(Clone)]
pub struct SshSessionEvents {
    shared: Arc<Shared>,
}

impl SshSessionEvents {
    /// The next event, waiting up to `timeout` for one (`None` waits until one comes). After
    /// dropped events the first is [`SshSessionEvent::Lagged`]. `None` when the time ran out,
    /// or when the queue is empty and the connector and all its clones are gone (no event
    /// comes then but the closes of sessions still open, which are queued and read as well
    /// while they are in the queue).
    pub fn next(&self, timeout: Option<Duration>) -> Option<SshSessionEvent> {
        let deadline = timeout.and_then(|t| Instant::now().checked_add(t));
        let mut state = self.shared.state();
        loop {
            if state.lagged > u64::MIN {
                let dropped = std::mem::take(&mut state.lagged);
                return Some(SshSessionEvent::Lagged { dropped });
            }
            if let Some(event) = state.events.pop_front() {
                return Some(event);
            }
            if state.owners_gone {
                return None;
            }
            state = match (timeout, deadline) {
                // A timeout too long to add to the clock waits as if there were none.
                (None, _) | (Some(_), None) => self
                    .shared
                    .ready
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                (Some(_), Some(deadline)) => {
                    let now = Instant::now();
                    if now >= deadline {
                        return None;
                    }
                    self.shared
                        .ready
                        .wait_timeout(state, deadline - now)
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .0
                }
            };
        }
    }
}

impl fmt::Debug for SshSessionEvents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshSessionEvents").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
