//! Both ends of handshake v2 (docs/design/handshake.md).
//!
//! [`accept_handshake`] runs the checks in the order of "검사 순서" and calls the consumer's
//! [`DomainPolicy`] only after all of them passed. The dialer side is [`dial_handshake`]
//! (attach), [`dial_request`] (request channel) and [`Link::open_bulk`] /
//! [`Link::open_bulk_with_cancel`].

use std::fmt;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender, TryRecvError};
use std::time::{Duration, Instant};

use tasty_net_frame::{ReadFailure, StreamTag, read_frame, write_frame};
use tasty_net_identity::{
    ConnectionToken, DeviceId, DeviceKey, PeerKeyStore, PeerRef, TofuVerdict, check_peer,
};

use crate::bulk::{BulkParent, BulkRegistry};
use crate::cancel::{AttemptCancel, Registration};
use crate::channel::{ChannelControl, RawChannel};
use crate::connection_table::{
    Cause, ConnectionPeer, ConnectionState, ConnectionTable, Counted, EntryRef, Joined, NewEntry,
    PathKind, Phase, Segment, Via,
};
use crate::domain::{AttachRequest, BulkRequest, DomainAccept, DomainPolicy};
use crate::end::{EndReason, GuardSlot, LinkCloser, shutdown_quietly};
use crate::heartbeat::HeartbeatPolicy;
use crate::hex::random_32;
use crate::link::{BulkChannel, BulkDial, Link, LinkTimeouts, PeerInfo, deadline_after};
use crate::link_id::LinkId;
use crate::reject::{HandshakeError, RejectReason, TooOldEvidence};
use crate::request::{RequestClient, RequestServer};
use crate::role::{Holder, Side};
use crate::secrets::{Secrets, logged_io};
use crate::settings::{
    ACCEPT_MAX_HANDSHAKES, ACCEPT_PROPOSAL_POLL, DEFAULT_MAX_HANDSHAKES, SMALLEST_TIMEOUT, Setting,
    count_of, default_duration, shown, shown_duration, socket_timeout,
};
use crate::transport::{ConnectError, Connection, DialAuth, TransportKind};
use crate::wire::{
    Ack, Greeting, MAX_HANDSHAKE_LINE, OpenIn, OpenOut, PROTO, Path, Purpose, Reply, Signer,
    Transcript, check_token, encode_proof, parse_fields, parse_open_line, parse_proof, parse_reply,
    valid_caps, valid_instance_id,
};

/// A capability list with an invalid or repeated name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidCapabilities;

impl fmt::Display for InvalidCapabilities {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a capability name is invalid or repeated")
    }
}

impl std::error::Error for InvalidCapabilities {}

/// An instance ID the handshake wire format does not take: it is empty
/// (docs/design/handshake.md "필드"). The peer would refuse every handshake with it as
/// `malformed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidInstanceId;

impl fmt::Display for InvalidInstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the instance ID is empty")
    }
}

impl std::error::Error for InvalidInstanceId {}

type SharedStore = Arc<dyn PeerKeyStore + Send + Sync>;

/// How this end checks the peer's device ID against a TOFU record.
#[derive(Clone)]
struct Tofu {
    store: SharedStore,
    peer: PeerRef,
}

impl Tofu {
    fn check(&self, id: &DeviceId) -> Result<(), HandshakeError> {
        match check_peer(self.store.as_ref(), &self.peer, id).map_err(HandshakeError::Store)? {
            TofuVerdict::Mismatch { expected, got } => {
                Err(HandshakeError::PeerKeyMismatch { expected, got })
            }
            TofuVerdict::New | TofuVerdict::Match => Ok(()),
        }
    }
}

/// The dialing end's identity and settings.
#[derive(Clone)]
pub struct DialConfig {
    key: DeviceKey,
    instance_id: String,
    caps: Vec<String>,
    timeouts: LinkTimeouts,
    heartbeat: HeartbeatPolicy,
    tofu: Option<Tofu>,
}

impl fmt::Debug for DialConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialConfig")
            .field("device_id", &self.key.id())
            .field("instance_id", &self.instance_id)
            .field("caps", &self.caps)
            .field("timeouts", &self.timeouts)
            .field("heartbeat", &self.heartbeat)
            .field("tofu", &self.tofu.as_ref().map(|t| t.peer.clone()))
            .finish()
    }
}

impl DialConfig {
    /// A dialer with `key` and the consumer's opaque `instance_id`, which must be what the
    /// wire format takes (not empty): the peer would refuse every handshake of another one.
    /// The defaults: no capability, [`LinkTimeouts::default`], [`HeartbeatPolicy::Periodic`]
    /// (the tasty client's policy), no TOFU check.
    pub fn new(key: DeviceKey, instance_id: impl Into<String>) -> Result<Self, InvalidInstanceId> {
        let instance_id = instance_id.into();
        if !valid_instance_id(&instance_id) {
            return Err(InvalidInstanceId);
        }
        Ok(Self {
            key,
            instance_id,
            caps: Vec::new(),
            timeouts: LinkTimeouts::default(),
            heartbeat: HeartbeatPolicy::Periodic,
            tofu: None,
        })
    }

    /// The capability names this end offers.
    pub fn with_caps(mut self, caps: Vec<String>) -> Result<Self, InvalidCapabilities> {
        if !valid_caps(&caps) {
            return Err(InvalidCapabilities);
        }
        self.caps = caps;
        Ok(self)
    }

    pub fn with_timeouts(mut self, timeouts: LinkTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    pub fn with_heartbeat(mut self, heartbeat: HeartbeatPolicy) -> Self {
        self.heartbeat = heartbeat;
        self
    }

    /// Checks the peer's device ID against `store` under the name `peer` (tasty: the remote
    /// profile name). The first sight is recorded; a different key ends the handshake with
    /// [`HandshakeError::PeerKeyMismatch`].
    pub fn with_peer_store(mut self, store: SharedStore, peer: PeerRef) -> Self {
        self.tofu = Some(Tofu { store, peer });
        self
    }

    /// The device ID of this end.
    pub fn device_id(&self) -> DeviceId {
        self.key.id()
    }
}

/// A role reversal (`holder = "acceptor"`) the peer proposed, handed to the consumer for
/// approval. Answer with [`RoleProposal::accept`] or [`RoleProposal::refuse`] from any thread;
/// dropping it refuses. An answer after `role_proposal_timeout` has no effect.
#[derive(Debug)]
pub struct RoleProposal {
    peer: PeerInfo,
    /// The answer and when it was given: the approval deadline is judged on that time, not on
    /// when the waiting handshake takes the answer.
    reply: Sender<(bool, Instant)>,
}

impl RoleProposal {
    /// The authenticated peer that proposes to make this end the holder.
    pub fn peer(&self) -> &PeerInfo {
        &self.peer
    }

    pub fn accept(self) {
        let _sent = self.reply.send((true, Instant::now())).is_ok();
    }

    pub fn refuse(self) {
        let _sent = self.reply.send((false, Instant::now())).is_ok();
    }
}

type ProposalHandler = Arc<dyn Fn(RoleProposal) + Send + Sync>;

/// A bound on handshakes running at once on one accepting end.
#[derive(Clone)]
struct Limit {
    active: Arc<AtomicUsize>,
    max: usize,
}

struct Permit(Arc<AtomicUsize>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Limit {
    fn acquire(&self) -> Option<Permit> {
        self.active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.max).then_some(n + 1)
            })
            .ok()
            .map(|_| Permit(Arc::clone(&self.active)))
    }
}

/// The accepting end's identity, token and checks. One value serves every channel of the
/// end: it holds the bulk credentials the end issued.
#[derive(Clone)]
pub struct AcceptConfig {
    key: DeviceKey,
    instance_id: String,
    token: Option<ConnectionToken>,
    caps: Vec<String>,
    timeouts: LinkTimeouts,
    heartbeat: HeartbeatPolicy,
    domain: Arc<dyn DomainPolicy>,
    accept_forward: bool,
    proposals: Option<ProposalHandler>,
    tofu: Option<Tofu>,
    bulk: BulkRegistry,
    limit: Limit,
    /// `accept.max_handshakes` when given ([`AcceptConfig::with_max_handshakes`]).
    max_handshakes: Option<usize>,
    /// `accept.proposal_poll` when given ([`AcceptConfig::with_proposal_poll`]).
    proposal_poll: Option<Duration>,
    connections: Option<ConnectionTable>,
}

impl fmt::Debug for AcceptConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptConfig")
            .field("device_id", &self.key.id())
            .field("instance_id", &self.instance_id)
            .field("token", &self.token)
            .field("caps", &self.caps)
            .field("accept_forward", &self.accept_forward)
            .field("proposals", &self.proposals.is_some())
            .field("bulk", &self.bulk)
            .finish_non_exhaustive()
    }
}

impl AcceptConfig {
    /// An accepting end with `key`, its `instance_id`, the `token` SSH-path dialers must
    /// show (`None` refuses every SSH-path channel with `token_invalid`; P2P channels need no
    /// token) and the consumer's domain check. The defaults: no capability,
    /// [`LinkTimeouts::default`], [`HeartbeatPolicy::WhenIdle`] (the tasty server's policy),
    /// forward attach accepted, role reversal refused, no TOFU check,
    /// [`DEFAULT_MAX_HANDSHAKES`]. `instance_id` follows the rule of [`DialConfig::new`]: the
    /// dialer would refuse every handshake of another one.
    pub fn new(
        key: DeviceKey,
        instance_id: impl Into<String>,
        token: Option<ConnectionToken>,
        domain: Arc<dyn DomainPolicy>,
    ) -> Result<Self, InvalidInstanceId> {
        let instance_id = instance_id.into();
        if !valid_instance_id(&instance_id) {
            return Err(InvalidInstanceId);
        }
        Ok(Self {
            key,
            instance_id,
            token,
            caps: Vec::new(),
            timeouts: LinkTimeouts::default(),
            heartbeat: HeartbeatPolicy::WhenIdle,
            domain,
            accept_forward: true,
            proposals: None,
            tofu: None,
            bulk: BulkRegistry::new(),
            limit: Limit {
                active: Arc::new(AtomicUsize::new(0)),
                max: DEFAULT_MAX_HANDSHAKES,
            },
            max_handshakes: None,
            proposal_poll: None,
            connections: None,
        })
    }

    /// The capability names this end offers.
    pub fn with_caps(mut self, caps: Vec<String>) -> Result<Self, InvalidCapabilities> {
        if !valid_caps(&caps) {
            return Err(InvalidCapabilities);
        }
        self.caps = caps;
        Ok(self)
    }

    pub fn with_timeouts(mut self, timeouts: LinkTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    pub fn with_heartbeat(mut self, heartbeat: HeartbeatPolicy) -> Self {
        self.heartbeat = heartbeat;
        self
    }

    /// Whether this end takes `holder = "dialer"` (it provides the workspace).
    pub fn with_forward(mut self, accept: bool) -> Self {
        self.accept_forward = accept;
        self
    }

    /// Hands every `holder = "acceptor"` proposal of an authenticated peer to `handler`.
    pub fn with_role_proposals(
        mut self,
        handler: impl Fn(RoleProposal) + Send + Sync + 'static,
    ) -> Self {
        self.proposals = Some(Arc::new(handler));
        self
    }

    /// Checks the peer's device ID against `store` under the name `peer`.
    pub fn with_peer_store(mut self, store: SharedStore, peer: PeerRef) -> Self {
        self.tofu = Some(Tofu { store, peer });
        self
    }

    /// `accept.max_handshakes`: the bound on handshakes running at once; above it a channel is
    /// refused with `busy`.
    pub fn with_max_handshakes(mut self, max: usize) -> Self {
        self.limit = Limit {
            active: Arc::new(AtomicUsize::new(0)),
            max,
        };
        self.max_handshakes = Some(max);
        self
    }

    /// `accept.proposal_poll`: while a role proposal waits for the consumer, how long one look
    /// at the channel (did the dialer close it?) waits before the answer and a cancel are
    /// looked at again. A zero poll is the smallest socket timeout, 1 ms.
    pub fn with_proposal_poll(mut self, poll: Duration) -> Self {
        self.proposal_poll = Some(poll);
        self
    }

    /// The `accept.max_handshakes` in use.
    pub fn max_handshakes(&self) -> usize {
        self.limit.max
    }

    /// The `accept.proposal_poll` in use (a zero one is 1 ms, as the socket takes it).
    pub fn proposal_poll(&self) -> Duration {
        socket_timeout(
            self.proposal_poll
                .unwrap_or_else(|| default_duration(ACCEPT_PROPOSAL_POLL)),
        )
    }

    /// This end's own values with their sources, in the order of the design table. The link
    /// timeouts it gives its links are [`LinkTimeouts::settings`].
    pub fn settings(&self) -> Vec<Setting> {
        vec![
            shown(ACCEPT_MAX_HANDSHAKES, self.max_handshakes.map(count_of)),
            shown_duration(ACCEPT_PROPOSAL_POLL, self.proposal_poll.map(socket_timeout)),
        ]
    }

    /// Reports every loopback TCP channel this end accepts on the SSH path in `table`: one
    /// `ssh_inbound` entry per channel, from the handshake until the channel ends.
    pub fn with_connections(mut self, table: ConnectionTable) -> Self {
        self.connections = Some(table);
        self
    }

    /// The table this end reports in.
    pub fn connections(&self) -> Option<&ConnectionTable> {
        self.connections.as_ref()
    }

    /// The link timeouts of this end.
    #[cfg(feature = "p2p")]
    pub(crate) fn timeouts(&self) -> &LinkTimeouts {
        &self.timeouts
    }

    /// The bulk credentials this end issued.
    pub fn bulk_registry(&self) -> &BulkRegistry {
        &self.bulk
    }
}

/// What an accepted channel became.
#[derive(Debug)]
pub enum Accepted {
    /// An attach link (boxed: it is much larger than the other variants).
    Link(Box<Link>),
    /// A bulk channel under an attach link this end accepted.
    Bulk(BulkChannel),
    /// A request channel.
    Request(RequestServer),
}

/// Why [`read_first_line`] returned no line.
#[derive(Debug)]
pub enum FirstLineError {
    /// No line break within the length limit.
    TooLong,
    /// The deadline passed.
    TimedOut,
    /// The channel ended before a line break.
    Closed,
    /// Another I/O failure.
    Io(io::Error),
}

impl fmt::Display for FirstLineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => f.write_str("the first line is longer than the limit"),
            Self::TimedOut => f.write_str("the first line did not arrive in time"),
            Self::Closed => f.write_str("the channel ended before the first line"),
            Self::Io(_) => f.write_str("reading the first line failed"),
        }
    }
}

impl std::error::Error for FirstLineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

/// Reads the first line of a channel by `deadline` and returns it without its line break.
/// `max_len` counts the line break too, as [`MAX_HANDSHAKE_LINE`] does: a line of
/// `max_len - 1` bytes and its break pass, one byte more is [`FirstLineError::TooLong`]. It
/// reads one byte at a time, so nothing after the line break is consumed and
/// [`accept_handshake`] gets no buffered bytes from it.
pub fn read_first_line(
    channel: &mut RawChannel,
    max_len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, FirstLineError> {
    let control = channel.control();
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(FirstLineError::TimedOut);
        }
        control
            .set_read_timeout(Some(deadline - now))
            .map_err(FirstLineError::Io)?;
        match channel.read(&mut byte) {
            Ok(0) => return Err(FirstLineError::Closed),
            // The line break counts toward `max_len` too.
            Ok(_) if byte[0] == b'\n' => {
                if line.len() + 1 > max_len {
                    return Err(FirstLineError::TooLong);
                }
                return Ok(line);
            }
            Ok(_) => {
                // This byte plus the line break still to come must fit in `max_len`.
                if line.len() + 2 > max_len {
                    return Err(FirstLineError::TooLong);
                }
                line.push(byte[0]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                return Err(match ReadFailure::of_io(&e) {
                    ReadFailure::HeartbeatTimeout => FirstLineError::TimedOut,
                    ReadFailure::PeerClosed => FirstLineError::Closed,
                    _ => FirstLineError::Io(e),
                });
            }
        }
    }
}

/// Reads and writes the handshake messages of one channel against one deadline.
struct Io<'a> {
    ch: &'a mut RawChannel,
    deadline: Instant,
    cancel: &'a AttemptCancel,
}

impl Io<'_> {
    fn left(&self) -> Result<Duration, HandshakeError> {
        let now = Instant::now();
        if self.cancel.is_cancelled() {
            return Err(HandshakeError::Cancelled);
        }
        if now >= self.deadline {
            return Err(HandshakeError::TimedOut);
        }
        Ok(self.deadline - now)
    }

    /// What ended the channel when a read saw it end: the attempt's cancel first, then the
    /// code the P2P connection was closed with, and only then `otherwise` (EOF or the bytes
    /// the read got). The cancel and the close shut the channel too, so the read alone cannot
    /// tell them from the peer.
    fn ended_by(&self, otherwise: HandshakeError) -> HandshakeError {
        if self.cancel.is_cancelled() {
            return HandshakeError::Cancelled;
        }
        #[cfg(feature = "p2p")]
        if let Some(reason) = self.ch.control().close_reason() {
            return HandshakeError::Closed(reason);
        }
        otherwise
    }

    /// What a failed frame read or write on the channel means: the cancel first, then the P2P
    /// close code, then the kind of the I/O error.
    fn fail(&self, error: io::Error) -> HandshakeError {
        if self.cancel.is_cancelled() {
            return HandshakeError::Cancelled;
        }
        #[cfg(feature = "p2p")]
        if let Some(reason) = self.ch.control().close_reason() {
            return HandshakeError::Closed(reason);
        }
        match ReadFailure::of_io(&error) {
            ReadFailure::HeartbeatTimeout => HandshakeError::TimedOut,
            ReadFailure::PeerClosed => HandshakeError::PeerClosed,
            ReadFailure::Protocol => HandshakeError::Protocol("bytes that are not a frame"),
            ReadFailure::Other if error.kind() == io::ErrorKind::BrokenPipe => {
                HandshakeError::PeerClosed
            }
            ReadFailure::Other => HandshakeError::Io(error),
        }
    }

    /// What a failed socket timeout call means ([`option_failed`]).
    fn option_failed(&self, error: io::Error) -> HandshakeError {
        option_failed(self.cancel, &*self.ch.control(), error)
    }

    /// Reads the next Control frame. The socket timeout is set to the time left before each
    /// frame, and a frame that completes after the deadline is not taken: the handshake ends
    /// with [`HandshakeError::TimedOut`].
    fn read_control(&mut self) -> Result<Vec<u8>, HandshakeError> {
        loop {
            let left = self.left()?;
            self.ch
                .control()
                .set_read_timeout(Some(left))
                .map_err(|e| self.option_failed(e))?;
            match read_frame(&mut *self.ch) {
                Ok(frame) if frame.tag == StreamTag::Control => {
                    self.left()?;
                    return Ok(frame.payload);
                }
                Ok(frame) if frame.tag == StreamTag::Ping => {}
                Ok(_) => return Err(HandshakeError::Protocol("a frame other than Control")),
                Err(e) => return Err(self.fail(e)),
            }
        }
    }

    fn write_control(&mut self, payload: &[u8]) -> Result<(), HandshakeError> {
        let left = self.left()?;
        self.ch
            .control()
            .set_write_timeout(Some(left))
            .map_err(|e| self.option_failed(e))?;
        write_frame(&mut *self.ch, StreamTag::Control, payload).map_err(|e| self.fail(e))?;
        // A frame whose partial writes ran past the deadline is not taken as sent in time: the
        // handshake ends with `TimedOut` (an accepting attach then revokes its credential).
        self.left().map(drop)
    }

    fn write_line(&mut self, line: &[u8]) -> Result<(), HandshakeError> {
        let left = self.left()?;
        self.ch
            .control()
            .set_write_timeout(Some(left))
            .map_err(|e| self.option_failed(e))?;
        self.ch
            .write_all(line)
            .and_then(|()| self.ch.flush())
            .map_err(|e| self.fail(e))
    }

    /// Sends a refusing ACK, ends the sending direction so the peer reads it, and waits a
    /// little for the peer to close, so unread bytes of the peer do not turn the close into
    /// a reset that drops the ACK. Returns the error the accepting end reports:
    /// [`HandshakeError::Refused`], or [`HandshakeError::TimedOut`] when the refusal itself
    /// ran past the handshake deadline.
    fn refuse(
        &mut self,
        reason: RejectReason,
        ext: Option<String>,
        linger: Duration,
    ) -> HandshakeError {
        let ack = Ack::refusal(&reason, ext);
        match self.write_control(&ack.encode()) {
            Ok(()) => {
                tracing::debug!(%reason, "the refusing ACK is written");
                linger_close(self.ch, linger);
            }
            // The refusal went past the handshake deadline: that is the local result, as for
            // any other message of the handshake.
            Err(HandshakeError::TimedOut) => {
                tracing::debug!(%reason, "the refusing ACK ran past the handshake deadline");
                return HandshakeError::TimedOut;
            }
            Err(error) => {
                let error = logged_error(&error);
                tracing::debug!(%error, %reason, "the refusing ACK could not be written");
            }
        }
        HandshakeError::Refused(reason)
    }
}

/// A handshake error as the refusal's debug events show it: an I/O error by [`logged_io`],
/// the others by their fixed text.
fn logged_error(error: &HandshakeError) -> String {
    match error {
        HandshakeError::Io(e) => format!("I/O error: {}", logged_io(e)),
        other => other.to_string(),
    }
}

/// Ends the sending direction, then reads and drops the peer's bytes until its EOF, at most
/// `limit` long. Debug events mark the start and the end of the wait and why it ended; they
/// show an I/O error by its kind only ([`logged_io`]).
fn linger_close(ch: &mut RawChannel, limit: Duration) {
    let control = ch.control();
    if let Err(error) = ch.finish_at_once() {
        let error = logged_io(&error);
        tracing::debug!(%error, "ending the sending direction failed");
        return;
    }
    let started = Instant::now();
    let Some(deadline) = started.checked_add(limit) else {
        return;
    };
    tracing::debug!(?limit, "the linger after the refusal starts");
    let mut sink = [0u8; 4096];
    let end = loop {
        let now = Instant::now();
        if now >= deadline {
            break "the drain cap passed".to_owned();
        }
        if let Err(error) = control.set_read_timeout(Some(deadline - now)) {
            break format!("the read timeout could not be set: {}", logged_io(&error));
        }
        match ch.read(&mut sink) {
            Ok(0) => break "EOF".to_owned(),
            Err(error) => {
                let what = if ReadFailure::of_io(&error) == ReadFailure::HeartbeatTimeout {
                    "read timeout"
                } else {
                    "read error"
                };
                break format!("{what}: {}", logged_io(&error));
            }
            Ok(_) => {}
        }
    };
    tracing::debug!(
        elapsed = ?started.elapsed(),
        %end,
        "the linger after the refusal ends"
    );
}

/// A channel that closed during the handshake is explained by its SSH listener verdict: a
/// channel the server refused to open first (that needs no wait), then an absent listener.
#[cfg(feature = "ssh")]
fn explain(ch: &RawChannel, error: HandshakeError) -> HandshakeError {
    #[cfg(test)]
    EXPLAINED.with(|explained| explained.set(explained.get() + 1));
    match error {
        HandshakeError::PeerClosed => {
            let dropped =
                tasty_net_ssh::connection_closed_error("the channel closed during the handshake");
            if let Some(refused) = ch.channel_refused(&dropped) {
                return HandshakeError::ChannelOpenRefused(refused);
            }
            ch.listener_absent(&dropped).map_or(
                HandshakeError::PeerClosed,
                HandshakeError::RemoteListenerAbsent,
            )
        }
        HandshakeError::Io(e) => {
            if let Some(refused) = ch.channel_refused(&e) {
                return HandshakeError::ChannelOpenRefused(refused);
            }
            match ch.listener_absent(&e) {
                Some(absent) => HandshakeError::RemoteListenerAbsent(absent),
                None => HandshakeError::Io(e),
            }
        }
        other => other,
    }
}

/// Without SSH no channel has a listener verdict: the error stays as it is.
#[cfg(not(feature = "ssh"))]
fn explain(_ch: &RawChannel, error: HandshakeError) -> HandshakeError {
    error
}

/// Message 1 as bytes, refused here when it is longer than [`MAX_HANDSHAKE_LINE`] with its
/// line break (the peer would refuse it as `malformed`).
fn checked_line(open: &OpenOut<'_>) -> Result<Vec<u8>, HandshakeError> {
    let line = open.line();
    if line.len() > MAX_HANDSHAKE_LINE {
        return Err(HandshakeError::MessageTooLong);
    }
    Ok(line)
}

/// The dialer's view after message 1.
struct Dialed {
    peer: PeerInfo,
    ack: Ack,
}

/// Runs the dialing side of an attach or request handshake on `conn` (message 1 to the
/// ACK). The channel is registered with `cancel` until the handshake ends. A success hands
/// the channel on by releasing that registration in one order with the cancel: a cancel that
/// came first (and closed the socket) makes the handshake `Cancelled`, so a closed socket
/// never comes back as a success, also on a shared tunnel that has nothing to publish.
fn dial_open(
    ch: &mut RawChannel,
    auth: &DialAuth,
    config: &DialConfig,
    purpose: Purpose,
    holder: Option<Holder>,
    ext: Option<&str>,
    cancel: &AttemptCancel,
) -> Result<Dialed, HandshakeError> {
    let registration = cancel
        .register_channel(ch.control())
        .map_err(|_| HandshakeError::Cancelled)?;
    let dialed = dial_open_registered(ch, auth, config, purpose, holder, ext, cancel)?;
    registration
        .release()
        .map_err(|_| HandshakeError::Cancelled)?;
    Ok(dialed)
}

fn dial_open_registered(
    ch: &mut RawChannel,
    auth: &DialAuth,
    config: &DialConfig,
    purpose: Purpose,
    holder: Option<Holder>,
    ext: Option<&str>,
    cancel: &AttemptCancel,
) -> Result<Dialed, HandshakeError> {
    config.timeouts.check()?;
    let mut wait = config.timeouts.handshake_timeout();
    if holder == Some(Holder::Acceptor) {
        wait = wait
            .checked_add(config.timeouts.role_proposal_timeout())
            .ok_or(HandshakeError::InvalidTimeouts)?;
    }
    let kind = ch.kind();
    let mut io = Io {
        ch,
        deadline: deadline_after(wait)?,
        cancel,
    };
    let (token, nonce) = match auth {
        DialAuth::Token(token) => (Some(token), Some(random_32().map_err(HandshakeError::Io)?)),
        DialAuth::P2p { .. } => (None, None),
    };
    let secrets = Secrets::of_auth(auth);
    let open = OpenOut {
        purpose,
        token,
        device_id: Some(config.key.id()),
        instance_id: &config.instance_id,
        nonce,
        holder,
        caps: Some(&config.caps),
        ext,
        bulk_credential: None,
    };
    io.write_line(&checked_line(&open)?)?;
    let first = parse_reply(&io.read_control()?).ok_or(HandshakeError::Protocol(
        "a reply that is not a handshake message",
    ))?;
    let (greeting, ack) = match (auth, first) {
        (_, Reply::Ack(ack)) => return Err(refusal_of(ack, &secrets)),
        (DialAuth::Token(_), Reply::Challenge(g)) => {
            let (Some(their_nonce), Some(sig), Some(our_nonce)) = (g.nonce, g.sig, nonce) else {
                return Err(HandshakeError::Protocol(
                    "a challenge without nonce or signature",
                ));
            };
            let transcript = Transcript {
                purpose,
                holder,
                dialer_id: config.key.id(),
                acceptor_id: g.device_id,
                dialer_instance: &config.instance_id,
                acceptor_instance: &g.instance_id,
                dialer_nonce: our_nonce,
                acceptor_nonce: their_nonce,
                dialer_caps: &config.caps,
                acceptor_caps: &g.caps,
                ext,
            };
            if !g
                .device_id
                .verify(&transcript.digest(Signer::Acceptor), &sig)
            {
                return Err(HandshakeError::SignatureInvalid);
            }
            if g.instance_id == config.instance_id {
                return Err(HandshakeError::SelfAttach);
            }
            if let Some(tofu) = &config.tofu {
                tofu.check(&g.device_id)?;
            }
            let proof = config.key.sign(&transcript.digest(Signer::Dialer));
            io.write_control(&encode_proof(&proof))?;
            (g, read_ack(&mut io, &secrets)?)
        }
        (DialAuth::P2p { remote_id }, Reply::Hello(g)) => {
            let ack = read_ack(&mut io, &secrets)?;
            if g.device_id != *remote_id {
                return Err(HandshakeError::PeerMismatch);
            }
            if g.instance_id == config.instance_id {
                return Err(HandshakeError::SelfAttach);
            }
            if let Some(tofu) = &config.tofu {
                tofu.check(&g.device_id)?;
            }
            (g, ack)
        }
        _ => return Err(HandshakeError::Protocol("a reply of the other path")),
    };
    // The checks above compared the peer's own values; what is kept has this end's token
    // masked (`secrets`).
    Ok(Dialed {
        peer: secrets.peer(PeerInfo {
            device_id: greeting.device_id,
            instance_id: greeting.instance_id,
            holder,
            caps: greeting.caps,
            transport: kind,
            local_side: Side::Dialer,
            shown: None,
        }),
        ack,
    })
}

/// Reads message 4; a refusal becomes its error, with `secrets` masked in its texts. The
/// `ext` of a success is left to the caller, which may know one more secret (the bulk
/// credential of an attach ACK).
fn read_ack(io: &mut Io<'_>, secrets: &Secrets) -> Result<Ack, HandshakeError> {
    match parse_reply(&io.read_control()?) {
        Some(Reply::Ack(ack)) if ack.ok => {
            if ack.proto != PROTO {
                return Err(HandshakeError::Protocol("a success ACK of another proto"));
            }
            Ok(ack)
        }
        Some(Reply::Ack(ack)) => Err(refusal_of(ack, secrets)),
        _ => Err(HandshakeError::Protocol("a reply that is not an ACK")),
    }
}

/// The error for an ACK that came where it ends the handshake. A refusing ACK carries
/// `proto` and `error` (v1 too); a v2 refusal carries `reason` as well
/// (docs/design/handshake.md "구버전 처리", "필드"). The peer's texts (`error`, `ext` and an
/// unknown `reason`) come with `secrets` masked.
fn refusal_of(ack: Ack, secrets: &Secrets) -> HandshakeError {
    if ack.ok {
        return HandshakeError::Protocol("a success ACK before the challenge");
    }
    if ack.proto == 0 {
        return HandshakeError::Protocol("a refusing ACK without proto");
    }
    let Some(error) = ack.error else {
        return HandshakeError::Protocol("a refusing ACK without error");
    };
    if ack.proto == 1 {
        return HandshakeError::PeerTooOld {
            evidence: TooOldEvidence::V1Ack,
        };
    }
    let Some(reason) = ack.reason else {
        return HandshakeError::Protocol("a v2 refusing ACK without reason");
    };
    secrets.error(HandshakeError::Rejected {
        reason,
        error,
        ext: ack.ext,
    })
}

/// Opens an attach link: handshake v2 on the ordered channel of `conn` with `holder`
/// ([`Holder::Dialer`] is the forward direction) and the consumer's `ext`. The ordered
/// channel's timeouts and heartbeat start right after the success ACK.
pub fn dial_handshake(
    conn: Connection,
    config: &DialConfig,
    holder: Holder,
    ext: Option<&str>,
    cancel: &AttemptCancel,
) -> Result<Link, HandshakeError> {
    let entry = conn.channel.entry().cloned();
    let joined = conn.channel.joined().cloned();
    // Holds the endpoint (and an SSH tunnel's entry) until a failure's cause is noted, so the
    // entry ends with that cause and not before it.
    let endpoint = conn.endpoint.clone();
    let link = dial_link(conn, config, holder, ext, cancel);
    match (&link, &entry) {
        (Ok(link), Some(entry)) => {
            entry.link_up(&link.peer, link.link_id, &link.closer, &config.timeouts);
            entry.note_end_of(&link.closer, link.link_id);
        }
        (Err(error), Some(entry)) => entry.note_cause(Cause::of_handshake(error)),
        (_, None) => {}
    }
    settle_join(joined.as_ref(), link.as_ref().map(|link| &link.peer));
    drop(endpoint);
    link
}

/// A reconnection that joined a shared tunnel ends naming it, with the peer it proved, once
/// the handshake succeeded; a failure ends it with the failure (a redialer's entry only
/// keeps the cause).
fn settle_join(joined: Option<&Joined>, handshake: Result<&PeerInfo, &HandshakeError>) {
    let Some(joined) = joined else {
        return;
    };
    match handshake {
        Ok(peer) => joined.succeeded(peer),
        Err(error) => joined.failed(Cause::of_handshake(error)),
    }
}

fn dial_link(
    conn: Connection,
    config: &DialConfig,
    holder: Holder,
    ext: Option<&str>,
    cancel: &AttemptCancel,
) -> Result<Link, HandshakeError> {
    let Connection {
        mut channel,
        endpoint,
    } = conn;
    let auth = endpoint.auth().ok_or(HandshakeError::NoCredential)?;
    // The token is masked in the I/O error too, after the SSH verdict read it: a transport
    // can carry the peer's close words in it (docs/design/transport.md "상대 글의 비밀 가림").
    let dialed = dial_open(
        &mut channel,
        &auth,
        config,
        Purpose::Attach,
        Some(holder),
        ext,
        cancel,
    )
    .map_err(|e| Secrets::of_auth(&auth).error(explain(&channel, e)))?;
    let credential = dialed.ack.bulk_credential.ok_or(HandshakeError::Protocol(
        "an attach ACK without a bulk credential",
    ))?;
    // The ACK gave the credential this link sends from now on: it is masked too.
    let secrets = Secrets::of_auth(&auth).with_credential(&credential);
    endpoint.publish().map_err(|e| secrets.error(e))?;
    let control = channel.control();
    let closer = LinkCloser::new(Arc::clone(&control));
    let framed = channel
        .with_secrets(secrets.clone())
        .framed_under(&config.timeouts.channel(config.heartbeat), closer.clone())
        .map_err(|e| secrets.error(HandshakeError::Io(e)))?;
    let normal = closer.clone();
    framed.on_normal_end(Box::new(move || normal.end_normally()));
    let ordered_shared = framed.shared();
    Ok(Link {
        ordered_shared,
        ordered: Some((framed.reader, framed.writer)),
        closer,
        control,
        peer: secrets.peer(dialed.peer),
        client_id: dialed.ack.client_id,
        shown_ext: secrets.opt(dialed.ack.ext.clone()),
        ext: dialed.ack.ext,
        link_id: LinkId::of_credential(&credential),
        bulk: Some(BulkDial {
            endpoint,
            credential,
            config: config.clone(),
            auth,
        }),
        _guard: None,
    })
}

/// Opens a request channel on `conn`. It needs no attach link.
pub fn dial_request(
    conn: Connection,
    config: &DialConfig,
    cancel: &AttemptCancel,
) -> Result<RequestClient, HandshakeError> {
    let entry = conn.channel.entry().cloned();
    let joined = conn.channel.joined().cloned();
    // As in `dial_handshake`: the cause is noted before the endpoint goes.
    let endpoint = conn.endpoint.clone();
    let client = dial_request_on(conn, config, cancel);
    match (&client, &entry) {
        (Ok((_, closer, peer)), Some(entry)) => {
            entry.channel_up(Counted::Request, peer, closer, None, &config.timeouts);
        }
        (Err(error), Some(entry)) => entry.note_cause(Cause::of_handshake(error)),
        (_, None) => {}
    }
    settle_join(joined.as_ref(), client.as_ref().map(|(_, _, peer)| peer));
    drop(endpoint);
    client.map(|(client, _, _)| client)
}

fn dial_request_on(
    conn: Connection,
    config: &DialConfig,
    cancel: &AttemptCancel,
) -> Result<(RequestClient, LinkCloser, PeerInfo), HandshakeError> {
    let Connection {
        mut channel,
        endpoint,
    } = conn;
    let auth = endpoint.auth().ok_or(HandshakeError::NoCredential)?;
    // As in `dial_link`: the token is masked in every error this returns.
    let secrets = Secrets::of_auth(&auth);
    let dialed = dial_open(
        &mut channel,
        &auth,
        config,
        Purpose::Request,
        None,
        None,
        cancel,
    )
    .map_err(|e| secrets.error(explain(&channel, e)))?;
    endpoint.publish().map_err(|e| secrets.error(e))?;
    let framed = channel
        .with_secrets(secrets.clone())
        .framed(&config.timeouts.channel(config.heartbeat))
        .map_err(|e| secrets.error(HandshakeError::Io(e)))?;
    let closer = framed.closer.clone();
    let peer = dialed.peer.clone();
    let client = RequestClient::start(
        framed.reader,
        framed.writer,
        framed.closer,
        dialed.peer,
        secrets.clone(),
    )
    .map_err(|e| secrets.error(HandshakeError::Io(e)))?;
    Ok((client, closer, peer))
}

/// Whose cancel a bulk opening runs under.
#[derive(Clone, Copy)]
pub(crate) enum BulkCancel<'a> {
    /// [`Link::open_bulk`]: a cancel of its own that the opening hands to the endpoint. Its
    /// registration is dropped when the opening returns, as it always was.
    Own,
    /// [`Link::open_bulk_with_cancel`]: the caller's. A cancel ends the opening with
    /// [`HandshakeError::Cancelled`] whatever step it was in, and once the handshake's outcome
    /// is in, the channel is taken out of the attempt in one order with the cancel before the
    /// outcome is used (docs/design/transport.md "시도 취소, 닫기, 회수").
    Caller(&'a AttemptCancel),
}

/// The dialing side of a bulk channel under `link` ([`Link::open_bulk`],
/// [`Link::open_bulk_with_cancel`]).
pub(crate) fn dial_bulk(
    link: &Link,
    ext: Option<&str>,
    whose: BulkCancel<'_>,
) -> Result<BulkChannel, HandshakeError> {
    let own;
    let (cancel, caller) = match whose {
        BulkCancel::Own => {
            own = AttemptCancel::new();
            (&own, false)
        }
        // A cancelled handle ends the opening before anything else, on every link and endpoint.
        BulkCancel::Caller(cancel) if cancel.is_cancelled() => {
            return Err(HandshakeError::Cancelled);
        }
        BulkCancel::Caller(cancel) => (cancel, true),
    };
    let bulk = link.bulk.as_ref().ok_or(HandshakeError::NotBulkCapable)?;
    // The link's token and bulk credential, masked in every text of the peer this returns,
    // the opening's error included (a transport can put the peer's words in its error text).
    let secrets = Secrets::of_auth(&bulk.auth).with_credential(&bulk.credential);
    let mut ch = match bulk.endpoint.connect_more(cancel) {
        Ok(ch) => ch,
        // No channel yet: the caller's cancel decides by its flag, whatever the open's error.
        Err(e) if caller && (matches!(e, ConnectError::Cancelled) || cancel.is_cancelled()) => {
            return Err(HandshakeError::Cancelled);
        }
        Err(e) => return Err(HandshakeError::Connect(secrets.connect(e))),
    };
    // Adopted before the handshake: a parent that ends meanwhile closes this channel too.
    if !link.closer.adopt(&ch.control()) {
        shutdown_quietly(ch.control().as_ref());
        if caller && cancel.is_cancelled() {
            return Err(HandshakeError::Cancelled);
        }
        return Err(HandshakeError::ParentEnded);
    }
    let registration = cancel
        .register_channel(ch.control())
        .map_err(|_| HandshakeError::Cancelled)?;
    let config = &bulk.config;
    let ack = bulk_handshake(&mut ch, bulk, ext, &secrets, cancel);
    // `open_bulk` keeps the registration until it returns; the caller's opening takes the
    // channel out of the attempt here, before the outcome is explained or used. A cancel that
    // came first sets the channel on the forced close before it drops, so it does not take the
    // plain end (on P2P a plain drop finishes the stream first, then gives its place back at
    // once if the peer's end was already read, or else after a background read of the peer's
    // bytes ends at the peer's end, the drain cap or a read failure, whichever comes first);
    // nothing of the outcome reaches the caller. On P2P the thread that marked the stream
    // aborted first resets it and gives its place back: if that was the cancel's thread, this
    // may end after the return.
    let _held = if caller {
        #[cfg(test)]
        BULK_ACK_OK.with(|ok| ok.set(Some(ack.is_ok())));
        #[cfg(test)]
        bulk_hook(&BEFORE_BULK_RELEASE);
        if registration.release().is_err() {
            shutdown_quietly(ch.control().as_ref());
            return Err(HandshakeError::Cancelled);
        }
        #[cfg(test)]
        bulk_hook(&AFTER_BULK_RELEASE);
        None
    } else {
        Some(registration)
    };
    let ack = ack.map_err(|e| secrets.error(explain(&ch, e)))?;
    let entry = ch.entry().cloned();
    let framed = ch
        .with_secrets(secrets.clone())
        .framed(&config.timeouts.channel(config.heartbeat))
        .map_err(|e| secrets.error(HandshakeError::Io(e)))?;
    if let Some(entry) = entry {
        entry.channel_up(
            Counted::Bulk,
            &link.peer,
            &framed.closer,
            Some(&link.closer),
            &config.timeouts,
        );
    }
    Ok(BulkChannel {
        reader: framed.reader,
        writer: framed.writer,
        closer: framed.closer,
        peer: link.peer.clone(),
        shown_ext: secrets.opt(ack.ext.clone()),
        ext: ack.ext,
        _guard: Arc::new(std::sync::Mutex::new(None)),
    })
}

/// Message 1 and the ACK of a bulk channel on `ch`, which is registered with `cancel`.
fn bulk_handshake(
    ch: &mut RawChannel,
    bulk: &BulkDial,
    ext: Option<&str>,
    secrets: &Secrets,
    cancel: &AttemptCancel,
) -> Result<Ack, HandshakeError> {
    let config = &bulk.config;
    let mut io = Io {
        ch,
        deadline: deadline_after(config.timeouts.handshake_timeout())?,
        cancel,
    };
    let token = match &bulk.auth {
        DialAuth::Token(token) => Some(token),
        DialAuth::P2p { .. } => None,
    };
    let open = OpenOut {
        purpose: Purpose::Bulk,
        token,
        device_id: None,
        instance_id: &config.instance_id,
        nonce: None,
        holder: None,
        caps: None,
        ext,
        bulk_credential: Some(bulk.credential),
    };
    checked_line(&open)
        .and_then(|line| io.write_line(&line))
        .and_then(|()| read_ack(&mut io, secrets))
}

/// A test hook of a caller's bulk opening, run once on the thread that set it.
#[cfg(test)]
pub(crate) type BulkHook = std::cell::RefCell<Option<Box<dyn FnOnce()>>>;

#[cfg(test)]
thread_local! {
    /// Runs right before a caller's bulk opening takes its channel out of the attempt, with
    /// the handshake's outcome in.
    pub(crate) static BEFORE_BULK_RELEASE: BulkHook = const { std::cell::RefCell::new(None) };
    /// Runs right after a caller's bulk opening took its channel out of the attempt, before the
    /// outcome is explained or used.
    pub(crate) static AFTER_BULK_RELEASE: BulkHook = const { std::cell::RefCell::new(None) };
    /// Whether the handshake of the last caller's bulk opening on this thread had a successful
    /// ACK, set before [`BEFORE_BULK_RELEASE`] runs.
    pub(crate) static BULK_ACK_OK: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
    /// How many failures `explain` took on this thread: whether and when an opening asked its
    /// listener verdict.
    #[cfg(feature = "ssh")]
    pub(crate) static EXPLAINED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn bulk_hook(hook: &'static std::thread::LocalKey<BulkHook>) {
    if let Some(run) = hook.with(|hook| hook.borrow_mut().take()) {
        run();
    }
}

/// Runs the accepting side of handshake v2 on a channel whose first line the consumer read
/// (the SSH path: a loopback socket the consumer accepted and found to start with
/// `stream.open`). `buffered` are bytes the consumer's line reader already took after the
/// line; they are read before the channel. The channel is registered with `cancel` until the
/// handshake ends.
///
/// The checks run in this order, and a failure sends a refusing ACK (except where noted) and
/// returns [`HandshakeError::Refused`]: the `proto` and format of message 1, the token
/// (constant time; no challenge before it passes), the fields of the purpose, the dialer's
/// signature (after the challenge), self attach, TOFU (when configured), the role (attach),
/// the bulk credential (bulk), and last the consumer's [`DomainPolicy`].
pub fn accept_handshake(
    channel: RawChannel,
    first_line: &[u8],
    buffered: Vec<u8>,
    config: &AcceptConfig,
    cancel: &AttemptCancel,
) -> Result<Accepted, HandshakeError> {
    let ch = channel.with_buffered(buffered);
    let entry = inbound_entry(config, &ch);
    let accepted = accept_ssh(ch, first_line, config, cancel, entry.clone());
    if let (Err(error), Some(entry)) = (&accepted, &entry) {
        entry.end(Cause::of_handshake(error));
    }
    accepted
}

/// The `ssh_inbound` entry of a loopback TCP channel, when the end reports in a table.
fn inbound_entry(config: &AcceptConfig, ch: &RawChannel) -> Option<EntryRef> {
    let table = config.connections.as_ref()?;
    let (local, peer) = inbound_addrs(ch.kind(), ch.addrs())?;
    Some(table.open(NewEntry {
        home: false,
        previous: None,
        parent: None,
        peer: ConnectionPeer::default(),
        path: PathKind::SshInbound,
        local_side: Side::Acceptor,
        segments: vec![Segment {
            name: "loopback",
            local: Some(local.to_string()),
            remote: Some(peer.to_string()),
        }],
        via: Via::Loopback,
        state: ConnectionState::Connecting,
        phase: Some(Phase::Handshake),
        held: false,
        path_fixed: true,
    }))
    .inspect(|entry| {
        let applied = config.settings();
        entry.update(|info| info.applied.extend(applied));
    })
}

/// The address pair of a channel that is an `ssh_inbound` connection: TCP accepted on a
/// loopback address from a loopback peer (the forwarding sshd). A TCP channel on another
/// address is not one, and no entry is made for it.
fn inbound_addrs(
    kind: TransportKind,
    addrs: Option<(SocketAddr, SocketAddr)>,
) -> Option<(SocketAddr, SocketAddr)> {
    addrs.filter(|(local, peer)| {
        kind == TransportKind::Tcp && local.ip().is_loopback() && peer.ip().is_loopback()
    })
}

fn accept_ssh(
    mut ch: RawChannel,
    first_line: &[u8],
    config: &AcceptConfig,
    cancel: &AttemptCancel,
    entry: Option<EntryRef>,
) -> Result<Accepted, HandshakeError> {
    let registration = cancel
        .register_channel(ch.control())
        .map_err(|_| HandshakeError::Cancelled)?;
    config.timeouts.check()?;
    let deadline = deadline_after(config.timeouts.handshake_timeout())?;
    let permit = take_permit(&mut ch, deadline, config, cancel)?;
    accept_on(
        ch,
        first_line,
        Path::Ssh,
        config,
        Started {
            cancel,
            deadline,
            registration,
            _permit: permit,
            entry,
        },
    )
}

/// What an accepting handshake holds from its start: the attempt, the deadline, the channel's
/// cancel registration and the slot of the concurrent-handshake limit.
struct Started<'a> {
    cancel: &'a AttemptCancel,
    deadline: Instant,
    /// Released when the channel is handed on ([`hand_over`]).
    registration: Registration,
    _permit: Permit,
    /// The channel's connection table entry, with a table: the channel's own on the SSH path,
    /// the QUIC connection's on the P2P path.
    entry: Option<EntryRef>,
}

/// Takes a slot of the concurrent-handshake limit, or refuses the channel with `busy` at once.
fn take_permit(
    ch: &mut RawChannel,
    deadline: Instant,
    config: &AcceptConfig,
    cancel: &AttemptCancel,
) -> Result<Permit, HandshakeError> {
    match config.limit.acquire() {
        Some(permit) => Ok(permit),
        None => {
            let mut io = Io {
                ch,
                deadline,
                cancel,
            };
            Err(io.refuse(RejectReason::Busy, None, config.timeouts.drain_cap()))
        }
    }
}

/// The accepting side of handshake v2 on a P2P stream: this crate reads the first line
/// (within [`MAX_HANDSHAKE_LINE`] and `handshake_timeout`). `remote_id` is the QUIC
/// connection's proved remote ID; `scope` names that connection, so a bulk channel is taken
/// only under an attach link of the same connection.
pub fn accept_p2p_handshake(
    channel: RawChannel,
    remote_id: DeviceId,
    scope: u64,
    config: &AcceptConfig,
    cancel: &AttemptCancel,
) -> Result<Accepted, HandshakeError> {
    // The QUIC connection's entry: a failure only notes its cause, the connection's end ends
    // the entry.
    let entry = channel.entry().cloned();
    let accepted = accept_p2p(channel, remote_id, scope, config, cancel, entry.clone());
    if let (Err(error), Some(entry)) = (&accepted, &entry) {
        entry.note_cause(Cause::of_handshake(error));
    }
    accepted
}

fn accept_p2p(
    mut channel: RawChannel,
    remote_id: DeviceId,
    scope: u64,
    config: &AcceptConfig,
    cancel: &AttemptCancel,
    entry: Option<EntryRef>,
) -> Result<Accepted, HandshakeError> {
    config.timeouts.check()?;
    let deadline = deadline_after(config.timeouts.handshake_timeout())?;
    // The first-line read is under the cancel and the concurrent-handshake limit too.
    let registration = cancel
        .register_channel(channel.control())
        .map_err(|_| HandshakeError::Cancelled)?;
    let permit = take_permit(&mut channel, deadline, config, cancel)?;
    let line = match read_first_line(&mut channel, MAX_HANDSHAKE_LINE, deadline) {
        Ok(line) => line,
        Err(FirstLineError::TooLong) => {
            let mut io = Io {
                ch: &mut channel,
                deadline,
                cancel,
            };
            return Err(io.refuse(RejectReason::Malformed, None, config.timeouts.drain_cap()));
        }
        // A read error can carry the peer's words, and so the token this end expects: it
        // is masked after the cancel and the close code are told apart.
        Err(error) => {
            let failure = first_line_failure(&channel, cancel, error);
            return Err(Secrets::of_token(config.token.as_ref()).error(failure));
        }
    };
    accept_on(
        channel,
        &line,
        Path::P2p { remote_id, scope },
        config,
        Started {
            cancel,
            deadline,
            registration,
            _permit: permit,
            entry,
        },
    )
}

/// Why reading the first line of a P2P stream failed: the attempt's cancel, then the code the
/// peer closed the connection with, then the read error itself (unmasked; the caller masks).
fn first_line_failure(
    #[cfg_attr(not(feature = "p2p"), allow(unused_variables))] channel: &RawChannel,
    cancel: &AttemptCancel,
    error: FirstLineError,
) -> HandshakeError {
    if cancel.is_cancelled() {
        return HandshakeError::Cancelled;
    }
    #[cfg(feature = "p2p")]
    if let Some(reason) = channel.control().close_reason() {
        return HandshakeError::Closed(reason);
    }
    match error {
        FirstLineError::TimedOut => HandshakeError::TimedOut,
        FirstLineError::Closed => HandshakeError::PeerClosed,
        FirstLineError::Io(e) => HandshakeError::Io(e),
        FirstLineError::TooLong => HandshakeError::Protocol("a first line over the limit"),
    }
}

/// What the role check decided.
enum RoleDecision {
    Accepted,
    Refused,
}

/// The checks after the first line. The token this end expects, and on a bulk channel the
/// credential message 1 shows, are masked in the error too: an I/O error of a P2P stream can
/// carry the peer's words of a transport-level close (docs/design/transport.md "상대 글의 비밀
/// 가림").
fn accept_on(
    ch: RawChannel,
    line: &[u8],
    path: Path,
    config: &AcceptConfig,
    started: Started<'_>,
) -> Result<Accepted, HandshakeError> {
    let mut secrets = Secrets::of_token(config.token.as_ref());
    accept_checked(ch, line, path, config, started, &mut secrets).map_err(|e| secrets.error(e))
}

/// [`accept_on`] without the masking of its error; it adds to `secrets` the credential message 1
/// shows on a bulk channel, and the new credential the success ACK of an attach sends.
fn accept_checked(
    mut ch: RawChannel,
    line: &[u8],
    path: Path,
    config: &AcceptConfig,
    started: Started<'_>,
    secrets: &mut Secrets,
) -> Result<Accepted, HandshakeError> {
    let cancel = started.cancel;
    let linger = config.timeouts.drain_cap();
    // An SSH entry is the channel's own and ends with it; a P2P entry is the QUIC
    // connection's, which carries the parent link of a bulk channel too.
    let own_entry = matches!(path, Path::Ssh);
    let kind = ch.kind();
    let control = ch.control();
    let mut io = Io {
        ch: &mut ch,
        deadline: started.deadline,
        cancel,
    };
    // 1. proto and format.
    let params = match parse_open_line(line) {
        Ok(params) => params,
        Err(reason) => return Err(io.refuse(reason, None, linger)),
    };
    // 2. token (SSH path).
    if matches!(path, Path::Ssh)
        && let Err(reason) = check_token(&params, config.token.as_ref())
    {
        return Err(io.refuse(reason, None, linger));
    }
    // 3. fields of the purpose.
    let open = match parse_fields(&params, path) {
        Ok(open) => open,
        Err(reason) => return Err(io.refuse(reason, None, linger)),
    };
    // The token this end expects is masked in the texts of the dialer that leave this end
    // (docs/design/transport.md "상대 글의 비밀 가림"): the shown peer and the shown `ext`. The
    // checks below, the domain check and the consumer's values get the texts as sent.
    if open.purpose == Purpose::Bulk {
        let credential = open.bulk_credential.ok_or(HandshakeError::Protocol(
            "a bulk channel without credential",
        ))?;
        *secrets = secrets.clone().with_credential(&credential);
        let (parent, guard, ext, shown_ext) =
            accept_bulk(&mut io, open, credential, path, config, secrets)?;
        let framed = ch
            .with_secrets(secrets.clone())
            .framed(&config.timeouts.channel(config.heartbeat))
            .map_err(|e| option_failed(cancel, &*control, e))?;
        hand_over(started.registration, &framed.closer)?;
        if let Some(entry) = &started.entry {
            if own_entry {
                entry.update(|info| info.parent = parent.entry);
            }
            entry.channel_up(
                Counted::Bulk,
                &parent.peer,
                &framed.closer,
                Some(&parent.closer),
                &config.timeouts,
            );
            if own_entry {
                entry.end_with(&framed.closer, Some(&parent.closer));
            }
        }
        return Ok(Accepted::Bulk(BulkChannel {
            reader: framed.reader,
            writer: framed.writer,
            closer: framed.closer,
            peer: parent.peer,
            ext,
            shown_ext,
            _guard: guard,
        }));
    }
    // 4. signature (SSH path).
    let device_id = match path {
        Path::Ssh => match challenge(&mut io, &open, config)? {
            Some(id) => id,
            None => return Err(io.refuse(RejectReason::SignatureInvalid, None, linger)),
        },
        Path::P2p { remote_id, .. } => remote_id,
    };
    // 5. self attach.
    if open.instance_id == config.instance_id {
        return Err(io.refuse(RejectReason::SelfAttach, None, linger));
    }
    // 6. TOFU.
    if let Some(tofu) = &config.tofu {
        match tofu.check(&device_id) {
            Ok(()) => {}
            Err(HandshakeError::PeerKeyMismatch { .. }) => {
                return Err(io.refuse(RejectReason::PeerKeyMismatch, None, linger));
            }
            Err(other) => return Err(other),
        }
    }
    let peer = secrets.peer(PeerInfo {
        device_id,
        instance_id: open.instance_id.clone(),
        holder: open.holder,
        caps: open.caps.clone(),
        transport: kind,
        local_side: Side::Acceptor,
        shown: None,
    });
    let shown_ext = secrets.opt(open.ext.clone());
    let greeting = Greeting {
        device_id: config.key.id(),
        instance_id: config.instance_id.clone(),
        caps: config.caps.clone(),
        nonce: None,
        sig: None,
    };
    let p2p_scope = match path {
        Path::P2p { scope, .. } => Some(scope),
        Path::Ssh => None,
    };
    if open.purpose == Purpose::Request {
        // 9. domain, only while the handshake is still in time.
        io.left()?;
        if let Err(reject) = config.domain.accept_request(&peer) {
            return Err(io.refuse(RejectReason::Domain, Some(reject.ext()), linger));
        }
        if p2p_scope.is_some() {
            io.write_control(&greeting.encode("hello"))?;
        }
        let ack = Ack {
            ok: true,
            proto: PROTO,
            ..Ack::default()
        };
        io.write_control(&ack.encode())?;
        let framed = ch
            .with_secrets(secrets.clone())
            .framed(&config.timeouts.channel(config.heartbeat))
            .map_err(|e| option_failed(cancel, &*control, e))?;
        hand_over(started.registration, &framed.closer)?;
        if let Some(entry) = &started.entry {
            entry.channel_up(
                Counted::Request,
                &peer,
                &framed.closer,
                None,
                &config.timeouts,
            );
            if own_entry {
                entry.end_with(&framed.closer, None);
            }
        }
        return Ok(Accepted::Request(RequestServer {
            reader: framed.reader,
            writer: framed.writer,
            closer: framed.closer,
            peer,
        }));
    }
    // 7. role.
    let holder = open
        .holder
        .ok_or(HandshakeError::Protocol("an attach without holder"))?;
    let decision = match holder {
        Holder::Dialer if config.accept_forward => RoleDecision::Accepted,
        Holder::Dialer => RoleDecision::Refused,
        Holder::Acceptor => match &config.proposals {
            None => RoleDecision::Refused,
            Some(handler) => {
                let started = Instant::now();
                let decision = await_proposal(
                    &mut io,
                    handler,
                    &peer,
                    config.timeouts.role_proposal_timeout(),
                    config.proposal_poll(),
                )?;
                // The wait is not part of the handshake timeout.
                io.deadline = io
                    .deadline
                    .checked_add(started.elapsed())
                    .ok_or(HandshakeError::InvalidTimeouts)?;
                decision
            }
        },
    };
    if matches!(decision, RoleDecision::Refused) {
        return Err(io.refuse(RejectReason::RoleRefused, None, linger));
    }
    // 9. domain (8 is the bulk credential, checked in `accept_bulk`), only while the
    // handshake is still in time.
    io.left()?;
    let request = AttachRequest {
        peer: &peer,
        ext: open.ext.as_deref(),
        shown_ext: shown_ext.as_deref(),
    };
    let accept: DomainAccept = match config.domain.accept_attach(&request) {
        Ok(accept) => accept,
        Err(reject) => return Err(io.refuse(RejectReason::Domain, Some(reject.ext()), linger)),
    };
    let closer = LinkCloser::new(Arc::clone(&control));
    let credential = config
        .bulk
        .issue(BulkParent {
            closer: closer.clone(),
            grant: Arc::from(accept.grant.as_slice()),
            peer: peer.clone(),
            scope: p2p_scope,
            entry: started.entry.as_ref().map(EntryRef::id),
        })
        .map_err(HandshakeError::Io)?;
    // The success ACK hands the new credential to the dialer: from its write on, a failure
    // before the link is handed over can carry it back in the peer's words, so its texts mask
    // it too (docs/design/transport.md "상대 글의 비밀 가림").
    *secrets = secrets.clone().with_credential(&credential);
    let written = (|| {
        if p2p_scope.is_some() {
            io.write_control(&greeting.encode("hello"))?;
        }
        let ack = Ack {
            ok: true,
            proto: PROTO,
            client_id: accept.client_id,
            bulk_credential: Some(credential),
            ext: accept.ext.clone(),
            ..Ack::default()
        };
        io.write_control(&ack.encode())
    })();
    if let Err(e) = written {
        // No link stands (the ACK failed, or its bytes went out but too late): the credential
        // is revoked so no bulk finds it any more, and the parent's closer ends, so a bulk
        // channel another thread opened under the credential meanwhile is woken and its
        // guard dropped, and a bulk that read the credential before the revoke is refused
        // when it adopts. The consumer's guard drops with `accept`.
        config.bulk.revoke(&credential);
        closer.force_close(EndReason::Forced);
        return Err(e);
    }
    let registry = config.bulk.clone();
    closer.on_end(Box::new(move || registry.revoke(&credential)));
    let framed = match ch
        .with_secrets(secrets.clone())
        .framed_under(&config.timeouts.channel(config.heartbeat), closer.clone())
    {
        Ok(framed) => framed,
        Err(e) => {
            // The ACK is out but no link stands: end it so the credential is revoked and the
            // socket closes (the dialer sees the channel close).
            closer.force_close(EndReason::Forced);
            return Err(option_failed(cancel, &*control, e));
        }
    };
    // A cancel that came first ends the link here: its end revokes the credential.
    hand_over(started.registration, &closer)?;
    let normal = closer.clone();
    framed.on_normal_end(Box::new(move || normal.end_normally()));
    let ordered_shared = framed.shared();
    let link_id = LinkId::of_credential(&credential);
    if let Some(entry) = &started.entry {
        entry.link_up(&peer, link_id, &closer, &config.timeouts);
        if own_entry {
            entry.end_with(&closer, None);
        } else {
            entry.note_end_of(&closer, link_id);
        }
    }
    Ok(Accepted::Link(Box::new(Link {
        ordered_shared,
        ordered: Some((framed.reader, framed.writer)),
        closer,
        control,
        peer,
        client_id: accept.client_id,
        ext: open.ext,
        shown_ext,
        bulk: None,
        link_id,
        _guard: accept.guard,
    })))
}

/// Takes the accepted channel out of the attempt, in one order with its cancel (as the dialing
/// side does in `dial_open`): a cancel that came first, also after the ACK went out, closes the
/// channel here and ends the handshake `Cancelled`, so no channel the cancel closed reaches the
/// caller.
fn hand_over(registration: Registration, closer: &LinkCloser) -> Result<(), HandshakeError> {
    registration.release().map_err(|_| {
        closer.force_close(EndReason::Forced);
        HandshakeError::Cancelled
    })
}

/// What a failed socket timeout call of a handshake means: before a frame read or write, and
/// when the accepting side hands the channel on after the ACK (the attempt is still
/// registered then).
///
/// A cancel or a P2P close shuts the channel, and a timeout call after that fails with what
/// the OS says about a shut socket. On macOS that is `EINVAL` from `setsockopt` (XNU refuses
/// options on a socket shut in both directions; Linux takes them). So a cancel that came
/// first is `Cancelled` (also with the ACK out: no channel reaches the caller, and the peer
/// sees the channel close), a close code is `Closed`, an error that says the connection
/// dropped (a reset, an abort, an EOF or a broken pipe: a TCP control gives the reset its
/// socket holds when the peer reset it) is `PeerClosed`, and otherwise the error is the
/// call's own, kept as [`HandshakeError::Io`]: no frame was read or written, so its kind
/// says nothing about the peer's bytes.
fn option_failed(
    cancel: &AttemptCancel,
    #[cfg_attr(not(feature = "p2p"), allow(unused_variables))] control: &dyn ChannelControl,
    error: io::Error,
) -> HandshakeError {
    if cancel.is_cancelled() {
        return HandshakeError::Cancelled;
    }
    #[cfg(feature = "p2p")]
    if let Some(reason) = control.close_reason() {
        return HandshakeError::Closed(reason);
    }
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
    ) {
        HandshakeError::PeerClosed
    } else {
        HandshakeError::Io(error)
    }
}

/// Sends the challenge and checks the proof. `Ok(None)` means the signature did not verify.
fn challenge(
    io: &mut Io<'_>,
    open: &OpenIn,
    config: &AcceptConfig,
) -> Result<Option<DeviceId>, HandshakeError> {
    let (Some(dialer_id), Some(dialer_nonce)) = (open.device_id, open.nonce) else {
        return Err(HandshakeError::Protocol(
            "message 1 without device ID or nonce",
        ));
    };
    let nonce = random_32().map_err(HandshakeError::Io)?;
    let transcript = Transcript {
        purpose: open.purpose,
        holder: open.holder,
        dialer_id,
        acceptor_id: config.key.id(),
        dialer_instance: &open.instance_id,
        acceptor_instance: &config.instance_id,
        dialer_nonce,
        acceptor_nonce: nonce,
        dialer_caps: &open.caps,
        acceptor_caps: &config.caps,
        ext: open.ext.as_deref(),
    };
    let greeting = Greeting {
        device_id: config.key.id(),
        instance_id: config.instance_id.clone(),
        caps: config.caps.clone(),
        nonce: Some(nonce),
        sig: Some(config.key.sign(&transcript.digest(Signer::Acceptor))),
    };
    io.write_control(&greeting.encode("challenge"))?;
    let proof = io.read_control()?;
    let verified = parse_proof(&proof)
        .is_some_and(|sig| dialer_id.verify(&transcript.digest(Signer::Dialer), &sig));
    Ok(verified.then_some(dialer_id))
}

/// Hands the proposal to the consumer and waits for its answer or the proposal timeout,
/// measured from the call of the consumer's handler (docs/design/handshake.md "역할 반전 승인의
/// 기한"). While it waits it watches the channel: the dialer sends nothing until the ACK, so
/// EOF means the peer closed and any byte breaks the protocol. A cancel or a closed peer ends
/// the wait with that error, and an approval counts only if both are still clear after it
/// came, so the domain callback never runs for a handshake that already lost.
fn await_proposal(
    io: &mut Io<'_>,
    handler: &ProposalHandler,
    peer: &PeerInfo,
    limit: Duration,
    poll: Duration,
) -> Result<RoleDecision, HandshakeError> {
    let deadline = deadline_after(limit)?;
    let (tx, rx) = mpsc::channel();
    handler(RoleProposal {
        peer: peer.clone(),
        reply: tx,
    });
    // Set once the deadline has passed: the reply is looked at once more before the refusal,
    // so an approval given just before the deadline is not lost between the look and the
    // deadline check.
    let mut past_deadline = false;
    loop {
        if io.cancel.is_cancelled() {
            return Err(HandshakeError::Cancelled);
        }
        match rx.try_recv() {
            Ok((true, given)) => {
                // An approval given after the approval deadline is too late: it is refused
                // like no answer. One given in time counts even when the wait takes it only
                // after its last channel watch ran past the deadline.
                if given >= deadline {
                    return Ok(RoleDecision::Refused);
                }
                peer_still_there(io, SMALLEST_TIMEOUT)?;
                if io.cancel.is_cancelled() {
                    return Err(HandshakeError::Cancelled);
                }
                return Ok(RoleDecision::Accepted);
            }
            Ok((false, _)) | Err(TryRecvError::Disconnected) => {
                return Ok(RoleDecision::Refused);
            }
            Err(TryRecvError::Empty) => {}
        }
        if past_deadline {
            return Ok(RoleDecision::Refused);
        }
        let now = Instant::now();
        if now >= deadline {
            past_deadline = true;
            continue;
        }
        #[cfg(test)]
        if deadline - now <= poll {
            before_last_watch(deadline);
        }
        peer_still_there(io, (deadline - now).min(poll))?;
    }
}

/// A hook given the approval deadline.
#[cfg(test)]
type DeadlineHook = Box<dyn FnOnce(Instant)>;

#[cfg(test)]
thread_local! {
    /// Runs once on this thread when the approval wait enters its last channel watch, with
    /// the approval deadline.
    static BEFORE_LAST_WATCH: std::cell::RefCell<Option<DeadlineHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn before_last_watch(deadline: Instant) {
    if let Some(hook) = BEFORE_LAST_WATCH.with(|hook| hook.borrow_mut().take()) {
        hook(deadline);
    }
}

/// Waits up to `wait` for a byte from the dialer, which must send nothing before the ACK:
/// a timeout is the good case. EOF and a byte are told apart in the order of [`Io::fail`]:
/// the cancel, then the P2P close code, then [`HandshakeError::PeerClosed`] or a protocol
/// error.
fn peer_still_there(io: &mut Io<'_>, wait: Duration) -> Result<(), HandshakeError> {
    io.ch
        .control()
        .set_read_timeout(Some(wait.max(SMALLEST_TIMEOUT)))
        .map_err(|e| io.option_failed(e))?;
    let mut byte = [0u8; 1];
    match io.ch.read(&mut byte) {
        Ok(0) => Err(io.ended_by(HandshakeError::PeerClosed)),
        Ok(_) => Err(io.ended_by(HandshakeError::Protocol("bytes before the ACK"))),
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(()),
        Err(e) if ReadFailure::of_io(&e) == ReadFailure::HeartbeatTimeout => Ok(()),
        Err(e) => Err(io.fail(e)),
    }
}

/// What [`accept_bulk`] hands back: the parent, the consumer's guard, the `ext` as sent and
/// its shown form.
type AcceptedBulk = (BulkParent, Arc<GuardSlot>, Option<String>, Option<String>);

/// Checks 8 and 9 of a bulk channel with the `credential` message 1 shows and writes its
/// success ACK. Returns the parent, the consumer's guard (already held by the parent), the
/// request `ext` as sent and that `ext` with `secrets` (the expected token and the credential)
/// masked (its shown form).
fn accept_bulk(
    io: &mut Io<'_>,
    open: OpenIn,
    credential: [u8; 32],
    path: Path,
    config: &AcceptConfig,
    secrets: &Secrets,
) -> Result<AcceptedBulk, HandshakeError> {
    let linger = config.timeouts.drain_cap();
    // 8. the credential names a live parent of the same path (and P2P connection).
    let parent = config.bulk.find(&credential).filter(|parent| match path {
        Path::Ssh => parent.scope.is_none(),
        Path::P2p { remote_id, scope } => {
            parent.scope == Some(scope) && parent.peer.device_id == remote_id
        }
    });
    let Some(parent) = parent else {
        return Err(io.refuse(RejectReason::BulkCredentialInvalid, None, linger));
    };
    // Registering as the parent's child is the point that decides against the parent's end.
    if !parent.closer.adopt(&io.ch.control()) {
        return Err(io.refuse(RejectReason::BulkCredentialInvalid, None, linger));
    }
    // 9. domain, only while the handshake is still in time.
    io.left()?;
    let shown_ext = secrets.opt(open.ext.clone());
    let request = BulkRequest {
        parent: &parent.peer,
        grant: &parent.grant,
        ext: open.ext.as_deref(),
        shown_ext: shown_ext.as_deref(),
    };
    let accept = match config.domain.accept_bulk(&request) {
        Ok(accept) => accept,
        Err(reject) => return Err(io.refuse(RejectReason::Domain, Some(reject.ext()), linger)),
    };
    // The consumer's guard goes to the parent before the ACK: the parent's end drops it
    // whether it comes before or after the ACK. If the ACK fails, the slot drops here and the
    // guard with it.
    let guard: Arc<GuardSlot> = Arc::new(std::sync::Mutex::new(accept.guard));
    parent.closer.adopt_guard(&guard);
    let ack = Ack {
        ok: true,
        proto: PROTO,
        client_id: accept.client_id,
        ext: accept.ext,
        ..Ack::default()
    };
    io.write_control(&ack.encode())?;
    Ok((parent, guard, open.ext, shown_ext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::memory_channel_pair;
    use crate::transport::TransportKind;
    use serde_json::{Value, json};
    use std::cell::Cell;
    use std::rc::Rc;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use tasty_net_identity::DeviceKey;

    /// An approval given inside the last channel watch, before the approval deadline, counts
    /// although the wait takes it only when that watch returns after the deadline. The hook
    /// gives the approval once the wait has entered its last watch; the dialer sends nothing,
    /// so the watch runs to its end past the deadline.
    #[test]
    fn an_approval_given_in_the_last_watch_before_the_deadline_is_taken() {
        let (mut acceptor, _dialer) = memory_channel_pair();
        let cancel = AttemptCancel::new();
        let proposals: Arc<Mutex<Option<RoleProposal>>> = Arc::default();
        let kept = Arc::clone(&proposals);
        let handler: ProposalHandler = Arc::new(move |proposal| {
            *kept.lock().expect("lock") = Some(proposal);
        });
        let approval_deadline: Rc<Cell<Option<Instant>>> = Rc::default();
        let seen = Rc::clone(&approval_deadline);
        BEFORE_LAST_WATCH.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |deadline| {
                let proposal = proposals.lock().expect("lock").take().expect("a proposal");
                proposal.accept();
                assert!(
                    Instant::now() < deadline,
                    "the approval was not given before the deadline"
                );
                seen.set(Some(deadline));
            }));
        });
        let peer = PeerInfo {
            device_id: DeviceKey::from_seed([1; 32]).id(),
            instance_id: "peer".into(),
            holder: Some(Holder::Acceptor),
            caps: Vec::new(),
            transport: TransportKind::Memory,
            local_side: Side::Acceptor,
            shown: None,
        };
        let mut io = Io {
            ch: &mut acceptor,
            deadline: Instant::now() + Duration::from_secs(5),
            cancel: &cancel,
        };
        let decision = await_proposal(
            &mut io,
            &handler,
            &peer,
            Duration::from_millis(40),
            Duration::from_millis(50),
        );
        let deadline = approval_deadline
            .get()
            .expect("the wait entered its last watch");
        assert!(
            Instant::now() >= deadline,
            "the last watch returned before the deadline"
        );
        assert!(matches!(decision, Ok(RoleDecision::Accepted)));
    }

    /// A channel control that refuses socket options once it was shut in both directions, as
    /// XNU (macOS) does with `EINVAL`, and runs a hook in the first option call before it
    /// answers.
    struct ShutRefusesOptions {
        shut: AtomicBool,
        before_option: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl ShutRefusesOptions {
        fn option(&self) -> io::Result<()> {
            let hook = self.before_option.lock().expect("lock").take();
            if let Some(hook) = hook {
                hook();
            }
            if self.shut.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid argument",
                ));
            }
            Ok(())
        }
    }

    impl ChannelControl for ShutRefusesOptions {
        fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            self.option()
        }
        fn set_write_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            self.option()
        }
        fn shutdown_write(&self) -> io::Result<()> {
            Ok(())
        }
        fn shutdown_and_wake(&self) -> io::Result<()> {
            self.shut.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    /// A cancel that lands after the handshake's cancel check and before its next socket
    /// timeout is `Cancelled`, also where the OS then refuses the option on the shut socket
    /// (macOS CI: `Io(Os { code: 22 })` from the approval wait). Each case cancels from inside
    /// the first option call: the approval wait's channel watch, a Control read and a write.
    #[test]
    fn a_cancel_before_a_refused_socket_option_is_cancelled() {
        let peer = PeerInfo {
            device_id: DeviceKey::from_seed([1; 32]).id(),
            instance_id: "peer".into(),
            holder: Some(Holder::Acceptor),
            caps: Vec::new(),
            transport: TransportKind::Tcp,
            local_side: Side::Acceptor,
            shown: None,
        };
        type Step = fn(&mut Io<'_>, &PeerInfo) -> Result<(), HandshakeError>;
        let steps: [(&str, Step); 3] = [
            ("approval wait", |io, peer| {
                // A handler that keeps the proposal open: the wait reaches its channel watch.
                let kept: Arc<Mutex<Vec<RoleProposal>>> = Arc::default();
                let keep = Arc::clone(&kept);
                let open: ProposalHandler =
                    Arc::new(move |proposal| keep.lock().expect("lock").push(proposal));
                await_proposal(
                    io,
                    &open,
                    peer,
                    Duration::from_secs(5),
                    Duration::from_millis(50),
                )
                .map(drop)
            }),
            ("control read", |io, _| io.read_control().map(drop)),
            ("control write", |io, _| io.write_control(b"{}")),
        ];
        for (what, step) in steps {
            let control = Arc::new(ShutRefusesOptions {
                shut: AtomicBool::new(false),
                before_option: Mutex::new(None),
            });
            let mut ch = RawChannel::new(
                Box::new(io::empty()),
                Box::new(io::sink()),
                control.clone(),
                TransportKind::Tcp,
            );
            let cancel = AttemptCancel::new();
            let _registration = cancel.register_channel(ch.control()).expect("register");
            let canceller = cancel.clone();
            *control.before_option.lock().expect("lock") =
                Some(Box::new(move || canceller.cancel()));
            let mut io = Io {
                ch: &mut ch,
                deadline: Instant::now() + Duration::from_secs(5),
                cancel: &cancel,
            };
            let result = step(&mut io, &peer);
            assert!(
                control.shut.load(std::sync::atomic::Ordering::SeqCst),
                "{what}: the cancel shut the channel"
            );
            assert!(
                matches!(result, Err(HandshakeError::Cancelled)),
                "{what}: {result:?}"
            );
        }
    }

    /// A channel control whose socket timeout calls fail with `kind`, and nothing else.
    struct FailingOptions(io::ErrorKind);

    impl ChannelControl for FailingOptions {
        fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            Err(io::Error::new(self.0, "the option failed"))
        }
        fn set_write_timeout(&self, _: Option<Duration>) -> io::Result<()> {
            Err(io::Error::new(self.0, "the option failed"))
        }
        fn shutdown_write(&self) -> io::Result<()> {
            Ok(())
        }
        fn shutdown_and_wake(&self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Without a cancel or a close code, a failed socket timeout call keeps its own error as
    /// Io for every kind but those of a dropped connection (reset, abort, EOF, broken pipe:
    /// `PeerClosed`): InvalidData there is not bytes that are not a frame (no frame was read),
    /// so it does not become a protocol error.
    #[test]
    fn a_failed_socket_option_without_a_cancel_stays_io() {
        let peer = PeerInfo {
            device_id: DeviceKey::from_seed([1; 32]).id(),
            instance_id: "peer".into(),
            holder: Some(Holder::Acceptor),
            caps: Vec::new(),
            transport: TransportKind::Tcp,
            local_side: Side::Acceptor,
            shown: None,
        };
        type Step = fn(&mut Io<'_>, &PeerInfo) -> Result<(), HandshakeError>;
        let steps: [(&str, Step); 3] = [
            ("approval wait", |io, peer| {
                let kept: Arc<Mutex<Vec<RoleProposal>>> = Arc::default();
                let keep = Arc::clone(&kept);
                let open: ProposalHandler =
                    Arc::new(move |proposal| keep.lock().expect("lock").push(proposal));
                await_proposal(
                    io,
                    &open,
                    peer,
                    Duration::from_secs(5),
                    Duration::from_millis(50),
                )
                .map(drop)
            }),
            ("control read", |io, _| io.read_control().map(drop)),
            ("control write", |io, _| io.write_control(b"{}")),
        ];
        for kind in [io::ErrorKind::InvalidData, io::ErrorKind::InvalidInput] {
            for (what, step) in steps {
                let mut ch = RawChannel::new(
                    Box::new(io::empty()),
                    Box::new(io::sink()),
                    Arc::new(FailingOptions(kind)),
                    TransportKind::Tcp,
                );
                let cancel = AttemptCancel::new();
                let mut io = Io {
                    ch: &mut ch,
                    deadline: Instant::now() + Duration::from_secs(5),
                    cancel: &cancel,
                };
                let result = step(&mut io, &peer);
                assert!(
                    matches!(&result, Err(HandshakeError::Io(e)) if e.kind() == kind),
                    "{what}, {kind:?}: {result:?}"
                );
            }
        }
    }

    fn refusal(value: Value) -> HandshakeError {
        match parse_reply(value.to_string().as_bytes()) {
            Some(Reply::Ack(ack)) => refusal_of(ack, &Secrets::default()),
            other => panic!("not an ACK: {other:?}"),
        }
    }

    #[test]
    fn a_refusing_ack_needs_proto_error_and_in_v2_reason() {
        assert!(matches!(
            refusal(json!({"ok": false, "error": "no", "reason": "busy"})),
            HandshakeError::Protocol(_)
        ));
        assert!(matches!(
            refusal(json!({"ok": false, "proto": 2, "reason": "busy"})),
            HandshakeError::Protocol(_)
        ));
        assert!(matches!(
            refusal(json!({"ok": false, "proto": 2, "error": "no"})),
            HandshakeError::Protocol(_)
        ));
        assert!(matches!(
            refusal(json!({"ok": false, "proto": 1})),
            HandshakeError::Protocol(_)
        ));
        assert!(matches!(
            refusal(json!({"ok": false, "proto": 1, "error": "old"})),
            HandshakeError::PeerTooOld {
                evidence: TooOldEvidence::V1Ack
            }
        ));
        match refusal(json!({"ok": false, "proto": 2, "error": "busy", "reason": "busy"})) {
            HandshakeError::Rejected { reason, error, .. } => {
                assert_eq!(reason, RejectReason::Busy);
                assert_eq!(error, "busy");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn only_a_loopback_tcp_channel_is_an_ssh_inbound_connection() {
        let at = |addr: &str| addr.parse::<SocketAddr>().expect("an address");
        let loopback = Some((at("127.0.0.1:5000"), at("127.0.0.1:40000")));
        assert_eq!(inbound_addrs(TransportKind::Tcp, loopback), loopback);
        let v6 = Some((at("[::1]:5000"), at("[::1]:40000")));
        assert_eq!(inbound_addrs(TransportKind::Tcp, v6), v6);
        for addrs in [
            (at("192.0.2.1:5000"), at("192.0.2.7:40000")),
            (at("0.0.0.0:5000"), at("127.0.0.1:40000")),
            (at("127.0.0.1:5000"), at("192.0.2.7:40000")),
        ] {
            assert_eq!(
                inbound_addrs(TransportKind::Tcp, Some(addrs)),
                None,
                "{addrs:?}"
            );
        }
        assert_eq!(inbound_addrs(TransportKind::Ssh, loopback), None);
        assert_eq!(inbound_addrs(TransportKind::Tcp, None), None);
    }

    /// Without a cancel or a close code, a socket timeout call that fails with an error of a
    /// dropped connection (a TCP control gives the reset its socket holds) is `PeerClosed`,
    /// in the approval wait, a Control read and a Control write.
    #[test]
    fn a_socket_option_refused_after_the_peer_dropped_is_peer_closed() {
        let peer = PeerInfo {
            device_id: DeviceKey::from_seed([1; 32]).id(),
            instance_id: "peer".into(),
            holder: Some(Holder::Acceptor),
            caps: Vec::new(),
            transport: TransportKind::Tcp,
            local_side: Side::Acceptor,
            shown: None,
        };
        type Step = fn(&mut Io<'_>, &PeerInfo) -> Result<(), HandshakeError>;
        let steps: [(&str, Step); 3] = [
            ("approval wait", |io, peer| {
                let kept: Arc<Mutex<Vec<RoleProposal>>> = Arc::default();
                let keep = Arc::clone(&kept);
                let open: ProposalHandler =
                    Arc::new(move |proposal| keep.lock().expect("lock").push(proposal));
                await_proposal(
                    io,
                    &open,
                    peer,
                    Duration::from_secs(5),
                    Duration::from_millis(50),
                )
                .map(drop)
            }),
            ("control read", |io, _| io.read_control().map(drop)),
            ("control write", |io, _| io.write_control(b"{}")),
        ];
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::BrokenPipe,
        ] {
            for (what, step) in steps {
                let mut ch = RawChannel::new(
                    Box::new(io::empty()),
                    Box::new(io::sink()),
                    Arc::new(FailingOptions(kind)),
                    TransportKind::Tcp,
                );
                let cancel = AttemptCancel::new();
                let mut io = Io {
                    ch: &mut ch,
                    deadline: Instant::now() + Duration::from_secs(5),
                    cancel: &cancel,
                };
                let result = step(&mut io, &peer);
                assert!(
                    matches!(result, Err(HandshakeError::PeerClosed)),
                    "{what}, {kind:?}: {result:?}"
                );
            }
        }
    }
}
