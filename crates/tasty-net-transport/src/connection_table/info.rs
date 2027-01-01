//! What the connection table shows: one [`ConnectionInfo`] per physical connection
//! (docs/design/transport.md "필드").

use std::fmt;
use std::time::{Duration, SystemTime};

use tasty_net_identity::DeviceId;
#[cfg(feature = "p2p")]
use tasty_net_p2p::{
    AttemptInfo, AttemptPhase, NatInfo, P2pCloseReason, P2pConnectError, P2pError,
};
#[cfg(feature = "p2p")]
use tasty_net_p2p::{RemoteKind, RendezvousServer};
#[cfg(feature = "ssh")]
use tasty_net_ssh::{ConfigNote, PortDiscoveryFailureKind, ResolvedTarget, SelectedBackend};

use crate::link_id::LinkId;
use crate::reject::{HandshakeError, RejectReason};
use crate::role::Holder;
use crate::role::Side;
use crate::settings::Setting;
use crate::transport::{ConnectError, TransportKind};

/// The number of an entry in its [`ConnectionTable`](crate::ConnectionTable). It rises with
/// every new entry and is never given again, also after the entry was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(pub(crate) u64);

impl ConnectionId {
    /// The number.
    pub fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Where the connection was observed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PathKind {
    /// An SSH tunnel this side started, for the forward direction the profile chose.
    SshForward,
    /// An SSH tunnel this side started, for the role reversal the profile chose.
    SshRoleReversed,
    /// A loopback TCP connection this side accepted (the far end of an SSH forward).
    SshInbound,
    /// A QUIC connection over a punched UDP path.
    P2pUdp,
}

impl PathKind {
    /// `ssh_forward`, `ssh_role_reversed`, `ssh_inbound` or `p2p_udp`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SshForward => "ssh_forward",
            Self::SshRoleReversed => "ssh_role_reversed",
            Self::SshInbound => "ssh_inbound",
            Self::P2pUdp => "p2p_udp",
        }
    }
}

/// The summary of the directions of the attach links on an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Every attach link has holder = dialer.
    Forward,
    /// Every attach link has holder = acceptor.
    RoleReversed,
    /// Both kinds of attach link are on the entry.
    Mixed,
    /// No attach link is on the entry.
    None,
}

impl Direction {
    /// `forward`, `role_reversed`, `mixed` or `none`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Forward => "forward",
            Self::RoleReversed => "role_reversed",
            Self::Mixed => "mixed",
            Self::None => "none",
        }
    }

    pub(crate) fn of(links: &[LinkInfo]) -> Self {
        let forward = links.iter().any(|l| l.holder == Holder::Dialer);
        let reversed = links.iter().any(|l| l.holder == Holder::Acceptor);
        match (forward, reversed) {
            (true, true) => Self::Mixed,
            (true, false) => Self::Forward,
            (false, true) => Self::RoleReversed,
            (false, false) => Self::None,
        }
    }
}

/// The state of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionState {
    /// Being set up (tunnel, port discovery, handshake).
    Connecting,
    /// A link (or channel) stands on it.
    Connected,
    /// Being set up as the reconnection of the entry in `previous`.
    Reconnecting,
    /// Ended. The cause is in `last_cause`.
    Disconnected,
}

impl ConnectionState {
    /// `connecting`, `connected`, `reconnecting` or `disconnected`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::Disconnected => "disconnected",
        }
    }
}

/// The step an entry that is not yet connected is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Phase {
    /// Reading the peer's connection record over SSH.
    PortDiscovery,
    /// Starting the SSH tunnel.
    Tunnel,
    /// Handshake v2 on the first channel.
    Handshake,
    /// The redialer waits for its next attempt.
    RetryWait,
    /// A P2P attempt in this state of the P2P state machine (its values are the entry's
    /// `attempt`).
    #[cfg(feature = "p2p")]
    P2p(AttemptPhase),
}

impl Phase {
    /// `port_discovery`, `tunnel`, `handshake` or `retry_wait`, or the P2P state's name
    /// (`Requesting`, `Punching` and so on).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PortDiscovery => "port_discovery",
            Self::Tunnel => "tunnel",
            Self::Handshake => "handshake",
            Self::RetryWait => "retry_wait",
            #[cfg(feature = "p2p")]
            Self::P2p(phase) => phase.name(),
        }
    }
}

/// Why an entry changed: the cause of its last transition.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Cause {
    /// The app entered the background.
    AppBackground,
    /// The app returned to the foreground.
    AppForeground,
    /// A network became available or changed.
    NetworkChanged,
    /// No network is available.
    NetworkLost,
    /// Port discovery over SSH failed.
    #[cfg(feature = "ssh")]
    Discovery(PortDiscoveryFailureKind),
    /// The peer's record has no token: it is too old for handshake v2.
    PeerTooOld,
    /// The SSH tunnel did not come up (the tunnel error's text).
    TunnelFailed(String),
    /// No SSH backend could be chosen (no OpenSSH client file, and no embedded backend that
    /// `auto` falls back to). The next attempt chooses again.
    SshBackendUnavailable,
    /// The target was refused before anything reached the network: the embedded backend's
    /// resolution refused it, or the chosen backend cannot serve it (a target with memory keys
    /// on the system backend). The same configuration gives the same result.
    SshConfigRefused,
    /// The application's local network check refused the embedded backend's connection to
    /// the local network (`SshBackendError::LocalNetworkDenied`): no socket was opened. It
    /// stays until the application's permission changes.
    LocalNetworkDenied,
    /// Android blocked the embedded backend's connection for the local network permission
    /// (`SshBackendError::LocalNetworkBlocked`). It stays until the permission changes.
    LocalNetworkBlocked,
    /// Port discovery and the tunnel would reach different targets; no token was sent. The
    /// same configuration gives the same result.
    TargetMismatch,
    /// The SSH tunnel exited.
    TunnelExited,
    /// Nothing listens on the remote port behind the SSH tunnel.
    RemoteListenerAbsent,
    /// The SSH server refused to open the tunnel channel with this reason code (not a failed
    /// connect).
    ChannelOpenRefused(u32),
    /// The channel could not be opened (the I/O error's text).
    ConnectFailed(String),
    /// The peer refused the handshake.
    Rejected(RejectReason),
    /// This side refused the peer.
    Refused(RejectReason),
    /// The handshake timed out.
    HandshakeTimedOut,
    /// The peer closed the channel during the handshake.
    PeerClosed,
    /// Another handshake failure, one that connecting again does not change (the error's
    /// text).
    HandshakeFailed(String),
    /// The attempt was cancelled.
    Cancelled,
    /// The link or channel was lost: the peer or the path went away, or a heartbeat expired.
    Lost,
    /// This side closed it.
    ClosedHere,
    /// It ended normally (both directions closed), or its last channel was dropped.
    Ended,
    /// The new connection found a live tunnel to the same record and uses that tunnel's
    /// entry.
    SharedTunnel(ConnectionId),
    /// The redialer gave up (`redial.give_up_after` or `redial.max_attempts`).
    RedialExhausted,
    /// The P2P endpoint could not make the connection, a self attach included (the attempt
    /// error of `tasty-net-p2p`).
    #[cfg(feature = "p2p")]
    P2pConnect(P2pConnectError),
    /// A transition of the P2P connection, as `tasty-net-p2p` names its cause (the punch
    /// steps, `quic_established`, `remote_address_observed_change` and so on).
    #[cfg(feature = "p2p")]
    P2p(tasty_net_p2p::Cause),
    /// The P2P connection was closed by the peer, or by `tasty-net-p2p`, with this code.
    #[cfg(feature = "p2p")]
    P2pClosed(P2pCloseReason),
    /// The P2P endpoint cannot make connections: it is off, closed, set up wrong or used by
    /// another endpoint. Connecting again does not change it.
    P2pUnavailable {
        /// Which endpoint error it was.
        kind: P2pFailureKind,
        /// The error's text.
        text: String,
    },
}

/// What kind of P2P endpoint error (`tasty-net-p2p`'s `P2pError`) a cause came from, one
/// value for each of its variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum P2pFailureKind {
    /// P2P is off on this device.
    Disabled,
    /// A connection attempt failed.
    Connect,
    /// The P2P settings are not valid.
    Settings,
    /// P2P is on but no rendezvous server is given.
    NoServer,
    /// Another P2P endpoint that is on uses this device key.
    EndpointInUse,
    /// The blocking API was called inside an async task.
    InAsyncContext,
    /// The endpoint is closed.
    Closed,
    /// No connection came within the given time.
    TimedOut,
    /// The socket, the runtime or the lock file failed.
    Io,
    /// The TLS configuration could not be made from the device key.
    Tls,
}

#[cfg(feature = "p2p")]
impl From<&P2pError> for P2pFailureKind {
    fn from(error: &P2pError) -> Self {
        match error {
            P2pError::Disabled => Self::Disabled,
            P2pError::Connect(_) => Self::Connect,
            P2pError::Settings(_) => Self::Settings,
            P2pError::NoServer => Self::NoServer,
            P2pError::EndpointInUse => Self::EndpointInUse,
            P2pError::InAsyncContext => Self::InAsyncContext,
            P2pError::Closed => Self::Closed,
            P2pError::TimedOut => Self::TimedOut,
            P2pError::Io(_) => Self::Io,
            P2pError::Tls(_) => Self::Tls,
        }
    }
}

impl Cause {
    /// The cause's code.
    pub fn as_str(&self) -> &'static str {
        match self {
            #[cfg(feature = "ssh")]
            Self::Discovery(_) => "discovery_failed",
            Self::AppBackground => "app_background",
            Self::AppForeground => "app_foreground",
            Self::NetworkChanged => "network_changed",
            Self::NetworkLost => "network_lost",
            Self::PeerTooOld => "peer_too_old",
            Self::TunnelFailed(_) => "tunnel_failed",
            Self::SshBackendUnavailable => "ssh_backend_unavailable",
            Self::SshConfigRefused => "ssh_config_refused",
            Self::LocalNetworkDenied => "local_network_denied",
            Self::LocalNetworkBlocked => "local_network_blocked",
            Self::TargetMismatch => "target_mismatch",
            Self::TunnelExited => "tunnel_exited",
            Self::RemoteListenerAbsent => "remote_listener_absent",
            Self::ChannelOpenRefused(_) => "channel_open_refused",
            Self::ConnectFailed(_) => "connect_failed",
            Self::Rejected(_) => "rejected",
            Self::Refused(_) => "refused",
            Self::HandshakeTimedOut => "handshake_timed_out",
            Self::PeerClosed => "peer_closed",
            Self::HandshakeFailed(_) => "handshake_failed",
            Self::Cancelled => "cancelled",
            Self::Lost => "lost",
            Self::ClosedHere => "closed_here",
            Self::Ended => "ended",
            Self::SharedTunnel(_) => "shared_tunnel",
            Self::RedialExhausted => "redial_exhausted",
            #[cfg(feature = "p2p")]
            Self::P2pConnect(_) => "p2p_connect_failed",
            #[cfg(feature = "p2p")]
            Self::P2p(cause) => cause.name,
            #[cfg(feature = "p2p")]
            Self::P2pClosed(_) => "p2p_closed",
            Self::P2pUnavailable { .. } => "p2p_unavailable",
        }
    }

    /// Whether connecting again can give another result, as
    /// [`HandshakeError::is_retryable`] says for the error the cause came from. Not retried:
    /// this side closed it, the attempt was cancelled, the peer is too old, this side refused
    /// the peer, the peer refused it for a reason other than [`RejectReason::Busy`], and the
    /// other handshake failures ([`Cause::HandshakeFailed`]).
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Rejected(reason) => reason.is_retryable(),
            #[cfg(feature = "p2p")]
            Self::P2pConnect(error) => error.is_retryable(),
            #[cfg(feature = "p2p")]
            Self::P2pClosed(reason) => reason.is_retryable(),
            #[cfg(feature = "p2p")]
            Self::P2p(cause) => match &cause.detail {
                Some(tasty_net_p2p::CauseDetail::Close(reason)) => reason.is_retryable(),
                Some(tasty_net_p2p::CauseDetail::Connect(error)) => error.is_retryable(),
                _ => true,
            },
            Self::PeerTooOld
            | Self::Refused(_)
            | Self::HandshakeFailed(_)
            | Self::P2pUnavailable { .. }
            | Self::SshConfigRefused
            | Self::LocalNetworkDenied
            | Self::LocalNetworkBlocked
            | Self::TargetMismatch
            | Self::Cancelled
            | Self::ClosedHere => false,
            #[cfg(feature = "ssh")]
            Self::Discovery(_) => true,
            #[cfg(feature = "ssh")]
            Self::ChannelOpenRefused(code) => {
                tasty_net_ssh::ChannelOpenRefused { code: *code }.is_retryable()
            }
            // Only the SSH transport refuses a channel with a code.
            #[cfg(not(feature = "ssh"))]
            Self::ChannelOpenRefused(_) => true,
            Self::AppBackground
            | Self::AppForeground
            | Self::NetworkChanged
            | Self::NetworkLost
            | Self::TunnelFailed(_)
            | Self::SshBackendUnavailable
            | Self::TunnelExited
            | Self::RemoteListenerAbsent
            | Self::ConnectFailed(_)
            | Self::HandshakeTimedOut
            | Self::PeerClosed
            | Self::Lost
            | Self::Ended
            | Self::SharedTunnel(_)
            | Self::RedialExhausted => true,
        }
    }

    pub(crate) fn of_connect(error: &ConnectError) -> Self {
        match error {
            ConnectError::Cancelled => Self::Cancelled,
            ConnectError::Io(e) => Self::ConnectFailed(e.to_string()),
            #[cfg(feature = "ssh")]
            ConnectError::Discovery(e) => Self::Discovery(e.kind()),
            #[cfg(feature = "ssh")]
            ConnectError::Tunnel(e) => Self::TunnelFailed(e.to_string()),
            #[cfg(feature = "ssh")]
            ConnectError::Backend(tasty_net_ssh::SshBackendError::NotFound { .. }) => {
                Self::SshBackendUnavailable
            }
            #[cfg(feature = "ssh")]
            ConnectError::Backend(tasty_net_ssh::SshBackendError::LocalNetworkDenied {
                ..
            }) => Self::LocalNetworkDenied,
            #[cfg(feature = "ssh")]
            ConnectError::Backend(tasty_net_ssh::SshBackendError::LocalNetworkBlocked {
                ..
            }) => Self::LocalNetworkBlocked,
            // The transport gives `Backend` only for the choice and the resolution before
            // connecting and for the local network errors: the other errors are a refused
            // resolution, a missing user or a backend that cannot serve the target.
            #[cfg(feature = "ssh")]
            ConnectError::Backend(_) => Self::SshConfigRefused,
            #[cfg(feature = "ssh")]
            ConnectError::TargetMismatch { .. } => Self::TargetMismatch,
            ConnectError::PeerTooOld { .. } => Self::PeerTooOld,
            #[cfg(feature = "p2p")]
            ConnectError::SelfAttach => Self::P2pConnect(P2pConnectError::SelfAttach),
            // Only the P2P transport attaches to itself; without it nothing gives this
            // error, and it is not retried like the other handshake failures.
            #[cfg(not(feature = "p2p"))]
            ConnectError::SelfAttach => Self::HandshakeFailed(error.to_string()),
            #[cfg(feature = "p2p")]
            ConnectError::P2p(e) => match e.connect_error() {
                Some(attempt) => Self::P2pConnect(*attempt),
                // A timeout or an I/O failure: connecting again can give another result.
                None if error.is_retryable() => Self::ConnectFailed(e.to_string()),
                None => Self::P2pUnavailable {
                    kind: P2pFailureKind::from(e),
                    text: e.to_string(),
                },
            },
        }
    }

    pub(crate) fn of_handshake(error: &HandshakeError) -> Self {
        match error {
            HandshakeError::Rejected { reason, .. } => Self::Rejected(reason.clone()),
            HandshakeError::Refused(reason) => Self::Refused(reason.clone()),
            HandshakeError::PeerTooOld { .. } => Self::PeerTooOld,
            HandshakeError::TimedOut => Self::HandshakeTimedOut,
            HandshakeError::Cancelled => Self::Cancelled,
            HandshakeError::PeerClosed => Self::PeerClosed,
            #[cfg(feature = "ssh")]
            HandshakeError::RemoteListenerAbsent(_) => Self::RemoteListenerAbsent,
            #[cfg(feature = "ssh")]
            HandshakeError::ChannelOpenRefused(refused) => Self::ChannelOpenRefused(refused.code),
            HandshakeError::Connect(e) => Self::of_connect(e),
            HandshakeError::Io(e) => Self::ConnectFailed(e.to_string()),
            // A QUIC close during the handshake keeps its code, the plain close (code 0)
            // too (docs/design/transport.md "필드", `last_cause`).
            #[cfg(feature = "p2p")]
            HandshakeError::Closed(reason) => Self::P2pClosed(*reason),
            other => Self::HandshakeFailed(other.to_string()),
        }
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "ssh")]
            Self::Discovery(kind) => write!(f, "{}: {kind}", self.as_str()),
            Self::TunnelFailed(text)
            | Self::ConnectFailed(text)
            | Self::HandshakeFailed(text)
            | Self::P2pUnavailable { text, .. } => write!(f, "{}: {text}", self.as_str()),
            Self::Rejected(reason) | Self::Refused(reason) => {
                write!(f, "{}: {reason}", self.as_str())
            }
            Self::SharedTunnel(id) => write!(f, "{}: {id}", self.as_str()),
            Self::ChannelOpenRefused(code) => write!(f, "{}: code {code}", self.as_str()),
            #[cfg(feature = "p2p")]
            Self::P2pConnect(error) => write!(f, "{}: {error}", self.as_str()),
            #[cfg(feature = "p2p")]
            Self::P2p(cause) => write!(f, "{cause}"),
            #[cfg(feature = "p2p")]
            Self::P2pClosed(reason) => write!(f, "{}: {reason}", self.as_str()),
            other => f.write_str(other.as_str()),
        }
    }
}

/// One address segment of an entry. Which side holds an address depends on the segment:
///
/// | `name` | `local` | `remote` |
/// |---|---|---|
/// | `local_forward` | the tunnel's local end, `127.0.0.1:<port>` | none (the channels opened to it) |
/// | `ssh` | none | the profile's SSH target, `<host>` or `<host>:<port>` as given |
/// | `remote_listener` | none | the discovered port of the peer's loopback listener |
/// | `loopback` | the listener's address | the peer's address (the sshd side) |
/// | `udp` | `local_bind=<addr>, local_ip=<ip>, local_reflexive=<addr>` (`unknown` for a value not known) | the peer address the QUIC connection uses now |
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    /// `local_forward`, `ssh`, `remote_listener`, `loopback` or `udp`.
    pub name: &'static str,
    /// The local address, when the segment has one.
    pub local: Option<String>,
    /// The remote address, when the segment has one. On `local_forward` it is the local
    /// addresses of the channels open on the forwarding end, joined with
    #[cfg_attr(
        feature = "ssh",
        doc = " [`FORWARDED_SEPARATOR`](crate::FORWARDED_SEPARATOR), and none without channels."
    )]
    #[cfg_attr(
        not(feature = "ssh"),
        doc = " `FORWARDED_SEPARATOR` (an item of the SSH transport), and none without channels."
    )]
    pub remote: Option<String>,
}

/// How the connection was reached.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Via {
    /// Through SSH: the profile's target and the discovered remote port (none before
    /// discovery).
    Ssh {
        /// The SSH target as the profile gives it.
        target: String,
        /// The discovered port of the peer's loopback listener.
        remote_port: Option<u16>,
    },
    /// Accepted on a loopback listener.
    Loopback,
    /// Introduced by a rendezvous server and punched (P2P).
    #[cfg(feature = "p2p")]
    Rendezvous {
        /// The server's address and key, once the P2P connection shows them.
        server: Option<RendezvousServer>,
        /// The kind of the peer candidate that succeeded.
        candidate: Option<RemoteKind>,
        /// Both NAT mappings and the punch mode.
        nat: Option<NatInfo>,
    },
}

/// The peer of an entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionPeer {
    /// The device ID the handshake proved.
    pub device_id: Option<DeviceId>,
    /// The instance ID (from the record before the handshake, from the handshake after it).
    pub instance_id: Option<String>,
    /// Whether a handshake confirmed `instance_id`. False while it only comes from the
    /// discovery record, which is what a connection that failed before its handshake keeps.
    pub instance_verified: bool,
    /// The display name the consumer gave.
    pub name: Option<String>,
}

/// One transition of an entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    /// When it happened.
    pub at: SystemTime,
    /// The state after it.
    pub state: ConnectionState,
    /// The phase after it.
    pub phase: Option<Phase>,
    /// Its cause.
    pub cause: Option<Cause>,
}

/// The value a topology edge of an attach link gets, from the link's holder and the path
/// kind (docs/design/transport.md "토폴로지와의 관계"). It is decided per link, never from
/// the entry's [`Direction`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EdgeTransport {
    /// An SSH link with holder = dialer.
    SshForward,
    /// An SSH link with holder = acceptor.
    SshRoleReversed,
    /// A P2P link.
    P2pUdp,
}

impl EdgeTransport {
    /// `ssh_forward`, `ssh_role_reversed` or `p2p_udp`, the values of topology's
    /// `TransportKind`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SshForward => "ssh_forward",
            Self::SshRoleReversed => "ssh_role_reversed",
            Self::P2pUdp => "p2p_udp",
        }
    }

    /// The value of a link on `kind` with `holder`. Both ends of an SSH link give the same
    /// value: the side that started the tunnel sees `Ssh`, the side that accepted the
    /// loopback connection `Tcp`.
    pub(crate) fn of(kind: TransportKind, holder: Holder) -> Self {
        match (kind, holder) {
            (TransportKind::P2p, _) => Self::P2pUdp,
            (_, Holder::Dialer) => Self::SshForward,
            (_, Holder::Acceptor) => Self::SshRoleReversed,
        }
    }
}

/// An attach link on an entry.
#[derive(Clone, Debug, PartialEq)]
pub struct LinkInfo {
    /// The link ID, the same on both ends.
    pub link_id: LinkId,
    /// Which end of the link holds the workspace.
    pub holder: Holder,
    /// Whether this device opened the link or accepted it. It may differ from the entry's
    /// `local_side` (which is about the physical connection).
    pub local_side: Side,
    /// The topology edge value of this link.
    pub transport: EdgeTransport,
    /// When the link was opened.
    pub opened_at: SystemTime,
    /// The round-trip time (none for SSH).
    pub rtt: Option<Duration>,
    /// The `link.*` values this link runs with, with their sources. Links on one entry may
    /// run with different values; the entry's own `applied` keeps those of the channel that
    /// first connected it.
    pub applied: Vec<Setting>,
}

/// The progress of the redialer on an entry it set up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedialProgress {
    /// The attempt the redialer is at (1 for the first).
    pub attempt: u64,
    /// The time left until the next attempt, while it waits.
    pub next_attempt_in: Option<Duration>,
}

/// One entry of the connection table: one physical connection.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct ConnectionInfo {
    /// A target the app wants to keep connected in the background.
    pub home: bool,
    /// This entry's number.
    pub id: ConnectionId,
    /// The entry this one reconnects.
    pub previous: Option<ConnectionId>,
    /// Whether `previous` names an entry the table already dropped.
    pub previous_dropped: bool,
    /// The entry of the parent link (a bulk channel accepted under it).
    pub parent: Option<ConnectionId>,
    /// The peer.
    pub peer: ConnectionPeer,
    /// Where the connection was observed.
    pub path: PathKind,
    /// The summary of the directions of its attach links.
    pub direction: Direction,
    /// Whether this device opened the physical connection or accepted it.
    pub local_side: Side,
    /// The address segments.
    pub segments: Vec<Segment>,
    /// How it was reached.
    pub via: Via,
    /// Its state.
    pub state: ConnectionState,
    /// The step of a connection being set up.
    pub phase: Option<Phase>,
    /// The cause of the last transition that had one.
    pub last_cause: Option<Cause>,
    /// The latest transitions, oldest first (at most `connections.history_limit`).
    pub history: Vec<HistoryEntry>,
    /// How many older transitions were dropped from `history`.
    pub history_dropped: u64,
    /// The attach links on it.
    pub links: Vec<LinkInfo>,
    /// The open bulk channels on it.
    pub bulk_channels: u64,
    /// The open request channels on it.
    pub request_channels: u64,
    /// The round-trip time (none for SSH).
    pub rtt: Option<Duration>,
    /// The settings applied to it, with their sources.
    pub applied: Vec<Setting>,
    /// The redialer's progress, when the redialer set this entry up.
    pub redial: Option<RedialProgress>,
    /// The number of the P2P connection of a `p2p_udp` entry (`P2pConnectionInfo::id`), once
    /// the attempt shows it.
    pub p2p_id: Option<u64>,
    /// The P2P attempt's number and times of a `p2p_udp` entry, as the P2P connection shows
    /// them.
    #[cfg(feature = "p2p")]
    pub attempt: Option<AttemptInfo>,
    /// The SSH backend of an entry this side's SSH transport started: filled right after the
    /// backend is chosen, before port discovery. `None` for `ssh_inbound` and P2P entries.
    #[cfg(feature = "ssh")]
    pub ssh: Option<SshEntryInfo>,
}

/// The SSH side of an entry (docs/design/ssh-backends.md "transport 연결 목록").
#[cfg(feature = "ssh")]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SshEntryInfo {
    /// The backend the attempt chose and why (`backend` is `None` when none was found; the
    /// reason then lists the files looked at).
    pub backend: SelectedBackend,
    /// The embedded backend's resolution of the target (`None` for the system backend).
    pub resolved: Option<ResolvedTarget>,
    /// The directives shown, refused or ignored by the resolution, the refusing one included.
    pub config_notes: Vec<ConfigNote>,
    /// The SSH session the tunnel uses, once it is open (the embedded session, or the `ssh -N`
    /// child of the system backend).
    pub session_id: Option<u64>,
}

/// What the table reports as it changes.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum ConnectionEvent {
    /// An entry was added (its first transition) or made a transition.
    Transition {
        /// The entry.
        id: ConnectionId,
        /// The transition.
        entry: HistoryEntry,
    },
    /// A `disconnected` entry was dropped (`connections.keep_closed`), or an entry for a
    /// connection that joined a shared tunnel was taken out.
    Removed {
        /// The entry.
        id: ConnectionId,
    },
    /// This many older events were dropped because nobody read them
    /// (`connections.event_queue_limit`).
    Lagged {
        /// How many.
        dropped: u64,
    },
}

#[cfg(all(test, feature = "p2p"))]
mod tests {
    use super::*;

    /// A P2P endpoint error that is not an attempt's, not a timeout and not an I/O failure
    /// keeps its kind in the cause; the code, the text and the retry rule stay those of
    /// `p2p_unavailable`.
    #[test]
    fn an_unavailable_p2p_endpoint_keeps_its_kind() {
        let errors = [
            (P2pError::Disabled, P2pFailureKind::Disabled),
            (
                P2pError::Settings(tasty_net_p2p::settings::SettingsError::UnknownKey(
                    "nope".into(),
                )),
                P2pFailureKind::Settings,
            ),
            (P2pError::NoServer, P2pFailureKind::NoServer),
            (P2pError::EndpointInUse, P2pFailureKind::EndpointInUse),
            (P2pError::InAsyncContext, P2pFailureKind::InAsyncContext),
            (P2pError::Closed, P2pFailureKind::Closed),
        ];
        for (error, kind) in errors {
            let text = error.to_string();
            let cause = Cause::of_connect(&ConnectError::P2p(error));
            assert_eq!(
                cause,
                Cause::P2pUnavailable {
                    kind,
                    text: text.clone()
                }
            );
            assert_eq!(cause.as_str(), "p2p_unavailable");
            assert_eq!(cause.to_string(), format!("p2p_unavailable: {text}"));
            assert!(!cause.is_retryable(), "{kind:?}");
        }
        // A timeout and an I/O failure can give another result: they stay `connect_failed`.
        let retried = [
            (P2pError::TimedOut, P2pFailureKind::TimedOut),
            (P2pError::Io(std::io::Error::other("x")), P2pFailureKind::Io),
        ];
        for (error, kind) in retried {
            assert_eq!(P2pFailureKind::from(&error), kind);
            let cause = Cause::of_connect(&ConnectError::P2p(error));
            assert!(matches!(cause, Cause::ConnectFailed(_)), "{cause:?}");
        }
    }
}
