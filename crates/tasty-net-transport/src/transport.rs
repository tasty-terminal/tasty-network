//! The transport traits: how a channel is opened and accepted (docs/design/transport.md
//! "전송 trait").

use std::error::Error;
use std::fmt;
use std::io;
use std::net::TcpListener;
use std::sync::Arc;

use tasty_net_identity::{ConnectionToken, DeviceId};
#[cfg(feature = "p2p")]
use tasty_net_p2p::P2pError;
#[cfg(feature = "ssh")]
use tasty_net_ssh::{EffectiveTarget, PortDiscoveryError, SshBackendError, TunnelError};

use crate::cancel::AttemptCancel;
use crate::channel::RawChannel;
use crate::connection_table::{ConnectionId, EntryRef};
use crate::reject::{HandshakeError, TooOldEvidence};
use crate::role::Holder;

/// Which transport a channel came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransportKind {
    /// Through an SSH `-L` tunnel this side opened.
    Ssh,
    /// A TCP connection accepted on a loopback listener. The receiving side of an SSH tunnel
    /// sees its channels this way: it cannot tell the tunnel from a local client.
    Tcp,
    /// A bidirectional QUIC stream of a `tasty-net-p2p` connection, punched directly between
    /// the two devices.
    P2p,
    /// An in-process pipe (tests).
    Memory,
}

/// A way to open channels to a peer.
///
/// [`Transport::connect`] opens the ordered channel of a new link (or a request channel) and
/// returns the [`Endpoint`] it reached, through which more channels to the same peer are
/// opened (the bulk channels of the link).
pub trait Transport: Send + Sync {
    /// What `connect` reaches, such as an SSH target.
    type Target: ?Sized;

    /// Opens a channel to `target`. Sockets, streams and not yet shared tunnels the attempt
    /// creates are registered with `cancel`.
    fn connect(
        &self,
        target: &Self::Target,
        cancel: &AttemptCancel,
    ) -> Result<Connection, ConnectError>;

    /// [`Transport::connect`] with the connection table's view of the attempt: the entry it
    /// reconnects, a display name and the direction the consumer chose. A transport without
    /// a table ignores `options` (the default).
    fn connect_with(
        &self,
        target: &Self::Target,
        cancel: &AttemptCancel,
        options: &ConnectOptions,
    ) -> Result<Connection, ConnectError> {
        let _unused = options;
        self.connect(target, cancel)
    }

    /// Opens one more channel to an endpoint this transport reached.
    fn connect_more(
        &self,
        endpoint: &Endpoint,
        cancel: &AttemptCancel,
    ) -> Result<RawChannel, ConnectError> {
        endpoint.connect_more(cancel)
    }
}

/// How a new connection shows in the connection table
/// ([`Transport::connect_with`]). The default is a plain new connection.
#[derive(Clone, Debug, Default)]
pub struct ConnectOptions {
    pub(crate) home: bool,
    pub(crate) previous: Option<ConnectionId>,
    pub(crate) name: Option<String>,
    pub(crate) holder: Option<Holder>,
    /// The redialer's entry, which the attempt fills instead of a new one.
    pub(crate) pending: Option<EntryRef>,
}

impl ConnectOptions {
    /// A plain new connection.
    pub fn new() -> Self {
        Self::default()
    }

    /// The new connection reconnects the entry `previous`: its entry starts `reconnecting`
    /// and names `previous`. For a consumer that connects again without the
    /// [`Redialer`](crate::Redialer).
    pub fn after(mut self, previous: ConnectionId) -> Self {
        self.previous = Some(previous);
        self
    }

    /// Mark a home target for the table's background policy.
    pub fn home(mut self, home: bool) -> Self {
        self.home = home;
        self
    }

    /// Whether this is a home target.
    pub fn is_home(&self) -> bool {
        self.home
    }

    /// The display name of the peer.
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// The direction the consumer's profile chose for the links it opens on this
    /// connection (the entry's path; each link's own direction is in its `links` row).
    pub fn with_holder(mut self, holder: Holder) -> Self {
        self.holder = Some(holder);
        self
    }

    /// The entry this connection reconnects, if any.
    pub fn previous(&self) -> Option<ConnectionId> {
        self.previous
            .or_else(|| self.pending.as_ref().map(EntryRef::id))
    }
}

/// A new channel and the endpoint it reached.
#[derive(Debug)]
pub struct Connection {
    /// The channel. The handshake runs on it next.
    pub channel: RawChannel,
    /// The endpoint, for more channels to the same peer.
    pub endpoint: Endpoint,
}

/// The transport-specific side of an [`Endpoint`]. A transport implementation provides it.
pub trait EndpointHandle: Send + Sync {
    /// Opens one more channel to the same peer.
    fn connect_more(&self, cancel: &AttemptCancel) -> Result<RawChannel, ConnectError>;

    /// How a dialer proves itself to this endpoint. `None` means it cannot dial a handshake.
    fn auth(&self) -> Option<DialAuth>;

    /// Called once the first channel to this endpoint finished its handshake: the endpoint
    /// (a new SSH tunnel, a new QUIC connection) may now be shared with other channels and
    /// leaves the attempt that created it. It is ordered against the attempt's cancel
    /// ([`Registration::release`](crate::Registration::release)): when the cancel came first
    /// it shares nothing and returns [`HandshakeError::Cancelled`]. A tunnel retired by
    /// a network change returns a retryable [`HandshakeError::Connect`].
    fn publish(&self) -> Result<(), HandshakeError> {
        Ok(())
    }
}

/// What a dialer proves itself with, from the endpoint it reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DialAuth {
    /// The SSH path: the connection token from the peer's connection record.
    Token(ConnectionToken),
    /// The P2P path: the peer's device ID, which the QUIC connection already proved.
    P2p {
        /// The connection's remote ID.
        remote_id: DeviceId,
    },
}

/// A peer endpoint a transport reached: the SSH tunnel, the QUIC connection, the memory
/// listener. Clones share it.
#[derive(Clone)]
pub struct Endpoint {
    handle: Arc<dyn EndpointHandle>,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint").finish_non_exhaustive()
    }
}

impl Endpoint {
    /// An endpoint from its transport-specific side.
    pub fn new(handle: Arc<dyn EndpointHandle>) -> Self {
        Self { handle }
    }

    /// Opens one more channel to the same peer.
    pub fn connect_more(&self, cancel: &AttemptCancel) -> Result<RawChannel, ConnectError> {
        self.handle.connect_more(cancel)
    }

    /// How a dialer proves itself to this endpoint.
    pub fn auth(&self) -> Option<DialAuth> {
        self.handle.auth()
    }

    pub(crate) fn publish(&self) -> Result<(), HandshakeError> {
        self.handle.publish()
    }
}

/// Why a channel could not be opened.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConnectError {
    /// The attempt was cancelled.
    Cancelled,
    /// The socket or stream could not be opened.
    Io(io::Error),
    /// Port discovery over SSH failed; its kind tells why.
    #[cfg(feature = "ssh")]
    Discovery(PortDiscoveryError),
    /// The SSH tunnel did not come up.
    #[cfg(feature = "ssh")]
    Tunnel(TunnelError),
    /// No SSH backend was chosen ([`SshBackendError::NotFound`]), the chosen one cannot serve
    /// the target ([`SshBackendError::BackendUnavailable`]), or the embedded backend's
    /// resolution refused the target ([`SshBackendError::ConfigRefused`]); nothing reached the
    /// network. Also the embedded backend's local network errors, from port discovery or the
    /// tunnel: the application's check refused the connection
    /// ([`SshBackendError::LocalNetworkDenied`], no socket was opened) or Android blocked it
    /// ([`SshBackendError::LocalNetworkBlocked`]).
    #[cfg(feature = "ssh")]
    Backend(SshBackendError),
    /// The tunnel would reach another host, port, user or jump than the port discovery did
    /// (docs/design/ssh-backends.md "포트 발견과 터널의 대상 일치"): no token was sent. The
    /// same configuration gives the same result, so it is not retried.
    #[cfg(feature = "ssh")]
    TargetMismatch {
        /// The target of the port discovery.
        discovery: Box<EffectiveTarget>,
        /// The target of the tunnel.
        tunnel: Box<EffectiveTarget>,
    },
    /// The peer is too old for handshake v2 (its record has no token). Do not connect again.
    PeerTooOld {
        /// How it was found out.
        evidence: TooOldEvidence,
    },
    /// The P2P target is this device's own ID: nothing was sent (docs/design/transport.md
    /// "역할", self attach). Do not connect again.
    SelfAttach,
    /// The P2P endpoint could not make the connection (punching, the rendezvous server, the
    /// endpoint being off); [`P2pError::connect_error`] tells why.
    #[cfg(feature = "p2p")]
    P2p(P2pError),
}

impl ConnectError {
    /// Whether connecting again can give another result: not after a cancel, a peer too old,
    /// a self attach, or a P2P error that is not retryable (an endpoint that is off or closed
    /// included).
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Cancelled | Self::PeerTooOld { .. } | Self::SelfAttach => false,
            #[cfg(feature = "ssh")]
            Self::TargetMismatch { .. } => false,
            // Only a backend not found may change: OpenSSH may be installed before the next
            // attempt, which chooses again. A refused resolution, a missing user or a backend
            // that cannot serve the target stays until the configuration changes, and a local
            // network error until the application's permission does.
            #[cfg(feature = "ssh")]
            Self::Backend(error) => matches!(error, SshBackendError::NotFound { .. }),
            #[cfg(feature = "p2p")]
            Self::P2p(error) => match error {
                P2pError::Connect(e) => e.is_retryable(),
                P2pError::TimedOut | P2pError::Io(_) => true,
                _ => false,
            },
            _ => true,
        }
    }
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("the connection attempt was cancelled"),
            Self::Io(_) => f.write_str("the channel could not be opened"),
            #[cfg(feature = "ssh")]
            Self::Discovery(_) => f.write_str("the peer's connection record could not be read"),
            #[cfg(feature = "ssh")]
            Self::Tunnel(_) => f.write_str("the SSH tunnel did not come up"),
            #[cfg(feature = "ssh")]
            Self::Backend(_) => f.write_str("no SSH backend could connect to the target"),
            #[cfg(feature = "ssh")]
            Self::TargetMismatch { discovery, tunnel } => write!(
                f,
                "the tunnel would reach {}, not {} where the record was read",
                target_text(tunnel),
                target_text(discovery)
            ),
            Self::PeerTooOld { .. } => f.write_str(
                "the peer publishes no connection token; it runs a version without handshake v2",
            ),
            Self::SelfAttach => f.write_str("the P2P target is this device"),
            #[cfg(feature = "p2p")]
            Self::P2p(_) => f.write_str("the P2P connection could not be made"),
        }
    }
}

/// `user@host:port`, with ` via <jump>` when there are jump hosts.
#[cfg(feature = "ssh")]
fn target_text(target: &EffectiveTarget) -> String {
    let mut text = format!("{}@{}:{}", target.user, target.hostname, target.port);
    if !target.jump.is_empty() {
        text.push_str(" via ");
        text.push_str(&target.jump);
    }
    text
}

impl Error for ConnectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            #[cfg(feature = "ssh")]
            Self::Discovery(e) => Some(e),
            #[cfg(feature = "ssh")]
            Self::Tunnel(e) => Some(e),
            #[cfg(feature = "ssh")]
            Self::Backend(e) => Some(e),
            #[cfg(feature = "p2p")]
            Self::P2p(e) => Some(e),
            #[cfg(feature = "ssh")]
            Self::TargetMismatch { .. } => None,
            Self::Cancelled | Self::PeerTooOld { .. } | Self::SelfAttach => None,
        }
    }
}

/// The receiving side of a transport.
pub trait Listener {
    /// Waits for the next channel.
    fn accept(&self) -> Result<RawChannel, AcceptError>;
}

/// A loopback TCP listener of the consumer: each accepted socket becomes a channel
/// ([`RawChannel::from_tcp`]).
impl Listener for TcpListener {
    fn accept(&self) -> Result<RawChannel, AcceptError> {
        let (stream, _) = TcpListener::accept(self).map_err(AcceptError::new)?;
        RawChannel::from_tcp(stream).map_err(AcceptError::new)
    }
}

/// Why no channel could be accepted.
#[derive(Debug)]
pub struct AcceptError(io::Error);

impl AcceptError {
    pub fn new(error: io::Error) -> Self {
        Self(error)
    }
}

impl fmt::Display for AcceptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("no channel could be accepted")
    }
}

impl Error for AcceptError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.0)
    }
}
