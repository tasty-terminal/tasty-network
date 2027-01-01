//! Transport abstraction, logical channels, handshake v2, roles, the SSH transport and the P2P
//! adapter of the Tasty network library.
//!
//! The design is `docs/design/transport.md` and `docs/design/handshake.md`. Every consumer
//! API is synchronous: blocking calls block the calling thread.
//!
//! A consumer opens a channel with a [`Transport`], runs [`dial_handshake`] on it, takes the
//! ordered channel's halves from the [`Link`], opens bulk channels with
//! [`Link::open_bulk`] (or [`Link::open_bulk_with_cancel`], which a cancel stops), and ends
//! with [`ChannelWriter::finish`] or [`LinkCloser::force_close`].
//! The accepting end reads the first line ([`read_first_line`]) and runs
//! [`accept_handshake`], which calls the consumer's [`DomainPolicy`] only after the token,
//! signature, self, TOFU, role and bulk credential checks passed.
//!
//! # Public contract
//!
//! | Item | Consumer |
//! |------|----------|
//! | [`Transport`] · [`ConnectOptions`] · [`Connection`] · [`Endpoint`] · [`EndpointHandle`] · [`DialAuth`] · [`ConnectError`] | consumers that open channels, and transport implementations |
//! | [`Listener`] · [`AcceptError`] | the receiving side (a loopback [`std::net::TcpListener`] is one) |
//! | [`RawChannel`] · [`ChannelControl`] · [`TransportKind`] | transport implementations, and the receiving side that wraps an accepted socket ([`RawChannel::from_tcp`]) |
//! | [`ChannelReader`] · [`ChannelWriter`] · [`ReadError`] · [`Framed`] · [`Finish`] | the reading and writing threads of a channel |
//! | [`ChannelConfig`] · [`HeartbeatPolicy`] · [`DEFAULT_DRAIN_CAP`] · [`LinkTimeouts`] | per-channel and per-link timeouts and Ping policy |
//! | [`LinkCloser`] · [`EndReason`] | whoever ends a link (forced close, the single settle point) |
//! | [`AttemptCancel`] · [`Cancellable`] · [`Registration`] · [`Cancelled`] | cancelling one connection attempt from another thread |
//! | [`dial_handshake`] · [`dial_request`] · [`DialConfig`] · [`Link`] · [`BulkChannel`] · [`PeerInfo`] | the dialing end |
//! | [`LinkId`] | consumers that tell attach links apart or match both ends of one (topology) |
//! | [`read_first_line`] · [`FirstLineError`] · [`accept_handshake`] · [`accept_p2p_handshake`] · [`AcceptConfig`] · [`Accepted`] · [`RoleProposal`] · [`BulkRegistry`] · [`DEFAULT_MAX_HANDSHAKES`] | the accepting end |
//! | [`DomainPolicy`] · [`AttachRequest`] · [`BulkRequest`] · [`DomainAccept`] · [`DomainReject`] · [`domain_code`] | the consumer's domain check (occupation and registration happen in it) |
//! | [`RequestClient`] · [`RequestServer`] · [`RequestHandler`] · [`RequestError`] · [`ServeError`] · [`RESPONSE_TOO_LARGE`] | request channels (port-based lookup, creation, status) |
//! | [`RejectReason`] · [`HandshakeError`] · [`TooOldEvidence`] | consumers that branch on why a handshake ended (`is_retryable`) |
//! | [`Holder`] · [`Side`] · [`Roles`] · [`roles`] | consumers that act on the roles of a link |
//! | [`Purpose`] · [`PROTO`] · [`STREAM_OPEN_METHOD`] · [`MAX_HANDSHAKE_LINE`] · [`LEGACY_PROTOCOL_ERROR`] · [`is_valid_capability`] · [`InvalidCapabilities`] · [`InvalidInstanceId`] | the wire constants |
//! | [`ConnectionTable`] · [`ConnectionTableConfig`] · [`ConnectionInfo`] · [`ConnectionId`] · [`ConnectionEvent`] · [`ConnectionState`] · [`ConnectionPeer`] · [`PathKind`] · [`Direction`] · [`Phase`] · [`Cause`] · [`P2pFailureKind`] · [`Segment`] · [`Via`] · [`HistoryEntry`] · [`LinkInfo`] · [`EdgeTransport`] · [`RedialProgress`] · [`settings`] · [`Redialer`] · [`RedialerConfig`] · [`RedialError`] | consumers that show which devices this one is connected with, over which path and addresses (docs/design/transport.md "연결 목록") |
#![cfg_attr(
    feature = "ssh",
    doc = "| [`SshTransport`] · [`LOCAL_CONNECT_TIMEOUT`] | consumers that reach a peer over SSH (port discovery, shared `-L` tunnel, loopback TCP channels); only with the `ssh` feature (`system-ssh` or `embedded-ssh`, `system-ssh` on by default) |"
)]
#![cfg_attr(
    feature = "p2p",
    doc = "| [`P2pTransport`] · [`P2pListener`] · [`P2pListenerConfig`] · [`P2pInbound`] · [`P2pCloseReason`] | consumers that reach a peer over a direct P2P connection (`tasty-net-p2p`: punched QUIC, one connection per device pair shared by its links and channels); only with the `p2p` feature (off by default) |"
)]
//! | [`memory_channel_pair`] · [`memory_transport`] · [`MemoryTransport`] · [`MemoryListener`] | tests that run channels without sockets |
//!
//! Without default features the crate has no SSH: the SSH transport, the SSH variants of
//! [`ConnectError`], [`HandshakeError`] and [`Cause`], and [`AttemptCancel`]'s SSH cancel handle
//! are left out (docs/design/ssh-backends.md "`ssh`가 꺼진 transport에서 사라지는 것").
//!
//! Without the `p2p` feature (off by default) the crate does not depend on `tasty-net-p2p`: the P2P adapter and
//! the items that carry a `tasty-net-p2p` type (the P2P variants of [`ConnectError`],
//! [`HandshakeError`], [`Cause`], [`Phase`], [`Via`] and the setting values, a connection's
//! attempt info, and the QUIC close code of a channel or link) are left out. Items without such
//! a type, such as [`TransportKind`]'s and [`DialAuth`]'s P2P variants and
//! [`accept_p2p_handshake`], stay (docs/design/transport.md "feature `p2p`").
#![deny(unsafe_code)]

mod bulk;
#[cfg(test)]
mod bulk_cancel_tests;
mod cancel;
mod channel;
mod connection_table;
mod domain;
mod end;
mod handshake;
mod heartbeat;
mod hex;
mod link;
mod link_id;
mod lock;
mod memory;
#[cfg(feature = "p2p")]
mod p2p;
mod redial;
mod reject;
mod request;
mod role;
mod secrets;
pub mod settings;
#[cfg(feature = "ssh")]
mod ssh;
mod transport;
mod wake;
mod wire;

pub use bulk::BulkRegistry;
pub use cancel::{AttemptCancel, Cancellable, Cancelled, Registration};
pub use channel::{
    ChannelConfig, ChannelControl, ChannelReader, ChannelWriter, Finish, Framed, RawChannel,
    ReadError,
};
#[cfg(feature = "ssh")]
pub use connection_table::SshEntryInfo;
pub use connection_table::{
    Cause, ConnectionEvent, ConnectionId, ConnectionInfo, ConnectionPeer, ConnectionState,
    ConnectionTable, ConnectionTableConfig, Direction, EdgeTransport, HistoryEntry, LinkInfo,
    P2pFailureKind, PathKind, Phase, RedialProgress, Segment, Via,
};
pub use domain::{
    AttachRequest, BulkRequest, DomainAccept, DomainPolicy, DomainReject, domain_code,
};
pub use end::{EndReason, LinkCloser};
pub use handshake::{
    AcceptConfig, Accepted, DialConfig, FirstLineError, InvalidCapabilities, InvalidInstanceId,
    RoleProposal, accept_handshake, accept_p2p_handshake, dial_handshake, dial_request,
    read_first_line,
};
pub use heartbeat::HeartbeatPolicy;
pub use link::{BulkChannel, Link, LinkTimeouts, PeerInfo};
pub use link_id::LinkId;
pub use memory::{MemoryListener, MemoryTransport, memory_channel_pair, memory_transport};
#[cfg(feature = "p2p")]
pub use p2p::{P2pInbound, P2pListener, P2pListenerConfig, P2pTransport};
pub use redial::{RedialError, Redialer, RedialerConfig};
#[cfg(feature = "p2p")]
pub use reject::{AppEvent, P2pCloseReason};
pub use reject::{HandshakeError, RejectReason, TooOldEvidence};
pub use request::{
    RESPONSE_TOO_LARGE, RequestClient, RequestError, RequestHandler, RequestServer, ServeError,
};
pub use role::{Holder, Roles, Side, roles};
#[cfg(feature = "ssh")]
pub use settings::LOCAL_CONNECT_TIMEOUT;
pub use settings::{DEFAULT_DRAIN_CAP, DEFAULT_MAX_HANDSHAKES, InBackground, OnNetworkChange};
#[cfg(feature = "ssh")]
pub use ssh::{FORWARDED_SEPARATOR, SshTransport};
pub use transport::{
    AcceptError, ConnectError, ConnectOptions, Connection, DialAuth, Endpoint, EndpointHandle,
    Listener, Transport, TransportKind,
};
pub use wire::{
    LEGACY_PROTOCOL_ERROR, MAX_HANDSHAKE_LINE, PROTO, Purpose, STREAM_OPEN_METHOD,
    is_valid_capability,
};
