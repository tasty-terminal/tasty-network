//! A link: the channels one handshake authenticated (docs/design/transport.md "전송 trait").

use std::any::Any;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tasty_net_identity::DeviceId;

use crate::cancel::AttemptCancel;
use crate::channel::{ChannelConfig, ChannelControl, ChannelReader, ChannelShared, ChannelWriter};
use crate::end::{EndReason, GuardSlot, LinkCloser};
use crate::handshake::{BulkCancel, DialConfig, dial_bulk};
use crate::heartbeat::HeartbeatPolicy;
use crate::link_id::LinkId;
use crate::reject::HandshakeError;
#[cfg(feature = "p2p")]
use crate::reject::P2pCloseReason;
use crate::role::{Holder, Roles, Side, roles};
use crate::settings::{
    LINK_DRAIN_CAP, LINK_HANDSHAKE_TIMEOUT, LINK_HEARTBEAT_INTERVAL, LINK_READ_TIMEOUT,
    LINK_ROLE_PROPOSAL_TIMEOUT, LINK_WRITE_TIMEOUT, Setting, default_duration, effective_heartbeat,
    shown_duration, socket_timeout,
};
use crate::transport::{DialAuth, Endpoint, TransportKind};

/// Timeouts of one link. Both ends are expected to use the same values.
///
/// A value not given is its default (the `link.*` rows of
/// [`settings::DEFAULTS`](crate::settings::DEFAULTS));
/// [`LinkTimeouts::settings`] shows every value with its source, `configured` exactly for the
/// values given here, a value equal to its default included.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkTimeouts {
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    heartbeat_interval: Option<Duration>,
    handshake_timeout: Option<Duration>,
    role_proposal_timeout: Option<Duration>,
    drain_cap: Option<Duration>,
}

impl LinkTimeouts {
    /// Every value at its default.
    pub fn new() -> Self {
        Self::default()
    }

    /// `link.read_timeout`: the read timeout of every channel after the ACK. A Ping renews
    /// it.
    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = Some(timeout);
        self
    }

    /// `link.write_timeout`: the timeout of one blocking write.
    pub fn with_write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = Some(timeout);
        self
    }

    /// `link.heartbeat_interval`: the Ping interval asked for. The link sends at
    /// [`LinkTimeouts::effective_heartbeat_interval`].
    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = Some(interval);
        self
    }

    /// `link.handshake_timeout`: from message 1 to the ACK. The wait for a role reversal
    /// approval is not counted.
    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = Some(timeout);
        self
    }

    /// `link.role_proposal_timeout`: how long the accepting end waits for the consumer to
    /// approve a role reversal.
    pub fn with_role_proposal_timeout(mut self, timeout: Duration) -> Self {
        self.role_proposal_timeout = Some(timeout);
        self
    }

    /// `link.drain_cap`: how long the writer's end waits for the reader to end
    /// ([`ChannelWriter::finish`]).
    pub fn with_drain_cap(mut self, cap: Duration) -> Self {
        self.drain_cap = Some(cap);
        self
    }

    /// The `link.read_timeout` in use (a zero one is 1 ms, as the socket takes it).
    pub fn read_timeout(&self) -> Duration {
        socket_timeout(
            self.read_timeout
                .unwrap_or_else(|| default_duration(LINK_READ_TIMEOUT)),
        )
    }

    /// The `link.write_timeout` in use (a zero one is 1 ms, as the socket takes it).
    pub fn write_timeout(&self) -> Duration {
        socket_timeout(
            self.write_timeout
                .unwrap_or_else(|| default_duration(LINK_WRITE_TIMEOUT)),
        )
    }

    /// The `link.heartbeat_interval` in use (the interval asked for).
    pub fn heartbeat_interval(&self) -> Duration {
        self.heartbeat_interval
            .unwrap_or_else(|| default_duration(LINK_HEARTBEAT_INTERVAL))
    }

    /// The Ping interval the link's channels run with: the shorter of
    /// [`LinkTimeouts::heartbeat_interval`] and a sixth of [`LinkTimeouts::read_timeout`], at
    /// least 1 ms, so the peer still sees several Pings inside its own read timeout.
    pub fn effective_heartbeat_interval(&self) -> Duration {
        effective_heartbeat(self.heartbeat_interval(), self.read_timeout()).0
    }

    /// The `link.handshake_timeout` in use.
    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
            .unwrap_or_else(|| default_duration(LINK_HANDSHAKE_TIMEOUT))
    }

    /// The `link.role_proposal_timeout` in use.
    pub fn role_proposal_timeout(&self) -> Duration {
        self.role_proposal_timeout
            .unwrap_or_else(|| default_duration(LINK_ROLE_PROPOSAL_TIMEOUT))
    }

    /// The `link.drain_cap` in use.
    pub fn drain_cap(&self) -> Duration {
        self.drain_cap
            .unwrap_or_else(|| default_duration(LINK_DRAIN_CAP))
    }

    /// Every value with its source, in the order of the design table: the values in use,
    /// as the getters give them.
    pub fn settings(&self) -> Vec<Setting> {
        [
            (LINK_READ_TIMEOUT, self.read_timeout.map(socket_timeout)),
            (LINK_WRITE_TIMEOUT, self.write_timeout.map(socket_timeout)),
            (LINK_HEARTBEAT_INTERVAL, self.heartbeat_interval),
            (LINK_HANDSHAKE_TIMEOUT, self.handshake_timeout),
            (LINK_ROLE_PROPOSAL_TIMEOUT, self.role_proposal_timeout),
            (LINK_DRAIN_CAP, self.drain_cap),
        ]
        .into_iter()
        .map(|(key, value)| shown_duration(key, value))
        .collect()
    }
}

/// `now + limit`, or [`HandshakeError::InvalidTimeouts`] when that is past what an
/// [`Instant`] holds.
pub(crate) fn deadline_after(limit: Duration) -> Result<Instant, HandshakeError> {
    Instant::now()
        .checked_add(limit)
        .ok_or(HandshakeError::InvalidTimeouts)
}

impl LinkTimeouts {
    /// Checks that the deadlines these timeouts make can be computed: the handshake timeout
    /// with the role proposal timeout added, the read and write timeouts, and the drain cap.
    pub(crate) fn check(&self) -> Result<(), HandshakeError> {
        let longest = self
            .handshake_timeout()
            .checked_add(self.role_proposal_timeout())
            .ok_or(HandshakeError::InvalidTimeouts)?;
        deadline_after(longest)?;
        deadline_after(self.read_timeout())?;
        deadline_after(self.write_timeout())?;
        deadline_after(self.drain_cap())?;
        Ok(())
    }

    pub(crate) fn channel(&self, heartbeat: HeartbeatPolicy) -> ChannelConfig {
        ChannelConfig {
            read_timeout: self.read_timeout(),
            write_timeout: self.write_timeout(),
            heartbeat,
            heartbeat_interval: self.heartbeat_interval(),
            drain_cap: self.drain_cap(),
        }
    }
}

/// The peer as the handshake proved it.
///
/// [`PeerInfo::instance_id`] and [`PeerInfo::caps`] are the texts the peer sent, for the
/// consumer's checks. The peer may have put this end's secrets into them
/// (docs/design/transport.md "상대 글의 비밀 가림"): `Debug`, the connection list and its
/// events show [`PeerInfo::shown_instance_id`] and [`PeerInfo::shown_caps`] instead, with
/// them masked, and so should whatever this end writes out (logs, screens, records).
#[derive(Clone)]
pub struct PeerInfo {
    pub(crate) device_id: DeviceId,
    pub(crate) instance_id: String,
    pub(crate) holder: Option<Holder>,
    pub(crate) caps: Vec<String>,
    pub(crate) transport: TransportKind,
    pub(crate) local_side: Side,
    /// The instance ID and capability names with this end's secrets masked, when masking
    /// changed them; `None` shows them as they are.
    pub(crate) shown: Option<Box<ShownPeer>>,
}

/// The texts of a [`PeerInfo`] as they are shown.
#[derive(Clone)]
pub(crate) struct ShownPeer {
    pub(crate) instance_id: String,
    pub(crate) caps: Vec<String>,
}

impl PartialEq for PeerInfo {
    /// The peers' own values; the shown forms follow from them and the secrets of each end.
    fn eq(&self, other: &Self) -> bool {
        self.device_id == other.device_id
            && self.instance_id == other.instance_id
            && self.holder == other.holder
            && self.caps == other.caps
            && self.transport == other.transport
            && self.local_side == other.local_side
    }
}

impl Eq for PeerInfo {}

impl fmt::Debug for PeerInfo {
    /// The shown instance ID and capability names, with this end's secrets masked.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerInfo")
            .field("device_id", &self.device_id)
            .field("instance_id", &self.shown_instance_id())
            .field("holder", &self.holder)
            .field("caps", &self.shown_caps())
            .field("transport", &self.transport)
            .field("local_side", &self.local_side)
            .finish()
    }
}

impl PeerInfo {
    /// The peer's device ID (SSH: proved by its signature, P2P: the connection's remote ID).
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The peer's instance ID as it sent it, for checks (the same peer, the consumer's
    /// rules). Show [`PeerInfo::shown_instance_id`] instead.
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// The instance ID with this end's secrets masked, for logs, screens and records.
    pub fn shown_instance_id(&self) -> &str {
        self.shown
            .as_ref()
            .map_or(self.instance_id.as_str(), |s| s.instance_id.as_str())
    }

    /// The capability names with this end's secrets masked, for logs, screens and records.
    pub fn shown_caps(&self) -> &[String] {
        self.shown.as_ref().map_or(&self.caps, |s| &s.caps)
    }

    /// The holder of an attach link; `None` for a request channel.
    pub fn holder(&self) -> Option<Holder> {
        self.holder
    }

    /// The peer's capability names as it sent them, for checks. Show
    /// [`PeerInfo::shown_caps`] instead.
    pub fn caps(&self) -> &[String] {
        &self.caps
    }

    /// Whether the peer named capability `name`.
    pub fn has_cap(&self, name: &str) -> bool {
        self.caps.iter().any(|c| c == name)
    }

    /// The transport of the channel, as this end sees it.
    pub fn transport(&self) -> TransportKind {
        self.transport
    }

    /// Whether this end opened the channel or accepted it.
    pub fn local_side(&self) -> Side {
        self.local_side
    }

    /// Every role of an attach link; `None` for a request channel.
    pub fn roles(&self) -> Option<Roles> {
        self.holder.map(|h| roles(self.transport, h))
    }

    /// Whether this end holds the workspace (false for a request channel).
    pub fn local_holds(&self) -> bool {
        self.holder.is_some_and(|h| h.side() == self.local_side)
    }
}

/// What the dialer of an attach link needs to open its bulk channels.
pub(crate) struct BulkDial {
    pub endpoint: Endpoint,
    pub credential: [u8; 32],
    pub config: DialConfig,
    pub auth: DialAuth,
}

/// An authenticated attach link: the ordered channel and the bulk channels opened under it.
///
/// Dropping the link ends it: every channel of the link, the taken ordered halves included,
/// is closed both ways, and the bulk credential is revoked. Keep it alive as long as the
/// link is used.
pub struct Link {
    pub(crate) ordered: Option<(ChannelReader, ChannelWriter)>,
    pub(crate) closer: LinkCloser,
    /// The ordered channel's control: `Link::close_reason` (the `p2p` feature) asks it.
    #[cfg_attr(not(feature = "p2p"), allow(dead_code))]
    pub(crate) control: Arc<dyn ChannelControl>,
    pub(crate) peer: PeerInfo,
    pub(crate) client_id: Option<u32>,
    pub(crate) ext: Option<String>,
    /// `ext` with this end's secrets masked.
    pub(crate) shown_ext: Option<String>,
    pub(crate) bulk: Option<BulkDial>,
    /// The ID both ends compute from the bulk credential.
    pub(crate) link_id: LinkId,
    pub(crate) _guard: Option<Box<dyn Any + Send>>,
    /// The ordered channel's shared state, so dropping the link stops and joins its
    /// heartbeat even while the consumer still holds the taken writer.
    pub(crate) ordered_shared: Arc<ChannelShared>,
}

impl fmt::Debug for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Link")
            .field("link_id", &self.link_id)
            .field("peer", &self.peer)
            .field("client_id", &self.client_id)
            .field("ordered_taken", &self.ordered.is_none())
            .finish_non_exhaustive()
    }
}

impl Link {
    /// The reader and writer of the ordered channel. Only the first call returns them.
    pub fn take_ordered(&mut self) -> Option<(ChannelReader, ChannelWriter)> {
        self.ordered.take()
    }

    /// Opens a bulk channel under this link with its bulk credential. Only the dialer of an
    /// attach link can; the accepting end receives bulk channels through
    /// [`accept_handshake`](crate::accept_handshake).
    pub fn open_bulk(&self, ext: Option<&str>) -> Result<BulkChannel, HandshakeError> {
        dial_bulk(self, ext, BulkCancel::Own)
    }

    /// [`Link::open_bulk`] under the caller's attempt cancel: [`AttemptCancel::cancel`] from
    /// another thread ends this opening with [`HandshakeError::Cancelled`], whatever step it
    /// was in, and force closes only the channel of this opening. The link, its ordered
    /// channel, the bulk channels already open and the shared SSH tunnel or QUIC connection
    /// stay.
    ///
    /// - A handle that is already cancelled gives `Cancelled` at once, on any link and endpoint.
    /// - While the channel is being opened, the cancel wakes a P2P stream open at once. An SSH
    ///   loopback connect to the tunnel is not interrupted: the cancel is seen when it ends,
    ///   within `ssh_transport.local_connect_timeout`. A custom [`EndpointHandle`] wakes as far
    ///   as it heeds the handle it is given.
    /// - The cancel has an effect until this opening takes its channel out of the attempt, which
    ///   it does right after the handshake's outcome is in and before that outcome is explained
    ///   or used: a cancel that comes first wins over a success and a failure alike. A cancel
    ///   after that does not touch the bulk channel this returns, nor change the error. A
    ///   failure settled first may still wait up to `tunnel.verdict_grace` for the SSH listener
    ///   verdict: when the channel dropped during the handshake (also because the parent link
    ///   closed it) and its verdict has no record of its own connection, as on the system
    ///   backend (`tasty_net_ssh::ListenerVerdict::remote_listener_absent`).
    /// - That a later cancel does not touch the returned channel holds for what this opening
    ///   registers. A custom endpoint that registers its own channel with the handle and keeps
    ///   the registration in the channel has to release it when the channel is handed over.
    /// - Use a new handle for each opening. Of several openings in progress under one handle, a
    ///   cancel ends those that have not taken their channel out yet; the others end with their
    ///   own outcome.
    ///
    /// [`EndpointHandle`]: crate::EndpointHandle
    pub fn open_bulk_with_cancel(
        &self,
        ext: Option<&str>,
        cancel: &AttemptCancel,
    ) -> Result<BulkChannel, HandshakeError> {
        dial_bulk(self, ext, BulkCancel::Caller(cancel))
    }

    /// The peer.
    pub fn peer(&self) -> &PeerInfo {
        &self.peer
    }

    /// The link ID, the same on both ends (docs/design/handshake.md "bulk 자격").
    pub fn link_id(&self) -> LinkId {
        self.link_id
    }

    /// The closer of the link.
    pub fn closer(&self) -> LinkCloser {
        self.closer.clone()
    }

    /// The ACK `client_id`: the number the accepting end gave the connection.
    pub fn client_id(&self) -> Option<u32> {
        self.client_id
    }

    /// The domain `ext`: on the dialer the success ACK's, on the accepting end the request's,
    /// as the peer sent it, for the consumer's checks. Show [`Link::shown_ext`] instead.
    pub fn ext(&self) -> Option<&str> {
        self.ext.as_deref()
    }

    /// [`Link::ext`] with this end's secrets masked, for logs, screens and records
    /// (docs/design/transport.md "상대 글의 비밀 가림").
    pub fn shown_ext(&self) -> Option<&str> {
        self.shown_ext.as_deref()
    }

    /// Why the QUIC connection under the link was closed, once it was closed with a code
    /// (P2P only).
    #[cfg(feature = "p2p")]
    pub fn close_reason(&self) -> Option<P2pCloseReason> {
        self.control.close_reason()
    }
}

impl Drop for Link {
    /// Force closes a link that is still open. A link whose normal end was already decided
    /// (even if its end hook is still on the way) is left as it is: its ordered channel was
    /// half-closed both ways, and closing it again would turn that end into a reset. The
    /// decision and this check share one lock in the channel's state.
    fn drop(&mut self) {
        if self.ordered_shared.claim_forced_end() {
            self.closer.force_close(EndReason::Forced);
        }
        self.ordered_shared.stop_heartbeat();
    }
}

/// A bulk channel. Its own end is separate from the parent link's, but the parent's end
/// closes it.
pub struct BulkChannel {
    /// Read half.
    pub reader: ChannelReader,
    /// Write half.
    pub writer: ChannelWriter,
    /// The closer of this bulk channel alone.
    pub closer: LinkCloser,
    pub(crate) peer: PeerInfo,
    pub(crate) ext: Option<String>,
    /// `ext` with this end's secrets masked.
    pub(crate) shown_ext: Option<String>,
    /// The consumer's registration guard; the parent's end drops it too.
    pub(crate) _guard: Arc<GuardSlot>,
}

impl fmt::Debug for BulkChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BulkChannel")
            .field("peer", &self.peer)
            .field("ext", &self.shown_ext)
            .finish_non_exhaustive()
    }
}

impl BulkChannel {
    /// The peer of the parent link.
    pub fn peer(&self) -> &PeerInfo {
        &self.peer
    }

    /// The domain `ext`: on the dialer the success ACK's, on the accepting end the request's,
    /// as the peer sent it, for the consumer's checks. Show [`BulkChannel::shown_ext`] instead.
    pub fn ext(&self) -> Option<&str> {
        self.ext.as_deref()
    }

    /// [`BulkChannel::ext`] with this end's secrets masked, for logs, screens and records.
    pub fn shown_ext(&self) -> Option<&str> {
        self.shown_ext.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::memory_channel_pair;
    use tasty_net_identity::DeviceKey;

    fn peer() -> PeerInfo {
        PeerInfo {
            device_id: DeviceKey::from_seed([1; 32]).id(),
            instance_id: "peer".into(),
            holder: Some(Holder::Dialer),
            caps: Vec::new(),
            transport: TransportKind::Memory,
            local_side: Side::Dialer,
            shown: None,
        }
    }

    /// A zero read or write timeout runs as 1 ms (the socket API takes zero as no timeout),
    /// and the getters and `settings()` show that value, still `configured`.
    #[test]
    fn a_zero_socket_timeout_shows_as_it_runs() {
        use crate::settings::{SettingSource, SettingValue};
        let timeouts = LinkTimeouts::new()
            .with_read_timeout(Duration::ZERO)
            .with_write_timeout(Duration::ZERO);
        let ms = Duration::from_millis(1);
        assert_eq!(timeouts.read_timeout(), ms);
        assert_eq!(timeouts.write_timeout(), ms);
        let shown = timeouts.settings();
        for key in [LINK_READ_TIMEOUT, LINK_WRITE_TIMEOUT] {
            let row = shown.iter().find(|s| s.key == key).expect("listed");
            assert_eq!(
                (row.value, row.source),
                (SettingValue::Duration(ms), SettingSource::Configured),
                "{key}"
            );
        }
        let channel = timeouts.channel(HeartbeatPolicy::WhenIdle);
        assert_eq!((channel.read_timeout, channel.write_timeout), (ms, ms));
    }

    /// The normal end of taken halves and the link's drop overlap: the end is decided (both
    /// directions done) but its hook has not yet marked the closer when the link drops. The
    /// drop must not force close the ordered channel: the link ends normally with no reason
    /// raised, and the peer reads the last frame and then EOF.
    #[test]
    fn a_link_dropped_while_its_normal_end_runs_does_not_reset_the_channel() {
        use std::sync::Barrier;
        use tasty_net_frame::StreamTag;

        let (a, b) = memory_channel_pair();
        let control = a.control();
        let framed = a
            .framed(&LinkTimeouts::default().channel(HeartbeatPolicy::WhenIdle))
            .expect("framed");
        let mut peer_side = b
            .framed(&LinkTimeouts::default().channel(HeartbeatPolicy::WhenIdle))
            .expect("peer framed");
        let closer = framed.closer.clone();
        let watch = closer.clone();
        // The hook stops at the barrier before it marks the closer.
        let decided = Arc::new(Barrier::new(2));
        let resume = Arc::new(Barrier::new(2));
        let (hook_decided, hook_resume, normal) =
            (Arc::clone(&decided), Arc::clone(&resume), closer.clone());
        framed.on_normal_end(Box::new(move || {
            hook_decided.wait();
            hook_resume.wait();
            normal.end_normally();
        }));
        let mut link = Link {
            ordered_shared: framed.shared(),
            ordered: Some((framed.reader, framed.writer)),
            closer,
            control,
            peer: peer(),
            client_id: None,
            ext: None,
            shown_ext: None,
            bulk: None,
            link_id: LinkId::of_credential(&[0; 32]),
            _guard: None,
        };
        let (mut reader, mut writer) = link.take_ordered().expect("ordered");
        writer.write_frame(StreamTag::Data, b"last").expect("write");
        writer.half_close().expect("half close");
        // The peer ends its side; our reader sees EOF and the normal end is decided.
        peer_side.writer.half_close().expect("peer half close");
        let ending = std::thread::spawn(move || {
            assert!(reader.read_frame().is_err(), "EOF");
        });
        decided.wait();
        drop(link);
        resume.wait();
        ending.join().expect("reader thread");
        // The end stayed the normal one: the drop raised no reason and forced nothing (the
        // memory pair keeps queued bytes even on a forced close, so the reads below alone
        // would not tell).
        assert!(watch.ended_normally(), "the link ended normally");
        assert!(!watch.is_ending(), "no end reason was raised");
        assert_eq!(
            peer_side
                .reader
                .read_frame()
                .expect("the last frame")
                .payload,
            b"last"
        );
        assert!(peer_side.reader.read_frame().is_err(), "then EOF");
        drop(writer);
    }

    /// Dropping the link stops and joins the ordered channel's heartbeat even though the
    /// consumer still holds the writer it took.
    #[test]
    fn dropping_a_link_joins_the_heartbeat_of_a_kept_writer() {
        let (a, _b) = memory_channel_pair();
        let control = a.control();
        let framed = a
            .framed(&LinkTimeouts::default().channel(HeartbeatPolicy::Periodic))
            .expect("framed");
        let shared = framed.shared();
        let mut link = Link {
            ordered: Some((framed.reader, framed.writer)),
            closer: framed.closer,
            control,
            peer: PeerInfo {
                device_id: DeviceKey::from_seed([1; 32]).id(),
                instance_id: "peer".into(),
                holder: Some(Holder::Dialer),
                caps: Vec::new(),
                transport: TransportKind::Memory,
                local_side: Side::Dialer,
                shown: None,
            },
            client_id: None,
            ext: None,
            shown_ext: None,
            bulk: None,
            link_id: LinkId::of_credential(&[0; 32]),
            _guard: None,
            ordered_shared: Arc::clone(&shared),
        };
        let (_reader, writer) = link.take_ordered().expect("ordered");
        assert!(shared.heartbeat_running());
        drop(link);
        assert!(!shared.heartbeat_running(), "the link's drop joined it");
        drop(writer);
    }

    /// The real heartbeat thread is held right before it ends. The writer's drop, which took
    /// the thread out and joins it, and the link's drop, which comes during that join, both
    /// wait until the thread really ended.
    #[test]
    fn the_writer_and_the_link_both_wait_for_the_heartbeat_to_end() {
        use std::sync::mpsc;

        let (a, _b) = memory_channel_pair();
        let control = a.control();
        let framed = a
            .framed(&LinkTimeouts::default().channel(HeartbeatPolicy::Periodic))
            .expect("framed");
        let shared = framed.shared();
        let (reached_tx, reached_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        shared.heartbeat_before_exit(Box::new(move || {
            reached_tx.send(()).expect("reached");
            let _released = release_rx.recv_timeout(Duration::from_secs(10)).is_ok();
        }));
        let mut link = Link {
            ordered_shared: Arc::clone(&shared),
            ordered: Some((framed.reader, framed.writer)),
            closer: framed.closer,
            control,
            peer: peer(),
            client_id: None,
            ext: None,
            shown_ext: None,
            bulk: None,
            link_id: LinkId::of_credential(&[0; 32]),
            _guard: None,
        };
        let (reader, writer) = link.take_ordered().expect("ordered");
        // The writer's drop stops the thread and joins it; the thread stops at its last step.
        let writer_drop = std::thread::spawn(move || drop(writer));
        reached_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the thread is at its end");
        let link_drop = std::thread::spawn(move || drop(link));
        std::thread::sleep(Duration::from_millis(150));
        assert!(!writer_drop.is_finished(), "the writer waits for its join");
        assert!(!link_drop.is_finished(), "the link waits for the same join");
        assert!(shared.heartbeat_running(), "not joined yet");
        release_tx.send(()).expect("release");
        writer_drop.join().expect("writer drop");
        link_drop.join().expect("link drop");
        assert!(!shared.heartbeat_running());
        drop(reader);
    }
}
