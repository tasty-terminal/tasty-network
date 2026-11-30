//! Handshake v2 over real loopback TCP sockets: a test-only transport dials the acceptor,
//! and the authenticated link carries frames in order.

mod common;

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tasty_net_frame::{ReadFailure, StreamTag};
use tasty_net_identity::ConnectionToken;
#[cfg(feature = "p2p")]
use tasty_net_transport::P2pCloseReason;
use tasty_net_transport::{
    AcceptConfig, Accepted, AttachRequest, AttemptCancel, BulkRequest, Cause, ChannelControl,
    ConnectError, Connection, ConnectionInfo, ConnectionState, ConnectionTable, DialAuth,
    Direction, DomainAccept, DomainPolicy, DomainReject, EdgeTransport, Endpoint, EndpointHandle,
    HandshakeError, Holder, MAX_HANDSHAKE_LINE, Phase, RawChannel, RejectReason, Side, Transport,
    TransportKind, Via, accept_handshake, accept_p2p_handshake, dial_handshake, dial_request,
    read_first_line,
};

use common::{client, echo_server, echo_server_reporting, echo_server_with, key, timeouts, token};
use tasty_net_transport::LinkTimeouts;
use tasty_net_transport::settings::SettingValue;

/// Plain loopback TCP to one address, with the token the test hands it.
struct Loopback {
    addr: SocketAddr,
    token: ConnectionToken,
}

struct LoopbackEndpoint {
    addr: SocketAddr,
    token: ConnectionToken,
}

fn open(addr: SocketAddr) -> Result<RawChannel, ConnectError> {
    let stream = TcpStream::connect(addr).map_err(ConnectError::Io)?;
    RawChannel::from_tcp(stream).map_err(ConnectError::Io)
}

impl Transport for Loopback {
    type Target = ();

    fn connect(&self, _target: &(), _cancel: &AttemptCancel) -> Result<Connection, ConnectError> {
        Ok(Connection {
            channel: open(self.addr)?,
            endpoint: Endpoint::new(Arc::new(LoopbackEndpoint {
                addr: self.addr,
                token: self.token.clone(),
            })),
        })
    }
}

impl EndpointHandle for LoopbackEndpoint {
    fn connect_more(&self, _cancel: &AttemptCancel) -> Result<RawChannel, ConnectError> {
        open(self.addr)
    }

    fn auth(&self) -> Option<DialAuth> {
        Some(DialAuth::Token(self.token.clone()))
    }
}

#[test]
fn a_loopback_link_echoes_and_opens_a_bulk_channel() {
    let server = echo_server(token('a'));
    let transport = Loopback {
        addr: server.addr,
        token: token('a'),
    };
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&(), &cancel).expect("connect");
    let mut link =
        dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    assert_eq!(link.client_id(), Some(1));
    assert_eq!(link.peer().transport(), TransportKind::Tcp);
    assert_eq!(server.policy.links.load(Ordering::SeqCst), 1);

    let (mut reader, writer) = link.take_ordered().expect("ordered");
    writer
        .write_frame(StreamTag::Data, b"hello")
        .expect("write");
    let frame = reader.read_frame().expect("echo");
    assert_eq!(
        (frame.tag, frame.payload.as_slice()),
        (StreamTag::Data, &b"hello"[..])
    );

    let mut bulk = link.open_bulk(None).expect("bulk");
    bulk.writer
        .write_frame(StreamTag::Data, b"bulk")
        .expect("write");
    let frame = bulk.reader.read_frame().expect("bulk echo");
    assert_eq!(frame.payload, b"bulk");
}

fn wait_for(table: &ConnectionTable, what: &str, done: impl Fn(&[ConnectionInfo]) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let entries = table.connections();
        if done(&entries) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {what}: {entries:#?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The accepting end makes one `ssh_inbound` entry per loopback TCP channel: the link's
/// entry carries the link row with the dialer's link ID, and the bulk entry names the link's
/// entry as its parent. (A refused channel is in tests/ssh.rs: a refusal here would run its
/// linger next to the tracing capture of the P2P limit test.)
#[test]
fn accepted_loopback_channels_are_ssh_inbound_entries() {
    let table = ConnectionTable::default();
    let server = echo_server_reporting(token('a'), Some(table.clone()));
    let transport = Loopback {
        addr: server.addr,
        token: token('a'),
    };
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let bulk = link.open_bulk(None).expect("bulk");
    wait_for(&table, "the link and the bulk entry", |e| {
        e.len() == 2 && e.iter().all(|i| i.state == ConnectionState::Connected)
    });
    let entries = table.connections();
    let (attach, bulk_entry) = (&entries[0], &entries[1]);
    assert_eq!(attach.path.as_str(), "ssh_inbound");
    assert_eq!(attach.local_side, Side::Acceptor);
    assert_eq!(attach.via, Via::Loopback);
    assert_eq!(attach.direction, Direction::Forward);
    assert_eq!(attach.peer.device_id, Some(key(1).id()));
    assert_eq!(attach.peer.instance_id.as_deref(), Some("dialer-1"));
    assert_eq!(attach.rtt, None);
    assert_eq!(attach.segments.len(), 1);
    assert_eq!(attach.segments[0].name, "loopback");
    assert_eq!(
        attach.segments[0].local.as_deref(),
        Some(server.addr.to_string().as_str())
    );
    let remote: SocketAddr = attach.segments[0]
        .remote
        .as_deref()
        .expect("the peer address")
        .parse()
        .expect("an address");
    assert!(
        remote.ip().is_loopback() && remote != server.addr,
        "{remote}"
    );
    assert_eq!(attach.links.len(), 1);
    let row = &attach.links[0];
    assert_eq!(
        row.link_id,
        link.link_id(),
        "both ends agree on the link ID"
    );
    assert_eq!(row.holder, Holder::Dialer);
    assert_eq!(row.local_side, Side::Acceptor);
    assert_eq!(row.transport, EdgeTransport::SshForward);
    let states: Vec<_> = attach.history.iter().map(|h| (h.state, h.phase)).collect();
    assert_eq!(
        states,
        [
            (ConnectionState::Connecting, Some(Phase::Handshake)),
            (ConnectionState::Connected, None),
        ]
    );
    assert_eq!(bulk_entry.parent, Some(attach.id));
    assert_eq!(bulk_entry.bulk_channels, 1);
    assert!(bulk_entry.links.is_empty());
    assert_eq!(bulk_entry.direction, Direction::None);
    assert!(attach.applied.iter().any(|s| s.key == "link.read_timeout"));

    // A request channel is an entry of its own; it ends when the server drops it.
    let conn = transport.connect(&(), &cancel).expect("connect");
    drop(dial_request(conn, &client(), &cancel).expect("request"));
    wait_for(&table, "the request entry", |e| {
        e.len() == 3 && e[2].state == ConnectionState::Disconnected
    });

    // The link's end ends the entries of the link and of its bulk channel.
    drop((bulk, link));
    wait_for(&table, "the link and bulk entries to end", |e| {
        e[..2]
            .iter()
            .all(|i| i.state == ConnectionState::Disconnected && i.links.is_empty())
    });
}

/// The values of an accepted loopback channel's entry carry their true sources, on every OS
/// (an `ssh_inbound` entry needs no ssh): a value given with the value of its default is
/// `configured`, one not given is `default`, and the Ping interval the link runs with names the
/// value that gave it. Both ends run a 600 ms read timeout with the default 5 s Ping interval:
/// the link stays up through a quiet second only because the Pings go every 100 ms.
#[test]
fn an_accepted_entry_shows_where_each_value_came_from() {
    let short = LinkTimeouts::new()
        .with_read_timeout(Duration::from_millis(600))
        // The value of the default, given.
        .with_write_timeout(Duration::from_secs(30));
    let table = ConnectionTable::default();
    let server = echo_server_with(token('a'), Some(table.clone()), |config| {
        config.with_timeouts(short).with_max_handshakes(64)
    });
    let transport = Loopback {
        addr: server.addr,
        token: token('a'),
    };
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&(), &cancel).expect("connect");
    let mut link = dial_handshake(
        conn,
        &client().with_timeouts(short),
        Holder::Dialer,
        None,
        &cancel,
    )
    .expect("handshake");
    wait_for(&table, "the link's entry", |e| {
        e.len() == 1 && e[0].state == ConnectionState::Connected
    });
    let entry = table.connections().remove(0);
    let shown = |key: &str| {
        let setting = entry
            .applied
            .iter()
            .find(|s| s.key == key)
            .unwrap_or_else(|| panic!("{key} is not applied: {:#?}", entry.applied));
        (setting.value, setting.source.as_str())
    };
    let time = SettingValue::Duration;
    assert_eq!(
        shown("link.read_timeout"),
        (time(Duration::from_millis(600)), "configured")
    );
    assert_eq!(
        shown("link.write_timeout"),
        (time(Duration::from_secs(30)), "configured")
    );
    assert_eq!(
        shown("link.heartbeat_interval"),
        (time(Duration::from_secs(5)), "default")
    );
    assert_eq!(
        shown("link.heartbeat_effective_interval"),
        (time(Duration::from_millis(100)), "configured"),
        "a sixth of the configured read timeout"
    );
    assert_eq!(shown("link.handshake_timeout").1, "default");
    assert_eq!(
        shown("accept.max_handshakes"),
        (SettingValue::Count(64), "configured")
    );
    assert_eq!(
        shown("accept.proposal_poll"),
        (time(Duration::from_millis(50)), "default")
    );
    assert_eq!(entry.links[0].applied, entry.applied[..7].to_vec());

    // Quiet for well over the read timeout: the Pings keep both ends reading.
    let (mut reader, writer) = link.take_ordered().expect("ordered");
    std::thread::sleep(Duration::from_millis(1500));
    writer
        .write_frame(StreamTag::Data, b"after the quiet")
        .expect("write");
    let frame = reader.read_frame().expect("echo");
    assert_eq!(frame.payload, b"after the quiet");
}

#[test]
fn a_wrong_token_is_refused_over_tcp() {
    let server = echo_server(token('a'));
    let transport = Loopback {
        addr: server.addr,
        token: token('b'),
    };
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&(), &cancel).expect("connect");
    match dial_handshake(conn, &client(), Holder::Dialer, None, &cancel) {
        Err(HandshakeError::Rejected { reason, .. }) => {
            assert_eq!(reason, RejectReason::TokenInvalid);
        }
        other => panic!("expected a token refusal: {other:?}"),
    }
    assert_eq!(server.policy.links.load(Ordering::SeqCst), 0);
}

/// 10,000 frames of mixed tags come back in the order they were written, on a link that
/// passed the handshake (docs/design/transport.md, the order contract of the ordered channel).
#[test]
fn a_handshaken_link_keeps_the_order_of_mixed_tag_frames() {
    const FRAMES: u32 = 10_000;
    let server = echo_server(token('a'));
    let transport = Loopback {
        addr: server.addr,
        token: token('a'),
    };
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&(), &cancel).expect("connect");
    let mut link =
        dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let (mut reader, writer) = link.take_ordered().expect("ordered");
    let tag = |i: u32| match i % 3 {
        0 => StreamTag::Data,
        1 => StreamTag::Control,
        _ => StreamTag::MeshData,
    };
    let sender = std::thread::spawn(move || -> io::Result<()> {
        for i in 0..FRAMES {
            writer.write_frame(tag(i), &i.to_be_bytes())?;
        }
        Ok(())
    });
    for i in 0..FRAMES {
        let frame = reader.read_frame().expect("frame");
        assert_eq!(frame.tag, tag(i), "frame {i}");
        assert_eq!(frame.payload, i.to_be_bytes(), "frame {i}");
    }
    sender.join().expect("sender").expect("write");
}

/// Takes every attach link and refuses or takes every bulk channel.
struct BulkPolicy {
    take_bulk: bool,
}

impl DomainPolicy for BulkPolicy {
    fn accept_attach(&self, _request: &AttachRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Ok(DomainAccept::default())
    }

    fn accept_bulk(&self, _request: &BulkRequest<'_>) -> Result<DomainAccept, DomainReject> {
        if self.take_bulk {
            Ok(DomainAccept::default())
        } else {
            Err(DomainReject::new("no_bulk"))
        }
    }
}

/// Each accepting handshake's result with how long it took.
type Timed = Vec<(Result<Accepted, HandshakeError>, Duration)>;

/// Accepts `n` channels on a loopback listener with `policy` and the given drain cap, and
/// returns each result with how long its accepting handshake took.
fn accept_n(
    take_bulk: bool,
    drain_cap: Duration,
    n: usize,
) -> (SocketAddr, std::thread::JoinHandle<Timed>) {
    accept_n_reporting(take_bulk, drain_cap, n, None)
}

/// [`accept_n`] that reports its channels in `table`.
fn accept_n_reporting(
    take_bulk: bool,
    drain_cap: Duration,
    n: usize,
    table: Option<ConnectionTable>,
) -> (SocketAddr, std::thread::JoinHandle<Timed>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let config = AcceptConfig::new(
        key(2),
        "acceptor-1",
        Some(token('a')),
        Arc::new(BulkPolicy { take_bulk }),
    )
    .expect("instance ID")
    .with_timeouts(timeouts().with_drain_cap(drain_cap));
    let config = match table {
        Some(table) => config.with_connections(table),
        None => config,
    };
    let handle = std::thread::spawn(move || {
        (0..n)
            .map(|_| {
                let (stream, _) = listener.accept().expect("accept");
                let mut channel = RawChannel::from_tcp(stream).expect("channel");
                let line = read_first_line(
                    &mut channel,
                    MAX_HANDSHAKE_LINE,
                    Instant::now() + Duration::from_secs(5),
                )
                .expect("first line");
                let started = Instant::now();
                let result =
                    accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new());
                (result, started.elapsed())
            })
            .collect()
    });
    (addr, handle)
}

/// Dropping a bulk channel closes its socket at once, while the parent link lives on: the
/// peer sees `PeerClosed`, not a heartbeat timeout after the read timeout.
#[test]
fn a_dropped_bulk_channel_closes_its_socket_under_a_live_parent() {
    let (addr, acceptor) = accept_n(true, Duration::from_millis(500), 2);
    let transport = Loopback {
        addr,
        token: token('a'),
    };
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let bulk = link.open_bulk(None).expect("bulk");
    let mut accepted = acceptor.join().expect("acceptor").into_iter();
    let _parent = accepted.next().expect("parent").0.expect("parent link");
    let mut far_bulk = match accepted.next().expect("bulk").0 {
        Ok(Accepted::Bulk(bulk)) => bulk,
        other => panic!("{other:?}"),
    };
    drop(bulk);
    let started = Instant::now();
    let end = far_bulk
        .reader
        .read_frame()
        .expect_err("the bulk channel ended");
    assert_eq!(end.failure(), ReadFailure::PeerClosed);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "ended after {:?}, the read timeout is 10 s",
        started.elapsed()
    );
    drop(link);
}

/// The end of the parent link closes a bulk channel the consumer still holds, and its entry
/// ends with it.
#[test]
fn a_parent_end_ends_the_entry_of_a_bulk_channel_still_held() {
    let table = ConnectionTable::default();
    let (addr, acceptor) =
        accept_n_reporting(true, Duration::from_millis(500), 2, Some(table.clone()));
    let transport = Loopback {
        addr,
        token: token('a'),
    };
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let bulk = link.open_bulk(None).expect("bulk");
    let mut accepted = acceptor.join().expect("acceptor").into_iter();
    let parent = accepted.next().expect("parent").0.expect("parent link");
    let far_bulk = match accepted.next().expect("bulk").0 {
        Ok(Accepted::Bulk(bulk)) => bulk,
        other => panic!("{other:?}"),
    };
    let entries = table.connections();
    assert_eq!(entries.len(), 2, "{entries:#?}");
    let (parent_id, bulk_id) = (entries[0].id, entries[1].id);
    assert_eq!(entries[1].parent, Some(parent_id));
    assert_eq!(entries[1].state, ConnectionState::Connected);

    drop(parent);
    wait_for(&table, "the bulk entry ends with its parent", |e| {
        e.iter()
            .filter(|i| i.id == bulk_id || i.id == parent_id)
            .all(|i| i.state == ConnectionState::Disconnected)
    });
    let ended = table.connection(bulk_id).expect("kept");
    assert_eq!(ended.bulk_channels, 0);
    assert_eq!(
        ended.last_cause,
        Some(Cause::ClosedHere),
        "the parent was closed here"
    );
    drop((far_bulk, bulk, link));
}

/// A refused bulk attempt closes the dialer's socket, so the accepting end's linger after the
/// refusal ends on that close instead of waiting out the drain cap.
#[test]
fn a_refused_bulk_attempt_does_not_hold_the_acceptor_for_the_drain_cap() {
    let drain_cap = Duration::from_secs(3);
    let (addr, acceptor) = accept_n(false, drain_cap, 2);
    let transport = Loopback {
        addr,
        token: token('a'),
    };
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    match link.open_bulk(None) {
        Err(HandshakeError::Rejected { reason, .. }) => assert_eq!(reason, RejectReason::Domain),
        other => panic!("{other:?}"),
    }
    let accepted = acceptor.join().expect("acceptor");
    let (refused, took) = &accepted[1];
    assert!(
        matches!(refused, Err(HandshakeError::Refused(RejectReason::Domain))),
        "{refused:?}"
    );
    assert!(
        *took < Duration::from_millis(1500),
        "the refusal took {took:?} with a {drain_cap:?} drain cap"
    );
    drop(link);
}

/// One TCP socket handle shared by a test channel's halves and its [`CodedControl`]: the
/// timeouts the control sets are on the handle the halves read and write, as in
/// `RawChannel::from_tcp`.
#[derive(Clone)]
struct SharedTcp(Arc<TcpStream>);

impl io::Read for SharedTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        io::Read::read(&mut &*self.0, buf)
    }
}

impl io::Write for SharedTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        io::Write::write(&mut &*self.0, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        io::Write::flush(&mut &*self.0)
    }
}

/// A P2P stream stand-in over loopback TCP: timeouts and the half close on the shared handle,
/// the wake of a real TCP channel's control (so a close wakes a blocked read on every OS,
/// through this crate's own wake path), with the close code the test sets laid over it, as a
/// QUIC stream reports the code its connection was closed with.
struct CodedControl {
    stream: SharedTcp,
    wake: Arc<dyn ChannelControl>,
    #[cfg(feature = "p2p")]
    reason: std::sync::Mutex<Option<P2pCloseReason>>,
}

impl CodedControl {
    /// The control and the shared handle for the channel's halves.
    fn over(stream: TcpStream) -> (Arc<Self>, SharedTcp) {
        let tcp = RawChannel::from_tcp(stream.try_clone().expect("clone")).expect("channel");
        let shared = SharedTcp(Arc::new(stream));
        let control = Arc::new(Self {
            stream: shared.clone(),
            wake: tcp.control(),
            #[cfg(feature = "p2p")]
            reason: std::sync::Mutex::new(None),
        });
        (control, shared)
    }
}

impl ChannelControl for CodedControl {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.0.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.0.set_write_timeout(timeout)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.stream.0.shutdown(std::net::Shutdown::Write)
    }

    fn shutdown_and_wake(&self) -> io::Result<()> {
        self.wake.shutdown_and_wake()
    }

    #[cfg(feature = "p2p")]
    fn close_reason(&self) -> Option<P2pCloseReason> {
        *self.reason.lock().expect("reason")
    }
}

/// A P2P channel on the accepting side, its control, and the dialing socket.
fn p2p_channel() -> (RawChannel, Arc<CodedControl>, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let peer = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
    let (stream, _) = listener.accept().expect("accept");
    let (control, shared) = CodedControl::over(stream);
    let channel = RawChannel::new(
        Box::new(shared.clone()),
        Box::new(shared),
        control.clone(),
        TransportKind::P2p,
    );
    (channel, control, peer)
}

fn p2p_config(max_handshakes: usize) -> AcceptConfig {
    AcceptConfig::new(
        key(2),
        "acceptor-1",
        None,
        Arc::new(BulkPolicy { take_bulk: true }),
    )
    .expect("instance ID")
    .with_timeouts(timeouts())
    .with_max_handshakes(max_handshakes)
}

/// A cancel ends a P2P handshake still waiting for the first line, long before its deadline.
#[test]
fn a_cancel_ends_the_p2p_first_line_wait() {
    let (channel, _control, _peer) = p2p_channel();
    let cancel = AttemptCancel::new();
    let attempt = cancel.clone();
    let config = p2p_config(4);
    let started = Instant::now();
    let acceptor = std::thread::spawn(move || {
        accept_p2p_handshake(channel, key(1).id(), 1, &config, &attempt)
    });
    std::thread::sleep(Duration::from_millis(200));
    cancel.cancel();
    let result = acceptor.join().expect("acceptor");
    assert!(
        matches!(result, Err(HandshakeError::Cancelled)),
        "{result:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

/// Collects this crate's tracing events of the current thread as lines with the time since
/// recording started, for a failure message to show the steps of a slow path.
///
/// It is the process's global subscriber, not one scoped to the recording thread: a call site
/// first reached on another thread asks only that thread's subscriber whether it is wanted,
/// and while a scoped recorder is the only subscriber that answer (none) is cached as "never"
/// for every thread, so the recording thread would miss the step.
struct Recorder;

thread_local! {
    /// The lines of the recording on this thread, with the time it started.
    static RECORDING: std::cell::RefCell<Option<(Instant, Vec<String>)>> =
        const { std::cell::RefCell::new(None) };
}

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!(" {}={value:?}", field.name()));
    }
}

impl tracing::Subscriber for Recorder {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target().starts_with("tasty_net_transport")
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        RECORDING.with_borrow_mut(|recording| {
            let Some((started, lines)) = recording else {
                return;
            };
            let mut line = format!("+{:?} {}:", started.elapsed(), event.metadata().target());
            event.record(&mut Fields(&mut line));
            lines.push(line);
        });
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Runs `f` with this thread's tracing events recorded, and returns its result with the
/// recorded lines.
fn traced<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        tracing::subscriber::set_global_default(Recorder).expect("no other global subscriber");
    });
    RECORDING.set(Some((Instant::now(), Vec::new())));
    let result = f();
    let lines = RECORDING.take().map(|(_, lines)| lines).unwrap_or_default();
    (result, lines)
}

/// A step whose call site another thread reaches first, while this thread records, is still
/// recorded on this thread.
#[test]
fn a_step_first_reached_on_another_thread_is_recorded() {
    fn step() {
        tracing::debug!(target: "tasty_net_transport::recorder", "a step");
    }
    let ((), steps) = traced(|| {
        std::thread::spawn(step).join().expect("other thread");
        step();
    });
    assert_eq!(steps.len(), 1, "steps: {steps:?}");
    assert!(steps[0].contains("a step"), "steps: {steps:?}");
}

/// The concurrent-handshake limit is checked before the first line: a stream over the limit
/// is refused `busy` without waiting for a line it never sends. A failure shows the steps of
/// the refusal (the ACK written, the linger's start, its end and why) with their times.
#[test]
fn a_p2p_stream_over_the_limit_is_refused_before_its_first_line() {
    let config = p2p_config(1);
    let (first, _first_control, _first_peer) = p2p_channel();
    let cancel = AttemptCancel::new();
    let attempt = cancel.clone();
    let holder_config = config.clone();
    let holder = std::thread::spawn(move || {
        accept_p2p_handshake(first, key(1).id(), 1, &holder_config, &attempt)
    });
    std::thread::sleep(Duration::from_millis(200));
    let (second, _second_control, _second_peer) = p2p_channel();
    let started = Instant::now();
    let (result, steps) =
        traced(|| accept_p2p_handshake(second, key(1).id(), 1, &config, &AttemptCancel::new()));
    let took = started.elapsed();
    let steps = steps.join("\n");
    assert!(
        matches!(result, Err(HandshakeError::Refused(RejectReason::Busy))),
        "{result:?}\nsteps:\n{steps}"
    );
    assert!(
        took < Duration::from_secs(3),
        "the refusal took {took:?}\nsteps:\n{steps}"
    );
    assert!(
        steps.contains("the linger after the refusal ends"),
        "steps:\n{steps}"
    );
    cancel.cancel();
    let held = holder.join().expect("holder");
    assert!(matches!(held, Err(HandshakeError::Cancelled)), "{held:?}");
}

/// A connection closed with a code while the first line is read ends the handshake with that
/// code, not a bare `PeerClosed`.
#[cfg(feature = "p2p")]
#[test]
fn a_p2p_close_during_the_first_line_reports_its_code() {
    let (channel, control, mut peer) = p2p_channel();
    let config = p2p_config(4);
    let acceptor = std::thread::spawn(move || {
        accept_p2p_handshake(channel, key(1).id(), 1, &config, &AttemptCancel::new())
    });
    io::Write::write_all(&mut peer, b"{\"type\":\"stream.op").expect("partial line");
    std::thread::sleep(Duration::from_millis(100));
    *control.reason.lock().expect("reason") = Some(P2pCloseReason::NotPaired);
    drop(peer);
    let result = acceptor.join().expect("acceptor");
    assert!(
        matches!(
            result,
            Err(HandshakeError::Closed(P2pCloseReason::NotPaired))
        ),
        "{result:?}"
    );
}

/// What a recording channel's writer saw: the length of each write call, and the flushes.
#[derive(Default)]
struct Recorded {
    writes: std::sync::Mutex<Vec<usize>>,
    flushes: std::sync::atomic::AtomicUsize,
}

struct RecordingWriter(Arc<Recorded>);

impl io::Write for RecordingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.writes.lock().expect("writes").push(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flushes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// A control that does nothing, for a channel without a socket.
struct NoSocket;

impl ChannelControl for NoSocket {
    fn set_read_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn set_write_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn shutdown_write(&self) -> io::Result<()> {
        Ok(())
    }

    fn shutdown_and_wake(&self) -> io::Result<()> {
        Ok(())
    }
}

/// O13: a frame leaves in one write of one buffer (header and payload together) followed by
/// one flush, and a TCP channel turns Nagle off, so a small frame is not held back.
#[test]
fn a_frame_is_one_write_and_one_flush_on_a_nodelay_socket() {
    let recorded = Arc::new(Recorded::default());
    let channel = RawChannel::new(
        Box::new(io::empty()),
        Box::new(RecordingWriter(Arc::clone(&recorded))),
        Arc::new(NoSocket),
        TransportKind::Memory,
    );
    let framed = channel
        .framed(&tasty_net_transport::ChannelConfig {
            read_timeout: Duration::from_secs(60),
            write_timeout: Duration::from_secs(60),
            heartbeat: tasty_net_transport::HeartbeatPolicy::WhenIdle,
            heartbeat_interval: Duration::from_secs(5),
            drain_cap: Duration::from_millis(300),
        })
        .expect("framed");
    framed
        .writer
        .write_frame(StreamTag::Data, &[7; 1000])
        .expect("write");
    assert_eq!(
        *recorded.writes.lock().expect("writes"),
        vec![tasty_net_frame::FRAME_HEADER_LEN + 1000]
    );
    assert_eq!(recorded.flushes.load(Ordering::SeqCst), 1);
    drop(framed);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let stream = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
    let probe = stream.try_clone().expect("clone");
    assert!(
        !probe.nodelay().expect("nodelay"),
        "the default keeps Nagle on"
    );
    let _channel = RawChannel::from_tcp(stream).expect("channel");
    assert!(probe.nodelay().expect("nodelay"));
}

/// Over TCP too, a cancel of the accepting attempt during the approval wait is `Cancelled`
/// and no domain callback runs.
#[test]
fn a_cancel_during_the_approval_wait_is_cancelled_over_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let policy = Arc::new(common::EchoPolicy::default());
    let (asked_tx, asked_rx) = std::sync::mpsc::channel();
    let asked = std::sync::Mutex::new(asked_tx);
    let config = AcceptConfig::new(key(2), "acceptor-1", Some(token('a')), policy.clone())
        .expect("instance ID")
        .with_timeouts(timeouts())
        .with_role_proposals(move |proposal| {
            asked.lock().expect("lock").send(proposal).expect("asked");
        });
    let cancel = AttemptCancel::new();
    let attempt = cancel.clone();
    let acceptor = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut channel = RawChannel::from_tcp(stream).expect("channel");
        let line = read_first_line(
            &mut channel,
            MAX_HANDSHAKE_LINE,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("first line");
        accept_handshake(channel, &line, Vec::new(), &config, &attempt)
    });
    let dialer = std::thread::spawn(move || {
        let transport = Loopback {
            addr,
            token: token('a'),
        };
        let conn = transport
            .connect(&(), &AttemptCancel::new())
            .expect("connect");
        dial_handshake(
            conn,
            &client(),
            Holder::Acceptor,
            None,
            &AttemptCancel::new(),
        )
        .map(drop)
    });
    let proposal = asked_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the proposal");
    std::thread::sleep(Duration::from_millis(120));
    cancel.cancel();
    let result = acceptor.join().expect("acceptor");
    assert!(
        matches!(result, Err(HandshakeError::Cancelled)),
        "{result:?}"
    );
    proposal.accept();
    assert!(dialer.join().expect("dialer").is_err());
    assert_eq!(policy.links.load(Ordering::SeqCst), 0);
}

/// A writer whose `slow_at`-th write call (counted from 1) waits `delay` first.
struct SlowWriter {
    inner: SharedTcp,
    calls: usize,
    slow_at: usize,
    delay: Duration,
}

impl io::Write for SlowWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.calls == self.slow_at {
            std::thread::sleep(self.delay);
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// An ACK whose write completes only after the handshake deadline does not make a link: the
/// accepting attach ends with `TimedOut` and revokes the credential it issued.
#[test]
fn an_ack_written_past_the_deadline_times_out_and_revokes_its_credential() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let policy = Arc::new(common::EchoPolicy::default());
    let config = AcceptConfig::new(key(2), "acceptor-1", Some(token('a')), policy.clone())
        .expect("instance ID")
        .with_timeouts(timeouts().with_handshake_timeout(Duration::from_millis(800)));
    let registry = config.clone();
    let acceptor = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let (control, shared) = CodedControl::over(stream);
        let mut channel = RawChannel::new(
            Box::new(shared.clone()),
            // Write 1 is the challenge, write 2 the success ACK.
            Box::new(SlowWriter {
                inner: shared,
                calls: 0,
                slow_at: 2,
                delay: Duration::from_millis(1200),
            }),
            control,
            TransportKind::Tcp,
        );
        let line = read_first_line(
            &mut channel,
            MAX_HANDSHAKE_LINE,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("first line");
        accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new())
    });
    let transport = Loopback {
        addr,
        token: token('a'),
    };
    let conn = transport
        .connect(&(), &AttemptCancel::new())
        .expect("connect");
    let dialer = dial_handshake(conn, &client(), Holder::Dialer, None, &AttemptCancel::new());
    let result = acceptor.join().expect("acceptor");
    assert!(
        matches!(result, Err(HandshakeError::TimedOut)),
        "{result:?}"
    );
    assert_eq!(
        policy.links.load(Ordering::SeqCst),
        1,
        "the domain accepted"
    );
    assert_eq!(
        registry.bulk_registry().live(),
        0,
        "the credential was revoked"
    );
    drop(dialer);
}

/// Sets its flag when dropped: a consumer's registration guard.
struct DropFlag(Arc<std::sync::atomic::AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Takes every attach link and gives every bulk channel a guard that marks its drop.
struct GuardPolicy {
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl DomainPolicy for GuardPolicy {
    fn accept_attach(&self, _request: &AttachRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Ok(DomainAccept::default())
    }

    fn accept_bulk(&self, _request: &BulkRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Ok(DomainAccept {
            guard: Some(Box::new(DropFlag(Arc::clone(&self.dropped)))),
            ..DomainAccept::default()
        })
    }
}

/// A writer that stalls in its `stall_at`-th flush (counted from 1), after the bytes went out.
struct FlushStall {
    inner: SharedTcp,
    flushes: usize,
    stall_at: usize,
    delay: Duration,
}

impl io::Write for FlushStall {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        if self.flushes == self.stall_at {
            std::thread::sleep(self.delay);
        }
        self.inner.flush()
    }
}

/// The bulk guard is the parent's before the success ACK goes out: a parent that ends while
/// the accepting side is still held up right after writing that ACK drops the guard at once,
/// not when the accepting side resumes.
#[test]
fn a_parent_that_ends_right_after_the_bulk_ack_drops_its_guard() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let config = AcceptConfig::new(
        key(2),
        "acceptor-1",
        Some(token('a')),
        Arc::new(GuardPolicy {
            dropped: Arc::clone(&dropped),
        }),
    )
    .expect("instance ID")
    .with_timeouts(timeouts());
    let (parent_tx, parent_rx) = std::sync::mpsc::channel();
    let acceptor = std::thread::spawn(move || {
        let accept = |channel: RawChannel| {
            let mut channel = channel;
            let line = read_first_line(
                &mut channel,
                MAX_HANDSHAKE_LINE,
                Instant::now() + Duration::from_secs(5),
            )
            .expect("first line");
            accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new())
        };
        let (stream, _) = listener.accept().expect("accept parent");
        let parent = accept(RawChannel::from_tcp(stream).expect("channel"));
        parent_tx.send(parent).expect("parent");
        let (stream, _) = listener.accept().expect("accept bulk");
        let (control, shared) = CodedControl::over(stream);
        let channel = RawChannel::new(
            Box::new(shared.clone()),
            Box::new(FlushStall {
                inner: shared,
                flushes: 0,
                stall_at: 1,
                delay: Duration::from_millis(1500),
            }),
            control,
            TransportKind::Tcp,
        );
        accept(channel).map(drop)
    });
    let transport = Loopback {
        addr,
        token: token('a'),
    };
    let conn = transport
        .connect(&(), &AttemptCancel::new())
        .expect("connect");
    let dialer =
        dial_handshake(conn, &client(), Holder::Dialer, None, &AttemptCancel::new()).expect("dial");
    let parent = match parent_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("parent")
    {
        Ok(Accepted::Link(link)) => link,
        other => panic!("{other:?}"),
    };
    // The dialer has the ACK while the accepting side is held in the flush after it.
    let bulk = dialer.open_bulk(None).expect("bulk");
    assert!(!dropped.load(Ordering::SeqCst));
    let ended = Instant::now();
    drop(parent);
    assert!(
        dropped.load(Ordering::SeqCst),
        "the parent's end dropped the guard"
    );
    assert!(ended.elapsed() < Duration::from_millis(500));
    drop(bulk);
    drop(acceptor.join().expect("acceptor"));
}

/// An attach whose success ACK reached the dialer but whose flush ran past the deadline ends
/// with `TimedOut` and ends the parent too: the bulk channel the dialer opened meanwhile under
/// the credential is closed and its guard dropped, and the credential opens nothing more.
#[test]
fn a_late_attach_ack_ends_the_bulk_channels_opened_meanwhile() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let config = AcceptConfig::new(
        key(2),
        "acceptor-1",
        Some(token('a')),
        Arc::new(GuardPolicy {
            dropped: Arc::clone(&dropped),
        }),
    )
    .expect("instance ID")
    .with_timeouts(timeouts().with_handshake_timeout(Duration::from_millis(800)));
    let (stream, listener) = {
        let dialing = std::thread::spawn(move || {
            let transport = Loopback {
                addr,
                token: token('a'),
            };
            let conn = transport
                .connect(&(), &AttemptCancel::new())
                .expect("connect");
            dial_handshake(conn, &client(), Holder::Dialer, None, &AttemptCancel::new())
        });
        let (stream, _) = listener.accept().expect("accept attach");
        ((stream, dialing), listener)
    };
    let (stream, dialing) = stream;
    let attach_config = config.clone();
    let attach = std::thread::spawn(move || {
        let (control, shared) = CodedControl::over(stream);
        let channel = RawChannel::new(
            Box::new(shared.clone()),
            // Flush 1 is the challenge, flush 2 the success ACK: its bytes are out, then the
            // acceptor is held past the 800 ms deadline.
            Box::new(FlushStall {
                inner: shared,
                flushes: 0,
                stall_at: 2,
                delay: Duration::from_millis(1500),
            }),
            control,
            TransportKind::Tcp,
        );
        let mut channel = channel;
        let line = read_first_line(
            &mut channel,
            MAX_HANDSHAKE_LINE,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("first line");
        accept_handshake(
            channel,
            &line,
            Vec::new(),
            &attach_config,
            &AttemptCancel::new(),
        )
    });
    let dialer = dialing
        .join()
        .expect("dialer")
        .expect("the dialer has the ACK");
    // A bulk channel under the credential while the attach is still held.
    let bulk_acceptor = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept bulk");
        let mut channel = RawChannel::from_tcp(stream).expect("channel");
        let line = read_first_line(
            &mut channel,
            MAX_HANDSHAKE_LINE,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("first line");
        let bulk = accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new());
        (bulk, listener, config)
    });
    let _dialer_bulk = dialer.open_bulk(None).expect("bulk under the credential");
    let (bulk, listener, config) = bulk_acceptor.join().expect("bulk acceptor");
    let mut bulk = match bulk {
        Ok(Accepted::Bulk(bulk)) => bulk,
        other => panic!("{other:?}"),
    };
    assert!(!dropped.load(Ordering::SeqCst));
    let result = attach.join().expect("attach acceptor");
    assert!(
        matches!(result, Err(HandshakeError::TimedOut)),
        "{result:?}"
    );
    assert!(
        dropped.load(Ordering::SeqCst),
        "the parent's end dropped the bulk guard"
    );
    let started = Instant::now();
    assert!(
        bulk.reader.read_frame().is_err(),
        "the bulk channel was closed"
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(config.bulk_registry().live(), 0);
    // The credential opens nothing more.
    let late = std::thread::spawn(move || {
        // Polled with a bound, so a dialer that never connects fails the test instead of
        // hanging it.
        listener.set_nonblocking(true).expect("nonblocking");
        let until = Instant::now() + Duration::from_secs(5);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("accept late bulk: {e}"),
            }
        };
        stream.set_nonblocking(false).expect("blocking");
        let mut channel = RawChannel::from_tcp(stream).expect("channel");
        let line = read_first_line(
            &mut channel,
            MAX_HANDSHAKE_LINE,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("first line");
        accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new())
    });
    let refused = dialer.open_bulk(None);
    assert!(refused.is_err(), "{refused:?}");
    assert!(matches!(
        late.join().expect("late acceptor"),
        Err(HandshakeError::Refused(RejectReason::BulkCredentialInvalid))
    ));
}

/// A refusing ACK whose write completes only after the handshake deadline ends the accepting
/// side with `TimedOut`, not `Refused`: here a dialer with the wrong token, so the refusal is
/// the acceptor's first write.
#[test]
fn a_refusal_written_past_the_deadline_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let config = AcceptConfig::new(
        key(2),
        "acceptor-1",
        Some(token('a')),
        Arc::new(common::EchoPolicy::default()),
    )
    .expect("instance ID")
    .with_timeouts(timeouts().with_handshake_timeout(Duration::from_millis(800)));
    let acceptor = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let (control, shared) = CodedControl::over(stream);
        let mut channel = RawChannel::new(
            Box::new(shared.clone()),
            Box::new(SlowWriter {
                inner: shared,
                calls: 0,
                slow_at: 1,
                delay: Duration::from_millis(1200),
            }),
            control,
            TransportKind::Tcp,
        );
        let line = read_first_line(
            &mut channel,
            MAX_HANDSHAKE_LINE,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("first line");
        accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new())
    });
    let transport = Loopback {
        addr,
        token: token('b'),
    };
    let conn = transport
        .connect(&(), &AttemptCancel::new())
        .expect("connect");
    let dialer = dial_handshake(conn, &client(), Holder::Dialer, None, &AttemptCancel::new());
    let result = acceptor.join().expect("acceptor");
    assert!(
        matches!(result, Err(HandshakeError::TimedOut)),
        "{result:?}"
    );
    drop(dialer);
}

/// A TCP channel control that, with `refuses`, refuses socket options once a cancel shut the
/// socket, as XNU (macOS) does with `EINVAL` where Linux takes them. The first option call that
/// sets the read timeout to `mark` runs `hook` before it answers.
struct ShutRefusesOptions {
    stream: SharedTcp,
    wake: Arc<dyn ChannelControl>,
    refuses: bool,
    shut: std::sync::atomic::AtomicBool,
    mark: Duration,
    hook: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl ShutRefusesOptions {
    fn refused(&self) -> io::Result<()> {
        if self.refuses && self.shut.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid argument",
            ));
        }
        Ok(())
    }
}

impl ChannelControl for ShutRefusesOptions {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        if timeout == Some(self.mark) {
            let hook = self.hook.lock().expect("hook").take();
            if let Some(hook) = hook {
                hook();
            }
        }
        self.refused()?;
        self.stream.0.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.refused()?;
        self.stream.0.set_write_timeout(timeout)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.stream.0.shutdown(std::net::Shutdown::Write)
    }

    fn shutdown_and_wake(&self) -> io::Result<()> {
        self.shut.store(true, Ordering::SeqCst);
        self.wake.shutdown_and_wake()
    }
}

/// A cancel that comes after the ACK, while the accepting handshake hands the channel on as a
/// link, is `Cancelled` too, where the OS then refuses the link's socket timeouts on the shut
/// socket (macOS). No link reaches the caller, and the dialer, which got its ACK, sees the
/// channel close. The cancel is given from inside the first call that sets the link's read
/// timeout (a value no handshake step uses: its timeouts are the time left of a shorter
/// handshake deadline).
#[test]
fn a_cancel_while_the_link_is_handed_over_is_cancelled() {
    cancel_while_the_link_is_handed_over(true);
}

/// [`a_cancel_while_the_link_is_handed_over_is_cancelled`] where the OS takes the timeouts on
/// the shut socket (Linux, and a P2P stream): the hand-over itself sees the cancel came first.
#[test]
fn a_cancel_while_the_link_is_handed_over_is_cancelled_where_the_options_work() {
    cancel_while_the_link_is_handed_over(false);
}

fn cancel_while_the_link_is_handed_over(refuses: bool) {
    const LINK_READ: Duration = Duration::from_millis(9_876);
    let link_timeouts = timeouts()
        .with_read_timeout(LINK_READ)
        .with_handshake_timeout(Duration::from_secs(5));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let policy = Arc::new(common::EchoPolicy::default());
    let config = AcceptConfig::new(key(2), "acceptor-1", Some(token('a')), policy.clone())
        .expect("instance ID")
        .with_timeouts(link_timeouts);
    let cancel = AttemptCancel::new();
    let attempt = cancel.clone();
    let acceptor = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let tcp = RawChannel::from_tcp(stream.try_clone().expect("clone")).expect("channel");
        let shared = SharedTcp(Arc::new(stream));
        let canceller = attempt.clone();
        let control = Arc::new(ShutRefusesOptions {
            stream: shared.clone(),
            wake: tcp.control(),
            refuses,
            shut: std::sync::atomic::AtomicBool::new(false),
            mark: LINK_READ,
            hook: std::sync::Mutex::new(Some(Box::new(move || canceller.cancel()))),
        });
        let mut channel = RawChannel::new(
            Box::new(shared.clone()),
            Box::new(shared),
            control.clone(),
            TransportKind::Tcp,
        );
        let line = read_first_line(
            &mut channel,
            MAX_HANDSHAKE_LINE,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("first line");
        let result = accept_handshake(channel, &line, Vec::new(), &config, &attempt);
        (result.map(drop), control.shut.load(Ordering::SeqCst))
    });
    let transport = Loopback {
        addr,
        token: token('a'),
    };
    let conn = transport
        .connect(&(), &AttemptCancel::new())
        .expect("connect");
    let mut link = dial_handshake(conn, &client(), Holder::Dialer, None, &AttemptCancel::new())
        .expect("the dialer got its ACK");
    let (result, shut) = acceptor.join().expect("acceptor");
    assert!(shut, "the cancel shut the acceptor's socket");
    assert!(cancel.is_cancelled());
    assert!(
        matches!(result, Err(HandshakeError::Cancelled)),
        "{result:?}"
    );
    assert_eq!(
        policy.links.load(Ordering::SeqCst),
        1,
        "the domain took the link before the ACK"
    );
    let (mut reader, _writer) = link.take_ordered().expect("ordered");
    let error = reader.read_frame().expect_err("the channel closed");
    assert_eq!(error.failure(), ReadFailure::PeerClosed, "{error}");
}
