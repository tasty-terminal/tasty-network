//! A bulk opening under the caller's attempt cancel (`Link::open_bulk_with_cancel`) on the
//! memory transport: the cancel ends that opening and closes only its channel, a cancelled
//! handle ends it before anything else, a cancel after the call returned touches nothing, and
//! `Link::open_bulk` keeps its own result (docs/design/transport.md "시도 취소, 닫기, 회수").

use std::io::{self, Read, Write};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tasty_net_frame::StreamTag;
use tasty_net_identity::{ConnectionToken, DeviceKey};
use tasty_net_transport::{
    AcceptConfig, Accepted, AttachRequest, AttemptCancel, BulkChannel, BulkRequest, ChannelControl,
    ConnectError, Connection, DialAuth, DialConfig, DomainAccept, DomainPolicy, DomainReject,
    EndReason, Endpoint, EndpointHandle, HandshakeError, Holder, Link, LinkTimeouts, Listener,
    MAX_HANDSHAKE_LINE, MemoryListener, MemoryTransport, PeerInfo, RawChannel, Transport,
    TransportKind, accept_handshake, dial_handshake, memory_channel_pair, memory_transport,
    read_first_line,
};

/// Long enough that an opening that ends well before it was ended by the cancel.
const HANDSHAKE: Duration = Duration::from_secs(30);
/// What "soon" means for a cancelled opening.
const SOON: Duration = Duration::from_secs(5);

fn key(n: u8) -> DeviceKey {
    DeviceKey::from_seed([n; 32])
}

fn token() -> ConnectionToken {
    ConnectionToken::from_str(&"a".repeat(64)).expect("token")
}

fn timeouts() -> LinkTimeouts {
    LinkTimeouts::new()
        .with_read_timeout(HANDSHAKE)
        .with_write_timeout(HANDSHAKE)
        .with_handshake_timeout(HANDSHAKE)
        .with_drain_cap(Duration::from_millis(300))
}

struct TakesAll;

impl DomainPolicy for TakesAll {
    fn accept_attach(&self, _request: &AttachRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Ok(DomainAccept::default())
    }

    fn accept_bulk(&self, _request: &BulkRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Ok(DomainAccept::default())
    }

    fn accept_request(&self, _peer: &PeerInfo) -> Result<(), DomainReject> {
        Ok(())
    }
}

fn acceptor() -> AcceptConfig {
    AcceptConfig::new(key(2), "acceptor-1", Some(token()), Arc::new(TakesAll))
        .expect("instance ID")
        .with_timeouts(timeouts())
}

fn dialer() -> DialConfig {
    DialConfig::new(key(1), "dialer-1")
        .expect("instance ID")
        .with_timeouts(timeouts())
}

/// A memory transport and the accepting end, whose one configuration knows the bulk
/// credentials of its links.
struct Pair {
    transport: MemoryTransport,
    listener: Arc<MemoryListener>,
    accept: AcceptConfig,
}

fn pair() -> Pair {
    let (transport, listener) = memory_transport();
    Pair {
        transport: transport.with_auth(DialAuth::Token(token())),
        listener: Arc::new(listener),
        accept: acceptor(),
    }
}

/// Accepts one channel and runs the accepting handshake on it.
fn accept_one(pair: &Pair) -> JoinHandle<Result<Accepted, HandshakeError>> {
    let listener = Arc::clone(&pair.listener);
    let config = pair.accept.clone();
    std::thread::spawn(move || {
        let mut channel = listener.accept().expect("accept");
        let line = read_first_line(&mut channel, MAX_HANDSHAKE_LINE, Instant::now() + SOON)
            .expect("first line");
        accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new())
    })
}

/// When a peer cancelled: set right before its `cancel()`.
type CancelledAt = Arc<Mutex<Option<Instant>>>;

/// How long after the peer's cancel an opening that returned now came back. An opening that
/// came back before the cancel fails the test.
fn since_cancel(cancel: &AttemptCancel, cancelled_at: &CancelledAt) -> Duration {
    let returned = Instant::now();
    assert!(
        cancel.is_cancelled(),
        "the opening returned before the peer cancelled"
    );
    let at = cancelled_at
        .lock()
        .expect("cancelled at")
        .expect("the peer cancelled");
    returned
        .checked_duration_since(at)
        .expect("the opening returned before the peer cancelled")
}

/// Accepts one channel, reads its message 1 and then cancels `cancel` without answering, noting
/// when in `cancelled_at`; the channel is held until the thread is joined.
fn hold_and_cancel(
    pair: &Pair,
    cancel: &AttemptCancel,
    cancelled_at: &CancelledAt,
) -> JoinHandle<RawChannel> {
    let listener = Arc::clone(&pair.listener);
    let cancel = cancel.clone();
    let cancelled_at = Arc::clone(cancelled_at);
    std::thread::spawn(move || {
        let mut channel = listener.accept().expect("accept");
        read_first_line(&mut channel, MAX_HANDSHAKE_LINE, Instant::now() + SOON)
            .expect("message 1");
        *cancelled_at.lock().expect("cancelled at") = Some(Instant::now());
        cancel.cancel();
        channel
    })
}

/// A dialer's attach link and the accepting end's link.
fn linked(pair: &Pair) -> (Link, Link) {
    let conn = pair
        .transport
        .connect(&(), &AttemptCancel::new())
        .expect("connect");
    linked_on(conn, pair)
}

fn linked_on(conn: Connection, pair: &Pair) -> (Link, Link) {
    let accepting = accept_one(pair);
    let link = dial_handshake(conn, &dialer(), Holder::Dialer, None, &AttemptCancel::new())
        .expect("attach");
    match accepting.join().expect("acceptor") {
        Ok(Accepted::Link(parent)) => (link, *parent),
        other => panic!("expected a link: {other:?}"),
    }
}

/// A bulk channel opened under `link` with a new handle, and the accepting end's.
fn open_bulk(link: &Link, pair: &Pair) -> (BulkChannel, BulkChannel) {
    let accepting = accept_one(pair);
    let bulk = link
        .open_bulk_with_cancel(None, &AttemptCancel::new())
        .expect("bulk");
    match accepting.join().expect("acceptor") {
        Ok(Accepted::Bulk(accepted)) => (bulk, accepted),
        other => panic!("expected a bulk channel: {other:?}"),
    }
}

/// One frame each way between `a` and `b`.
fn round_trip(what: &str, a: &mut BulkChannel, b: &mut BulkChannel) {
    a.writer.write_frame(StreamTag::Data, b"ping").expect(what);
    assert_eq!(
        b.reader.read_frame().expect(what).payload,
        b"ping",
        "{what}"
    );
    b.writer.write_frame(StreamTag::Data, b"pong").expect(what);
    assert_eq!(
        a.reader.read_frame().expect(what).payload,
        b"pong",
        "{what}"
    );
}

/// A cancel from another thread while the opening waits for the ACK ends it soon with
/// `Cancelled`; the ordered channel, a bulk channel opened before and a new opening all work,
/// and the link has no end raised. A cancel after an opening returned leaves its channel be.
#[test]
fn a_cancel_ends_one_bulk_opening_and_leaves_the_link() {
    let pair = pair();
    let (mut link, mut parent) = linked(&pair);
    let (mut before, mut before_peer) = open_bulk(&link, &pair);

    let cancel = AttemptCancel::new();
    let cancelled_at = CancelledAt::default();
    let holding = hold_and_cancel(&pair, &cancel, &cancelled_at);
    let result = link.open_bulk_with_cancel(None, &cancel);
    let took = since_cancel(&cancel, &cancelled_at);
    assert!(
        matches!(result, Err(HandshakeError::Cancelled)),
        "{result:?}"
    );
    assert!(
        took < SOON,
        "the opening returned {took:?} after the cancel"
    );
    let mut held = holding.join().expect("holder");
    // The cancelled channel is closed: the peer reads its end.
    let mut rest = Vec::new();
    std::io::Read::read_to_end(&mut held, &mut rest).expect("the end");

    assert!(!link.closer().is_ending(), "the link raised an end");
    let (mut reader, writer) = link.take_ordered().expect("ordered");
    let (mut peer_reader, peer_writer) = parent.take_ordered().expect("peer ordered");
    writer
        .write_frame(StreamTag::Data, b"ordered")
        .expect("write");
    assert_eq!(peer_reader.read_frame().expect("read").payload, b"ordered");
    peer_writer
        .write_frame(StreamTag::Data, b"back")
        .expect("write");
    assert_eq!(reader.read_frame().expect("read").payload, b"back");
    round_trip(
        "the bulk channel opened before",
        &mut before,
        &mut before_peer,
    );

    // A new opening with a new handle works, and cancelling its handle afterwards touches
    // nothing.
    let accepting = accept_one(&pair);
    let after_cancel = AttemptCancel::new();
    let mut after = link
        .open_bulk_with_cancel(None, &after_cancel)
        .expect("a new bulk channel");
    let mut after_peer = match accepting.join().expect("acceptor") {
        Ok(Accepted::Bulk(accepted)) => accepted,
        other => panic!("expected a bulk channel: {other:?}"),
    };
    after_cancel.cancel();
    round_trip(
        "the bulk channel whose handle was cancelled after",
        &mut after,
        &mut after_peer,
    );
    round_trip(
        "the bulk channel opened before",
        &mut before,
        &mut before_peer,
    );
    assert!(!link.closer().is_ending(), "the link raised an end");
}

/// A handle that is already cancelled gives `Cancelled` at once: no channel reaches the
/// listener (the next accepted channel is the next opening's), and on the accepting end's
/// link, which opens no bulk channels, it is still `Cancelled` and not `NotBulkCapable`.
#[test]
fn a_cancelled_handle_opens_nothing() {
    let pair = pair();
    let (link, parent) = linked(&pair);
    let cancelled = AttemptCancel::new();
    cancelled.cancel();
    let started = Instant::now();
    assert!(matches!(
        link.open_bulk_with_cancel(None, &cancelled),
        Err(HandshakeError::Cancelled)
    ));
    assert!(started.elapsed() < SOON);
    let (mut bulk, mut peer) = open_bulk(&link, &pair);
    round_trip("the next opening", &mut bulk, &mut peer);
    assert!(matches!(
        parent.open_bulk_with_cancel(None, &cancelled),
        Err(HandshakeError::Cancelled)
    ));
    assert!(matches!(
        parent.open_bulk(None),
        Err(HandshakeError::NotBulkCapable)
    ));
}

/// An endpoint whose further channels fail with `ConnectError::Cancelled` whatever the handle.
struct MoreCancelled {
    inner: Endpoint,
}

impl EndpointHandle for MoreCancelled {
    fn connect_more(&self, _cancel: &AttemptCancel) -> Result<RawChannel, ConnectError> {
        Err(ConnectError::Cancelled)
    }

    fn auth(&self) -> Option<DialAuth> {
        self.inner.auth()
    }
}

/// The two contracts of a cancelled channel open: `open_bulk` keeps the nested
/// `Connect(ConnectError::Cancelled)`, `open_bulk_with_cancel` gives `Cancelled`.
#[test]
fn an_endpoint_cancel_is_nested_for_open_bulk_and_cancelled_for_the_caller() {
    let pair = pair();
    let conn = pair
        .transport
        .connect(&(), &AttemptCancel::new())
        .expect("connect");
    let conn = Connection {
        channel: conn.channel,
        endpoint: Endpoint::new(Arc::new(MoreCancelled {
            inner: conn.endpoint,
        })),
    };
    let (link, _parent) = linked_on(conn, &pair);
    let own = link.open_bulk(None);
    assert!(
        matches!(own, Err(HandshakeError::Connect(ConnectError::Cancelled))),
        "{own:?}"
    );
    let caller = link.open_bulk_with_cancel(None, &AttemptCancel::new());
    assert!(
        matches!(caller, Err(HandshakeError::Cancelled)),
        "{caller:?}"
    );
}

/// What a [`CancelsFirst`] endpoint gives after it cancelled the handle of a further channel.
#[derive(Clone, Copy)]
enum Then {
    /// An I/O error, as an endpoint that fails on its own way out.
    Io,
    /// A memory channel of its own anyway, as an endpoint that heeds the handle late; the test
    /// keeps its peer's end in [`Opened`].
    Channel,
}

/// The channel control of a channel a [`CancelsFirst`] endpoint opened: it counts the forced
/// closes (`shutdown_and_wake`) it passes on.
struct Counting {
    inner: Arc<dyn ChannelControl>,
    forced: Arc<AtomicUsize>,
}

impl ChannelControl for Counting {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.inner.shutdown_write()
    }

    fn shutdown_and_wake(&self) -> io::Result<()> {
        self.forced.fetch_add(1, Ordering::SeqCst);
        self.inner.shutdown_and_wake()
    }
}

/// One half of a channel whose reader and writer share it. A read holds it, so it serves only
/// a channel the opening refuses before its handshake.
struct Shared(Arc<Mutex<RawChannel>>);

impl Read for Shared {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.lock().expect("channel").read(buf)
    }
}

impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("channel").write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.lock().expect("channel").flush()
    }
}

/// The channels a [`CancelsFirst`] endpoint opened: each one's peer end and how many forced
/// closes its own end took.
#[derive(Default)]
struct Opened(Mutex<Vec<(RawChannel, Arc<AtomicUsize>)>>);

impl Opened {
    /// A memory channel whose peer end is kept here.
    fn open(&self) -> RawChannel {
        let (near, peer) = memory_channel_pair();
        let forced = Arc::new(AtomicUsize::new(0));
        let control = Arc::new(Counting {
            inner: near.control(),
            forced: Arc::clone(&forced),
        });
        let near = Arc::new(Mutex::new(near));
        self.0.lock().expect("opened").push((peer, forced));
        RawChannel::new(
            Box::new(Shared(Arc::clone(&near))),
            Box::new(Shared(near)),
            control,
            TransportKind::Memory,
        )
    }
}

/// An endpoint that cancels the handle each further channel open is given (while `cancels`
/// is set) and then gives what `then` says.
struct CancelsFirst {
    inner: Endpoint,
    then: Then,
    cancels: Arc<AtomicBool>,
    opened: Arc<Opened>,
}

impl EndpointHandle for CancelsFirst {
    fn connect_more(&self, cancel: &AttemptCancel) -> Result<RawChannel, ConnectError> {
        if self.cancels.load(Ordering::SeqCst) {
            cancel.cancel();
        }
        match self.then {
            Then::Io => Err(ConnectError::Io(std::io::Error::other(
                "the endpoint failed",
            ))),
            Then::Channel => Ok(self.opened.open()),
        }
    }

    fn auth(&self) -> Option<DialAuth> {
        self.inner.auth()
    }
}

/// A dialer's link over a [`CancelsFirst`] endpoint that keeps what it opens in `opened`, and
/// the accepting end's.
fn linked_cancelling(
    pair: &Pair,
    then: Then,
    cancels: &Arc<AtomicBool>,
    opened: &Arc<Opened>,
) -> (Link, Link) {
    let conn = pair
        .transport
        .connect(&(), &AttemptCancel::new())
        .expect("connect");
    let conn = Connection {
        channel: conn.channel,
        endpoint: Endpoint::new(Arc::new(CancelsFirst {
            inner: conn.endpoint,
            then,
            cancels: Arc::clone(cancels),
            opened: Arc::clone(opened),
        })),
    };
    linked_on(conn, pair)
}

/// An endpoint that cancelled the caller's handle and then failed with an I/O error: the
/// caller's opening was cancelled, so it gets `Cancelled`; `open_bulk`, whose own handle the
/// endpoint cancelled the same way, keeps the endpoint's error.
#[test]
fn an_endpoint_error_after_the_handle_was_cancelled_is_cancelled() {
    let pair = pair();
    let cancels = Arc::new(AtomicBool::new(true));
    let (link, _parent) = linked_cancelling(&pair, Then::Io, &cancels, &Arc::default());
    let caller = link.open_bulk_with_cancel(None, &AttemptCancel::new());
    assert!(
        matches!(caller, Err(HandshakeError::Cancelled)),
        "{caller:?}"
    );
    let own = link.open_bulk(None);
    assert!(
        matches!(own, Err(HandshakeError::Connect(ConnectError::Io(_)))),
        "{own:?}"
    );
}

/// The endpoint opened `n` channels, the opening forced the last one closed, and its peer
/// reads its end, not a timeout. A dropped channel would end the same way without the forced
/// close, so the count tells them apart.
fn assert_forced_closed(opened: &Opened, n: usize) {
    let mut opened = opened.0.lock().expect("opened");
    assert_eq!(opened.len(), n, "the channels the endpoint opened");
    let (channel, forced) = opened.last_mut().expect("a channel");
    assert!(
        forced.load(Ordering::SeqCst) > 0,
        "the opening dropped the refused channel without forcing it closed"
    );
    channel
        .control()
        .set_read_timeout(Some(SOON))
        .expect("read timeout");
    match channel.read(&mut [0; 1]) {
        Ok(0) => {}
        Ok(n) => panic!("the channel carried {n} bytes"),
        Err(error) => assert!(
            !matches!(
                error.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ),
            "the channel stayed open: {error:?}"
        ),
    }
}

/// The parent link ended, and the endpoint hands out a channel anyway: the parent refuses it,
/// the opening forces it closed, and the outcome is `ParentEnded`. If the endpoint cancelled
/// the caller's handle first, the outcome is `Cancelled`, and the channel is closed the same
/// way.
#[test]
fn a_cancel_with_a_channel_for_an_ended_parent_is_cancelled() {
    let pair = pair();
    let cancels = Arc::new(AtomicBool::new(false));
    let opened = Arc::new(Opened::default());
    let (link, _parent) = linked_cancelling(&pair, Then::Channel, &cancels, &opened);
    link.closer().force_close(EndReason::Forced);

    let ended = link.open_bulk_with_cancel(None, &AttemptCancel::new());
    assert!(
        matches!(ended, Err(HandshakeError::ParentEnded)),
        "{ended:?}"
    );
    assert_forced_closed(&opened, 1);

    cancels.store(true, Ordering::SeqCst);
    let cancelled = link.open_bulk_with_cancel(None, &AttemptCancel::new());
    assert!(
        matches!(cancelled, Err(HandshakeError::Cancelled)),
        "{cancelled:?}"
    );
    assert_forced_closed(&opened, 2);
}
