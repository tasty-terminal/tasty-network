//! A caller's bulk opening on a shared QUIC connection ended by its cancel
//! (docs/design/transport.md "시도 취소, 닫기, 회수"): the opening's stream is reset, not
//! finished, and the connection, its ordered stream and the bulk channels already open stay.
//! Two real P2P endpoints on loopback OS sockets and a rendezvous server in this process; the
//! accepting side plays the bulk channels by hand.

use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tasty_net_frame::{StreamTag, write_frame};
use tasty_net_p2p::{EndpointPhase, P2pEndpoint};
use tasty_net_rendezvous::server::Server;

use super::wait_tests::{PATIENCE, endpoint_polling, key, rendezvous};
use super::{P2pInbound, P2pListener, P2pTransport};
use crate::cancel::{AFTER_LIST_TAKEN, AttemptCancel};
use crate::channel::RawChannel;
use crate::connection_table::{ConnectionState, ConnectionTable};
use crate::domain::{AttachRequest, BulkRequest, DomainAccept, DomainPolicy, DomainReject};
use crate::handshake::{
    AcceptConfig, Accepted, BEFORE_BULK_RELEASE, DialConfig, dial_handshake, read_first_line,
};
use crate::link::{BulkChannel, Link, LinkTimeouts};
use crate::reject::HandshakeError;
use crate::role::Holder;
use crate::transport::{ConnectError, Transport};
use crate::wire::MAX_HANDSHAKE_LINE;

/// Long enough that an opening that ends well before it was not ended by a timeout.
const HANDSHAKE: Duration = Duration::from_secs(30);
const SOON: Duration = Duration::from_secs(5);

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
}

/// Two paired endpoints with a link from `a` to `b`. Every channel `b` accepts after the
/// link's goes to the test.
struct Held {
    server: Option<Server>,
    a: P2pEndpoint,
    b: P2pEndpoint,
    /// The dialer's connection table.
    table: ConnectionTable,
    inbound: Arc<Mutex<mpsc::Receiver<P2pInbound>>>,
    stop: Arc<AtomicBool>,
    accepting: Option<JoinHandle<()>>,
    rt: tokio::runtime::Runtime,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.a.close();
        self.b.close();
        self.stop.store(true, Ordering::SeqCst);
        if let Some(accepting) = self.accepting.take() {
            drop(accepting.join());
        }
        if let Some(server) = self.server.take() {
            self.rt.block_on(server.shutdown());
        }
    }
}

impl Held {
    /// The endpoints, the dialer's link and the accepting side's.
    fn start(seed: u8) -> (Self, Link, Link) {
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let (server, info) = rendezvous(&rt);
        let (ka, kb) = (key(seed), key(seed + 1));
        let poll = Duration::from_millis(100);
        let a = endpoint_polling(info, seed, &kb, poll);
        let b = endpoint_polling(info, seed + 1, &ka, poll);
        let listener = P2pListener::new(
            b.clone(),
            AcceptConfig::new(kb, "acceptor", None, Arc::new(TakesAll))
                .expect("instance ID")
                .with_timeouts(timeouts()),
        )
        .expect("listener");
        let stop = Arc::new(AtomicBool::new(false));
        let (inbound_tx, inbound) = mpsc::channel();
        let accepting = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    if let Ok(inbound) = listener.accept_timeout(Some(poll)) {
                        drop(inbound_tx.send(inbound));
                    }
                }
            })
        };
        let table = ConnectionTable::default();
        let held = Self {
            server: Some(server),
            a,
            b,
            table: table.clone(),
            inbound: Arc::new(Mutex::new(inbound)),
            stop,
            accepting: Some(accepting),
            rt,
        };
        let transport = P2pTransport::new(held.a.clone()).with_connections(table);
        let started = Instant::now();
        while held.b.status().state != EndpointPhase::Registered {
            assert!(started.elapsed() < PATIENCE, "b's registration");
            std::thread::sleep(Duration::from_millis(50));
        }
        let cancel = AttemptCancel::new();
        let conn = loop {
            match transport.connect(&held.b.id(), &cancel) {
                Ok(conn) => break conn,
                Err(ConnectError::P2p(_)) if started.elapsed() < PATIENCE => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(error) => panic!("connect: {error:?}"),
            }
        };
        let accepting = held.next(|inbound| inbound.handshake(&AttemptCancel::new()));
        let dial = DialConfig::new(ka, "dialer")
            .expect("instance ID")
            .with_timeouts(timeouts());
        let link = dial_handshake(conn, &dial, Holder::Dialer, None, &cancel).expect("attach");
        let parent = match accepting.join().expect("acceptor") {
            Ok(Accepted::Link(parent)) => *parent,
            other => panic!("expected a link: {other:?}"),
        };
        (held, link, parent)
    }

    /// Runs `then` on the next channel `b` accepts, on its own thread.
    fn next<T: Send + 'static>(
        &self,
        then: impl FnOnce(P2pInbound) -> T + Send + 'static,
    ) -> JoinHandle<T> {
        let inbound = Arc::clone(&self.inbound);
        std::thread::spawn(move || {
            let next = inbound
                .lock()
                .expect("inbound")
                .recv_timeout(PATIENCE)
                .expect("a channel");
            then(next)
        })
    }

    /// The next accepted channel, held without the handshake: its message 1 is read, `then`
    /// runs on it and the channel is handed back.
    fn hold(&self, then: impl FnOnce(&mut RawChannel) + Send + 'static) -> JoinHandle<RawChannel> {
        self.next(|inbound| {
            let mut channel = inbound.into_channel();
            read_first_line(&mut channel, MAX_HANDSHAKE_LINE, Instant::now() + SOON)
                .expect("message 1");
            then(&mut channel);
            channel
        })
    }

    /// The bulk channels the dialer's entry counts.
    fn bulk_channels(&self) -> u64 {
        let live: Vec<_> = self
            .table
            .connections()
            .into_iter()
            .filter(|entry| entry.state != ConnectionState::Disconnected)
            .collect();
        assert_eq!(live.len(), 1, "{live:#?}");
        live[0].bulk_channels
    }
}

/// A bulk channel opened under `link` with a new handle, and the accepting side's.
fn open_bulk(held: &Held, link: &Link) -> (BulkChannel, BulkChannel) {
    let accepting = held.next(|inbound| inbound.handshake(&AttemptCancel::new()));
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

/// One frame each way on the ordered streams of `link` and `parent`.
fn ordered_round_trip(link: &mut Link, parent: &mut Link) {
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
}

/// How the held stream's read ends: it must be the dialer's reset, not a finished stream.
fn assert_reset(channel: &mut RawChannel) {
    channel
        .control()
        .set_read_timeout(Some(PATIENCE))
        .expect("read timeout");
    let mut rest = Vec::new();
    match channel.read_to_end(&mut rest) {
        Err(error) => assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{error:?}"),
        Ok(n) => panic!("the stream was finished ({n} bytes), not reset"),
    }
}

/// A cancel while the opening waits for the ACK on the shared connection ends it soon with
/// `Cancelled` and resets its stream; the ordered stream and a bulk channel opened before keep
/// carrying frames, and the dialer's entry counts no new bulk channel. A cancel after an
/// opening returned leaves its channel be.
#[test]
fn a_cancel_resets_only_its_bulk_stream_on_a_shared_connection() {
    let (held, mut link, mut parent) = Held::start(210);
    let (mut before, mut before_peer) = open_bulk(&held, &link);
    assert_eq!(held.bulk_channels(), 1);

    let cancel = AttemptCancel::new();
    // When the peer cancelled: the time to return counts from there.
    let cancelled_at: Arc<Mutex<Option<Instant>>> = Arc::default();
    let holding = {
        let cancel = cancel.clone();
        let cancelled_at = Arc::clone(&cancelled_at);
        held.hold(move |_| {
            *cancelled_at.lock().expect("cancelled at") = Some(Instant::now());
            cancel.cancel();
        })
    };
    let result = link.open_bulk_with_cancel(None, &cancel);
    let returned = Instant::now();
    assert!(
        cancel.is_cancelled(),
        "the opening returned before the peer cancelled"
    );
    let at = cancelled_at
        .lock()
        .expect("cancelled at")
        .expect("the peer cancelled");
    let took = returned
        .checked_duration_since(at)
        .expect("the opening returned before the peer cancelled");
    assert!(
        matches!(result, Err(HandshakeError::Cancelled)),
        "{result:?}"
    );
    assert!(
        took < SOON,
        "the opening returned {took:?} after the cancel"
    );
    assert_reset(&mut holding.join().expect("holder"));

    round_trip(
        "the bulk channel opened before",
        &mut before,
        &mut before_peer,
    );
    assert_eq!(held.bulk_channels(), 1);

    let after_cancel = AttemptCancel::new();
    let accepting = held.next(|inbound| inbound.handshake(&AttemptCancel::new()));
    let mut after = link
        .open_bulk_with_cancel(None, &after_cancel)
        .expect("a new bulk channel");
    let mut after_peer = match accepting.join().expect("acceptor") {
        Ok(Accepted::Bulk(accepted)) => accepted,
        other => panic!("expected a bulk channel: {other:?}"),
    };
    after_cancel.cancel();
    round_trip(
        "the bulk channel whose handle was cancelled",
        &mut after,
        &mut after_peer,
    );
    ordered_round_trip(&mut link, &mut parent);
    assert_eq!(held.bulk_channels(), 2);
}

/// The handshake failed (the accepting side sent a frame other than Control), and then the
/// cancel took the attempt's resources but has not closed them yet when the opening takes its
/// channel out of the attempt. The cancel came first, so the opening returns `Cancelled` and
/// resets the stream itself: the held stream's read ends with a reset while the cancel is
/// still held, not with the finish a plain drop would give.
#[test]
fn a_cancel_that_took_the_list_first_resets_a_failed_opening() {
    let (held, mut link, mut parent) = Held::start(212);
    let holding = held.hold(|channel| {
        write_frame(channel, StreamTag::Data, b"not control").expect("a data frame");
    });
    let cancel = AttemptCancel::new();
    let (start_tx, start) = mpsc::channel::<()>();
    let (taken_tx, taken) = mpsc::channel::<()>();
    let (go_tx, go) = mpsc::channel::<()>();
    let cancelling = {
        let cancel = cancel.clone();
        std::thread::spawn(move || {
            start.recv_timeout(PATIENCE).expect("the opening's release");
            AFTER_LIST_TAKEN.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    taken_tx.send(()).expect("taken");
                    go.recv_timeout(PATIENCE).expect("go on");
                }));
            });
            cancel.cancel();
        })
    };
    BEFORE_BULK_RELEASE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || {
            start_tx.send(()).expect("start");
            taken
                .recv_timeout(PATIENCE)
                .expect("the cancel took the list");
        }));
    });
    let result = link.open_bulk_with_cancel(None, &cancel);
    assert!(
        matches!(result, Err(HandshakeError::Cancelled)),
        "{result:?}"
    );
    assert_reset(&mut holding.join().expect("holder"));
    go_tx.send(()).expect("go");
    cancelling.join().expect("the cancelling thread");
    ordered_round_trip(&mut link, &mut parent);
    assert_eq!(held.bulk_channels(), 0);
}
