//! A caller's bulk opening on a shared QUIC connection ended by its cancel
//! (docs/design/transport.md "시도 취소, 닫기, 회수"): the opening's stream is reset, not
//! finished, and the connection, its ordered stream and the bulk channels already open stay;
//! an opening that waits for a stream ends with the cancel.
//! Two real P2P endpoints on loopback OS sockets and a rendezvous server in this process; the
//! accepting side plays the bulk channels by hand.

use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tasty_net_frame::{StreamTag, write_frame};
use tasty_net_p2p::settings::Value;
use tasty_net_p2p::{EndpointPhase, P2pCancel, P2pEndpoint};
use tasty_net_rendezvous::server::Server;

use super::stream::OPEN_SIGNAL;
use super::wait_tests::{PATIENCE, endpoint_polling, endpoint_polling_set, key, rendezvous};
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
        Self::start_set(seed, &[])
    }

    /// [`Held::start`] with `b_settings` set on the accepting side's endpoint.
    fn start_set(seed: u8, b_settings: &[(&str, Value)]) -> (Self, Link, Link) {
        let rt = tokio::runtime::Runtime::new().expect("runtime");
        let (server, info) = rendezvous(&rt);
        let (ka, kb) = (key(seed), key(seed + 1));
        let poll = Duration::from_millis(100);
        let a = endpoint_polling(info, seed, &kb, poll);
        let b = endpoint_polling_set(info, seed + 1, &ka, poll, b_settings);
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

/// Whether a call waits with `signal`. `tasty-net-p2p` registers the call's wake-up with the
/// signal's `tokio::sync::Notify` in the wait's first poll, after the call checked the signal
/// on entry. Read from the signal's `Debug`, where that `Notify`'s state has `WAITING` (1) in
/// its low two bits while a wake-up is registered; a `Debug` without the state fails the test.
fn waits_with(signal: &P2pCancel) -> bool {
    let shown = format!("{signal:?}");
    let state = shown
        .split_once("Notify { state: ")
        .and_then(|(_, rest)| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|digits| digits.parse::<usize>().ok())
        .unwrap_or_else(|| panic!("no Notify state in the signal's Debug: {shown}"));
    state & 0b11 == 1
}

/// A bulk opening that waits for a stream on a shared connection where the peer allows no
/// more streams ends with the caller's cancel as `Cancelled`, and the ordered stream and the
/// bulk channel opened before keep carrying frames. The cancel comes only once the stream open
/// waits with its signal, past its check of the signal on entry.
///
/// This test covers the adapter's wiring: the opening's own signal is registered with the
/// caller's cancel, and the open waits with it past the entry check. That the signal wakes a
/// wait already pending (`notify_waiters`) is `tasty-net-p2p`'s, and its own test
/// `a_signal_set_while_a_stream_open_waits_ends_it` sets the signal only after the wait's first
/// pending poll; the registered waiter seen here may come a moment before that poll.
#[test]
fn a_cancel_ends_a_bulk_openings_wait_for_a_stream() {
    // `a` may open two streams at a time to `b`: the ordered one and one bulk channel.
    let (held, link, mut parent) =
        Held::start_set(214, &[("quic.max_bidi_streams", Value::Count(2))]);
    // The bulk channel to keep takes the second stream. Its opening runs on a thread of its own
    // and is waited for within a bound: if no stream is free it would wait without one, and
    // the endpoints `held` closes as the test fails end that wait.
    let (mut before, mut before_peer, link) = {
        let accepting = held.next(|inbound| inbound.handshake(&AttemptCancel::new()));
        let (opened_tx, opened) = mpsc::channel();
        std::thread::spawn(move || {
            let bulk = link.open_bulk_with_cancel(None, &AttemptCancel::new());
            let _sent = opened_tx.send((bulk, link));
        });
        let (bulk, link) = opened
            .recv_timeout(PATIENCE)
            .expect("the bulk channel to keep did not open in time");
        let bulk = bulk.expect("the bulk channel to keep");
        match accepting.join().expect("acceptor") {
            Ok(Accepted::Bulk(accepted)) => (bulk, accepted, link),
            other => panic!("expected a bulk channel: {other:?}"),
        }
    };
    let cancel = AttemptCancel::new();
    let (signal_tx, signal) = mpsc::channel();
    let (done_tx, done) = mpsc::channel();
    {
        let cancel = cancel.clone();
        // Not joined: if the cancel does not end the wait it never returns, and the test fails
        // below instead.
        std::thread::spawn(move || {
            OPEN_SIGNAL.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move |signal: &P2pCancel| {
                    signal_tx.send(signal.clone()).expect("the open's signal");
                }));
            });
            let result = link.open_bulk_with_cancel(None, &cancel).map(drop);
            let _sent = done_tx.send((result, link));
        });
    }
    let signal = signal
        .recv_timeout(PATIENCE)
        .expect("the bulk opening's stream open");
    let started = Instant::now();
    while !waits_with(&signal) {
        assert!(
            started.elapsed() < PATIENCE,
            "the stream open did not wait with its signal"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        done.try_recv().is_err(),
        "the bulk opening returned while its stream open waited"
    );
    cancel.cancel();
    let mut link = match done.recv_timeout(PATIENCE) {
        Ok((Err(HandshakeError::Cancelled), link)) => link,
        Ok((other, _)) => panic!("expected a cancel, got {other:?}"),
        Err(_) => panic!("the cancel did not end the bulk opening's wait for a stream"),
    };
    round_trip(
        "the bulk channel opened before",
        &mut before,
        &mut before_peer,
    );
    ordered_round_trip(&mut link, &mut parent);
    assert_eq!(held.bulk_channels(), 1);
}
