//! The order of a caller's bulk opening against its cancel around the step that takes the
//! channel out of the attempt, held by the test hooks of `dial_bulk` on the memory transport
//! (docs/design/transport.md "시도 취소, 닫기, 회수"): a cancel before that step wins over a
//! handshake that succeeded or failed, and one after it leaves the settled outcome.

use std::cell::RefCell;
use std::rc::Rc;
use std::str::FromStr;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tasty_net_frame::{ReadFailure, StreamTag};
use tasty_net_identity::{ConnectionToken, DeviceKey};

use crate::cancel::AttemptCancel;
use crate::domain::{AttachRequest, BulkRequest, DomainAccept, DomainPolicy, DomainReject};
use crate::handshake::{
    AcceptConfig, Accepted, BEFORE_BULK_RELEASE, BULK_ACK_OK, DialConfig, accept_handshake,
    dial_handshake, read_first_line,
};
use crate::link::{Link, LinkTimeouts};
use crate::memory::{MemoryListener, MemoryTransport, memory_transport};
use crate::reject::HandshakeError;
use crate::role::Holder;
use crate::transport::{Connection, DialAuth, Listener, Transport};
use crate::wire::MAX_HANDSHAKE_LINE;

/// Long enough that an opening that ends well before it was not ended by a timeout.
const HANDSHAKE: Duration = Duration::from_secs(30);
const SOON: Duration = Duration::from_secs(5);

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
        accept: AcceptConfig::new(
            DeviceKey::from_seed([2; 32]),
            "acceptor-1",
            Some(token()),
            Arc::new(TakesAll),
        )
        .expect("instance ID")
        .with_timeouts(timeouts()),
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

/// The dialer's attach link over `conn` and the accepting end's.
fn linked_on(conn: Connection, pair: &Pair) -> (Link, Link) {
    let accepting = accept_one(pair);
    let dial = DialConfig::new(DeviceKey::from_seed([1; 32]), "dialer-1")
        .expect("instance ID")
        .with_timeouts(timeouts());
    let link =
        dial_handshake(conn, &dial, Holder::Dialer, None, &AttemptCancel::new()).expect("attach");
    match accepting.join().expect("acceptor") {
        Ok(Accepted::Link(parent)) => (link, *parent),
        other => panic!("expected a link: {other:?}"),
    }
}

fn connect(pair: &Pair) -> Connection {
    pair.transport
        .connect(&(), &AttemptCancel::new())
        .expect("connect")
}

/// One frame each way on the ordered channels of `link` and `parent`.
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

/// A cancel after the ACK was read and before the opening took its channel out of the attempt
/// wins: `Cancelled`, no bulk channel for the caller, the accepting end's bulk channel reads
/// the peer's close (not a timeout), and the link's ordered channel still carries frames both
/// ways. The hook takes the accepting end's outcome and the dialer's ACK before it cancels, so
/// both ends saw a successful handshake and the accepted channel was open until the cancel.
#[test]
fn a_cancel_after_a_successful_handshake_and_before_the_release_is_cancelled() {
    let pair = pair();
    let (mut link, mut parent) = linked_on(connect(&pair), &pair);
    let accepting = accept_one(&pair);
    let cancel = AttemptCancel::new();
    let outcome: Rc<RefCell<Option<Result<Accepted, HandshakeError>>>> = Rc::default();
    let ack_ok: Rc<RefCell<Option<bool>>> = Rc::default();
    {
        let cancel = cancel.clone();
        let outcome = Rc::clone(&outcome);
        let ack_ok = Rc::clone(&ack_ok);
        BULK_ACK_OK.with(|ok| ok.set(None));
        BEFORE_BULK_RELEASE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                *outcome.borrow_mut() = Some(accepting.join().expect("acceptor"));
                *ack_ok.borrow_mut() = BULK_ACK_OK.with(std::cell::Cell::get);
                cancel.cancel();
            }));
        });
    }
    let result = link.open_bulk_with_cancel(None, &cancel);
    assert!(
        matches!(result, Err(HandshakeError::Cancelled)),
        "{result:?}"
    );
    assert_eq!(
        *ack_ok.borrow(),
        Some(true),
        "the dialer's ACK before the cancel"
    );
    let outcome = outcome.borrow_mut().take().expect("the hook ran");
    let mut accepted = match outcome {
        Ok(Accepted::Bulk(accepted)) => accepted,
        other => panic!("expected a bulk channel: {other:?}"),
    };
    match accepted.reader.read_frame() {
        Err(error) => assert_eq!(error.failure(), ReadFailure::PeerClosed, "{error:?}"),
        Ok(frame) => panic!("the accepted bulk channel read {frame:?}"),
    }
    assert!(!link.closer.is_ending(), "the link raised an end");
    ordered_round_trip(&mut link, &mut parent);
}

#[cfg(feature = "ssh")]
mod verdict {
    use tasty_net_ssh::ListenerVerdict;

    use std::cell::Cell;
    use std::rc::Rc;

    use super::*;
    use crate::channel::RawChannel;
    use crate::handshake::{AFTER_BULK_RELEASE, EXPLAINED};
    use crate::transport::{ConnectError, Endpoint, EndpointHandle};

    /// The memory endpoint whose further channels carry a listener verdict that has a channel
    /// connect failure on record, as a tunnel channel without a connection of its own does.
    struct Verdicted {
        inner: Endpoint,
    }

    impl EndpointHandle for Verdicted {
        fn connect_more(&self, cancel: &AttemptCancel) -> Result<RawChannel, ConnectError> {
            let verdict = ListenerVerdict::with_observation(4321, true);
            Ok(self.inner.connect_more(cancel)?.with_verdict(verdict))
        }

        fn auth(&self) -> Option<DialAuth> {
            self.inner.auth()
        }
    }

    /// A link whose bulk channels carry the verdict, and a peer that reads the next bulk
    /// opening's message 1 and closes its channel without an ACK.
    fn closing_peer() -> (Link, Link, JoinHandle<()>, Pair) {
        let pair = pair();
        let conn = connect(&pair);
        let conn = Connection {
            channel: conn.channel,
            endpoint: Endpoint::new(Arc::new(Verdicted {
                inner: conn.endpoint,
            })),
        };
        let (link, parent) = linked_on(conn, &pair);
        let listener = Arc::clone(&pair.listener);
        let closing = std::thread::spawn(move || {
            let mut channel = listener.accept().expect("accept");
            read_first_line(&mut channel, MAX_HANDSHAKE_LINE, Instant::now() + SOON)
                .expect("message 1");
        });
        (link, parent, closing, pair)
    }

    /// How many failures the listener verdict took on this thread so far.
    fn explained() -> u32 {
        EXPLAINED.with(Cell::get)
    }

    /// The peer closed the channel during the handshake and the verdict would explain it as
    /// an absent listener; a cancel before the release wins, so the outcome is `Cancelled`,
    /// not the explained error, and the verdict is not asked at all (asked first, it could
    /// hold the cancelled opening for the verdict grace).
    #[test]
    fn a_cancel_before_the_release_comes_before_the_listener_verdict() {
        let (link, _parent, closing, _pair) = closing_peer();
        let cancel = AttemptCancel::new();
        {
            let cancel = cancel.clone();
            BEFORE_BULK_RELEASE.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || cancel.cancel()));
            });
        }
        let before = explained();
        let result = link.open_bulk_with_cancel(None, &cancel);
        closing.join().expect("peer");
        assert!(
            matches!(result, Err(HandshakeError::Cancelled)),
            "{result:?}"
        );
        assert_eq!(explained() - before, 0, "the verdict was asked");
    }

    /// The same failure with the cancel after the release: the error was settled first, and
    /// the verdict still explains it. The verdict is asked once, after the release.
    #[test]
    fn a_cancel_after_the_release_keeps_the_explained_error() {
        let (link, _parent, closing, _pair) = closing_peer();
        let cancel = AttemptCancel::new();
        let before = explained();
        let at_release: Rc<Cell<Option<u32>>> = Rc::default();
        {
            let cancel = cancel.clone();
            let at_release = Rc::clone(&at_release);
            AFTER_BULK_RELEASE.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    at_release.set(Some(explained() - before));
                    cancel.cancel();
                }));
            });
        }
        let result = link.open_bulk_with_cancel(None, &cancel);
        closing.join().expect("peer");
        assert!(
            matches!(result, Err(HandshakeError::RemoteListenerAbsent(_))),
            "{result:?}"
        );
        assert_eq!(
            at_release.get(),
            Some(0),
            "the verdict was asked before the release"
        );
        assert_eq!(explained() - before, 1, "the verdict was not asked once");
    }
}
