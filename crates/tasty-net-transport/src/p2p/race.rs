//! The order of a connection's thread against a failed first handshake, held by test hooks
//! (docs/design/transport.md "연결 공유의 시작"): two real P2P endpoints on loopback OS sockets
//! and a rendezvous server in this process.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tasty_net_identity::DeviceKey;
use tasty_net_p2p::{EndpointPhase, P2pEndpoint};

use super::stream::AFTER_HALVES_DROPPED;
use super::wait_tests::{PATIENCE, Refuse, endpoint_polling, key, rendezvous};
use super::{P2pListener, P2pTransport};
use crate::cancel::AttemptCancel;
use crate::connection_table::{Cause, ConnectionEvent, ConnectionState, ConnectionTable};
use crate::handshake::{AcceptConfig, DialConfig, dial_handshake};
use crate::link::LinkTimeouts;
use crate::reject::{HandshakeError, RejectReason};
use crate::role::Holder;
use crate::transport::{ConnectError, Transport};

/// A P2P endpoint of key `seed` on `server` that takes `peer`, whose connection threads wake
/// every 100 ms.
fn endpoint(server: tasty_net_p2p::RendezvousServer, seed: u8, peer: &DeviceKey) -> P2pEndpoint {
    endpoint_polling(server, seed, peer, Duration::from_millis(100))
}

/// The first stream of a new connection is refused; after the dialer's channel gave its place
/// back, and before the handshake notes the refusal, the dialer's connection thread runs a
/// whole round (or, if the release had closed the connection, ends the entry). The entry still
/// ends with the refusal: the attempt holds the connection until the cause is noted, so no
/// round of the connection's thread ends the entry before it. The hook waits for the end of the
/// place's drop and sees the entry not yet ended; the entry's one `disconnected` transition, in
/// its history and in the table's events, has the refusal as its cause.
#[test]
fn a_round_of_the_connection_thread_before_the_cause_is_noted_keeps_the_refusal() {
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let (server, info) = rendezvous(&rt);
    let (ka, kb) = (key(200), key(201));
    let a = endpoint(info, 200, &kb);
    let b = endpoint(info, 201, &ka);
    let timeouts = LinkTimeouts {
        drain_cap: Duration::from_millis(500),
        ..LinkTimeouts::default()
    };
    let listener = P2pListener::new(
        b.clone(),
        AcceptConfig::new(kb, "acceptor-201", None, Arc::new(Refuse))
            .expect("instance ID")
            .with_timeouts(timeouts),
    )
    .expect("listener");
    let stop = Arc::new(AtomicBool::new(false));
    let accepting = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut served = Vec::new();
            while !stop.load(Ordering::SeqCst) {
                if let Ok(inbound) = listener.accept_timeout(Some(Duration::from_millis(100))) {
                    served.push(std::thread::spawn(move || {
                        drop(inbound.handshake(&AttemptCancel::new()));
                    }));
                }
            }
            for thread in served {
                thread.join().expect("a refusing handshake");
            }
        })
    };
    let table = ConnectionTable::default();
    let transport = P2pTransport::new(a.clone()).with_connections(table.clone());
    let started = Instant::now();
    while b.status().state != EndpointPhase::Registered {
        assert!(started.elapsed() < PATIENCE, "b's registration");
        std::thread::sleep(Duration::from_millis(50));
    }
    let cancel = AttemptCancel::new();
    let conn = loop {
        match transport.connect(&b.id(), &cancel) {
            Ok(conn) => break conn,
            Err(ConnectError::P2p(_)) if started.elapsed() < PATIENCE => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => panic!("connect: {error:?}"),
        }
    };
    let entry = table.connections().last().cloned().expect("the entry");
    // The hook runs on this thread, where the handshake drops its refused channel, before the
    // handshake notes the refusal: it waits for the end of the place's drop and a round of the
    // connection's thread after it, and keeps what the entry showed then.
    let watched = Arc::new(Mutex::new(None));
    {
        let watched = Arc::clone(&watched);
        let table = table.clone();
        AFTER_HALVES_DROPPED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |stream, conn| {
                let seen = conn.wait_watched_after_release(|| stream.released(), PATIENCE);
                let before_note = table.connection(entry.id).expect("the entry");
                *watched.lock().expect("watched") = Some((seen, before_note));
            }));
        });
    }
    let dial = DialConfig::new(ka, "dialer-200")
        .expect("instance ID")
        .with_timeouts(timeouts);
    let refused = dial_handshake(conn, &dial, Holder::Dialer, None, &cancel);
    assert!(
        matches!(
            &refused,
            Err(HandshakeError::Rejected {
                reason: RejectReason::Domain,
                ..
            })
        ),
        "{refused:?}"
    );
    let (seen, before_note) = watched
        .lock()
        .expect("watched")
        .take()
        .expect("the hook ran");
    assert!(
        seen,
        "the connection's thread ran a round after the release: {before_note:#?}"
    );
    // The round after the release did not end the entry before the cause was noted.
    assert_ne!(
        before_note.state,
        ConnectionState::Disconnected,
        "{before_note:#?}"
    );
    let deadline = Instant::now() + PATIENCE;
    let ended = loop {
        let now = table.connection(entry.id).expect("the entry is kept");
        if now.state == ConnectionState::Disconnected {
            break now;
        }
        assert!(Instant::now() < deadline, "the entry's end: {now:#?}");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        matches!(
            &ended.last_cause,
            Some(Cause::Rejected(RejectReason::Domain))
        ),
        "{:#?}",
        ended
    );
    // The entry's one end, in its history and in the table's events, has the refusal as its
    // cause (a later note can change the last cause, not these).
    let refused = Some(Cause::Rejected(RejectReason::Domain));
    let ends: Vec<_> = ended
        .history
        .iter()
        .filter(|h| h.state == ConnectionState::Disconnected)
        .map(|h| h.cause.clone())
        .collect();
    assert_eq!(ends, vec![refused.clone()], "{:#?}", ended.history);
    let events: Vec<_> = table
        .events()
        .into_iter()
        .filter_map(|event| match event {
            ConnectionEvent::Transition { id, entry: change }
                if id == entry.id && change.state == ConnectionState::Disconnected =>
            {
                Some(change.cause)
            }
            _ => None,
        })
        .collect();
    assert_eq!(events, vec![refused], "the entry's end events");
    a.close();
    b.close();
    stop.store(true, Ordering::SeqCst);
    accepting.join().expect("the accepting thread");
    rt.block_on(server.shutdown());
}
