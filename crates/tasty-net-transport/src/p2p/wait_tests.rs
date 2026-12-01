//! Waits that a test hook holds until a thread is in them: a listener's drop against its
//! accept thread's wait for a connection. Real P2P endpoints on loopback OS sockets and a
//! rendezvous server in this process. The helpers here serve the other test modules of the
//! adapter too.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use tasty_net_identity::DeviceKey;
use tasty_net_p2p::settings::Value;
use tasty_net_p2p::{P2pConfig, P2pEndpoint, PairingList, RendezvousServer};
use tasty_net_rendezvous::server::{Server, ServerConfig};
use tasty_net_rendezvous::settings::{ServerSettings, Value as ServerValue};

use super::P2pListener;
use crate::domain::{AttachRequest, BulkRequest, DomainAccept, DomainPolicy, DomainReject};
use crate::handshake::AcceptConfig;

/// How long a step waits for something that comes in well under a second on loopback.
pub(super) const PATIENCE: Duration = Duration::from_secs(20);

/// Refuses every attach.
pub(super) struct Refuse;

impl DomainPolicy for Refuse {
    fn accept_attach(&self, _request: &AttachRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Err(DomainReject::new("test_refused"))
    }

    fn accept_bulk(&self, _request: &BulkRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Err(DomainReject::new("test_refused"))
    }
}

pub(super) fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed([seed; 32])
}

/// A P2P endpoint of key `seed` on `server` that takes `peer`, with `path.poll_interval` =
/// `poll`.
pub(super) fn endpoint_polling(
    server: RendezvousServer,
    seed: u8,
    peer: &DeviceKey,
    poll: Duration,
) -> P2pEndpoint {
    endpoint_polling_set(server, seed, peer, poll, &[])
}

/// [`endpoint_polling`] with `settings` set after the poll interval.
pub(super) fn endpoint_polling_set(
    server: RendezvousServer,
    seed: u8,
    peer: &DeviceKey,
    poll: Duration,
    settings: &[(&str, Value)],
) -> P2pEndpoint {
    let pairing = Arc::new(PairingList::new());
    pairing.add(peer.id());
    let mut config = P2pConfig::new(key(seed), pairing);
    config.enabled = true;
    config.server = Some(server);
    config
        .settings
        .set("path.poll_interval", Value::Duration(poll));
    for (key, value) in settings {
        config.settings.set(key, *value);
    }
    P2pEndpoint::bind(config).expect("bind")
}

/// A rendezvous server on loopback OS sockets, started on `rt`.
pub(super) fn rendezvous(rt: &tokio::runtime::Runtime) -> (Server, RendezvousServer) {
    let mut settings = ServerSettings::new();
    settings
        .set(
            "listen.primary",
            ServerValue::Address(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        )
        .expect("primary");
    settings
        .set("listen.alternate_port", ServerValue::Port(0))
        .expect("alternate");
    let mut config = ServerConfig::new(DeviceKey::from_seed([250; 32]));
    config.settings = settings;
    let server = rt.block_on(Server::start(config)).expect("server");
    let info = RendezvousServer {
        addr: server.addrs().primary,
        public_key: server.public_key(),
    };
    (server, info)
}

/// Dropping the listener while its accept thread waits for a connection wakes that wait: the
/// drop does not wait for the endpoint's `path.poll_interval`, and it does not hang. The hook
/// holds the drop until the thread is about to call for a connection after it last checked the
/// listener's signal. The drop runs on a thread of its own: one that does not end within half
/// the interval has the endpoint closed, which ends the accept, and fails the test.
///
/// The test keeps the listener's part: its drop hands the signal to the accept and waits for
/// neither the poll interval nor ever. That the accept's wait wakes at a signal set while it
/// waits, and not only at one set before the call, is the p2p crate's `wait_tests`, whose hook
/// sees the wait itself.
#[test]
fn dropping_the_listener_does_not_wait_for_the_poll_interval() {
    let poll = Duration::from_secs(4);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let (server, info) = rendezvous(&rt);
    let (ka, kb) = (key(202), key(203));
    let b = endpoint_polling(info, 203, &ka, poll);
    let listener = P2pListener::new(
        b.clone(),
        AcceptConfig::new(kb, "acceptor-203", None, Arc::new(Refuse)).expect("instance ID"),
    )
    .expect("listener");
    assert!(
        listener.wait_accepting(PATIENCE),
        "the accept thread waits for a connection"
    );
    let limit = poll / 2;
    let (tx, rx) = mpsc::channel();
    // The thread is not joined: a drop that the endpoint's close does not end would hold the
    // test.
    drop(std::thread::spawn(move || {
        let dropping = Instant::now();
        drop(listener);
        tx.send(dropping.elapsed()).ok();
    }));
    let took = rx.recv_timeout(limit);
    b.close();
    match took {
        Ok(took) => assert!(
            took < limit,
            "the listener's drop took {took:?}: it waited for the poll interval {poll:?}"
        ),
        Err(error) => panic!(
            "the listener's drop did not end within {limit:?} ({error:?}): it waits for the poll \
             interval {poll:?} or for ever"
        ),
    }
    rt.block_on(server.shutdown());
}
