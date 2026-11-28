//! Signals set while a call waits with them, held by a test hook ([`P2pCancel::noting_wait`]):
//! two endpoints on loopback OS sockets and a rendezvous server in this process
//! (docs/design/p2p.md "스트림과 연결 (어댑터와의 경계)").

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use tasty_net_identity::{DeviceId, DeviceKey};
use tasty_net_rendezvous::server::{Server, ServerConfig};
use tasty_net_rendezvous::settings::{ServerSettings, Value as ServerValue};

use crate::settings::Value;
use crate::{
    P2pCancel, P2pConfig, P2pConnectError, P2pConnection, P2pEndpoint, PairingList,
    RendezvousServer,
};

/// How long a step waits for something that comes in well under a second on loopback.
const PATIENCE: Duration = Duration::from_secs(30);

/// How soon a waiting call returns once its signal is set.
const SIGNALLED: Duration = Duration::from_secs(5);

/// A rendezvous server on loopback OS sockets, with the runtime it runs on.
struct Rendezvous {
    rt: tokio::runtime::Runtime,
    server: Option<Server>,
    info: RendezvousServer,
}

impl Rendezvous {
    fn start(seed: u8) -> Self {
        let rt = tokio::runtime::Runtime::new().expect("runtime");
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
        let mut config = ServerConfig::new(DeviceKey::from_seed([seed; 32]));
        config.settings = settings;
        let server = rt.block_on(Server::start(config)).expect("server");
        let info = RendezvousServer {
            addr: server.addrs().primary,
            public_key: server.public_key(),
        };
        Rendezvous {
            rt,
            server: Some(server),
            info,
        }
    }
}

impl Drop for Rendezvous {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            self.rt.block_on(server.shutdown());
        }
    }
}

fn endpoint(
    seed: u8,
    server: RendezvousServer,
    peer: DeviceId,
    settings: &[(&str, Value)],
) -> P2pEndpoint {
    let pairing = Arc::new(PairingList::new());
    pairing.add(peer);
    let mut config = P2pConfig::new(DeviceKey::from_seed([seed; 32]), pairing);
    config.enabled = true;
    config.server = Some(server);
    for (key, value) in settings {
        config.settings.set(key, *value);
    }
    P2pEndpoint::bind(config).expect("bind")
}

/// Dials until the peer is registered, and takes its side of the connection.
fn connect(a: &P2pEndpoint, b: &P2pEndpoint) -> (P2pConnection, P2pConnection) {
    let end = Instant::now() + PATIENCE;
    std::thread::scope(|s| {
        let accepted = s.spawn(|| b.accept_timeout(Some(PATIENCE)));
        let dialed = loop {
            match a.connect(b.id()) {
                Ok(conn) => break conn,
                Err(error)
                    if Instant::now() < end
                        && matches!(
                            error.connect_error(),
                            Some(
                                P2pConnectError::PeerNotFound
                                    | P2pConnectError::RendezvousUnavailable { .. }
                            )
                        ) =>
                {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(error) => panic!("connect: {error:?}"),
            }
        };
        (dialed, accepted.join().expect("accept").expect("accept"))
    })
}

/// Runs `call` on a thread of its own and, once it waits with `cancel`, sets the signal and
/// gives what the call returned. A call that does not wait within [`PATIENCE`] or does not
/// return within [`SIGNALLED`] of the signal fails the test after `release` frees it (closing
/// the endpoints ends their calls), so no step of the test waits without a bound.
fn signalled<T: Send + std::fmt::Debug + 'static>(
    cancel: &P2pCancel,
    release: impl FnOnce(),
    call: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (tx, rx) = mpsc::channel();
    // The thread is not joined: one that `release` does not free would hold the test.
    drop(std::thread::spawn(move || drop(tx.send(call()))));
    if !cancel.wait_for_waits(1, PATIENCE) {
        let early = rx.try_recv();
        release();
        panic!("the call did not wait with its signal within {PATIENCE:?}: {early:?}");
    }
    cancel.cancel();
    match rx.recv_timeout(SIGNALLED) {
        Ok(r) => r,
        Err(error) => {
            release();
            panic!("the call did not return within {SIGNALLED:?} of its signal: {error:?}");
        }
    }
}

/// A stream open that waits while the peer allows no more streams ends with
/// `ConnectionAborted` within [`SIGNALLED`] when its signal is set during the wait.
#[test]
fn a_signal_set_while_a_stream_open_waits_ends_it() {
    use std::io::Write;
    let server = Rendezvous::start(210);
    let (ka, kb) = (
        DeviceKey::from_seed([211; 32]),
        DeviceKey::from_seed([212; 32]),
    );
    let a = endpoint(211, server.info, kb.id(), &[]);
    // `a` may open one stream at a time to `b`.
    let b = endpoint(
        212,
        server.info,
        ka.id(),
        &[("quic.max_bidi_streams", Value::Count(1))],
    );
    let (ca, cb) = connect(&a, &b);
    let mut first = ca.open_bi().expect("the one stream");
    first.set_write_timeout(Some(PATIENCE));
    first.write_all(b"one").expect("bytes that open the stream");
    let taken = cb.accept_bi(Some(PATIENCE)).expect("the stream at b");
    let cancel = P2pCancel::new();
    let r = {
        let (ca, signal) = (ca.clone(), cancel.clone());
        signalled(
            &cancel,
            || {
                a.close();
                b.close();
            },
            move || ca.open_bi_with_cancel(None, &signal),
        )
    };
    assert!(
        matches!(&r, Err(e) if e.kind() == std::io::ErrorKind::ConnectionAborted),
        "{r:?}"
    );
    drop((first, taken, ca, cb));
    a.close();
    b.close();
}

/// An accept that waits for a connection gives `Ok(None)` within [`SIGNALLED`] when its signal
/// is set during the wait.
#[test]
fn a_signal_set_while_an_accept_waits_ends_it() {
    let server = Rendezvous::start(213);
    let peer = DeviceKey::from_seed([215; 32]).id();
    let b = endpoint(214, server.info, peer, &[]);
    let cancel = P2pCancel::new();
    let r = {
        let (ep, signal) = (b.clone(), cancel.clone());
        signalled(
            &cancel,
            || b.close(),
            move || ep.accept_with_cancel(None, &signal).map(|c| c.is_some()),
        )
    };
    assert!(matches!(r, Ok(false)), "{r:?}");
    b.close();
}
