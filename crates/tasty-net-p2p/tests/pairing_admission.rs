//! Whose connections a device takes while a pairing invitation is open, and the access
//! credential of its registration (docs/design/p2p.md "페어링", docs/design/rendezvous.md
//! "기기 인증"), over the mock network.

mod support;

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use tasty_net_identity::DeviceId;
use tasty_net_p2p::settings::Value;
use tasty_net_p2p::{
    Admission, AttemptPhase, EndpointPhase, P2pCloseReason, P2pConfig, P2pConnectError,
    P2pEndpoint, P2pError, PairingList, ServerCredential, StopCause,
};
use tasty_net_rendezvous::access::AccessPolicy;

use support::{
    Device, MockIo, NatHandle, NatSpec, TestServer, World, device, registered, server_settings,
    settings, wait_until,
};

const LONG: Duration = Duration::from_secs(20);
/// How long a queue is watched that must stay empty.
const SHORT: Duration = Duration::from_millis(300);

/// Device `seed` behind a NAT of its own.
fn lone(w: &World, s: &TestServer, seed: u8, pairs: &[(&str, Value)]) -> Device {
    let nat = w.net.nat(seed, NatSpec::eim());
    let d = device(&nat, 2, seed, s, settings(pairs));
    registered(&d);
    d
}

fn refused(r: Result<tasty_net_p2p::P2pConnection, P2pError>) -> P2pConnectError {
    match r {
        Err(P2pError::Connect(e)) => e,
        other => panic!("expected a refused attempt, got {other:?}"),
    }
}

#[test]
fn closed_window_declines_strangers() {
    let w = World::new();
    let s = w.server(1, server_settings());
    let (host, stranger) = (lone(&w, &s, 1, &[]), lone(&w, &s, 2, &[]));
    assert_eq!(
        refused(stranger.ep.connect(host.id())),
        P2pConnectError::Declined
    );
    host.pairing.set_candidates_open(true);
    let up = stranger.ep.connect(host.id()).expect("a candidate");
    let taken = host.ep.accept_pairing(Some(LONG)).expect("the candidate");
    // Closing the window refuses new ones and leaves the connection that was taken.
    host.pairing.set_candidates_open(false);
    assert_eq!(taken.close_reason(), None);
    up.close(P2pCloseReason::Closed);
    assert!(taken.wait_closed(LONG).expect("wait").is_some());
    assert_eq!(
        refused(stranger.ep.connect(host.id())),
        P2pConnectError::Declined
    );
}

#[test]
fn candidate_comes_only_from_accept_pairing() {
    let w = World::new();
    let s = w.server(1, server_settings());
    let (host, stranger) = (lone(&w, &s, 1, &[]), lone(&w, &s, 2, &[]));
    host.pairing.set_candidates_open(true);
    let out = stranger.ep.connect(host.id()).expect("a candidate");
    // The dialer chose its peer.
    assert_eq!(out.admission(), Admission::Paired);
    assert!(matches!(
        host.ep.accept_timeout(Some(SHORT)),
        Err(P2pError::TimedOut)
    ));
    let taken = host.ep.accept_pairing(Some(LONG)).expect("the candidate");
    assert_eq!(taken.admission(), Admission::Candidate);
    assert_eq!(taken.remote_device_id(), stranger.id());
    let mut stream = out.open_bi().expect("open");
    stream.write_all(b"hi").expect("write");
    stream.finish().expect("finish");
    let mut got = Vec::new();
    taken
        .accept_bi(Some(LONG))
        .expect("the stream")
        .read_to_end(&mut got)
        .expect("read");
    assert_eq!(got, b"hi");
    // The close of the endpoint wakes the wait.
    let ep = host.ep.clone();
    let waiting = std::thread::spawn(move || ep.accept_pairing(None));
    host.ep.close();
    assert!(matches!(
        waiting.join().expect("the waiting thread"),
        Err(P2pError::Closed)
    ));
}

#[test]
fn candidates_over_the_limit_are_declined() {
    let w = World::new();
    let s = w.server(1, server_settings());
    let host = lone(&w, &s, 1, &[("pairing.max_candidates", Value::Count(1))]);
    let (first, second) = (lone(&w, &s, 2, &[]), lone(&w, &s, 3, &[]));
    host.pairing.set_candidates_open(true);
    let held = first.ep.connect(host.id()).expect("the first candidate");
    assert_eq!(
        refused(second.ep.connect(host.id())),
        P2pConnectError::Declined
    );
    // A paired device takes no place.
    host.pairing.add(second.id());
    let paired = second.ep.connect(host.id()).expect("the paired device");
    paired.close(P2pCloseReason::Closed);
    assert!(host.pairing.remove(&second.id()));
    // The place is free once the connection ended.
    held.close(P2pCloseReason::Closed);
    let mut last = None;
    assert!(
        wait_until(LONG, || {
            last = second.ep.connect(host.id()).ok();
            last.is_some()
        }),
        "the place is free again"
    );
}

#[test]
fn ended_candidates_are_skipped() {
    let w = World::new();
    let s = w.server(1, server_settings());
    let host = lone(&w, &s, 1, &[("pairing.max_candidates", Value::Count(1))]);
    let (gone, live) = (lone(&w, &s, 2, &[]), lone(&w, &s, 3, &[]));
    host.pairing.set_candidates_open(true);
    // With one place, a connection that comes up shows that the host saw the last one end.
    let connect = |from: &Device| {
        let mut up = None;
        assert!(
            wait_until(LONG, || {
                up = from.ep.connect(host.id()).ok();
                up.is_some()
            }),
            "a free place"
        );
        up.expect("connected")
    };
    let connected_at_host = || {
        host.ep
            .connections()
            .iter()
            .filter(|c| c.state == AttemptPhase::Connected)
            .count()
    };
    for _ in 0..3 {
        let up = connect(&gone);
        assert!(wait_until(LONG, || connected_at_host() == 1));
        up.close(P2pCloseReason::Closed);
        assert!(wait_until(LONG, || connected_at_host() == 0));
    }
    let _up = connect(&live);
    let taken = host.ep.accept_pairing(Some(LONG)).expect("the live one");
    assert_eq!(taken.remote_device_id(), live.id());
    assert_eq!(taken.close_reason(), None);
    assert!(matches!(
        host.ep.accept_pairing(Some(SHORT)),
        Err(P2pError::TimedOut)
    ));
}

#[test]
fn paired_device_uses_accept_while_the_window_is_open() {
    let w = World::new();
    let s = w.server(1, server_settings());
    let (host, friend) = (lone(&w, &s, 1, &[]), lone(&w, &s, 2, &[]));
    host.pairing.add(friend.id());
    host.pairing.set_candidates_open(true);
    let _out = friend.ep.connect(host.id()).expect("connect");
    let taken = host.ep.accept_timeout(Some(LONG)).expect("the paired one");
    assert_eq!(taken.admission(), Admission::Paired);
    assert!(matches!(
        host.ep.accept_pairing(Some(SHORT)),
        Err(P2pError::TimedOut)
    ));
}

/// Takes only the credential `good`.
#[derive(Debug)]
struct Token;

impl AccessPolicy for Token {
    fn allows(&self, _: &DeviceId) -> bool {
        true
    }
    fn allows_credential(&self, _: &DeviceId, credential: Option<&str>) -> bool {
        credential == Some("good")
    }
}

/// Device `seed` with `credential`.
fn with_credential(
    n: &NatHandle,
    seed: u8,
    s: &TestServer,
    credential: Option<&str>,
) -> P2pEndpoint {
    let port = n.socket(2);
    let mut config = P2pConfig::new(
        support::device_key(&port, seed),
        Arc::new(PairingList::new()),
    );
    config.enabled = true;
    config.server = Some(s.info);
    config.server_credential = credential.map(|c| ServerCredential::new(c).expect("credential"));
    config.packet_io = Some(Arc::new(MockIo(port)));
    P2pEndpoint::bind(config).expect("bind")
}

#[test]
fn a_refused_credential_stops_the_endpoint() {
    let w = World::new();
    let s = w.server_with(1, server_settings(), Arc::new(Token));
    let good = with_credential(&w.net.nat(1, NatSpec::eim()), 1, &s, Some("good"));
    assert!(wait_until(LONG, || good.status().state == EndpointPhase::Registered));
    for (n, credential) in [(2, Some("bad")), (3, None)] {
        let ep = with_credential(&w.net.nat(n, NatSpec::eim()), n, &s, credential);
        assert!(wait_until(LONG, || ep.status().state == EndpointPhase::Stopped));
        assert_eq!(ep.status().stopped, Some(StopCause::CredentialRejected));
        let e = refused(ep.connect(good.id()));
        assert_eq!(
            e,
            P2pConnectError::RendezvousUnavailable {
                stopped: Some(StopCause::CredentialRejected)
            }
        );
        assert!(!e.is_retryable());
    }
}

#[test]
fn a_new_credential_is_sent_at_the_next_registration() {
    let w = World::new();
    let mut s = w.server_with(1, server_settings(), Arc::new(Token));
    let ep = with_credential(&w.net.nat(1, NatSpec::eim()), 1, &s, Some("good"));
    assert!(wait_until(LONG, || ep.status().state == EndpointPhase::Registered));
    ep.set_server_credential(Some(ServerCredential::new("expired").expect("credential")));
    // The registration in place stays; the server's restart makes a new one.
    assert_eq!(ep.status().state, EndpointPhase::Registered);
    w.stop(&mut s);
    let _again = w.server_with(1, server_settings(), Arc::new(Token));
    assert!(wait_until(LONG, || ep.status().state == EndpointPhase::Stopped));
    assert_eq!(ep.status().stopped, Some(StopCause::CredentialRejected));
}
