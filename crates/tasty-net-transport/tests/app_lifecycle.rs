//! A home target holds a real loopback registration until its entry ends.
#![cfg(feature = "p2p")]

use std::sync::Arc;
use std::time::{Duration, Instant};
use tasty_net_identity::DeviceKey;
use tasty_net_p2p::{
    EndpointPhase, P2pConfig, P2pEndpoint, P2pEvent, PairingList, Phase, RendezvousServer,
    settings::Value,
};
use tasty_net_rendezvous::{
    server::{Server, ServerConfig},
    settings::Value as ServerValue,
};
use tasty_net_transport::{
    AppEvent, AttemptCancel, ConnectOptions, ConnectionTable, ConnectionTableConfig, InBackground,
    P2pTransport, Transport,
};

fn wait(mut ready: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !ready() {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn home_hold_lasts_until_the_entry_ends() {
    home(InBackground::Keep, 1);
}
#[test]
fn home_pause_does_not_hold_the_registration() {
    home(InBackground::Pause, 3);
}

fn server(rt: &tokio::runtime::Runtime) -> (Server, RendezvousServer) {
    let mut server = ServerConfig::new(DeviceKey::from_seed([250; 32]));
    server
        .settings
        .set(
            "listen.primary",
            ServerValue::Address("127.0.0.1:0".parse().unwrap()),
        )
        .unwrap();
    server
        .settings
        .set("listen.alternate_port", ServerValue::Port(0))
        .unwrap();
    let server = rt.block_on(Server::start(server)).unwrap();
    let info = RendezvousServer {
        addr: server.addrs().primary,
        public_key: server.public_key(),
    };
    (server, info)
}

#[test]
fn keeping_the_table_does_not_keep_the_endpoint_alive() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (server, info) = server(&rt);
    let mut config = P2pConfig::new(DeviceKey::from_seed([5; 32]), Arc::new(PairingList::new()));
    config.enabled = true;
    config.server = Some(info);
    let ep = P2pEndpoint::bind(config.clone()).unwrap();
    wait(|| ep.status().state == EndpointPhase::Registered);
    let table =
        ConnectionTable::new(ConnectionTableConfig::new().with_home_background(InBackground::Keep));
    let transport = P2pTransport::new(ep.clone()).with_connections(table.clone());
    drop(transport);
    drop(ep);

    // The last handle signals the owner thread, which releases the key at Off.
    wait(|| match P2pEndpoint::bind(config.clone()) {
        Err(tasty_net_p2p::P2pError::EndpointInUse) => false,
        Err(error) => panic!("bind again: {error:?}"),
        Ok(again) => {
            wait(|| again.status().state == EndpointPhase::Registered);
            again.close();
            true
        }
    });
    drop(table);
    rt.block_on(server.shutdown());
}

fn home(policy: InBackground, seed: u8) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (server, info) = server(&rt);
    let endpoint = |own, other| {
        let pairing = Arc::new(PairingList::new());
        pairing.add(DeviceKey::from_seed([other; 32]).id());
        let mut c = P2pConfig::new(DeviceKey::from_seed([own; 32]), pairing);
        c.enabled = true;
        c.server = Some(info);
        c.settings.set(
            "lifecycle.background_grace",
            Value::Duration(Duration::from_millis(400)),
        );
        let ep = P2pEndpoint::bind(c).unwrap();
        wait(|| ep.status().state == EndpointPhase::Registered);
        ep
    };
    let (a, b) = (endpoint(seed, seed + 1), endpoint(seed + 1, seed));
    let table = ConnectionTable::new(ConnectionTableConfig::new().with_home_background(policy));
    let t = P2pTransport::new(a.clone()).with_connections(table.clone());
    if policy == InBackground::Keep {
        a.app_event(AppEvent::Background);
    }
    let conn = t
        .connect_with(
            &b.id(),
            &AttemptCancel::new(),
            &ConnectOptions::new().home(true),
        )
        .unwrap();
    let peer = b.accept_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(table.connections()[0].home);
    if policy == InBackground::Keep {
        assert!(a.events().iter().any(|e| matches!(e,
            P2pEvent::Transition {to: Phase::Endpoint(EndpointPhase::Registered), cause, ..} if cause.name == "background_hold"
        )));
        assert_eq!(a.status().state, EndpointPhase::Registered);
    } else {
        a.app_event(AppEvent::Background);
        wait(|| a.status().state == EndpointPhase::Paused);
        a.app_event(AppEvent::NetworkChanged);
        wait(|| table.connections()[0].state == tasty_net_transport::ConnectionState::Disconnected);
        let cause = table.connections()[0].last_cause.clone().unwrap();
        assert_eq!(
            cause,
            tasty_net_transport::Cause::P2pClosed(tasty_net_transport::P2pCloseReason::Closed)
        );
        assert!(cause.is_retryable());
    }
    drop(t);
    drop((conn, peer));
    wait(|| a.status().state == EndpointPhase::Paused);
    assert_eq!(
        a.status().last_cause.unwrap().name,
        if policy == InBackground::Keep {
            "background_hold_released"
        } else {
            "app_background"
        }
    );
    a.close();
    b.close();
    rt.block_on(server.shutdown());
}
