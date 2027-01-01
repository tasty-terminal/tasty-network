//! Uses the SSH binary's fake forwarder and its one-at-a-time lock.
use super::*;
use tasty_net_transport::{AppEvent, OnNetworkChange};

#[test]
fn a_network_change_reaps_the_tunnel_and_prevents_reuse() {
    check_tunnel(OnNetworkChange::Reconnect);
}

#[test]
fn keep_leaves_the_tunnel_shared() {
    check_tunnel(OnNetworkChange::Keep);
}

fn check_tunnel(policy: OnNetworkChange) {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("network-change");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table =
        ConnectionTable::new(ConnectionTableConfig::new().with_ssh_on_network_change(policy));
    let transport = fake.transport().with_connections(table.clone());
    let dial = || {
        let cancel = AttemptCancel::new();
        let conn = transport.connect(&target(), &cancel).unwrap();
        dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).unwrap()
    };
    let first = dial();
    let id = table.connections()[0].id;
    table.app_event(AppEvent::Background);
    table.app_event(AppEvent::NetworkLost);
    assert_eq!(transport.live_tunnels(), 1);
    table.app_event(AppEvent::NetworkChanged);
    let info = table.connection(id).unwrap();
    if policy == OnNetworkChange::Reconnect {
        assert_eq!(info.state, ConnectionState::Disconnected);
        assert_eq!(info.last_cause, Some(Cause::NetworkChanged));
        assert!(fake.tunnel_pids().is_empty());
    } else {
        assert_eq!(info.state, ConnectionState::Connected);
    }
    let second = dial();
    assert_eq!(
        fake.tunnels_started(),
        if policy == OnNetworkChange::Reconnect {
            2
        } else {
            1
        }
    );
    drop((first, second));
    wait_until("the ssh children to exit", || fake.tunnel_pids().is_empty());
}

#[test]
fn a_network_change_during_the_handshake_retries_on_the_same_entry() {
    let far = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("network-change-redial");
    fake.publish_record(far.local_addr().unwrap().port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    assert!(
        broken_transport(&fake, &table)
            .connect(&target(), &cancel)
            .is_err()
    );
    let lost = table.connections()[0].id;
    let redialer = Redialer::new(
        &table,
        RedialerConfig::new()
            .with_initial(Duration::from_millis(1))
            .with_max_attempts(2),
    )
    .unwrap();
    let mut first = None;
    let link = redialer
        .redial(lost, None, &cancel, |options| {
            let conn = transport
                .connect_with(&target(), &cancel, options)
                .map_err(HandshakeError::Connect)?;
            if first.is_some() {
                return dial_handshake(conn, &client(), Holder::Dialer, None, &cancel);
            }
            let id = table
                .connections()
                .into_iter()
                .find(|e| e.previous == Some(lost))
                .unwrap()
                .id;
            first = Some((id, conn.endpoint.clone()));
            let result = std::thread::scope(|scope| {
                let dial =
                    scope.spawn(|| dial_handshake(conn, &client(), Holder::Dialer, None, &cancel));
                let (_channel, _line) = next_opening(&far);
                table.app_event(AppEvent::NetworkChanged);
                dial.join().unwrap()
            });
            assert!(result.as_ref().unwrap_err().is_retryable());
            assert_eq!(
                table.connection(id).unwrap().state,
                ConnectionState::Reconnecting
            );
            assert!(fake.tunnel_pids().is_empty());
            assert_eq!(transport.live_tunnels(), 0);
            fake.publish_record(server.addr.port(), token('a'), "instance-1");
            result
        })
        .expect("the second handshake succeeds");
    let (id, retired) = first.unwrap();
    drop(retired);
    let info = table.connection(id).unwrap();
    assert_eq!(info.state, ConnectionState::Connected);
    assert_eq!(info.redial.unwrap().attempt, 2);
    assert_eq!(fake.tunnels_started(), 2);
    assert_eq!(transport.live_tunnels(), 1);
    drop(link);
    wait_until("the ssh children to exit", || fake.tunnel_pids().is_empty());
}

#[test]
fn publishing_a_retired_tunnel_after_the_ack_is_retryable() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("network-change-publish");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let mut conn = transport.connect(&target(), &cancel).unwrap();
    // Deliver the ACK on an independent socket so the tunnel's shutdown cannot
    // interrupt the handshake before it reaches publish.
    conn.channel = RawChannel::from_tcp(TcpStream::connect(server.addr).unwrap()).unwrap();
    table.app_event(AppEvent::NetworkChanged);
    let error = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).unwrap_err();
    assert!(matches!(error, HandshakeError::Connect(_)) && error.is_retryable());
    assert_eq!(transport.live_tunnels(), 0);
    assert!(fake.tunnel_pids().is_empty());
}
