//! App notifications on the mock network.
mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};
use support::fake::{Fake, Script};
use support::{
    Device, Log, NatSpec, Verdict, World, block_all, device, device_with, pair, registered,
    server_settings, settings, wait_until,
};
use tasty_net_p2p::settings::{Source, Value};
use tasty_net_p2p::{
    AppEvent::*, AttemptPhase, EndpointPhase, EndpointPhase::*, P2pCloseReason, P2pConnectError,
    P2pEvent, Phase, StopCause,
};
use tasty_net_rendezvous::wire::message::DeviceMessage;

const WAIT: Duration = Duration::from_secs(5);
const GRACE: &str = "lifecycle.background_grace";
const REG: &str = "lifecycle.background_registration";

fn ready(w: &World, values: &[(&str, Value)]) -> (support::TestServer, Device) {
    let s = w.server(1, server_settings());
    let d = device(&w.net.nat(1, NatSpec::eim()), 2, 1, &s, settings(values));
    registered(&d);
    (s, d)
}

fn transition(d: &Device, phase: EndpointPhase, name: &str) {
    let mut log = Log::default();
    let found=log.wait(&d.ep, WAIT, |e| matches!(e,
        P2pEvent::Transition {to: Phase::Endpoint(p), cause, ..} if *p == phase && cause.name == name
    ));
    assert!(found.is_some(), "{:?}", log.0);
}

#[test]
fn background_closes_the_registration_after_the_grace() {
    let w = World::new();
    let grace = Duration::from_millis(100);
    let (s, d) = ready(&w, &[(GRACE, Value::Duration(grace))]);
    let start = Instant::now();
    d.ep.app_event(Background);
    transition(&d, Paused, "app_background");
    assert!(start.elapsed() >= grace);
    assert!(d.ep.status().paused_at.is_some());
    assert!(wait_until(WAIT, || w.running(&s).status().registrations == 0));
}

#[test]
fn foreground_within_the_grace_keeps_the_registration() {
    let w = World::new();
    let (_s, d) = ready(&w, &[(GRACE, Value::Duration(Duration::from_millis(150)))]);
    let at = d.ep.status().registered_at;
    d.ep.events();
    d.ep.app_event(Background);
    d.ep.app_event(Foreground);
    transition(&d, Registered, "app_foreground");
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(d.ep.status().registered_at, at);
    assert!(d.ep.events().is_empty());
}

#[test]
fn network_lost_pauses_at_once() {
    let w = World::new();
    let (_s, d) = ready(&w, &[]);
    d.ep.app_event(Background);
    d.ep.app_event(NetworkLost);
    transition(&d, Paused, "network_lost");
}

#[test]
fn foreground_without_a_network_stays_paused() {
    let w = World::new();
    let (_s, d) = ready(&w, &[]);
    d.ep.app_event(NetworkLost);
    transition(&d, Paused, "network_lost");
    d.ep.app_event(Background);
    d.ep.app_event(Foreground);
    d.ep.app_event(NetworkChanged);
    transition(&d, Connecting, "network_changed");
    registered(&d);
    assert!(d.ep.status().paused_at.is_none());
}

#[test]
fn a_late_network_change_in_the_background_does_not_register() {
    let w = World::new();
    let (_s, d) = ready(&w, &[]);
    d.ep.app_event(NetworkLost);
    d.ep.app_event(Background);
    d.ep.app_event(NetworkChanged);
    d.ep.app_event(Foreground);
    transition(&d, Connecting, "app_foreground");
}

#[test]
fn a_network_change_during_the_grace_pauses_at_once() {
    let w = World::new();
    let (_s, d) = ready(&w, &[]);
    d.ep.app_event(Background);
    d.ep.app_event(NetworkChanged);
    transition(&d, Paused, "network_changed");
}

#[test]
fn a_lost_coordination_connection_during_the_grace_pauses_without_backoff() {
    let w = World::new();
    let (mut s, d) = ready(&w, &[]);
    d.ep.app_event(Background);
    d.ep.set_background_registration(false);
    assert!(wait_until(WAIT, || configured(&d, "pause")));
    w.stop(&mut s);
    assert!(wait_until(WAIT, || d.ep.status().state == Paused));
    assert!(matches!(
        d.ep.status().last_cause.unwrap().name,
        "server_closed" | "io" | "idle_timeout"
    ));
    assert_eq!(d.ep.status().next_attempt_in, None);
    assert!(!d.ep.events().iter().any(|e| matches!(
        e,
        P2pEvent::Transition {
            to: Phase::Endpoint(Backoff),
            ..
        }
    )));
}

#[test]
fn a_pause_stops_connecting_and_backoff() {
    let w = World::new();
    let s = w.server(1, server_settings());
    let n = w.net.nat(1, NatSpec::eim());
    n.set_rule(block_all());
    let d = device(
        &n,
        2,
        1,
        &s,
        settings(&[
            (
                "rendezvous.connect_timeout",
                Value::Duration(Duration::from_millis(500)),
            ),
            (
                "rendezvous.reconnect.initial",
                Value::Duration(Duration::from_secs(12)),
            ),
        ]),
    );
    transition(&d, Connecting, "enabled");
    d.ep.app_event(Background);
    transition(&d, Paused, "app_background");
    d.ep.app_event(Foreground);
    transition(&d, Backoff, "connect_timeout");
    d.ep.app_event(NetworkLost);
    transition(&d, Paused, "network_lost");
    assert!(d.ep.status().next_attempt_in.is_none());
}

#[test]
fn resume_starts_at_attempt_one() {
    let w = World::new();
    let (_s, d) = ready(&w, &[]);
    d.ep.app_event(NetworkLost);
    transition(&d, Paused, "network_lost");
    d.ep.app_event(NetworkChanged);
    registered(&d);
    assert_eq!(d.ep.status().reconnect_attempt, 1);
}

#[test]
fn a_network_change_reregisters_without_backoff() {
    let w = World::new();
    let s = w.server(1, server_settings());
    let n = w.net.nat(1, NatSpec::eim());
    let d = device(&n, 2, 1, &s, settings(&[]));
    registered(&d);
    let old = d.ep.status().registered_at;
    // Drop short-header packets (including CLOSE) until the new Initial.
    let initial = std::sync::atomic::AtomicBool::new(false);
    n.set_rule(Arc::new(move |_, bytes| {
        use std::sync::atomic::Ordering::Relaxed;
        if bytes[0] & 0x80 != 0 {
            initial.store(true, Relaxed);
        }
        if initial.load(Relaxed) {
            Verdict::Pass
        } else {
            Verdict::Drop
        }
    }));
    n.remap();
    d.ep.app_event(NetworkChanged);
    transition(&d, Connecting, "network_changed");
    registered(&d);
    assert_ne!(d.ep.status().registered_at, old);
    assert_eq!(w.running(&s).status().registrations, 1);
}

#[test]
fn a_network_change_ends_the_backoff_wait() {
    let w = World::new();
    let s = w.server(1, server_settings());
    let n = w.net.nat(1, NatSpec::eim());
    n.set_rule(block_all());
    let d = device(
        &n,
        2,
        1,
        &s,
        settings(&[
            (
                "rendezvous.connect_timeout",
                Value::Duration(Duration::from_millis(300)),
            ),
            (
                "rendezvous.reconnect.initial",
                Value::Duration(Duration::from_secs(12)),
            ),
        ]),
    );
    transition(&d, Backoff, "connect_timeout");
    n.clear_rule();
    d.ep.app_event(NetworkChanged);
    transition(&d, Connecting, "network_changed");
    registered(&d);
    assert_eq!(d.ep.status().reconnect_attempt, 1);
}

#[test]
fn keep_registration_stays_registered_in_the_background() {
    let w = World::new();
    let (_s, d) = ready(
        &w,
        &[
            (REG, Value::Choice("keep")),
            (GRACE, Value::Duration(Duration::ZERO)),
        ],
    );
    d.ep.app_event(Background);
    d.ep.app_event(NetworkChanged);
    transition(&d, Connecting, "network_changed");
    registered(&d);
}

#[test]
fn hold_keeps_and_release_schedules_the_close() {
    let w = World::new();
    let (_s, d) = ready(&w, &[(GRACE, Value::Duration(Duration::from_millis(200)))]);
    d.ep.app_event(Background);
    d.ep.hold_background_registration(true);
    transition(&d, Registered, "background_hold");
    d.ep.hold_background_registration(false);
    transition(&d, Paused, "background_hold_released");
}

fn configured(d: &Device, value: &str) -> bool {
    d.ep.settings()
        .iter()
        .any(|e| e.key == REG && e.source == Source::Configured && e.value.to_string() == value)
}

#[test]
fn a_setting_change_follows_the_target() {
    let w = World::new();
    let (_s, d) = ready(&w, &[(GRACE, Value::Duration(Duration::ZERO))]);
    d.ep.app_event(Background);
    transition(&d, Paused, "app_background");
    d.ep.set_background_registration(true);
    transition(&d, Connecting, "setting_changed");
    registered(&d);
    assert!(configured(&d, "keep"));
    d.ep.set_background_registration(false);
    transition(&d, Paused, "setting_changed");
    assert!(configured(&d, "pause"));
}

#[test]
fn a_stopped_endpoint_stays_stopped() {
    let w = World::new();
    let (s, d) = ready(&w, &[]);
    let _second = support::register_raw(
        &w,
        w.net.nat(2, NatSpec::eim()).socket(2),
        &support::device_key(&d.port, 1),
        s.info,
    );
    transition(&d, Stopped, "superseded");
    d.ep.app_event(Background);
    d.ep.app_event(NetworkChanged);
    d.ep.set_background_registration(true);
    assert!(wait_until(WAIT, || configured(&d, "keep")));
    assert_eq!(d.ep.status().stopped, Some(StopCause::Superseded));
    assert_eq!(d.ep.status().state, Stopped);
}

#[test]
fn events_on_a_disabled_or_closed_endpoint_do_nothing() {
    let w = World::new();
    let (s, d) = ready(&w, &[]);
    d.ep.close();
    let off = device_with(
        w.net.nat(2, NatSpec::eim()).socket(2),
        2,
        s.info,
        settings(&[]),
        false,
    );
    for e in [d, off] {
        e.ep.app_event(NetworkChanged);
        e.ep.hold_background_registration(true);
        e.ep.set_background_registration(true);
        assert_eq!(e.ep.status().state, Off);
        assert!(!configured(&e, "keep"));
    }
}

#[test]
fn a_network_change_ends_a_punch_in_progress() {
    let w = World::new();
    let s = w.server(1, server_settings());
    let (na, nb) = (w.net.nat(1, NatSpec::eim()), w.net.nat(2, NatSpec::eim()));
    let a = device(&na, 2, 1, &s, settings(&[]));
    let b = device(&nb, 2, 2, &s, settings(&[]));
    pair(&a, &b);
    registered(&a);
    registered(&b);
    for nat in [&na, &nb] {
        nat.set_rule(support::only_to(vec![s.info.addr.ip()]));
    }
    let cancel = tasty_net_p2p::P2pCancel::new();
    std::thread::scope(|scope| {
        let dial = scope.spawn(|| a.ep.connect_with_cancel(b.id(), &cancel));
        let (mut la, mut lb) = (Log::default(), Log::default());
        for (log, d) in [(&mut la, &a), (&mut lb, &b)] {
            assert!(
                log.wait(&d.ep, WAIT, support::attempt_to(AttemptPhase::Punching))
                    .is_some()
            );
        }
        a.ep.app_event(NetworkChanged);
        b.ep.app_event(NetworkChanged);
        for (log, d, phase) in [
            (&mut la, &a, AttemptPhase::RetryWait),
            (&mut lb, &b, AttemptPhase::Closed),
        ] {
            let found=log.wait(&d.ep, WAIT, |e| matches!(e,
                P2pEvent::Transition {to: Phase::Attempt(p), cause, ..} if *p == phase && cause.name == "network_changed"
            ));
            assert!(found.is_some(), "{:?}", log.0);
        }
        cancel.cancel();
        assert!(dial.join().unwrap().is_err());
    });
}

fn ready_for_network_change(w: &World) -> (Fake, support::NatHandle, Device) {
    let fake = Fake::start(
        &w.net,
        &w.rt,
        "198.51.100.1:3478".parse().unwrap(),
        Script::default(),
    );
    let n = w.net.nat(1, NatSpec::eim());
    let a = device_with(
        n.socket(2),
        1,
        fake.info,
        settings(&[
            (GRACE, Value::Duration(Duration::ZERO)),
            (
                "rendezvous.connect_timeout",
                Value::Duration(Duration::from_millis(500)),
            ),
        ]),
        true,
    );
    registered(&a);
    assert!(wait_until(WAIT, || fake
        .received()
        .iter()
        .any(|(_, m)| matches!(m, DeviceMessage::NatReport(_)))));
    (fake, n, a)
}

fn delay_stun(n: &support::NatHandle) {
    n.set_rule(Arc::new(|_, b| {
        if support::is_quic(b) {
            Verdict::Pass
        } else {
            Verdict::Delay(Duration::from_millis(150))
        }
    }));
}

fn connect_after_report(a: &Device, fake: &Fake, before: usize) {
    let error = a.ep.connect(support::key(22).id()).unwrap_err();
    assert_eq!(error.connect_error(), Some(&P2pConnectError::PeerNotFound));
    let messages = fake.received();
    let sent = &messages[before..];
    assert!(
        matches!(
            sent,
            [
                (_, DeviceMessage::NatReport(_)),
                (_, DeviceMessage::PunchRequest(_)),
                ..
            ]
        ),
        "new registration received {sent:?}"
    );
}

fn connect_unavailable(a: &Device, phase: EndpointPhase) {
    std::thread::scope(|scope| {
        let dial = scope.spawn(|| a.ep.connect(support::key(22).id()));
        if !wait_until(WAIT, || dial.is_finished()) {
            a.ep.close();
            panic!("connect still waiting in {phase:?}");
        }
        assert_eq!(
            dial.join().unwrap().unwrap_err().connect_error(),
            Some(&P2pConnectError::RendezvousUnavailable { stopped: None })
        );
        assert_eq!(a.ep.status().state, phase);
    });
}

#[test]
fn a_network_change_waits_for_the_nat_report_after_backoff() {
    let w = World::new();
    let (fake, n, a) = ready_for_network_change(&w);
    let before = fake.received().len();
    n.set_rule(block_all());
    a.ep.app_event(NetworkChanged);
    transition(&a, Backoff, "connect_timeout");
    connect_unavailable(&a, Backoff);
    delay_stun(&n);
    transition(&a, Registered, "registered");
    assert!(a.ep.status().nat_answers.is_empty());
    connect_after_report(&a, &fake, before);
}

#[test]
fn a_network_change_while_paused_waits_for_the_nat_report_on_resume() {
    let w = World::new();
    let (fake, n, a) = ready_for_network_change(&w);
    let before = fake.received().len();
    a.ep.app_event(Background);
    transition(&a, Paused, "app_background");
    a.ep.app_event(NetworkChanged);
    connect_unavailable(&a, Paused);
    delay_stun(&n);
    a.ep.app_event(Foreground);
    transition(&a, Registered, "registered");
    assert!(a.ep.status().nat_answers.is_empty());
    connect_after_report(&a, &fake, before);
}

#[test]
fn a_connect_during_a_network_change_waits_for_the_nat_report() {
    let w = World::new();
    let (fake, n, a) = ready_for_network_change(&w);
    let old = fake.connection(a.id());
    let before = fake.received().len();
    delay_stun(&n);
    a.ep.app_event(NetworkChanged);
    connect_after_report(&a, &fake, before);
    assert!(
        matches!(old.close_reason(),Some(quinn::ConnectionError::ApplicationClosed(close)) if close.error_code.into_inner()==0)
    );
}

#[test]
fn a_network_change_closes_connected_connections() {
    for policy in ["reconnect", "keep"] {
        let w = World::new();
        let (s, a) = ready(
            &w,
            &[("lifecycle.p2p_on_network_change", Value::Choice(policy))],
        );
        let b = device(&w.net.nat(2, NatSpec::eim()), 2, 2, &s, settings(&[]));
        pair(&a, &b);
        registered(&b);
        let ca = a.ep.connect(b.id()).unwrap();
        let cb = b.ep.accept_timeout(Some(WAIT)).unwrap();
        a.ep.app_event(NetworkChanged);
        let mut log = Log::default();
        let changed=log.wait(&a.ep, WAIT, |e| matches!(e,
            P2pEvent::Transition {to: Phase::Endpoint(Connecting), cause, ..} if cause.name == "network_changed"
        ));
        assert!(changed.is_some());
        registered(&a);
        if policy == "reconnect" {
            let closed=log.wait(&a.ep, WAIT, |e| matches!(e,
                P2pEvent::Transition {to: Phase::Attempt(AttemptPhase::Closed), cause, ..} if cause.name == "network_changed"
            ));
            assert!(closed.is_some());
            assert!(cb.wait_closed(WAIT).unwrap().is_some());
            assert_eq!(ca.close_reason(), Some(P2pCloseReason::Closed));
            assert_eq!(cb.close_reason(), Some(P2pCloseReason::Closed));
        } else {
            assert!(
                ca.wait_closed(Duration::from_millis(100))
                    .unwrap()
                    .is_none()
            );
        }
    }
}

#[test]
fn waiting_for_the_new_registration_is_cancellable_and_ends_on_backoff() {
    let w = World::new();
    let s = w.server(1, server_settings());
    let nat = w.net.nat(1, NatSpec::eim());
    let a = device(
        &nat,
        2,
        1,
        &s,
        settings(&[(
            "rendezvous.connect_timeout",
            Value::Duration(Duration::from_secs(2)),
        )]),
    );
    registered(&a);
    nat.set_rule(block_all());
    a.ep.app_event(NetworkChanged);
    transition(&a, Connecting, "network_changed");
    let cancel = tasty_net_p2p::P2pCancel::new();
    std::thread::scope(|scope| {
        let dial = scope.spawn(|| a.ep.connect_with_cancel(support::key(22).id(), &cancel));
        cancel.cancel();
        let error = dial.join().unwrap().unwrap_err();
        assert_eq!(
            error.connect_error(),
            Some(&tasty_net_p2p::P2pConnectError::Cancelled)
        );
        assert!(cancel.attempt().is_none());
    });
    let error = a.ep.connect(support::key(22).id()).unwrap_err();
    assert_eq!(
        error.connect_error(),
        Some(&tasty_net_p2p::P2pConnectError::RendezvousUnavailable { stopped: None })
    );
    assert_eq!(a.ep.status().state, Backoff);
}

#[test]
fn an_oversized_nat_report_ends_the_wait_after_a_network_change() {
    let w = World::new();
    let mut script = Script::default();
    script.limits.max_message_bytes = 64;
    script.limits.offer_timeout_ms = 100;
    let fake = Fake::start(&w.net, &w.rt, "198.51.100.1:3478".parse().unwrap(), script);
    let a = device_with(
        w.net.nat(1, NatSpec::eim()).socket(2),
        1,
        fake.info,
        settings(&[
            ("punch.attempts", Value::Count(1)),
            (
                "punch.request_timeout",
                Value::Duration(Duration::from_millis(500)),
            ),
        ]),
        true,
    );
    transition(&a, Registered, "registered");
    a.ep.app_event(NetworkChanged);
    transition(&a, Registered, "registered");
    std::thread::scope(|scope| {
        let dial = scope.spawn(|| a.ep.connect(support::key(22).id()));
        if !wait_until(WAIT, || dial.is_finished()) {
            a.ep.close();
            panic!("connect still waiting for an oversized NAT report");
        }
        let _result = dial.join().unwrap();
    });
    assert_eq!(a.ep.status().state, Registered);
    assert!(a.ep.status().nat_answers.is_empty());
}

#[test]
fn waiting_for_reregistration_after_a_punch_respects_the_attempt_bound() {
    let w = World::new();
    let mut script = Script::default();
    script.limits.offer_timeout_ms = 100;
    script.limits.start_delay_max_ms = 100;
    script.limits.punch_window_ms = 500;
    script.limits.quic_handshake_ms = 100;
    let fake = Fake::start(&w.net, &w.rt, "198.51.100.1:3478".parse().unwrap(), script);
    let na = w.net.nat(1, NatSpec::eim());
    let a = device_with(
        na.socket(2),
        1,
        fake.info,
        settings(&[
            (
                "punch.request_timeout",
                Value::Duration(Duration::from_millis(500)),
            ),
            (
                "punch.retry_delay",
                Value::Duration(Duration::from_millis(100)),
            ),
            ("nat.stun_rto", Value::Duration(Duration::from_millis(100))),
            ("nat.stun_attempts", Value::Count(1)),
            (
                "rendezvous.connect_timeout",
                Value::Duration(Duration::from_secs(10)),
            ),
        ]),
        true,
    );
    let b = device_with(
        w.net.nat(2, NatSpec::eim()).socket(2),
        2,
        fake.info,
        settings(&[]),
        true,
    );
    pair(&a, &b);
    registered(&a);
    registered(&b);
    na.set_rule(support::only_to(vec![fake.info.addr.ip()]));
    let bound = a.ep.status().attempt_bound.unwrap();
    let mut log = Log::default();
    std::thread::scope(|scope| {
        let start = Instant::now();
        let dial = scope.spawn(|| a.ep.connect(b.id()));
        assert!(
            log.wait(&a.ep, WAIT, support::attempt_to(AttemptPhase::Punching))
                .is_some()
        );
        na.set_rule(block_all());
        a.ep.app_event(NetworkChanged);
        if !wait_until(bound + Duration::from_secs(1), || dial.is_finished()) {
            a.ep.close();
            panic!("retry still waiting for registration past {bound:?}");
        }
        let error = dial.join().unwrap().unwrap_err();
        assert!(start.elapsed() >= bound);
        assert_eq!(
            error.connect_error(),
            Some(&tasty_net_p2p::P2pConnectError::PunchFailed)
        );
    });
    assert_eq!(a.ep.status().state, Connecting);
    log.drain(&a.ep);
    assert!(matches!(
        log.attempt_path().as_slice(),
        [
            ..,
            (_, AttemptPhase::RetryWait, "network_changed"),
            (_, AttemptPhase::Closed, "punch_window_elapsed")
        ]
    ));
}
