//! A pairing between two separate OS processes (`p2p-pair --host` and `p2p-pair --join`),
//! introduced by a rendezvous server in the test process on loopback (docs/design/pairing.md,
//! docs/design/testing.md "P2P 시험"), and the link of `p2p-link` between the devices after it.

mod support;

use std::io::{self, BufRead, BufReader, Write};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use support::p2p::{Device, P2P_STEP, P2pScene};
use support::process::Proc;
use support::scene::LOCAL_STEP;
use tasty_net_demo::field;
use tasty_net_identity::DeviceKey;
use tasty_net_p2p::{
    EndpointPhase, P2pCloseReason, P2pConfig, P2pConnectError, P2pEndpoint, P2pError, P2pStream,
    PairingList, RendezvousServer,
};
use tasty_net_pairing::settings::PairingSettings;
use tasty_net_pairing::{Invitation, Joiner, PairError, PairedPeer, RefusalReason, run_joiner};

/// Exit code of a joiner that was refused.
const EXIT_REFUSED: i32 = 3;
/// Exit code of a host whose invitation ran out.
const EXIT_EXPIRED: i32 = 4;
/// Lifetime of the invitation in the test that waits for its end, in seconds. A candidate must
/// connect within it, and it must end well before the host gives up on the request line
/// (`pairing.message_timeout`, 10 s), which starts to count when the candidate connected.
const SHORT_TTL_S: &str = "4";
/// How long after the end of the invitation the admission must be closed.
const CLOSED_BY: Duration = Duration::from_secs(1);
/// How long a process may take to end once it printed its last line.
const END: Duration = Duration::from_secs(30);

fn exit_code(proc: &mut Proc) -> Option<i32> {
    proc.wait_exit(END).code()
}

/// Waits until both show the code, which must be the same.
fn same_code(host: &mut Proc, joiner: &mut Proc, phone: &Device) {
    let request = host.expect_prefix("host request ", P2P_STEP);
    let shown = joiner.expect_prefix("joiner code=", P2P_STEP);
    assert_eq!(field(&request, "device"), Some(&phone.id[..12]));
    assert_eq!(field(&request, "name"), Some(phone.name.as_str()));
    assert_eq!(field(&shown, "name"), Some("pc"));
    let code = field(&request, "code").expect("a code");
    assert_eq!(code.len(), 6, "{request}");
    assert_eq!(field(&shown, "code"), Some(code), "{shown}");
}

fn record(on: &Device, of: &Device) -> PairedPeer {
    let path = on.records().join(format!("{}.json", of.id));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    PairedPeer::from_json(&text).expect("a record")
}

#[test]
fn an_approved_device_connects_afterwards() {
    let mut scene = P2pScene::new();
    let (pc, phone) = (scene.device("pc"), scene.device("phone"));
    let (mut host, invitation) = scene.pair_host(&pc);
    // Typed before the code was shown: approves nothing.
    host.send_line("yes");
    let mut joiner = scene.pair_join(&phone, &invitation);
    same_code(&mut host, &mut joiner, &phone);
    host.send_line("yes");
    let paired = joiner.expect_prefix("joiner paired ", LOCAL_STEP);
    assert_eq!(field(&paired, "peer"), Some(pc.id.as_str()));
    let paired = host.expect_prefix("host paired ", LOCAL_STEP);
    assert_eq!(field(&paired, "peer"), Some(phone.id.as_str()));
    assert_eq!(exit_code(&mut joiner), Some(0));
    assert_eq!(exit_code(&mut host), Some(0));
    let (at_pc, at_phone) = (record(&pc, &phone), record(&phone, &pc));
    assert_eq!(at_pc.name, "phone");
    assert_eq!(at_phone.name, "pc");
    assert_eq!(at_phone.server, at_pc.server);

    let mut listener = scene.listen(&pc, &[&phone], &[]);
    let mut dialer = scene.dial(&phone, &pc);
    dialer.expect_prefix("dialer connected ", P2P_STEP);
    P2pScene::quit(&mut dialer, "dialer");
    P2pScene::quit(&mut listener, "listener");
    drop((dialer, listener, joiner, host));
    scene.finish();
}

/// A device of this process that is registered on the scene's server.
fn registered(scene: &P2pScene) -> P2pEndpoint {
    let key = DeviceKey::generate().expect("a key");
    let mut config = P2pConfig::new(key, Arc::new(PairingList::new()));
    config.enabled = true;
    config.server = Some(RendezvousServer {
        addr: scene.server().addr,
        public_key: scene.server().public_key,
    });
    let endpoint = P2pEndpoint::bind(config).expect("bind");
    let started = Instant::now();
    while endpoint.status().state != EndpointPhase::Registered {
        assert!(started.elapsed() < P2P_STEP, "{:?}", endpoint.status());
        std::thread::sleep(Duration::from_millis(20));
    }
    endpoint
}

fn since_1970() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
}

/// The joiner has the approval and leaves its connection open, so the host still waits for it
/// to close. A host that ended by then is not found, which is as good.
#[test]
fn an_approval_ends_the_admission_of_candidates_at_once() {
    let mut scene = P2pScene::new();
    let pc = scene.device("pc");
    let (joiner, stranger) = (registered(&scene), registered(&scene));
    let (mut host, text) = scene.pair_host(&pc);
    let invitation = Invitation::parse(&text).expect("an invitation");
    let target = invitation.host_id();
    let conn = joiner.connect(target).expect("a candidate");
    let peer = run_joiner(
        conn.open_bi().expect("a stream"),
        Joiner::new(invitation, joiner.id(), "phone").expect("a joiner"),
        &PairingSettings::new(),
        |stream: &mut P2pStream, limit| {
            stream.set_read_timeout(Some(limit));
            stream.set_write_timeout(Some(limit));
            Ok::<(), io::Error>(())
        },
        || since_1970().as_secs(),
        |_, _| {
            host.expect_prefix("host request ", P2P_STEP);
            host.send_line("yes");
            Ok(())
        },
    )
    .expect("approved");
    assert_eq!(peer.device_id, target);
    match stranger.connect(target) {
        Err(P2pError::Connect(P2pConnectError::Declined | P2pConnectError::PeerNotFound)) => {}
        other => panic!("a stranger after the approval: {other:?}"),
    }
    conn.close(P2pCloseReason::Closed);
    host.expect_prefix("host paired ", LOCAL_STEP);
    assert_eq!(exit_code(&mut host), Some(0));
    joiner.close();
    stranger.close();
    drop(host);
    scene.finish();
}

/// A candidate holds its request line back, so the host is still reading it when the
/// invitation runs out.
#[test]
fn an_expired_invitation_ends_the_admission_during_an_exchange() {
    let mut scene = P2pScene::new();
    let pc = scene.device("pc");
    let (holder, stranger) = (registered(&scene), registered(&scene));
    let (mut host, text) = scene.pair_host_with(&pc, &["--invite-ttl-s", SHORT_TTL_S]);
    let invitation = Invitation::parse(&text).expect("an invitation");
    let (target, expires) = (invitation.host_id(), invitation.expires_unix());
    let conn = holder.connect(target).expect("a candidate");
    let mut stream = conn.open_bi().expect("a stream");
    stream.set_read_timeout(Some(LOCAL_STEP));
    stream.set_write_timeout(Some(LOCAL_STEP));
    let mut joiner = Joiner::new(invitation, holder.id(), "phone").expect("a joiner");
    let request = joiner.request_line();
    let held = request.strip_suffix('\n').expect("a line");
    // The host sees the stream only once it carries data.
    stream.write_all(held.as_bytes()).expect("the request");
    stream.flush().expect("the request");
    assert!(since_1970().as_secs() < expires, "connected too late");

    let closed = Duration::from_secs(expires) + CLOSED_BY;
    std::thread::sleep(closed.saturating_sub(since_1970()));
    // Not PeerNotFound: the host must still be there.
    match stranger.connect(target) {
        Err(P2pError::Connect(P2pConnectError::Declined)) => {}
        other => panic!("a stranger after the end of the invitation: {other:?}"),
    }

    // The exchange was still going on, and it gets its answer.
    stream.write_all(b"\n").expect("the end of the request");
    stream.flush().expect("the end of the request");
    let mut answer = Vec::new();
    BufReader::new(stream)
        .read_until(b'\n', &mut answer)
        .expect("an answer");
    match joiner.on_challenge(&answer) {
        Err(PairError::Refused(RefusalReason::Expired)) => {}
        other => panic!("the answer after the end of the invitation: {other:?}"),
    }
    conn.close(P2pCloseReason::Closed);
    host.expect_prefix("host request-ended reason=expired", LOCAL_STEP);
    host.expect_prefix("host expired", LOCAL_STEP);
    assert_eq!(exit_code(&mut host), Some(EXIT_EXPIRED));
    holder.close();
    stranger.close();
    drop(host);
    scene.finish();
}

#[test]
fn a_refused_device_can_ask_again_until_the_host_ends() {
    let mut scene = P2pScene::new();
    let (pc, phone) = (scene.device("pc"), scene.device("phone"));
    let (mut host, invitation) = scene.pair_host(&pc);
    for _ in 0..2 {
        let mut joiner = scene.pair_join(&phone, &invitation);
        same_code(&mut host, &mut joiner, &phone);
        host.send_line("no");
        joiner.expect_prefix("joiner refused reason=rejected", LOCAL_STEP);
        host.expect_prefix("host request-ended reason=rejected", LOCAL_STEP);
        assert_eq!(exit_code(&mut joiner), Some(EXIT_REFUSED));
    }
    P2pScene::quit(&mut host, "host");
    assert!(!pc.records().join(format!("{}.json", phone.id)).exists());
    drop(host);
    scene.finish();
}

#[test]
fn a_device_without_an_open_invitation_is_declined() {
    let mut scene = P2pScene::new();
    let (pc, phone) = (scene.device("pc"), scene.device("phone"));
    let (mut host, invitation) = scene.pair_host(&pc);
    P2pScene::quit(&mut host, "host");
    // The same device, now taking its paired devices only.
    let mut listener = scene.listen(&pc, &[], &[]);
    let mut joiner = scene.pair_join(&phone, &invitation);
    joiner.expect_prefix("joiner declined ", P2P_STEP);
    assert_eq!(exit_code(&mut joiner), Some(EXIT_REFUSED));
    P2pScene::quit(&mut listener, "listener");
    drop((joiner, listener, host));
    scene.finish();
}
