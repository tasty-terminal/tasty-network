//! The SSH forward transport with a fake `ssh`: a shell script that prints the connection
//! record for a discovery and, for `-L`, runs this test binary as a forwarder over real
//! loopback ports (the same fake the tasty-net-ssh tests use).
#![cfg(all(unix, feature = "system-ssh"))]

mod common;

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tasty_net_frame::StreamTag;
use tasty_net_identity::{ConnectionRecord, ConnectionToken};
use tasty_net_ssh::settings::Value as SshValue;
use tasty_net_ssh::{
    BackendReason, PortDiscoveryConfig, PortMode, SpawnHook, SshBackendKind, SshLauncher,
    SshSettings, SshTarget,
};
use tasty_net_transport::EndReason;
use tasty_net_transport::{
    AcceptConfig, Accepted, FirstLineError, MAX_HANDSHAKE_LINE, RawChannel, accept_handshake,
    read_first_line,
};
use tasty_net_transport::{
    AttemptCancel, Cause, ConnectError, ConnectOptions, ConnectionEvent, ConnectionId,
    ConnectionState, ConnectionTable, ConnectionTableConfig, Direction, EdgeTransport,
    FORWARDED_SEPARATOR, Finish, HandshakeError, Holder, PathKind, Phase, RedialError, Redialer,
    RedialerConfig, RejectReason, Side, SshTransport, TooOldEvidence, Transport, TransportKind,
    Via, dial_handshake, dial_request,
};

use common::{EchoPolicy, client, echo_server, echo_server_reporting, token};
use tasty_net_transport::settings::{Setting, SettingValue};

const FAKE_ARGS_ENV: &str = "TASTY_NET_TRANSPORT_FAKE_SSH_ARGS";
const FORWARDER_TEST: &str = "fake_ssh_forwarder_entry";
/// A file the fake forwarder creates once it started and is about to prepare (empty: none).
const FAKE_READY_ENV: &str = "TASTY_NET_TRANSPORT_FAKE_SSH_PREPARING";
/// A file the fake forwarder waits for before it binds its local port, the tunnel's
/// readiness (empty: binds at once).
const FAKE_GO_ENV: &str = "TASTY_NET_TRANSPORT_FAKE_SSH_GO";

/// Writes `body` through a child shell, so no descriptor of the file stays open in this
/// multi-threaded process when another test executes it.
fn write_file(path: &Path, body: &str, mode: &str) {
    let status = Command::new("sh")
        .args([
            "-c",
            "printf '%s' \"$1\" > \"$2\" && chmod \"$3\" \"$2\"",
            "sh",
        ])
        .args([body, &path.display().to_string(), mode])
        .status()
        .expect("sh");
    assert!(
        status.success(),
        "writing {} failed: {status}",
        path.display()
    );
}

/// One fake ssh: its script, the record it prints, and a log with one line per tunnel.
struct FakeSsh {
    script: PathBuf,
    record: PathBuf,
    tunnels: PathBuf,
    /// The user `-G` prints when the file exists (else `u`).
    user: PathBuf,
    pids: Arc<Mutex<Vec<u32>>>,
    /// The preparing and go files of a gated fake.
    gate: Option<(PathBuf, PathBuf)>,
    /// Holds every file above; it goes with the fake.
    _dir: TestDir,
    /// Held for the life of the fake (a test), declared last so it is released after the
    /// fake's files are gone. A new tunnel's local port is reserved and released before ssh
    /// binds it, so two tests starting tunnels at once can meet on one port: one test's
    /// readiness probe then reaches the other's forwarder, which that test later reaps. The
    /// tests that start tunnels run one at a time.
    _one_at_a_time: MutexGuard<'static, ()>,
}

/// The lock that keeps tunnel-starting tests apart. A test that failed while holding it
/// leaves it poisoned; the next test takes it all the same.
fn one_at_a_time() -> MutexGuard<'static, ()> {
    static TUNNEL_TESTS: Mutex<()> = Mutex::new(());
    TUNNEL_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl FakeSsh {
    fn new(name: &str) -> Self {
        Self::build(name, false)
    }

    /// A fake whose tunnels say when they are preparing and become ready only after
    /// [`FakeSsh::let_tunnels_bind`].
    fn gated(name: &str) -> Self {
        Self::build(name, true)
    }

    fn build(name: &str, gated: bool) -> Self {
        let one_at_a_time = one_at_a_time();
        let dir = TestDir::new(&format!("fake-ssh-{name}"));
        let script = dir.join("ssh.sh");
        let record = dir.join("record");
        let tunnels = dir.join("tunnels");
        let user = dir.join("user");
        let gate = gated.then(|| (dir.join("preparing"), dir.join("go")));
        let (preparing, go) = match &gate {
            Some((preparing, go)) => (preparing.display().to_string(), go.display().to_string()),
            None => (String::new(), String::new()),
        };
        let exe = std::env::current_exe().expect("test binary path");
        write_file(
            &script,
            &format!(
                "#!/bin/sh\ncase \" $* \" in *\" -G \"*)\n\
                 u=u; [ -f '{user}' ] && u=$(cat '{user}')\n\
                 printf 'hostname h.example\\nport 22\\nuser %s\\n' \"$u\"; exit 0;;\n\
                 *\" -L \"*)\necho tunnel >> '{tunnels}'\n\
                 {FAKE_ARGS_ENV}=\"$*\"\nexport {FAKE_ARGS_ENV}\n\
                 {FAKE_READY_ENV}='{preparing}'\nexport {FAKE_READY_ENV}\n\
                 {FAKE_GO_ENV}='{go}'\nexport {FAKE_GO_ENV}\n\
                 exec '{exe}' {FORWARDER_TEST} --exact --nocapture --test-threads=1 >/dev/null;;\n\
                 esac\ncat '{record}'\n",
                tunnels = tunnels.display(),
                user = user.display(),
                record = record.display(),
                exe = exe.display(),
            ),
            "700",
        );
        Self {
            script,
            record,
            tunnels,
            user,
            pids: Arc::new(Mutex::new(Vec::new())),
            gate,
            _dir: dir,
            _one_at_a_time: one_at_a_time,
        }
    }

    /// Whether a gated tunnel said it is preparing.
    fn a_tunnel_is_preparing(&self) -> bool {
        self.gate
            .as_ref()
            .is_some_and(|(preparing, _)| preparing.exists())
    }

    /// Lets every gated tunnel, now and later, bind its port.
    fn let_tunnels_bind(&self) {
        let (_, go) = self.gate.as_ref().expect("a gated fake");
        write_file(go, "go\n", "600");
    }

    /// Makes `-G` print `user` from now on (a configuration that changed).
    fn resolve_user(&self, user: &str) {
        write_file(&self.user, user, "600");
    }

    fn publish(&self, text: &str) {
        write_file(&self.record, text, "600");
    }

    fn publish_record(&self, port: u16, token: ConnectionToken, instance_id: &str) {
        let record = ConnectionRecord {
            port,
            token,
            instance_id: instance_id.into(),
        };
        self.publish(&record.to_line());
    }

    /// A transport whose launcher records the PID of every ssh child.
    fn transport(&self) -> SshTransport {
        self.transport_with(SshSettings::new())
    }

    /// [`FakeSsh::transport`] whose launcher runs with `settings`.
    fn transport_with(&self, settings: SshSettings) -> SshTransport {
        let pids = Arc::clone(&self.pids);
        let hook = SpawnHook::new(move |mut cmd| {
            let child = cmd.spawn()?;
            pids.lock().expect("pids").push(child.id());
            Ok(child)
        });
        let discovery = PortDiscoveryConfig {
            remote_program: "netprog".into(),
            remote_args: vec!["port".into()],
            data_dir: ".netprog".into(),
            port_file: "record".into(),
            explicit_port_file: None,
        };
        SshTransport::new(
            SshLauncher::new(&self.script)
                .with_settings(settings)
                .with_spawn_hook(hook),
            discovery,
            PortMode::FileUnix,
        )
    }

    /// How many tunnels the fake started.
    fn tunnels_started(&self) -> usize {
        std::fs::read_to_string(&self.tunnels)
            .unwrap_or_default()
            .lines()
            .count()
    }

    /// The PIDs of the tunnel children (the discovery children print and exit).
    fn tunnel_pids(&self) -> Vec<u32> {
        self.pids
            .lock()
            .expect("pids")
            .iter()
            .copied()
            .filter(|&pid| running(pid))
            .collect()
    }
}

/// Number in the next [`TestDir`] name.
static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// Names tried before giving up when every one is already taken.
const DIR_TRIES: usize = 1000;

/// A new empty folder under the system temporary folder, made by this run, that goes on drop,
/// also when the test fails or panics.
///
/// Its name is `tasty-net-transport-<name>-<pid>-<n>`. A name that is already there is left
/// alone (it may belong to another run) and the next number is tried.
struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(name: &str) -> TestDir {
        let mut last = None;
        for _ in 0..DIR_TRIES {
            let path = std::env::temp_dir().join(format!(
                "tasty-net-transport-{name}-{}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return TestDir { path },
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some((path, e)),
                Err(e) => panic!("make the test folder {}: {e}", path.display()),
            }
        }
        match last {
            Some((path, e)) => panic!("make the test folder {}: {e}", path.display()),
            None => panic!("no test folder name was tried"),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestDir {
    /// A removal that fails fails the test; while the test is already panicking it is only
    /// written to stderr (a second panic would abort).
    fn drop(&mut self) {
        match std::fs::remove_dir_all(&self.path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) if std::thread::panicking() => {
                eprintln!(
                    "could not remove the test folder {}: {e}",
                    self.path.display()
                );
            }
            Err(e) => panic!(
                "could not remove the test folder {}: {e}",
                self.path.display()
            ),
        }
    }
}

#[test]
fn a_test_dir_goes_when_the_test_panics() {
    let mut seen = None;
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let dir = TestDir::new("panic");
        std::fs::write(dir.join("file"), "x").expect("write in the test folder");
        seen = Some(dir.path().to_path_buf());
        panic!("on purpose");
    }));
    assert!(caught.is_err());
    let path = seen.expect("the folder was made");
    assert!(!path.exists(), "{} is left", path.display());
}

/// Whether `pid` still exists (a reaped child does not).
fn running(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
        || Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .is_ok_and(|s| s.success())
}

fn target() -> SshTarget {
    SshTarget::parse("fake-host")
}

/// A port nothing listens on.
fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.local_addr().expect("addr").port()
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// In forwarder mode (the env var is set) this acts as `ssh -N -L` and never returns. In a
/// normal test run it returns at once.
#[test]
fn fake_ssh_forwarder_entry() {
    let Ok(args) = std::env::var(FAKE_ARGS_ENV) else {
        return;
    };
    let words: Vec<&str> = args.split_whitespace().collect();
    let spec = words
        .iter()
        .position(|w| *w == "-L")
        .and_then(|i| words.get(i + 1))
        .expect("-L spec");
    let parts: Vec<&str> = spec.split(':').collect();
    let local: u16 = parts[1].parse().expect("local port");
    let remote: u16 = parts[3].parse().expect("remote port");
    // A gated fake says it is preparing, then binds only once the test lets it (or after a
    // long time, so a failed test does not leave it waiting for ever).
    if let Ok(preparing) = std::env::var(FAKE_READY_ENV)
        && !preparing.is_empty()
    {
        std::fs::write(&preparing, b"preparing\n").expect("preparing file");
        let go = std::env::var(FAKE_GO_ENV).expect("go file");
        let until = Instant::now() + Duration::from_secs(30);
        while !Path::new(&go).exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    // What ssh at -v writes right before it binds the forward's port, and once its forwards
    // listen; the tunnel is ready only after both.
    eprintln!("debug1: Local forwarding listening on 127.0.0.1 port {local}.");
    let listener = match TcpListener::bind(("127.0.0.1", local)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind [127.0.0.1]:{local}: {e}");
            std::process::exit(255);
        }
    };
    eprintln!("debug1: Entering interactive session.");
    for (n, conn) in listener.incoming().enumerate() {
        let Ok(conn) = conn else { continue };
        std::thread::spawn(move || forward(n, conn, remote));
    }
}

fn forward(n: usize, client: TcpStream, remote: u16) {
    let Ok(server) = TcpStream::connect(("127.0.0.1", remote)) else {
        eprintln!("channel {n}: open failed: connect failed: Connection refused");
        return;
    };
    let (mut c_read, mut s_write) = (
        client.try_clone().expect("clone"),
        server.try_clone().expect("clone"),
    );
    let up = std::thread::spawn(move || {
        let _copied = io::copy(&mut c_read, &mut s_write);
        let _closed = s_write.shutdown(std::net::Shutdown::Write);
    });
    let (mut s_read, mut c_write) = (server, client);
    let _copied = io::copy(&mut s_read, &mut c_write);
    let _closed = c_write.shutdown(std::net::Shutdown::Write);
    let _joined = up.join();
}

#[test]
fn a_discovered_peer_gets_a_link_and_a_bulk_channel_through_the_tunnel() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("link");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let transport = fake.transport();
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let mut link =
        dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    assert_eq!(link.peer().transport(), TransportKind::Ssh);
    assert_eq!(link.client_id(), Some(1));
    assert_eq!(server.policy.links.load(Ordering::SeqCst), 1);

    let (mut reader, writer) = link.take_ordered().expect("ordered");
    writer
        .write_frame(StreamTag::Data, b"over ssh")
        .expect("write");
    assert_eq!(reader.read_frame().expect("echo").payload, b"over ssh");

    let mut bulk = link.open_bulk(None).expect("bulk");
    bulk.writer
        .write_frame(StreamTag::Data, b"bulk")
        .expect("write");
    assert_eq!(
        bulk.reader.read_frame().expect("bulk echo").payload,
        b"bulk"
    );
    // The bulk channel went through the same tunnel.
    assert_eq!(fake.tunnels_started(), 1);
    assert_eq!(transport.live_tunnels(), 1);
}

/// Connections to the same record share the published tunnel; a new instance ID gets a new
/// one; the last channel through a tunnel reaps its ssh child.
#[test]
fn a_published_tunnel_is_shared_until_its_last_channel_ends() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("reuse");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let transport = fake.transport();
    let cancel = AttemptCancel::new();
    let dial = || {
        let conn = transport.connect(&target(), &cancel).expect("connect");
        dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake")
    };
    let first = dial();
    let second = dial();
    assert_eq!(fake.tunnels_started(), 1);
    assert_eq!(transport.live_tunnels(), 1);

    // A restarted peer publishes a new instance ID: the old tunnel is not used for it.
    fake.publish_record(server.addr.port(), token('a'), "instance-2");
    let third = dial();
    assert_eq!(fake.tunnels_started(), 2);
    assert_eq!(transport.live_tunnels(), 2);
    let pids = fake.tunnel_pids();
    assert_eq!(pids.len(), 2, "{pids:?}");

    drop(first);
    assert_eq!(
        transport.live_tunnels(),
        2,
        "the second link still holds the first tunnel"
    );
    drop(second);
    drop(third);
    wait_until("the tunnels to be reaped", || transport.live_tunnels() == 0);
    wait_until("the ssh children to exit", || fake.tunnel_pids().is_empty());
}

/// A published tunnel is reused only for a discovery that reached the target the tunnel was
/// opened to: the same shared key resolved to another target later (here `-G` prints another
/// user) ends with `TargetMismatch` before the token goes through the tunnel, and no tunnel is
/// started (docs/design/ssh-backends.md "포트 발견과 터널의 대상 일치").
#[test]
fn a_shared_tunnel_is_not_reused_for_another_target() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("reuse-target");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let transport = fake.transport();
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let first = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    assert_eq!(transport.live_tunnels(), 1);
    fake.resolve_user("other");
    match transport.connect(&target(), &cancel) {
        Err(ConnectError::TargetMismatch { discovery, tunnel }) => {
            assert_eq!(discovery.user, "other");
            assert_eq!(tunnel.user, "u");
        }
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("the tunnel to user u was reused for user other"),
    }
    assert_eq!(fake.tunnels_started(), 1);
    drop(first);
    wait_until("the tunnel to be reaped", || transport.live_tunnels() == 0);
    wait_until("the ssh children to exit", || fake.tunnel_pids().is_empty());
}

#[test]
fn a_port_only_record_is_a_peer_too_old_without_a_tunnel() {
    let fake = FakeSsh::new("legacy");
    fake.publish("45123\n");
    match fake.transport().connect(&target(), &AttemptCancel::new()) {
        Err(ConnectError::PeerTooOld { evidence }) => {
            assert_eq!(evidence, TooOldEvidence::PortOnlyDiscovery);
        }
        other => panic!("expected PeerTooOld: {other:?}"),
    }
    assert_eq!(fake.tunnels_started(), 0);
}

#[test]
fn a_record_with_another_token_is_refused_by_the_acceptor() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("token");
    fake.publish_record(server.addr.port(), token('b'), "instance-1");
    let transport = fake.transport();
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    match dial_handshake(conn, &client(), Holder::Dialer, None, &cancel) {
        Err(HandshakeError::Rejected { reason, .. }) => {
            assert_eq!(reason, RejectReason::TokenInvalid);
        }
        other => panic!("expected a token refusal: {other:?}"),
    }
    // A tunnel whose first handshake failed is not shared, and the failed connection was
    // its last holder.
    wait_until("the unshared tunnel to be reaped", || {
        fake.tunnel_pids().is_empty()
    });
    assert_eq!(transport.live_tunnels(), 0);
}

#[test]
fn a_stale_record_is_reported_as_an_absent_remote_listener() {
    let fake = FakeSsh::new("absent");
    let port = closed_port();
    fake.publish_record(port, token('a'), "instance-1");
    let transport = fake.transport();
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let error = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel)
        .expect_err("nothing listens");
    match &error {
        HandshakeError::RemoteListenerAbsent(absent) => assert_eq!(absent.remote_port, port),
        other => panic!("expected an absent listener: {other:?}"),
    }
    assert!(error.is_retryable());
}

/// A cancel while a new tunnel is still being prepared makes `connect` return `Cancelled`
/// once the preparation ends, reaps that tunnel and shares nothing: the next attempt starts
/// its own tunnel.
#[test]
fn a_cancel_during_tunnel_preparation_reaps_it_and_returns_cancelled() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::gated("prepare");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let transport = Arc::new(fake.transport());
    let cancel = AttemptCancel::new();
    let attempt = {
        let transport = Arc::clone(&transport);
        let cancel = cancel.clone();
        std::thread::spawn(move || transport.connect(&target(), &cancel).map(drop))
    };
    // The tunnel says it is preparing, and it cannot finish before the test lets it: the
    // cancel comes inside the preparation whatever the scheduling.
    wait_until("the tunnel to prepare", || {
        fake.a_tunnel_is_preparing() || attempt.is_finished()
    });
    assert!(
        !attempt.is_finished(),
        "{:?}",
        attempt.join().expect("attempt")
    );
    cancel.cancel();
    fake.let_tunnels_bind();
    let result = attempt.join().expect("attempt");
    assert!(matches!(result, Err(ConnectError::Cancelled)), "{result:?}");
    wait_until("the cancelled tunnel to be reaped", || {
        fake.tunnel_pids().is_empty()
    });
    let conn = transport
        .connect(&target(), &AttemptCancel::new())
        .expect("a fresh attempt");
    assert_eq!(
        fake.tunnels_started(),
        2,
        "the cancelled tunnel was not shared"
    );
    drop(conn);
}

#[test]
fn cancelling_the_attempt_reaps_its_unpublished_tunnel() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("cancel");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let transport = fake.transport();
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    assert_eq!(fake.tunnel_pids().len(), 1);
    cancel.cancel();
    wait_until("the cancelled tunnel to be reaped", || {
        fake.tunnel_pids().is_empty()
    });
    assert!(matches!(
        conn.endpoint.connect_more(&AttemptCancel::new()),
        Err(ConnectError::Io(_))
    ));
    assert!(matches!(
        transport.connect(&target(), &cancel),
        Err(ConnectError::Cancelled)
    ));
}

/// The side that starts the tunnel makes one entry per tunnel: the attach links, the bulk
/// channels on it and a second connection that shares it are all in that one entry. A
/// reconnection through a new tunnel is a new entry naming the old one. The far end makes an
/// `ssh_inbound` entry per channel, with the same link ID and edge value.
#[test]
fn a_tunnel_is_one_entry_with_its_links_and_channels() {
    let far = ConnectionTable::default();
    let server = echo_server_reporting(token('a'), Some(far.clone()));
    let fake = FakeSsh::new("entries");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let options = ConnectOptions::new().with_name("box");
    let conn = transport
        .connect_with(&target(), &cancel, &options)
        .expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let bulk = link.open_bulk(None).expect("bulk");
    // A second connection to the same record shares the tunnel and its entry.
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let second = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    assert_eq!(fake.tunnels_started(), 1);

    let entries = table.connections();
    assert_eq!(entries.len(), 1, "{entries:#?}");
    let entry = &entries[0];
    assert_eq!(entry.path, PathKind::SshForward);
    assert_eq!(entry.direction, Direction::Forward);
    assert_eq!(entry.local_side, Side::Dialer);
    assert_eq!(entry.state, ConnectionState::Connected);
    assert_eq!(entry.phase, None);
    assert_eq!(entry.peer.name.as_deref(), Some("box"));
    assert_eq!(entry.peer.instance_id.as_deref(), Some("acceptor-1"));
    assert_eq!(entry.rtt, None);
    assert_eq!(
        entry.via,
        Via::Ssh {
            target: "fake-host".into(),
            remote_port: Some(server.addr.port()),
        }
    );
    let names: Vec<_> = entry.segments.iter().map(|s| s.name).collect();
    assert_eq!(names, ["local_forward", "ssh", "remote_listener"]);
    assert!(
        entry.segments[0]
            .local
            .as_deref()
            .is_some_and(|l| l.starts_with("127.0.0.1:")),
        "{:?}",
        entry.segments[0]
    );
    assert_eq!(entry.segments[1].remote.as_deref(), Some("fake-host"));
    assert_eq!(
        entry.segments[2].remote,
        Some(format!("127.0.0.1:{}", server.addr.port()))
    );
    let link_ids: Vec<_> = entry.links.iter().map(|l| l.link_id).collect();
    assert_eq!(link_ids, [link.link_id(), second.link_id()]);
    assert!(
        entry
            .links
            .iter()
            .all(|l| l.transport == EdgeTransport::SshForward && l.local_side == Side::Dialer)
    );
    assert_eq!(entry.bulk_channels, 1);
    let steps: Vec<_> = entry.history.iter().map(|h| (h.state, h.phase)).collect();
    assert_eq!(
        steps,
        [
            (ConnectionState::Connecting, Some(Phase::PortDiscovery)),
            (ConnectionState::Connecting, Some(Phase::Tunnel)),
            (ConnectionState::Connecting, Some(Phase::Handshake)),
            (ConnectionState::Connected, None),
        ]
    );

    // The far end saw three loopback channels: two links and the bulk channel. Its link rows
    // come after its ACKs, so the wait covers them too.
    wait_until("the far end's entries and link rows", || {
        let entries = far.connections();
        entries.len() == 3 && entries.iter().map(|e| e.links.len()).sum::<usize>() == 2
    });
    let far_entries = far.connections();
    let far_links: Vec<_> = far_entries.iter().flat_map(|e| e.links.clone()).collect();
    assert_eq!(far_links.len(), 2);
    for (near, far) in entry.links.iter().zip(&far_links) {
        assert_eq!(near.link_id, far.link_id);
        assert_eq!(
            near.transport, far.transport,
            "both ends give one edge value"
        );
        assert_eq!(far.local_side, Side::Acceptor);
    }
    assert!(far_entries.iter().all(|e| e.path == PathKind::SshInbound));

    // The tunnel ends with its last channel; a reconnection is a new entry naming it.
    let first = entry.id;
    drop((bulk, link, second));
    wait_until("the entry to end", || {
        table
            .connection(first)
            .is_some_and(|e| e.state == ConnectionState::Disconnected)
    });
    let ended = table.connection(first).expect("kept");
    assert!(ended.last_cause.is_some(), "{ended:#?}");
    let conn = transport
        .connect_with(&target(), &cancel, &ConnectOptions::new().after(first))
        .expect("reconnect");
    let again = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let entries = table.connections();
    assert_eq!(entries.len(), 2);
    let next = &entries[1];
    assert!(next.id > first);
    assert_eq!(next.previous, Some(first));
    assert!(!next.previous_dropped);
    assert_eq!(next.state, ConnectionState::Connected);
    assert_eq!(next.history[0].state, ConnectionState::Reconnecting);
    assert_eq!(next.links[0].link_id, again.link_id());
    assert_ne!(again.link_id(), link_ids[0], "a new link, a new ID");
}

/// The channel addresses on the `local_forward` segment of the one connected entry.
fn forwarded(table: &ConnectionTable) -> Vec<String> {
    let entries: Vec<_> = table
        .connections()
        .into_iter()
        .filter(|e| e.state == ConnectionState::Connected)
        .collect();
    assert_eq!(entries.len(), 1, "{entries:#?}");
    entries[0]
        .segments
        .iter()
        .find(|s| s.name == "local_forward")
        .and_then(|s| s.remote.clone())
        .map(|r| r.split(FORWARDED_SEPARATOR).map(String::from).collect())
        .unwrap_or_default()
}

/// How long the far end waits for a channel that sends its first line, all its accepts and
/// reads together.
const OPENING: Duration = Duration::from_secs(20);

/// The next channel `far` accepts that sends a first line within [`OPENING`], and that line.
/// The tunnel's readiness check connects and closes without one; the fake forwards it too. No
/// such channel in time fails the calling thread instead of leaving it in an accept.
fn next_opening(far: &TcpListener) -> (RawChannel, Vec<u8>) {
    let deadline = Instant::now() + OPENING;
    far.set_nonblocking(true).expect("non-blocking accept");
    loop {
        // Checked on every turn: channels that keep coming without a first line do not hold
        // the far end past its bound either.
        assert!(
            Instant::now() < deadline,
            "no channel sent a first line within {OPENING:?}"
        );
        let stream = match far.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            Err(error) => panic!("a channel: {error:?}"),
        };
        // An accepted socket may take the listener's mode.
        stream.set_nonblocking(false).expect("blocking channel");
        let mut channel = RawChannel::from_tcp(stream).expect("channel");
        match read_first_line(&mut channel, MAX_HANDSHAKE_LINE, deadline) {
            Ok(line) => return (channel, line),
            // The read runs to the far end's own deadline.
            Err(FirstLineError::TimedOut) => {
                panic!("no channel sent a first line within {OPENING:?}")
            }
            Err(_) => {}
        }
    }
}

/// A bulk opening through a shared tunnel, cancelled while the far end holds it after its
/// message 1, returns `Cancelled` well before a long `tunnel.verdict_grace`: the cancel came
/// before the outcome, so no listener verdict is waited for. The tunnel, its entry and the
/// ordered channel stay; the channel's address leaves the `local_forward` segment and no bulk
/// channel is counted (docs/design/transport.md "시도 취소, 닫기, 회수").
#[test]
fn a_cancelled_bulk_opening_leaves_the_tunnel_and_skips_the_verdict_wait() {
    let grace = Duration::from_secs(8);
    let far = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = far.local_addr().expect("addr").port();
    let config = AcceptConfig::new(
        common::key(2),
        "acceptor-1",
        Some(token('a')),
        Arc::new(EchoPolicy::default()),
    )
    .expect("instance ID")
    .with_timeouts(common::timeouts());
    let fake = FakeSsh::new("bulk-cancel");
    fake.publish_record(port, token('a'), "instance-1");
    let mut settings = SshSettings::new();
    settings
        .set("tunnel.verdict_grace", SshValue::Duration(grace))
        .expect("verdict grace");
    let table = ConnectionTable::default();
    let transport = fake
        .transport_with(settings)
        .with_connections(table.clone());
    let far = Arc::new(far);
    // The far end answers the link's channel.
    let accepting = {
        let far = Arc::clone(&far);
        std::thread::spawn(move || {
            let (channel, line) = next_opening(&far);
            accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new())
        })
    };
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let mut link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("link");
    let mut parent = match accepting.join().expect("acceptor") {
        Ok(Accepted::Link(parent)) => *parent,
        other => panic!("expected a link: {other:?}"),
    };
    let before = forwarded(&table);

    // The far end reads the bulk opening's message 1, sees its address listed and cancels.
    let cancel = AttemptCancel::new();
    let holding = {
        let far = Arc::clone(&far);
        let cancel = cancel.clone();
        let table = table.clone();
        let listed = before.len() + 1;
        std::thread::spawn(move || {
            let (channel, _) = next_opening(&far);
            let during = forwarded(&table);
            let cancelled_at = Instant::now();
            cancel.cancel();
            (channel, during.len() == listed, cancelled_at)
        })
    };
    let result = link.open_bulk_with_cancel(None, &cancel);
    let returned = Instant::now();
    let cancelled_on_return = cancel.is_cancelled();
    // Checked before the far end is joined: an opening that failed without a channel for it
    // fails here, and the far end gives up after its own bound.
    assert!(
        matches!(result, Err(HandshakeError::Cancelled)),
        "{result:?}"
    );
    assert!(
        cancelled_on_return,
        "the opening returned before the far end cancelled"
    );
    let (_held, listed, cancelled_at) = holding.join().expect("holder");
    // From the peer's cancel: the loopback connect and the peer's read before it do not count.
    let took = returned
        .checked_duration_since(cancelled_at)
        .expect("the opening returned before the far end cancelled");
    assert!(
        took < grace / 2,
        "the opening returned {took:?} after the cancel: it waited for the listener verdict"
    );
    assert!(listed, "the opening's address was listed while it waited");
    assert_eq!(
        forwarded(&table),
        before,
        "the opening's address left the list"
    );
    assert_eq!(transport.live_tunnels(), 1);
    let entries = table.connections();
    assert_eq!(entries.len(), 1, "{entries:#?}");
    assert_eq!(entries[0].state, ConnectionState::Connected);
    assert_eq!(entries[0].bulk_channels, 0);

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

/// A refused handshake ends both entries with its reason: the near one as the peer's
/// refusal, the far one as this end's. The near entry's last transition and its event carry
/// the same cause, also for a request channel and when the table keeps no closed entry.
#[test]
fn a_refused_handshake_ends_both_entries_with_the_reason() {
    let far = ConnectionTable::default();
    let server = echo_server_reporting(token('a'), Some(far.clone()));
    let fake = FakeSsh::new("refused-entry");
    fake.publish_record(server.addr.port(), token('b'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    assert!(dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).is_err());
    let rejected = Some(Cause::Rejected(RejectReason::TokenInvalid));
    // The tunnel's entry ended when the failed attempt let go of it.
    let entry = table.connections().pop().expect("the entry");
    assert_eq!(entry.state, ConnectionState::Disconnected);
    assert_eq!(entry.last_cause, rejected);
    let last = entry.history.last().expect("history");
    assert_eq!(
        (last.state, last.cause.clone()),
        (ConnectionState::Disconnected, rejected.clone())
    );
    assert_eq!(ended_causes(&table), std::slice::from_ref(&rejected));
    wait_until("the far entry to end", || {
        far.connections()
            .first()
            .is_some_and(|e| e.state == ConnectionState::Disconnected)
    });
    assert_eq!(
        far.connections()[0].last_cause,
        Some(Cause::Refused(RejectReason::TokenInvalid))
    );

    // A request channel, with no closed entry kept: only the event tells the end.
    let table = ConnectionTable::new(ConnectionTableConfig::new().with_keep_closed(0));
    let transport = fake.transport().with_connections(table.clone());
    let conn = transport.connect(&target(), &cancel).expect("connect");
    assert!(dial_request(conn, &client(), &cancel).is_err());
    assert!(table.connections().is_empty(), "no closed entry kept");
    assert_eq!(ended_causes(&table), [rejected]);
}

/// The causes of the `disconnected` transitions among the table's events.
fn ended_causes(table: &ConnectionTable) -> Vec<Option<Cause>> {
    table
        .events()
        .into_iter()
        .filter_map(|e| match e {
            ConnectionEvent::Transition { entry, .. }
                if entry.state == ConnectionState::Disconnected =>
            {
                Some(entry.cause)
            }
            _ => None,
        })
        .collect()
}

/// The entry of a redialed SSH connection shows the settings applied to it: the link
/// timeouts and the redial values, each `configured` where the consumer gave it and
/// `default` where not.
#[test]
fn ssh_connection_reports_applied_sources() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("applied");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    // One SSH crate value given, with the value of its default.
    let mut ssh_settings = SshSettings::new();
    ssh_settings
        .set(
            "ssh.server_alive_interval",
            tasty_net_ssh::settings::Value::Duration(Duration::from_secs(15)),
        )
        .expect("a valid value");
    let transport = fake
        .transport_with(ssh_settings)
        .with_connections(table.clone());
    // The lost connection: an attempt whose ssh cannot start.
    let broken = SshTransport::new(
        SshLauncher::new(fake.script.with_extension("missing")).with_settings(system_only()),
        PortDiscoveryConfig {
            remote_program: "netprog".into(),
            remote_args: vec!["port".into()],
            data_dir: ".netprog".into(),
            port_file: "record".into(),
            explicit_port_file: None,
        },
        PortMode::FileUnix,
    )
    .with_connections(table.clone());
    let cancel = AttemptCancel::new();
    assert!(broken.connect(&target(), &cancel).is_err());
    let lost = table.connections()[0].id;
    // The lost entry shows the failed choice before any discovery.
    let lost_entry = table.connection(lost).expect("lost");
    assert_eq!(lost_entry.last_cause, Some(Cause::SshBackendUnavailable));
    assert_eq!(
        lost_entry
            .ssh
            .as_ref()
            .map(|s| (s.backend.backend, s.session_id)),
        Some((None, None))
    );

    let redialer = Redialer::new(
        &table,
        RedialerConfig::new().with_initial(Duration::from_millis(10)),
    )
    .expect("valid");
    // common::timeouts() gives every link timeout but the heartbeat interval, the handshake
    // timeout with its default value.
    let link = redialer
        .redial(lost, None, &cancel, |options| {
            let conn = transport
                .connect_with(&target(), &cancel, options)
                .map_err(HandshakeError::Connect)?;
            dial_handshake(conn, &client(), Holder::Dialer, None, &cancel)
        })
        .expect("redialed");
    let entry = table.connections().pop().expect("the redialed entry");
    assert_eq!(entry.previous, Some(lost));
    assert_eq!(entry.state, ConnectionState::Connected);
    assert_eq!(entry.links[0].link_id, link.link_id());
    assert_eq!(entry.redial.as_ref().map(|r| r.attempt), Some(1));
    // The connected entry shows the system backend, the file it found and the tunnel's
    // session (the `ssh -N` child).
    let ssh = entry.ssh.as_ref().expect("the ssh field");
    assert_eq!(ssh.backend.backend, Some(SshBackendKind::System));
    assert_eq!(
        ssh.backend.reason,
        BackendReason::Found {
            path: fake.script.clone()
        }
    );
    assert!(ssh.session_id.is_some(), "{ssh:?}");
    assert_eq!(ssh.resolved, None);
    // The entry's session is the tunnel's entry in the connector's session list.
    let sessions = transport.connector().sessions();
    let session = sessions
        .iter()
        .find(|s| Some(s.id) == ssh.session_id)
        .unwrap_or_else(|| panic!("{:?} is not in {sessions:#?}", ssh.session_id));
    assert_eq!(session.backend, SshBackendKind::System);
    assert_eq!(session.handles.tunnels, 1);
    let source = |key: &str| {
        entry
            .applied
            .iter()
            .find(|s| s.key == key)
            .map(|s| s.source.as_str())
            .unwrap_or_else(|| panic!("{key} is not applied: {:#?}", entry.applied))
    };
    assert_eq!(source("link.read_timeout"), "configured");
    assert_eq!(source("link.role_proposal_timeout"), "configured");
    assert_eq!(source("link.drain_cap"), "configured");
    // Given with the value of the default: configured.
    assert_eq!(source("link.handshake_timeout"), "configured");
    assert_eq!(source("link.write_timeout"), "configured");
    assert_eq!(source("link.heartbeat_interval"), "default");
    // A sixth of the configured 10 s read timeout is shorter than the default 5 s interval:
    // the read timeout gives the interval the link runs with, and its source.
    let effective = entry
        .applied
        .iter()
        .find(|s| s.key == "link.heartbeat_effective_interval")
        .expect("the effective interval");
    assert_eq!(effective.source.as_str(), "configured");
    assert_eq!(
        effective.value,
        tasty_net_transport::settings::SettingValue::Duration(Duration::from_secs(10) / 6)
    );
    assert_eq!(source("redial.initial"), "configured");
    // The transport's own value, not given.
    assert_eq!(source("ssh_transport.local_connect_timeout"), "default");
    // The SSH crate's values the tunnel ran with: the one given with its default value is
    // configured, the others default.
    let value = |key: &str| {
        entry
            .applied
            .iter()
            .find(|s| s.key == key)
            .map(|s| s.value)
            .unwrap_or_else(|| panic!("{key} is not applied"))
    };
    assert_eq!(source("ssh.server_alive_interval"), "configured");
    assert_eq!(
        value("ssh.server_alive_interval"),
        tasty_net_transport::settings::SettingValue::Ssh(tasty_net_ssh::settings::Value::Duration(
            Duration::from_secs(15)
        ))
    );
    for key in [
        "ssh.connect_timeout",
        "tunnel.ready_timeout",
        "backoff.initial",
    ] {
        assert_eq!(source(key), "default", "{key}");
    }
    assert_eq!(
        entry
            .applied
            .iter()
            .filter(|s| matches!(
                s.source,
                tasty_net_transport::settings::SettingSource::Ssh(_)
            ))
            .count(),
        tasty_net_ssh::settings::DEFAULTS
            .iter()
            .filter(|s| !s.key.starts_with("embedded."))
            .count(),
        "every numeric setting of the SSH crate but the embedded backend's, once"
    );
    for key in [
        "redial.multiplier",
        "redial.max_delay",
        "redial.jitter",
        "redial.give_up_after",
        "redial.max_attempts",
    ] {
        assert_eq!(source(key), "default", "{key}");
    }
}

/// A target's own `ConnectTimeout` wins over `ssh.connect_timeout`, so the entry shows the
/// target's value with the source `target`. A value the SSH crate does not read is not shown:
/// ssh does not use the setting, and the value is text (`applied_options` shows it).
#[test]
fn a_target_connect_timeout_shows_in_applied_as_the_targets() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("target-timeout");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let shown_for = |options: &[&str]| {
        let mut target = target();
        target.extra_options = options.iter().map(|o| (*o).to_owned()).collect();
        let conn = transport.connect(&target, &cancel).expect("connect");
        let id = table.connections().last().expect("the entry").id;
        let link =
            dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
        let entry = table.connection(id).expect("the entry");
        drop(link);
        entry
            .applied
            .iter()
            .find(|s| s.key == "ssh.connect_timeout")
            .map(|s| (s.value, s.source.as_str()))
    };
    let time = |secs| {
        SettingValue::Ssh(tasty_net_ssh::settings::Value::Duration(
            Duration::from_secs(secs),
        ))
    };
    assert_eq!(shown_for(&[]), Some((time(10), "default")));
    assert_eq!(
        shown_for(&["ConnectTimeout=1m"]),
        Some((time(60), "target"))
    );
    assert_eq!(shown_for(&["ConnectTimeout=ten"]), None);
}

/// An `ssh.overrides` entry for `ConnectTimeout` wins over `ssh.connect_timeout` when the
/// target sets none (ssh reads the target's options, then the overrides, then this crate's
/// own value), so the entry shows it with the source `override`.
#[test]
fn an_override_connect_timeout_shows_in_applied_as_the_overrides() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("override-timeout");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let mut settings = SshSettings::new();
    settings
        .set_list("ssh.overrides", &["ConnectTimeout=3"])
        .expect("a valid override");
    let transport = fake
        .transport_with(settings)
        .with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let entry = table.connections().pop().expect("the entry");
    let shown = entry
        .applied
        .iter()
        .find(|s| s.key == "ssh.connect_timeout")
        .map(|s| (s.value, s.source.as_str()));
    assert_eq!(
        shown,
        Some((
            SettingValue::Ssh(tasty_net_ssh::settings::Value::Duration(
                Duration::from_secs(3)
            )),
            "override"
        ))
    );
    drop(link);
}

/// A redial that joins a shared tunnel shows the values the tunnel was opened with, which its
/// channel runs with, not the ones its transport was given since.
#[test]
fn a_redial_that_joins_a_shared_tunnel_shows_the_tunnels_values() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("join-applied");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let _first = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    // The same transport, its shared tunnel still open, with a value changed.
    let transport = transport.with_local_connect_timeout(Duration::from_secs(7));
    let broken = broken_transport(&fake, &table);
    assert!(broken.connect(&target(), &cancel).is_err());
    let lost = table.connections().last().expect("the lost entry").id;
    let redialer = Redialer::new(
        &table,
        RedialerConfig::new()
            .with_initial(Duration::from_millis(1))
            .with_jitter(0.0)
            .with_max_attempts(1),
    )
    .expect("valid");
    let _joined = redialer
        .redial(lost, None, &cancel, |options| {
            let conn = transport
                .connect_with(&target(), &cancel, options)
                .map_err(HandshakeError::Connect)?;
            dial_handshake(conn, &client(), Holder::Dialer, None, &cancel)
        })
        .expect("joined");
    assert_eq!(fake.tunnels_started(), 1);
    let pending = table
        .connections()
        .into_iter()
        .find(|e| e.previous == Some(lost))
        .expect("the redial's entry");
    let shown = pending
        .applied
        .iter()
        .find(|s| s.key == "ssh_transport.local_connect_timeout")
        .map(|s| (s.value, s.source.as_str()));
    assert_eq!(
        shown,
        Some((SettingValue::Duration(Duration::from_secs(5)), "default")),
        "{:#?}",
        pending.applied
    );
    // The reconnection's entry shows the peer its handshake proved, as the joined one does.
    let joined = table.connections()[0].clone();
    assert!(joined.peer.instance_verified, "{:#?}", joined.peer);
    assert_eq!(pending.peer.device_id, joined.peer.device_id);
    assert_eq!(pending.peer.instance_id, joined.peer.instance_id);
    assert!(pending.peer.instance_verified, "{:#?}", pending.peer);
}

/// An SSH entry's `applied` leaves the embedded backend's settings out, even one given: the
/// entry's `ssh` field names its backend, and `SshConnector::inspect` shows those values.
#[test]
fn an_ssh_entry_leaves_the_embedded_settings_out() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("no-embedded-rows");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let mut settings = SshSettings::new();
    settings
        .set(
            "embedded.auth_timeout",
            tasty_net_ssh::settings::Value::Duration(Duration::from_secs(30)),
        )
        .expect("a valid value");
    let transport = fake
        .transport_with(settings)
        .with_connections(table.clone());
    // Contrast: the connector has embedded settings, the one given among them.
    let given: Vec<_> = transport
        .connector()
        .settings()
        .entries()
        .into_iter()
        .filter(|e| e.key.starts_with("embedded."))
        .map(|e| (e.key, e.source))
        .collect();
    assert!(
        given.contains(&(
            "embedded.auth_timeout",
            tasty_net_ssh::settings::Source::Configured
        )),
        "{given:?}"
    );
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let entry = table.connections().pop().expect("the entry");
    let embedded: Vec<_> = entry
        .applied
        .iter()
        .filter(|s| s.key.starts_with("embedded."))
        .map(|s| s.key)
        .collect();
    assert_eq!(embedded, Vec::<&str>::new());
    // Contrast: the other SSH crate settings are there.
    assert!(
        entry.applied.iter().any(|s| s.key == "ssh.connect_timeout"),
        "{:#?}",
        entry.applied
    );
    drop(link);
}

/// A redial whose SSH attempt failed and whose next attempt goes another way (P2P) does not
/// keep the SSH rows or the `ssh` field: each attempt starts with the redialer's own values,
/// and its transport adds its own.
#[test]
fn a_redial_attempt_does_not_keep_an_earlier_ssh_attempts_values() {
    let fake = FakeSsh::new("redial-switch");
    let table = ConnectionTable::default();
    let broken = broken_transport(&fake, &table);
    let cancel = AttemptCancel::new();
    assert!(broken.connect(&target(), &cancel).is_err());
    let lost = table.connections().last().expect("the lost entry").id;
    let redialer = Redialer::new(
        &table,
        RedialerConfig::new()
            .with_initial(Duration::from_millis(1))
            .with_jitter(0.0)
            .with_max_attempts(2),
    )
    .expect("valid");
    let keys = || -> (Vec<&'static str>, bool) {
        let entry = table
            .connections()
            .into_iter()
            .find(|e| e.previous == Some(lost))
            .expect("the redial's entry");
        (
            entry.applied.iter().map(|s| s.key).collect(),
            entry.ssh.is_some(),
        )
    };
    let ssh = |key: &&str| key.starts_with("ssh.") || key.starts_with("ssh_transport.");
    let mut number = 0;
    let mut seen = Vec::new();
    let result = redialer.redial(lost, None, &cancel, |options| {
        number += 1;
        if number == 1 {
            let failed = broken
                .connect_with(&target(), &cancel, options)
                .map_err(HandshakeError::Connect);
            seen.push(keys());
            return failed.map(drop);
        }
        // The second attempt, as a P2P one would, finds the entry before it reports.
        seen.push(keys());
        Err(HandshakeError::Connect(ConnectError::Cancelled))
    });
    assert!(result.is_err());
    assert_eq!(seen.len(), 2, "{seen:?}");
    let (ssh_keys, ssh_field) = &seen[0];
    assert!(
        ssh_keys.iter().any(ssh),
        "the SSH attempt shows its values: {seen:?}"
    );
    assert!(*ssh_field, "the SSH attempt fills the ssh field");
    let (next_keys, next_field) = &seen[1];
    assert!(
        !next_keys.iter().any(ssh),
        "the next attempt kept the SSH rows: {next_keys:?}"
    );
    assert!(next_keys.contains(&"redial.initial"), "{next_keys:?}");
    assert!(
        !*next_field,
        "the next attempt kept the SSH attempt's ssh field"
    );
}

/// Settings that keep the system backend: an attempt whose program is missing ends without
/// a fallback, whichever backends are built.
fn system_only() -> SshSettings {
    let mut settings = SshSettings::new();
    settings.set_text("ssh.backend", "system").expect("system");
    settings
}

/// A target with memory keys ends at the system backend's choice before any `ssh` starts,
/// and its entry still shows that backend and the file it found.
#[cfg(feature = "embedded-ssh")]
#[test]
fn a_target_refused_for_its_memory_keys_shows_the_system_choice() {
    use russh::keys::ssh_key::LineEnding;
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
    let fake = FakeSsh::new("memory-key");
    let table = ConnectionTable::default();
    let transport = fake
        .transport_with(system_only())
        .with_connections(table.clone());
    let text = russh::keys::PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[1; 32])),
        "test",
    )
    .expect("key")
    .to_openssh(LineEnding::LF)
    .expect("encode");
    let mut target = target();
    target
        .memory_keys
        .push(tasty_net_ssh::MemoryKey::new(text.as_bytes().to_vec(), None).expect("memory key"));
    let error = transport
        .connect(&target, &AttemptCancel::new())
        .unwrap_err();
    assert!(
        matches!(
            &error,
            ConnectError::Backend(tasty_net_ssh::SshBackendError::BackendUnavailable { .. })
        ),
        "{error:?}"
    );
    let entry = table.connections().pop().expect("the entry");
    // A backend that cannot serve the target is a refusal before the network.
    assert_eq!(entry.last_cause, Some(Cause::SshConfigRefused));
    let ssh = entry.ssh.as_ref().expect("the ssh field");
    assert_eq!(ssh.backend.backend, Some(SshBackendKind::System));
    assert_eq!(ssh.backend.reason, BackendReason::Configured);
    assert_eq!(ssh.backend.program(), Some(fake.script.as_path()));
    assert!(fake.tunnel_pids().is_empty(), "no ssh started");
}

/// A transport whose ssh program does not exist, reporting in `table`: its attempts find no
/// backend (`ssh_backend_unavailable`) and give a lost entry to redial.
fn broken_transport(fake: &FakeSsh, table: &ConnectionTable) -> SshTransport {
    SshTransport::new(
        SshLauncher::new(fake.script.with_extension("missing")).with_settings(system_only()),
        PortDiscoveryConfig {
            remote_program: "netprog".into(),
            remote_args: vec!["port".into()],
            data_dir: ".netprog".into(),
            port_file: "record".into(),
            explicit_port_file: None,
        },
        PortMode::FileUnix,
    )
    .with_connections(table.clone())
}

/// A redial that joins a live shared tunnel keeps its own entry `reconnecting` until a
/// handshake on that tunnel succeeds: a failed join is retried, and when the attempts run out
/// the entry ends with `redial_exhausted`; a later attempt through a new tunnel brings the
/// same entry to `connected`.
#[test]
fn a_redial_that_joins_a_shared_tunnel_settles_after_its_handshake() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("redial-join");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let first = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let tunnel_entry = table.connections()[0].id;
    let broken = broken_transport(&fake, &table);
    let lose = || {
        assert!(broken.connect(&target(), &cancel).is_err());
        table.connections().last().expect("the lost entry").id
    };
    let entry_after = |lost| {
        table
            .connections()
            .into_iter()
            .find(|e| e.previous == Some(lost))
            .expect("the redial's entry")
    };
    let redialer = |attempts| {
        Redialer::new(
            &table,
            RedialerConfig::new()
                .with_initial(Duration::from_millis(1))
                .with_jitter(0.0)
                .with_max_attempts(attempts),
        )
        .expect("valid")
    };

    // A handshake that succeeds on the shared tunnel, and only then, ends the redial's entry
    // naming the tunnel's entry.
    let lost = lose();
    let joined = redialer(1)
        .redial(lost, None, &cancel, |options| {
            let conn = transport
                .connect_with(&target(), &cancel, options)
                .map_err(HandshakeError::Connect)?;
            assert_eq!(entry_after(lost).state, ConnectionState::Reconnecting);
            dial_handshake(conn, &client(), Holder::Dialer, None, &cancel)
        })
        .expect("joined");
    assert_eq!(fake.tunnels_started(), 1);
    let pending = entry_after(lost);
    assert_eq!(pending.state, ConnectionState::Disconnected);
    assert_eq!(pending.last_cause, Some(Cause::SharedTunnel(tunnel_entry)));
    let shared = table.connection(tunnel_entry).expect("the tunnel's entry");
    assert!(
        shared.links.iter().any(|l| l.link_id == joined.link_id()),
        "{:?}",
        shared.links
    );

    // The listener of the last case is bound while the first one still is, so the two ports
    // differ: the old tunnel never reaches it.
    let other = echo_server(token('a'));

    // The far end goes while the tunnel stays shared: each attempt joins it, and its real
    // handshake fails with a retryable error, which the entry keeps until the attempts run out.
    drop(server);
    let lost = lose();
    let mut failures = 0;
    let result = redialer(2).redial(lost, None, &cancel, |options| {
        let conn = transport
            .connect_with(&target(), &cancel, options)
            .map_err(HandshakeError::Connect)?;
        let error = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel)
            .expect_err("nothing answers behind the tunnel");
        assert!(error.is_retryable(), "{error}");
        let failed = entry_after(lost);
        assert_eq!(failed.state, ConnectionState::Reconnecting);
        assert!(
            matches!(
                failed.last_cause,
                Some(Cause::PeerClosed | Cause::RemoteListenerAbsent)
            ),
            "{:?}",
            failed.last_cause
        );
        failures += 1;
        Err::<(), _>(error)
    });
    assert!(
        matches!(result, Err(RedialError::Exhausted(Some(_)))),
        "{result:?}"
    );
    assert_eq!(failures, 2);
    assert_eq!(fake.tunnels_started(), 1, "every attempt joined");
    let pending = entry_after(lost);
    assert_eq!(pending.state, ConnectionState::Disconnected);
    assert_eq!(pending.last_cause, Some(Cause::RedialExhausted));

    // The first attempt joins and its handshake fails; the record then names another
    // instance, and the second attempt starts a new tunnel whose link comes up on the same
    // entry.
    let lost = lose();
    let mut attempts = 0;
    let link = redialer(3)
        .redial(lost, None, &cancel, |options| {
            attempts += 1;
            let conn = transport
                .connect_with(&target(), &cancel, options)
                .map_err(HandshakeError::Connect)?;
            let result = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel);
            if attempts == 1 {
                let error = result.expect_err("the shared tunnel's far end is gone");
                assert_eq!(entry_after(lost).state, ConnectionState::Reconnecting);
                fake.publish_record(other.addr.port(), token('a'), "instance-2");
                return Err(error);
            }
            result
        })
        .expect("redialed");
    assert_eq!(attempts, 2);
    assert_eq!(fake.tunnels_started(), 2);
    let pending = entry_after(lost);
    assert_eq!(pending.state, ConnectionState::Connected, "{pending:#?}");
    assert_eq!(pending.links.len(), 1);
    assert_eq!(pending.links[0].link_id, link.link_id());
    drop((link, joined, first));
}

#[test]
fn a_link_lost_under_a_live_tunnel_ends_as_lost_and_is_redialed() {
    let table = ConnectionTable::default();
    let fake = FakeSsh::new("lost-link");
    let cancel = AttemptCancel::new();
    let ended = |id| {
        wait_until("the entry ends", || {
            table
                .connection(id)
                .is_some_and(|e| e.state == ConnectionState::Disconnected)
        });
        table.connection(id).and_then(|e| e.last_cause)
    };

    // Contrast: a link this side drops without a failed read was closed here.
    let server = echo_server(token('a'));
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let transport = fake.transport().with_connections(table.clone());
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let closed = table.connections()[0].id;
    drop(link);
    assert_eq!(ended(closed), Some(Cause::ClosedHere));

    // The far end closes the attach socket while the ssh child keeps running: the read
    // fails, and the consumer then drops the link as usual.
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let mut link =
        dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let lost = table.connections().last().expect("the second entry").id;
    let (mut reader, writer) = link.take_ordered().expect("the ordered channel");
    drop(server);
    assert!(reader.read_frame().is_err(), "the far end closed");
    assert!(!fake.tunnel_pids().is_empty(), "the ssh child still runs");
    drop((reader, writer, link));
    assert_eq!(ended(lost), Some(Cause::Lost));

    // A lost link is one to redial.
    let redialer = Redialer::new(
        &table,
        RedialerConfig::new()
            .with_initial(Duration::from_millis(1))
            .with_max_attempts(1),
    )
    .expect("valid");
    let mut attempted = false;
    let result = redialer.redial(lost, None, &cancel, |_| {
        attempted = true;
        Err::<(), _>(HandshakeError::TimedOut)
    });
    assert!(attempted, "{result:?}");
}

#[test]
fn a_parent_end_uncounts_a_bulk_channel_still_held() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("held-bulk");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    // A second link keeps the tunnel and its entry.
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let second = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let bulk = link.open_bulk(None).expect("bulk");
    let id = table.connections()[0].id;
    assert_eq!(table.connection(id).map(|e| e.bulk_channels), Some(1));
    assert_eq!(forwarded_channels(&table, id), 3);

    drop(link);
    wait_until("the bulk channel is no longer counted", || {
        table.connection(id).is_some_and(|e| e.bulk_channels == 0)
    });
    // The parent's end closed the bulk channel's socket: only the second link is listed,
    // though the bulk channel is still held.
    assert_eq!(forwarded_channels(&table, id), 1);
    let entry = table.connection(id).expect("the entry");
    assert_eq!(
        entry.state,
        ConnectionState::Connected,
        "the second link keeps it"
    );
    assert_eq!(entry.links.len(), 1);
    drop((bulk, second));
}

#[test]
fn a_drain_cap_that_runs_out_ends_the_link_row_of_a_link_still_held() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("drain-cap");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let mut link =
        dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let id = table.connections()[0].id;
    assert_eq!(table.connection(id).map(|e| e.links.len()), Some(1));
    assert_eq!(forwarded_channels(&table, id), 1);
    // The reader is kept and never read, so it does not end within the drain cap.
    let (reader, mut writer) = link.take_ordered().expect("the ordered channel");
    assert_eq!(writer.finish(), Finish::DrainCapReached { settled: true });
    let entry = table.connection(id).expect("the entry");
    assert!(entry.links.is_empty(), "{:?}", entry.links);
    assert_eq!(entry.last_cause, Some(Cause::Lost));
    // The forced close closed the socket: it is off the list while its halves are held.
    assert_eq!(forwarded_channels(&table, id), 0);
    drop((reader, writer, link));
}

#[test]
fn links_on_one_tunnel_show_their_own_applied_values() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("per-link-applied");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let with_read_timeout = |secs| {
        client().with_timeouts(common::timeouts().with_read_timeout(Duration::from_secs(secs)))
    };
    let read_timeout = |applied: &[Setting]| {
        applied
            .iter()
            .find(|s| s.key == "link.read_timeout")
            .map(|s| s.value)
    };
    let secs = |n| Some(SettingValue::Duration(Duration::from_secs(n)));

    let conn = transport.connect(&target(), &cancel).expect("connect");
    let first =
        dial_handshake(conn, &with_read_timeout(10), Holder::Dialer, None, &cancel).expect("first");
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let second = dial_handshake(conn, &with_read_timeout(30), Holder::Dialer, None, &cancel)
        .expect("second");
    let entry = table.connections().pop().expect("the tunnel entry");
    assert_eq!(entry.links.len(), 2);
    assert_eq!(read_timeout(&entry.links[0].applied), secs(10));
    assert_eq!(read_timeout(&entry.links[1].applied), secs(30));
    assert_eq!(
        read_timeout(&entry.applied),
        secs(10),
        "the entry keeps the values of the link that connected it"
    );

    drop(second);
    wait_until("the second link row goes", || {
        table
            .connections()
            .pop()
            .is_some_and(|e| e.links.len() == 1)
    });
    let entry = table.connections().pop().expect("the tunnel entry");
    assert_eq!(read_timeout(&entry.links[0].applied), secs(10));
    assert_eq!(read_timeout(&entry.applied), secs(10));
    drop(first);
}

#[test]
fn the_forwarding_segment_lists_the_open_channels_and_the_instance_is_verified() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("forwarded");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let channels = |table: &ConnectionTable| {
        let entry = table.connections().pop().expect("the tunnel entry");
        let segment = entry
            .segments
            .iter()
            .find(|s| s.name == "local_forward")
            .cloned()
            .expect("the forwarding segment");
        let forward: SocketAddr = segment
            .local
            .as_deref()
            .expect("the forwarding end")
            .parse()
            .expect("an address");
        let open: Vec<SocketAddr> = segment
            .remote
            .as_deref()
            .map(|r| {
                r.split(FORWARDED_SEPARATOR)
                    .map(|a| a.parse().expect("an address"))
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            open.iter()
                .all(|a| a.ip().is_loopback() && a.port() != forward.port()),
            "{open:?} on {forward}"
        );
        open.len()
    };

    // Before the handshake the instance comes from the record only.
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let entry = table.connections().pop().expect("the tunnel entry");
    assert_eq!(entry.peer.instance_id.as_deref(), Some("instance-1"));
    assert!(!entry.peer.instance_verified);
    assert_eq!(channels(&table), 1);
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let entry = table.connections().pop().expect("the tunnel entry");
    assert_eq!(entry.peer.instance_id.as_deref(), Some("acceptor-1"));
    assert!(entry.peer.instance_verified);

    // Each new channel on the forwarding end is listed while it lives.
    let bulk = link.open_bulk(None).expect("bulk");
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let second = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    assert_eq!(fake.tunnels_started(), 1);
    assert_eq!(channels(&table), 3);
    drop(bulk);
    wait_until("the bulk channel leaves the list", || channels(&table) == 2);
    drop(second);
    wait_until("the second link leaves the list", || channels(&table) == 1);
    drop(link);

    // A connection that failed before its handshake keeps the record's value, unverified.
    fake.publish_record(server.addr.port(), token('b'), "instance-2");
    let conn = transport.connect(&target(), &cancel).expect("connect");
    assert!(dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).is_err());
    let failed = table.connections().pop().expect("the failed entry");
    assert_eq!(failed.state, ConnectionState::Disconnected);
    assert_eq!(failed.peer.instance_id.as_deref(), Some("instance-2"));
    assert!(!failed.peer.instance_verified);
}

/// How many channels the `local_forward` segment of entry `id` lists.
fn forwarded_channels(table: &ConnectionTable, id: ConnectionId) -> usize {
    table
        .connection(id)
        .and_then(|e| e.segments.into_iter().find(|s| s.name == "local_forward"))
        .and_then(|s| s.remote)
        .map_or(0, |r| r.split(FORWARDED_SEPARATOR).count())
}

#[test]
fn a_cancelled_first_handshake_ends_its_tunnel_entry_as_cancelled() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("cancel-first");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let id = table.connections()[0].id;
    // The cancel reaps the unpublished tunnel before the handshake runs.
    cancel.cancel();
    assert!(matches!(
        dial_handshake(conn, &client(), Holder::Dialer, None, &cancel),
        Err(HandshakeError::Cancelled)
    ));
    wait_until("the ssh child to exit", || fake.tunnel_pids().is_empty());
    let entry = table.connection(id).expect("kept");
    assert_eq!(entry.state, ConnectionState::Disconnected);
    assert_eq!(entry.last_cause, Some(Cause::Cancelled));
    assert_eq!(
        entry.history.last().and_then(|h| h.cause.clone()),
        Some(Cause::Cancelled)
    );
    let ended = ended_causes(&table);
    assert_eq!(ended, [Some(Cause::Cancelled)]);

    // The cause the consumer saw stops the redialer before any attempt.
    let redialer = Redialer::new(
        &table,
        RedialerConfig::new().with_initial(Duration::from_millis(1)),
    )
    .expect("valid");
    let mut attempted = false;
    let result = redialer.redial(id, ended[0].as_ref(), &AttemptCancel::new(), |_| {
        attempted = true;
        Err::<(), _>(HandshakeError::TimedOut)
    });
    assert!(
        matches!(result, Err(RedialError::NotRedialed)),
        "{result:?}"
    );
    assert!(!attempted);
}

/// Kills every tunnel child of `fake` and waits until the transport sees no live tunnel.
fn kill_tunnels(fake: &FakeSsh, transport: &SshTransport) {
    let pids = fake.tunnel_pids();
    assert!(!pids.is_empty(), "a tunnel child runs");
    for pid in pids {
        let status = Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .expect("kill");
        assert!(status.success(), "kill {pid}: {status}");
    }
    wait_until("the tunnel to be seen dead", || {
        transport.live_tunnels() == 0
    });
}

#[test]
fn a_link_let_go_after_its_tunnel_died_ends_its_entry_as_tunnel_exited() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("dead-tunnel-link");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let id = table.connections()[0].id;
    assert_eq!(
        table.connection(id).expect("kept").state,
        ConnectionState::Connected
    );
    // The tunnel dies; the consumer lets the link go before reading a frame, which closes
    // it here.
    kill_tunnels(&fake, &transport);
    drop(link);
    wait_until("the entry to end", || {
        table
            .connection(id)
            .is_some_and(|e| e.state == ConnectionState::Disconnected)
    });
    let entry = table.connection(id).expect("kept");
    assert_eq!(entry.last_cause, Some(Cause::TunnelExited), "{entry:#?}");
    let ended = ended_causes(&table);
    assert_eq!(ended, [Some(Cause::TunnelExited)]);

    // The redialer reads the cause as one to retry.
    let redialer = Redialer::new(
        &table,
        RedialerConfig::new()
            .with_initial(Duration::from_millis(1))
            .with_jitter(0.0)
            .with_max_attempts(1),
    )
    .expect("valid");
    let mut attempts = 0;
    let result = redialer.redial(id, ended[0].as_ref(), &AttemptCancel::new(), |_| {
        attempts += 1;
        Err::<(), _>(HandshakeError::TimedOut)
    });
    assert!(
        matches!(result, Err(RedialError::Exhausted(Some(_)))),
        "{result:?}"
    );
    assert_eq!(attempts, 1);
}

/// A dying `ssh` closes its sockets before it exits: the link ends with a loss while the
/// tunnel child still runs. Letting the link go waits for the child within
/// `ssh_transport.tunnel_exit_grace`, so the entry ends `tunnel_exited` when the child exits
/// meanwhile, and with the link's loss when it does not.
#[test]
fn a_link_lost_while_its_tunnel_dies_ends_its_entry_as_tunnel_exited() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("dying-tunnel-link");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake
        .transport()
        .with_connections(table.clone())
        .with_tunnel_exit_grace(Duration::from_secs(10));
    assert_eq!(transport.tunnel_exit_poll(), Duration::from_millis(10));
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let id = table.connections()[0].id;
    // The link is lost while the tunnel still runs; the tunnel exits a little later.
    link.closer().force_close(EndReason::Lost);
    let pids = fake.tunnel_pids();
    assert!(!pids.is_empty(), "a tunnel child runs");
    let killer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        for pid in pids {
            let status = Command::new("kill")
                .args(["-9", &pid.to_string()])
                .status()
                .expect("kill");
            assert!(status.success(), "kill {pid}: {status}");
        }
    });
    let started = Instant::now();
    drop(link);
    let waited = started.elapsed();
    killer.join().expect("killer");
    // The drop waited for the exit, not the whole grace, and ended the entry.
    assert!(waited < Duration::from_secs(10), "{waited:?}");
    let entry = table.connection(id).expect("kept");
    assert_eq!(entry.state, ConnectionState::Disconnected, "{entry:#?}");
    assert_eq!(entry.last_cause, Some(Cause::TunnelExited), "{entry:#?}");
    assert_eq!(ended_causes(&table), [Some(Cause::TunnelExited)]);
}

/// The other side of the grace: a tunnel that still runs after it keeps the link's loss, and
/// a link that ends without a loss does not wait at all.
#[test]
fn a_link_lost_on_a_live_tunnel_keeps_its_loss_after_the_grace() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("live-tunnel-loss");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let grace = Duration::from_millis(300);
    let transport = fake
        .transport()
        .with_connections(table.clone())
        .with_tunnel_exit_grace(grace);
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let id = table.connections()[0].id;
    link.closer().force_close(EndReason::Lost);
    let started = Instant::now();
    drop(link);
    assert!(started.elapsed() >= grace, "the drop waited out the grace");
    let entry = table.connection(id).expect("kept");
    assert_eq!(entry.last_cause, Some(Cause::Lost), "{entry:#?}");
    let source = entry
        .applied
        .iter()
        .find(|s| s.key == "ssh_transport.tunnel_exit_grace")
        .map(|s| s.source.as_str());
    assert_eq!(source, Some("configured"));

    // A link closed here: no wait, whatever the grace.
    let transport = fake
        .transport()
        .with_connections(table.clone())
        .with_tunnel_exit_grace(Duration::from_secs(30));
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let id = table.connections().last().expect("the new entry").id;
    let started = Instant::now();
    drop(link);
    // The 30 s grace runs as 10 s: a drop that waited it out would take that long.
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_secs(5),
        "the drop waited: {waited:?}"
    );
    assert_eq!(
        table.connection(id).expect("kept").last_cause,
        Some(Cause::ClosedHere)
    );
}

/// A grace and a poll out of their ranges run as their bounds (10 s, 1 ms), and the getters,
/// `settings()` and the entry's `applied` show the values that run, still `configured`; a
/// zero local connect bound shows as the 1 ms it runs as.
#[test]
fn ssh_transport_values_out_of_range_show_as_they_run() {
    let ms = Duration::from_millis(1);
    let ten = Duration::from_secs(10);
    let rows = |settings: &[Setting]| -> Vec<(&'static str, SettingValue, String)> {
        settings
            .iter()
            .filter(|s| s.key.starts_with("ssh_transport."))
            .map(|s| (s.key, s.value, s.source.as_str().to_owned()))
            .collect()
    };
    let row = |key, value| (key, SettingValue::Duration(value), "configured".to_owned());
    let fake = FakeSsh::new("exit-bounds");
    let unused = fake
        .transport()
        .with_tunnel_exit_grace(Duration::MAX)
        .with_tunnel_exit_poll(Duration::ZERO)
        .with_local_connect_timeout(Duration::ZERO);
    assert_eq!(
        (
            unused.tunnel_exit_grace(),
            unused.tunnel_exit_poll(),
            unused.local_connect_timeout()
        ),
        (ten, ms, ms)
    );
    assert_eq!(
        rows(&unused.settings()),
        [
            row("ssh_transport.local_connect_timeout", ms),
            row("ssh_transport.tunnel_exit_grace", ten),
            row("ssh_transport.tunnel_exit_poll", ms),
        ]
    );

    let server = echo_server(token('a'));
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake
        .transport()
        .with_connections(table.clone())
        .with_tunnel_exit_grace(Duration::MAX)
        .with_tunnel_exit_poll(Duration::ZERO);
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let entry = table.connections().pop().expect("the entry");
    let shown = rows(&entry.applied);
    assert!(
        shown.contains(&row("ssh_transport.tunnel_exit_grace", ten)),
        "{shown:?}"
    );
    assert!(
        shown.contains(&row("ssh_transport.tunnel_exit_poll", ms)),
        "{shown:?}"
    );
    drop(link);
}

#[test]
fn a_request_channel_left_on_a_tunnel_that_died_ends_its_entry_as_tunnel_exited() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("dead-tunnel-request");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let link = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let request = dial_request(conn, &client(), &cancel).expect("request");
    assert_eq!(fake.tunnels_started(), 1, "the request shares the tunnel");
    let id = table.connections()[0].id;
    // The attach link closes here first; the request channel keeps the entry connected.
    drop(link);
    wait_until("the link's end to be recorded", || {
        table
            .connection(id)
            .is_some_and(|e| e.last_cause == Some(Cause::ClosedHere))
    });
    assert_eq!(
        table.connection(id).expect("kept").state,
        ConnectionState::Connected
    );
    // Then the tunnel dies under the request channel and the consumer lets it go.
    kill_tunnels(&fake, &transport);
    drop(request);
    wait_until("the entry to end", || {
        table
            .connection(id)
            .is_some_and(|e| e.state == ConnectionState::Disconnected)
    });
    let entry = table.connection(id).expect("kept");
    assert_eq!(entry.last_cause, Some(Cause::TunnelExited), "{entry:#?}");
    assert_eq!(ended_causes(&table), [Some(Cause::TunnelExited)]);
}

#[test]
fn a_join_shows_its_handshake_phase_and_keeps_its_failure() {
    let server = echo_server(token('a'));
    let fake = FakeSsh::new("join-phase");
    fake.publish_record(server.addr.port(), token('a'), "instance-1");
    let table = ConnectionTable::default();
    let transport = fake.transport().with_connections(table.clone());
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&target(), &cancel).expect("connect");
    let first = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel).expect("handshake");
    let broken = broken_transport(&fake, &table);
    assert!(broken.connect(&target(), &cancel).is_err());
    let lost = table.connections()[1].id;
    // The far end goes; the tunnel stays shared while the first link holds it, so the
    // redial joins it and its handshake fails for real.
    drop(server);
    let redialer = Redialer::new(
        &table,
        RedialerConfig::new()
            .with_initial(Duration::from_millis(1))
            .with_max_attempts(1),
    )
    .expect("valid");
    let pending = |table: &ConnectionTable| {
        table
            .connections()
            .into_iter()
            .find(|e| e.previous == Some(lost))
            .expect("the redial's entry")
    };
    let mut seen = Vec::new();
    let result = redialer.redial(lost, None, &cancel, |options| {
        let conn = transport
            .connect_with(&target(), &cancel, options)
            .map_err(HandshakeError::Connect)?;
        let joining = pending(&table);
        seen.push((joining.state, joining.phase));
        let error = dial_handshake(conn, &client(), Holder::Dialer, None, &cancel)
            .expect_err("nothing answers on the shared tunnel");
        assert!(error.is_retryable(), "{error}");
        // The endpoint is gone by now; its guard did not replace the failure.
        let failed = pending(&table);
        assert_eq!(failed.state, ConnectionState::Reconnecting);
        assert!(
            matches!(
                failed.last_cause,
                Some(Cause::PeerClosed | Cause::RemoteListenerAbsent)
            ),
            "{:?}",
            failed.last_cause
        );
        Err::<(), _>(error)
    });
    assert!(
        matches!(result, Err(RedialError::Exhausted(Some(_)))),
        "{result:?}"
    );
    assert_eq!(
        seen,
        [(ConnectionState::Reconnecting, Some(Phase::Handshake))]
    );
    assert_eq!(pending(&table).last_cause, Some(Cause::RedialExhausted));
    drop(first);
}

#[test]
fn the_session_list_bounds_default_to_those_of_the_connection_table() {
    let ssh = SshSettings::new();
    let table = tasty_net_transport::ConnectionTableConfig::new();
    assert_eq!(
        u64::try_from(ssh.sessions_keep_closed()).ok(),
        Some(table.keep_closed())
    );
    assert_eq!(
        u64::try_from(ssh.sessions_event_queue_limit()).ok(),
        Some(table.event_queue_limit())
    );
}

#[cfg(feature = "p2p")]
#[path = "app_lifecycle/ssh.rs"]
mod app_lifecycle;
