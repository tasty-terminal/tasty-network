//! The direct LAN check of the embedded backend (docs/design/mobile.md "직접 LAN 연결"): it is
//! asked before the first hop's socket, for a `.local` name before its lookup and for a local
//! network address after it, and a refusal opens no socket on any entry.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::*;
use crate::embedded::session::{local_for_test, opened_sockets};
use crate::embedded::test_server::ExecReply;
use crate::{ExecError, ExecOptions, LocalNetworkCheck, SftpError, SshCancel, TunnelError};

/// A check that answers `allow` (after `delay`) and records what it was asked.
struct Recorder {
    allow: bool,
    delay: Duration,
    asked: Mutex<Vec<(String, Option<IpAddr>)>>,
    /// The callbacks that returned.
    answered: AtomicUsize,
}

impl Recorder {
    fn new(allow: bool) -> Arc<Self> {
        Self::after(allow, Duration::ZERO)
    }

    fn after(allow: bool, delay: Duration) -> Arc<Self> {
        Arc::new(Self {
            allow,
            delay,
            asked: Mutex::new(Vec::new()),
            answered: AtomicUsize::new(0),
        })
    }

    fn asked(&self) -> Vec<(String, Option<IpAddr>)> {
        self.asked.lock().unwrap().clone()
    }

    /// Waits until `n` callbacks returned, then a little longer for what follows an answer.
    fn wait_answered(&self, n: usize) {
        let limit = Instant::now() + Duration::from_secs(20);
        while self.answered.load(Ordering::SeqCst) < n {
            assert!(Instant::now() < limit, "the callback did not return");
            std::thread::sleep(Duration::from_millis(20));
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

impl LocalNetworkCheck for Recorder {
    fn allow(&self, host: &str, addr: Option<IpAddr>) -> bool {
        self.asked.lock().unwrap().push((host.to_string(), addr));
        std::thread::sleep(self.delay);
        self.answered.fetch_add(1, Ordering::SeqCst);
        self.allow
    }
}

/// A port no other test of this process connects to while the listener is held: sockets are
/// counted by destination port.
/// The calling test shares the loopback port lock (`crate::test_ports`).
fn own_port() -> (std::net::TcpListener, u16) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("its address").port();
    (listener, port)
}

/// An embedded connector to `host_name` on `port` that asks `check`, with `check_timeout` as
/// `embedded.local_network_check_timeout` when it is given.
fn connector_to(
    dir: &Dir,
    host_name: &str,
    port: u16,
    check: &Arc<Recorder>,
    check_timeout: Option<Duration>,
) -> (SshConnector, SelectedBackend) {
    connector_with(dir, host_name, port, check, |s| {
        if let Some(timeout) = check_timeout {
            s.set(
                "embedded.local_network_check_timeout",
                crate::settings::Value::Duration(timeout),
            )
            .expect("the check timeout");
        }
    })
}

/// [`connector_to`] with the settings changed by `change`.
fn connector_with(
    dir: &Dir,
    host_name: &str,
    port: u16,
    check: &Arc<Recorder>,
    change: impl FnOnce(&mut crate::SshSettings),
) -> (SshConnector, SelectedBackend) {
    let file = dir.0.join("config");
    std::fs::write(
        &file,
        format!(
            "Host *\n  HostName {host_name}\n  Port {port}\n  User u\n  ConnectTimeout 1\n  \
             ConnectionAttempts 1\n  BatchMode yes\n"
        ),
    )
    .expect("config");
    let mut s = settings("embedded");
    s.set_text("embedded.config_file", &file.to_string_lossy())
        .expect("config_file");
    s.set_text("embedded.system_config_file", "none")
        .expect("system");
    s.set_text("embedded.home", &dir.0.to_string_lossy())
        .expect("home");
    change(&mut s);
    let check = Arc::clone(check) as Arc<dyn LocalNetworkCheck>;
    let connector = SshConnector::new(s).with_local_network_check(check);
    let selected = connector.select(&SshTarget::parse("h")).expect("embedded");
    (connector, selected)
}

fn denied(host: &str) -> SshBackendError {
    SshBackendError::LocalNetworkDenied { host: host.into() }
}

/// An address of the private range that nothing in these tests listens on.
const LOCAL: &str = "10.255.255.1";

#[test]
fn a_refused_local_address_opens_no_socket_and_is_the_same_error_on_every_entry() {
    let _ports = crate::test_ports::shared();
    let dir = Dir::new("lan-refused");
    let (_held, port) = own_port();
    let before = opened_sockets::to(port);
    let check = Recorder::new(false);
    let (connector, selected) = connector_to(&dir, LOCAL, port, &check, None);
    let target = SshTarget::parse("h.example");
    match connector.exec(&target, "true", ExecOptions::default()) {
        Err(ExecError::Backend(e)) => assert_eq!(e, denied(LOCAL)),
        other => panic!("{other:?}"),
    }
    match connector.sftp(&target) {
        Err(SftpError::Backend(e)) => assert_eq!(e, denied(LOCAL)),
        other => panic!("{:?}", other.map(|_| ())),
    }
    match connector.tunnel(&selected, &target, 1, None) {
        Err(TunnelError::Backend(e)) => assert_eq!(e, denied(LOCAL)),
        other => panic!("{:?}", other.map(|_| ())),
    }
    let discovery = discover_once(&connector, Duration::from_secs(10)).expect_err("refused");
    assert_eq!(
        discovery.local_network(),
        Some(&denied(LOCAL)),
        "{discovery}"
    );
    assert_eq!(discovery.config_refused(), None);
    let ip: IpAddr = LOCAL.parse().expect("the address");
    assert_eq!(check.asked(), vec![(LOCAL.to_string(), Some(ip)); 4]);
    assert_eq!(opened_sockets::to(port) - before, 0);
    // A refused open is no session.
    assert!(connector.sessions().is_empty());
}

#[test]
fn an_allowed_local_address_is_connected_to() {
    let _ports = crate::test_ports::shared();
    let dir = Dir::new("lan-allowed");
    let (_held, port) = own_port();
    let before = opened_sockets::to(port);
    let check = Recorder::new(true);
    let (connector, _) = connector_to(&dir, LOCAL, port, &check, None);
    match connector.exec(
        &SshTarget::parse("h.example"),
        "true",
        ExecOptions::default(),
    ) {
        Err(ExecError::Backend(
            SshBackendError::Connect { .. } | SshBackendError::TimedOut { .. },
        )) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(check.asked().len(), 1);
    assert_eq!(opened_sockets::to(port) - before, 1);
}

#[test]
fn a_local_name_is_asked_about_before_it_is_looked_up() {
    let _ports = crate::test_ports::shared();
    let dir = Dir::new("lan-name");
    let (_held, port) = own_port();
    let before = opened_sockets::to(port);
    let check = Recorder::new(false);
    // The name has no address: the refusal, not a failed lookup, shows the check came first.
    let name = "tasty-net-test-absent.local";
    let (connector, _) = connector_to(&dir, name, port, &check, None);
    let target = SshTarget::parse("h.example");
    match connector.exec(&target, "true", ExecOptions::default()) {
        Err(ExecError::Backend(e)) => assert_eq!(e, denied(name)),
        other => panic!("{other:?}"),
    }
    assert_eq!(check.asked(), vec![(name.to_string(), None)]);
    assert_eq!(opened_sockets::to(port) - before, 0);
    // Another name with no address fails at its lookup, and nothing is asked.
    let other_dir = Dir::new("lan-other-name");
    let other = Recorder::new(false);
    let (connector, _) = connector_to(
        &other_dir,
        "tasty-net-test-absent.invalid",
        port,
        &other,
        None,
    );
    match connector.exec(&target, "true", ExecOptions::default()) {
        Err(ExecError::Backend(SshBackendError::Connect { detail, .. })) => {
            assert!(detail.contains("name lookup"), "{detail}");
        }
        other => panic!("{other:?}"),
    }
    assert!(other.asked().is_empty());
}

#[test]
fn loopback_is_not_asked_about() {
    let dir = Dir::new("lan-loopback");
    let (_server, connector) = on_test_server(&dir, ExecReply::Answer(""));
    let check = Recorder::new(false);
    let connector =
        connector.with_local_network_check(Arc::clone(&check) as Arc<dyn LocalNetworkCheck>);
    let out = connector
        .exec(
            &SshTarget::parse("h.example"),
            "true",
            ExecOptions {
                close_stdin: true,
                ..ExecOptions::default()
            },
        )
        .expect("exec")
        .wait_with_output(Some(Duration::from_secs(20)))
        .expect("the end");
    assert_eq!(out.status, crate::ExitStatus::Code(0));
    assert!(check.asked().is_empty());
}

#[test]
fn a_check_with_no_answer_in_its_time_is_a_refusal() {
    let _ports = crate::test_ports::shared();
    let dir = Dir::new("lan-slow");
    let (_held, port) = own_port();
    let before = opened_sockets::to(port);
    let check = Recorder::after(true, Duration::from_secs(2));
    let (connector, _) = connector_to(&dir, LOCAL, port, &check, Some(Duration::from_secs(1)));
    let started = Instant::now();
    match connector.exec(
        &SshTarget::parse("h.example"),
        "true",
        ExecOptions::default(),
    ) {
        Err(ExecError::Backend(e)) => assert_eq!(e, denied(LOCAL)),
        other => panic!("{other:?}"),
    }
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    // The allow that comes after the check's time opens no socket either.
    check.wait_answered(1);
    assert_eq!(opened_sockets::to(port) - before, 0);
}

/// Cancels `cancel` once `check` was asked, on its own thread: an attempt cancelled before that
/// asks nothing, however long it takes to get there.
fn cancel_when_asked(cancel: &SshCancel, check: &Arc<Recorder>) -> std::thread::JoinHandle<()> {
    let (cancel, check) = (cancel.clone(), Arc::clone(check));
    std::thread::spawn(move || {
        let limit = Instant::now() + Duration::from_secs(20);
        while check.asked().is_empty() && Instant::now() < limit {
            std::thread::sleep(Duration::from_millis(5));
        }
        cancel.cancel();
    })
}

#[test]
fn a_cancel_while_the_check_is_waited_for_ends_the_open_and_its_allow_opens_no_socket() {
    let _ports = crate::test_ports::shared();
    let dir = Dir::new("lan-cancel");
    let (_held, port) = own_port();
    let before = opened_sockets::to(port);
    let check = Recorder::after(true, Duration::from_millis(1500));
    let (connector, _) = connector_to(&dir, LOCAL, port, &check, None);
    let cancel = SshCancel::new();
    let canceller = cancel_when_asked(&cancel, &check);
    match connector.exec(
        &SshTarget::parse("h.example"),
        "true",
        ExecOptions {
            cancel: Some(cancel),
            ..ExecOptions::default()
        },
    ) {
        Err(ExecError::Cancelled) => {}
        other => panic!("{other:?}"),
    }
    // The open did not wait for the answer.
    assert_eq!(check.answered.load(Ordering::SeqCst), 0);
    canceller.join().expect("the canceller");
    check.wait_answered(1);
    assert_eq!(opened_sockets::to(port) - before, 0);
    assert!(connector.sessions().is_empty());
}

#[test]
fn a_tunnel_open_sees_the_cancel_of_its_scope_while_the_check_is_waited_for() {
    let _ports = crate::test_ports::shared();
    let dir = Dir::new("lan-tunnel-cancel");
    let (_held, port) = own_port();
    let before = opened_sockets::to(port);
    let check = Recorder::after(true, Duration::from_millis(1500));
    let (connector, selected) = connector_to(&dir, LOCAL, port, &check, None);
    let cancel = SshCancel::new();
    let canceller = cancel_when_asked(&cancel, &check);
    let opened = {
        let _scope = cancel.scope();
        connector.tunnel(&selected, &SshTarget::parse("h.example"), 1, None)
    };
    assert!(opened.is_err());
    // The open did not wait for the answer.
    assert_eq!(check.answered.load(Ordering::SeqCst), 0);
    canceller.join().expect("the canceller");
    check.wait_answered(1);
    assert_eq!(opened_sockets::to(port) - before, 0);
}

/// A check that cancels the attempt and allows it in the same answer.
struct CancelAndAllow(SshCancel);

impl LocalNetworkCheck for CancelAndAllow {
    fn allow(&self, _host: &str, _addr: Option<IpAddr>) -> bool {
        self.0.cancel();
        true
    }
}

#[test]
fn an_allow_that_comes_with_the_cancel_opens_no_socket() {
    let _ports = crate::test_ports::shared();
    let dir = Dir::new("lan-cancel-allow");
    let (_held, port) = own_port();
    let before = opened_sockets::to(port);
    let (connector, _) = connector_to(&dir, LOCAL, port, &Recorder::new(true), None);
    let cancel = SshCancel::new();
    let connector = connector.with_local_network_check(Arc::new(CancelAndAllow(cancel.clone())));
    match connector.exec(
        &SshTarget::parse("h.example"),
        "true",
        ExecOptions {
            cancel: Some(cancel),
            ..ExecOptions::default()
        },
    ) {
        Err(ExecError::Cancelled) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(opened_sockets::to(port) - before, 0);
}

/// A check that waits until it is let go, then refuses.
#[derive(Default)]
struct Gate {
    asked: Mutex<usize>,
    open: Mutex<bool>,
    changed: Condvar,
}

impl Gate {
    fn wait_asked(&self, n: usize) {
        let limit = Instant::now() + Duration::from_secs(20);
        while *self.asked.lock().unwrap() < n {
            assert!(Instant::now() < limit, "not asked {n} times");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn let_go(&self) {
        *self.open.lock().unwrap() = true;
        self.changed.notify_all();
    }
}

impl LocalNetworkCheck for Gate {
    fn allow(&self, _host: &str, _addr: Option<IpAddr>) -> bool {
        *self.asked.lock().unwrap() += 1;
        let mut open = self.open.lock().unwrap();
        while !*open {
            open = self.changed.wait(open).unwrap();
        }
        false
    }
}

#[test]
fn a_check_past_the_most_waited_for_is_a_refusal_without_a_callback() {
    let _ports = crate::test_ports::shared();
    let dir = Dir::new("lan-most");
    let (_held, port) = own_port();
    let before = opened_sockets::to(port);
    let (connector, _) = connector_to(&dir, LOCAL, port, &Recorder::new(true), None);
    let gate = Arc::new(Gate::default());
    let connector =
        connector.with_local_network_check(Arc::clone(&gate) as Arc<dyn LocalNetworkCheck>);
    let target = SshTarget::parse("h.example");
    let most = crate::settings::LOCAL_NETWORK_CHECKS_MAX;
    std::thread::scope(|s| {
        let waiting: Vec<_> = (0..most)
            .map(|_| s.spawn(|| connector.exec(&target, "true", ExecOptions::default())))
            .collect();
        gate.wait_asked(most);
        let started = Instant::now();
        match connector.exec(&target, "true", ExecOptions::default()) {
            Err(ExecError::Backend(e)) => assert_eq!(e, denied(LOCAL)),
            other => panic!("{other:?}"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(*gate.asked.lock().unwrap(), most);
        gate.let_go();
        for one in waiting {
            match one.join().expect("an exec") {
                Err(ExecError::Backend(e)) => assert_eq!(e, denied(LOCAL)),
                other => panic!("{other:?}"),
            }
        }
    });
    // The places are free again: the next check is asked.
    match connector.exec(&target, "true", ExecOptions::default()) {
        Err(ExecError::Backend(e)) => assert_eq!(e, denied(LOCAL)),
        other => panic!("{other:?}"),
    }
    assert_eq!(*gate.asked.lock().unwrap(), most + 1);
    assert_eq!(opened_sockets::to(port) - before, 0);
}

#[test]
fn the_wait_for_the_check_is_not_counted_against_the_discovery_budget() {
    let dir = Dir::new("lan-discovery-budget");
    let (server, connector) = on_test_server(&dir, ExecReply::Answer("x"));
    // Declared after the server, the mark goes before it.
    let _marked = local_for_test::mark(server.port());
    let check = Recorder::after(true, Duration::from_millis(1500));
    let connector =
        connector.with_local_network_check(Arc::clone(&check) as Arc<dyn LocalNetworkCheck>);
    // The wait is longer than the whole budget; the open and the command fit in what is left.
    let out = discover_once(&connector, Duration::from_secs(1)).expect("the discovery");
    assert!(out.contains('x'), "{out:?}");
    assert_eq!(check.asked().len(), 1);
}

#[test]
fn a_connection_that_fails_at_once_after_a_long_check_is_no_time_out_of_port_discovery() {
    let _ports = crate::test_ports::shared();
    let dir = Dir::new("lan-discovery-class");
    // A loopback port nothing listens on: the connection is refused at once. The mark is on
    // this connector's check, not on the port an OS may give to another test meanwhile.
    let (held, port) = own_port();
    drop(held);
    // The wait is longer than the connect timeout the failure is compared with. The timeout
    // leaves room for a refusal that is not at once (Windows tries a refused loopback port
    // again for about 2 s).
    let check = Recorder::after(true, Duration::from_millis(4500));
    let _marked = local_for_test::mark_check(&check);
    let (connector, _) = connector_with(&dir, "127.0.0.1", port, &check, |s| {
        s.set(
            "ssh.connect_timeout",
            crate::settings::Value::Duration(Duration::from_secs(4)),
        )
        .expect("the connect timeout");
    });
    let error = discover_once(&connector, Duration::from_secs(20)).expect_err("refused");
    assert_eq!(check.asked().len(), 1);
    assert_eq!(
        error.kind,
        crate::discovery::PortDiscoveryFailureKind::SshConnectionFailed,
        "{error}"
    );
}
