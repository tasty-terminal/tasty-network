//! The app's local network check through the bindings of `tasty-net-ffi`, end to end through
//! the public `TastyNet` only (docs/design/mobile.md "직접 LAN 연결"). The targets that are
//! asked are `.local` names: the backend asks before it looks the name up, and a refusal, a
//! cancel or the time limit opens no socket, so these tests need no network. The allowed path
//! is the core's tests' (loopback is not a local network address). The tests that connect use
//! the test-only Rust SSH server in this process, and the last one cancels an attach whose
//! tunnel waits for the app's password.
#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::Duration;

use support::TempDir;
use support::russh_server::{RusshServer, Secrets};
use tasty_net_ffi::{
    AttachOptions, CancelHandle, CauseKind, ExecFailure, ExecOptionsInput, ExitRecord,
    HandshakeFailure, HostKeyQuestionRecord, KeyboardInteractiveRecord, LinkHolder,
    LocalNetworkCheck, LocalNetworkCheckError, PortDiscoveryInput, PortModeKind, SftpFailure,
    SshFailure, SshPrompt, SshPromptError, SshSettingInput, SshSettingValue, SshSetup,
    SshTargetInput, TastyNet, TastyNetConfig,
};
use tasty_net_identity::{ConnectionRecord, ConnectionToken};

/// How long a step that waits may take.
const STEP: Duration = Duration::from_secs(60);

/// The app's error text of a failed check; it must not show anywhere.
const MARKER: &str = "local-check-error-marker";

/// Every record of `tracing` and `log` in this test process, at TRACE, as text.
fn logs() -> &'static Mutex<String> {
    static LOGS: OnceLock<Arc<Mutex<String>>> = OnceLock::new();
    LOGS.get_or_init(|| {
        let text = Arc::new(Mutex::new(String::new()));
        let _tracing = tracing::subscriber::set_global_default(Capture(Arc::clone(&text))).is_ok();
        let _log = log::set_logger(Box::leak(Box::new(Capture(Arc::clone(&text))))).is_ok();
        log::set_max_level(log::LevelFilter::Trace);
        text
    })
}

/// Writes each record's fields and message into the shared text.
struct Capture(Arc<Mutex<String>>);

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }
}

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        span.record(&mut Fields(&mut self.0.lock().unwrap()));
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        values.record(&mut Fields(&mut self.0.lock().unwrap()));
    }

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut text = self.0.lock().unwrap();
        event.record(&mut Fields(&mut text));
        text.push('\n');
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        let line = format!("{} {}\n", record.target(), record.args());
        self.0.lock().unwrap().push_str(&line);
    }

    fn flush(&self) {}
}

/// The app's folder: `home` with `.ssh/config`, and the device key folder beside it.
struct App {
    dir: TempDir,
}

impl App {
    fn new(what: &str) -> Self {
        let dir = TempDir::new(what);
        std::fs::create_dir_all(dir.path().join("home").join(".ssh")).expect("the SSH folder");
        let app = Self { dir };
        app.write_config("");
        app
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn key(&self) -> PathBuf {
        self.home().join(".ssh").join("id_test")
    }

    fn config(&self) -> PathBuf {
        self.home().join(".ssh").join("config")
    }

    /// The configuration: every `.local` host as user `u`, and `more` after it.
    fn write_config(&self, more: &str) {
        std::fs::write(
            self.config(),
            format!("Host *.local\n  User u\n  IdentityAgent none\n{more}"),
        )
        .expect("the client configuration");
    }

    /// The configuration with `h.example`, the test server at `port`, as user `u`.
    fn write_server_config(&self, port: u16) {
        self.write_config(&format!(
            "Host h.example\n  HostName 127.0.0.1\n  Port {port}\n  User u\n  \
             IdentityFile \"{}\"\n  IdentitiesOnly yes\n  StrictHostKeyChecking accept-new\n",
            self.key().display()
        ));
    }

    fn net(
        &self,
        settings: Vec<SshSettingInput>,
        prompt: Option<Arc<dyn SshPrompt>>,
        check: Option<Arc<dyn LocalNetworkCheck>>,
    ) -> Arc<TastyNet> {
        let config = TastyNetConfig {
            key_dir: self.dir.path().join("keys").to_string_lossy().into_owned(),
            instance_id: "ffi-local-network-test".to_string(),
            caps: vec!["net.request".to_string()],
            p2p: None,
            settings: vec![],
        };
        let mut all = vec![text("embedded.config_file", &self.config())];
        all.extend(settings);
        let setup = SshSetup {
            home: self.home().to_string_lossy().into_owned(),
            ssh_dir: None,
            settings: all,
        };
        TastyNet::new_with_ssh(config, setup, None, prompt, check).expect("TastyNet")
    }
}

fn text(key: &str, path: &Path) -> SshSettingInput {
    SshSettingInput {
        key: key.to_string(),
        value: SshSettingValue::Text {
            value: path.to_string_lossy().into_owned(),
        },
    }
}

fn target(destination: &str, discovery: Option<PortDiscoveryInput>) -> SshTargetInput {
    SshTargetInput {
        destination: destination.to_string(),
        port: None,
        identity_file: None,
        options: vec![],
        discovery,
        keys: vec![],
    }
}

/// The discovery that reads the record file `record` alone.
fn explicit(record: &Path) -> PortDiscoveryInput {
    PortDiscoveryInput {
        mode: PortModeKind::Auto,
        remote_program: String::new(),
        remote_args: vec![],
        data_dir: String::new(),
        port_file: String::new(),
        explicit_port_file: Some(record.display().to_string()),
    }
}

fn no_options() -> ExecOptionsInput {
    ExecOptionsInput {
        env: vec![],
        close_stdin: false,
        deadline: None,
    }
}

fn attach_options() -> AttachOptions {
    AttachOptions {
        holder: LinkHolder::Dialer,
        ext: None,
        name: Some("ffi".to_string()),
        peer_name: None,
    }
}

/// Registers `alias` as `destination` with no discovery.
fn register(net: &TastyNet, alias: &str, destination: &str) {
    net.set_ssh_target(alias.to_string(), target(destination, None))
        .expect("target");
}

/// The exec of `alias`, without a command's output.
fn exec(net: &TastyNet, alias: &str, cancel: Option<Arc<CancelHandle>>) -> Result<(), ExecFailure> {
    net.ssh_exec(alias.to_string(), "true".to_string(), no_options(), cancel)
        .map(|_| ())
}

/// What the app's check answers.
enum Answer {
    Allow(bool),
    Fail,
    Panic,
    /// Waits for [`Check::release`] and answers what it gives.
    Hold,
}

/// The app's check: records each call, tells the test that it was asked, and answers as set.
/// Inside a call it reads the `TastyNet` back through a weak reference, as an app may.
struct Check {
    answer: Answer,
    calls: Mutex<Vec<(String, Option<String>)>>,
    asked: Mutex<Option<mpsc::Sender<String>>>,
    released: Mutex<Option<bool>>,
    release: Condvar,
    returned: Mutex<Option<mpsc::Sender<()>>>,
    net: OnceLock<Weak<TastyNet>>,
    reads: Mutex<usize>,
}

impl Check {
    fn new(answer: Answer) -> Arc<Self> {
        Arc::new(Self {
            answer,
            calls: Mutex::new(Vec::new()),
            asked: Mutex::new(None),
            released: Mutex::new(None),
            release: Condvar::new(),
            returned: Mutex::new(None),
            net: OnceLock::new(),
            reads: Mutex::new(0),
        })
    }

    /// The check as the bindings take it.
    fn of(check: &Arc<Self>) -> Option<Arc<dyn LocalNetworkCheck>> {
        let check: Arc<dyn LocalNetworkCheck> = check.clone();
        Some(check)
    }

    /// A receiver of the host of each call from now on.
    fn asked(&self) -> mpsc::Receiver<String> {
        let (tx, rx) = mpsc::channel();
        *self.asked.lock().unwrap() = Some(tx);
        rx
    }

    /// A receiver of each held call's return.
    fn returned(&self) -> mpsc::Receiver<()> {
        let (tx, rx) = mpsc::channel();
        *self.returned.lock().unwrap() = Some(tx);
        rx
    }

    /// Lets every held call return `answer`.
    fn release(&self, answer: bool) {
        *self.released.lock().unwrap() = Some(answer);
        self.release.notify_all();
    }

    fn calls(&self) -> Vec<(String, Option<String>)> {
        self.calls.lock().unwrap().clone()
    }
}

impl LocalNetworkCheck for Check {
    fn allow(&self, host: String, addr: Option<String>) -> Result<bool, LocalNetworkCheckError> {
        self.calls.lock().unwrap().push((host.clone(), addr));
        if let Some(net) = self.net.get().and_then(Weak::upgrade) {
            let _ = net.connections();
            let _ = net.ssh_sessions();
            let _ = net.ssh_targets();
            let _ = net.settings();
            *self.reads.lock().unwrap() += 1;
        }
        if let Some(asked) = &*self.asked.lock().unwrap() {
            let _sent = asked.send(host).is_ok();
        }
        match self.answer {
            Answer::Allow(allowed) => Ok(allowed),
            Answer::Fail => Err(LocalNetworkCheckError::Failed {
                reason: MARKER.to_string(),
            }),
            Answer::Panic => panic!("the app's check panicked"),
            Answer::Hold => {
                let released = self.released.lock().unwrap();
                let (released, _) = self
                    .release
                    .wait_timeout_while(released, STEP, |r| r.is_none())
                    .unwrap();
                let answer = *released == Some(true);
                drop(released);
                if let Some(returned) = &*self.returned.lock().unwrap() {
                    let _sent = returned.send(()).is_ok();
                }
                Ok(answer)
            }
        }
    }
}

fn denied(failure: &SshFailure, host: &str) -> bool {
    matches!(failure, SshFailure::LocalNetworkDenied { host: h } if h == host)
}

fn attach_denied(error: &HandshakeFailure, host: &str) -> bool {
    matches!(error, HandshakeFailure::Ssh { failure } if denied(failure, host))
}

fn exec_denied(result: Result<(), ExecFailure>, host: &str) {
    match result {
        Err(ExecFailure::Ssh { failure }) if denied(&failure, host) => {}
        Err(other) => panic!("{other:?}"),
        Ok(()) => panic!("a refused exec opened"),
    }
}

/// L1: a refusal ends exec, SFTP and attach with `LocalNetworkDenied` at each entry, the
/// connection list shows its own cause, and no session is listed. The check is asked once per
/// open, with the effective name and no address.
#[test]
fn a_refused_local_network_check_ends_each_entry_with_its_own_error() {
    let app = App::new("ffi-lan-refused");
    let check = Check::new(Answer::Allow(false));
    let net = app.net(vec![], None, Check::of(&check));
    let record = app.dir.path().join("no-record.json");
    net.set_ssh_target(
        "nas".to_string(),
        target("nas.local", Some(explicit(&record))),
    )
    .expect("target");

    exec_denied(exec(&net, "nas", None), "nas.local");
    match net.sftp("nas".to_string(), None) {
        Err(SftpFailure::Ssh { failure }) if denied(&failure, "nas.local") => {}
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("a refused SFTP opened"),
    }
    match net.open_ssh_attach("nas".to_string(), attach_options(), None) {
        Err(e) => {
            assert!(!e.is_retryable(), "{e}");
            assert!(attach_denied(&e, "nas.local"), "{e:?}");
        }
        Ok(_) => panic!("a refused attach opened"),
    }
    let causes: Vec<_> = net
        .connections()
        .into_iter()
        .filter_map(|c| c.last_cause)
        .collect();
    assert!(
        causes
            .iter()
            .any(|c| c.kind == CauseKind::LocalNetworkDenied
                && c.code == "local_network_denied"
                && !c.retryable),
        "{causes:?}"
    );
    let asked = ("nas.local".to_string(), None);
    assert_eq!(check.calls(), [asked.clone(), asked.clone(), asked]);
    assert!(net.ssh_sessions().is_empty());
}

/// L2: a check that does not answer within `embedded.local_network_check_timeout` is a
/// refusal; its late answer opens no session.
#[test]
fn a_check_past_its_time_limit_is_a_refusal() {
    let app = App::new("ffi-lan-timeout");
    let check = Check::new(Answer::Hold);
    let asked = check.asked();
    let returned = check.returned();
    let limit = SshSettingInput {
        key: "embedded.local_network_check_timeout".to_string(),
        value: SshSettingValue::Duration {
            value: Duration::from_secs(1),
        },
    };
    let net = app.net(vec![limit], None, Check::of(&check));
    register(&net, "nas", "nas.local");
    exec_denied(exec(&net, "nas", None), "nas.local");
    assert_eq!(asked.recv_timeout(STEP).expect("asked"), "nas.local");
    check.release(true);
    returned.recv_timeout(STEP).expect("the check returned");
    assert!(net.ssh_sessions().is_empty());
}

/// L3: a cancel ends the wait for the check at each entry with that entry's cancel; the answer
/// that comes after opens no session.
#[test]
fn a_cancel_ends_the_wait_for_the_check_at_each_entry() {
    let app = App::new("ffi-lan-cancel");
    let check = Check::new(Answer::Hold);
    let asked = check.asked();
    let returned = check.returned();
    let net = app.net(vec![], None, Check::of(&check));
    let record = app.dir.path().join("no-record.json");
    net.set_ssh_target(
        "nas".to_string(),
        target("nas.local", Some(explicit(&record))),
    )
    .expect("target");

    for what in ["attach", "exec", "sftp"] {
        let cancel = CancelHandle::new();
        let opening = {
            let (net, cancel) = (Arc::clone(&net), Arc::clone(&cancel));
            std::thread::spawn(move || cancelled(&net, what, cancel))
        };
        assert_eq!(asked.recv_timeout(STEP).expect("asked"), "nas.local");
        cancel.cancel();
        assert!(opening.join().expect("opening"), "{what}");
    }
    check.release(true);
    for what in ["attach", "exec", "sftp"] {
        returned
            .recv_timeout(STEP)
            .unwrap_or_else(|_| panic!("a check returned ({what})"));
    }
    assert!(net.ssh_sessions().is_empty());
}

/// Whether the open `what` of `nas` ended with its entry's cancel.
fn cancelled(net: &TastyNet, what: &str, cancel: Arc<CancelHandle>) -> bool {
    let cancel = Some(cancel);
    match what {
        "attach" => matches!(
            net.open_ssh_attach("nas".to_string(), attach_options(), cancel),
            Err(HandshakeFailure::Cancelled)
        ),
        "exec" => matches!(exec(net, "nas", cancel), Err(ExecFailure::Cancelled)),
        _ => matches!(
            net.sftp("nas".to_string(), cancel),
            Err(SftpFailure::Cancelled)
        ),
    }
}

/// The app's answer to a password question; it counts the questions.
struct Password(&'static str, Mutex<usize>);

impl SshPrompt for Password {
    fn passphrase(&self, _: String) -> Result<Option<String>, SshPromptError> {
        Ok(None)
    }

    fn password(&self, _: String, _: String) -> Result<Option<String>, SshPromptError> {
        *self.1.lock().unwrap() += 1;
        Ok(Some(self.0.to_string()))
    }

    fn keyboard_interactive(
        &self,
        _: KeyboardInteractiveRecord,
    ) -> Result<Option<Vec<String>>, SshPromptError> {
        Ok(None)
    }

    fn confirm_host_key(&self, _: HostKeyQuestionRecord) -> Result<bool, SshPromptError> {
        Ok(false)
    }
}

/// L4: four checks the app holds do not hold up other connections: a target off the local
/// network runs a command, and another one gets its password question answered. A fifth check
/// is refused at once without asking. The four end with their answers when let go.
#[test]
fn held_checks_hold_up_no_other_connection_and_a_fifth_is_refused() {
    let app = App::new("ffi-lan-held");
    let server = RusshServer::start_with(
        &app.key(),
        Secrets {
            password: Some("pw".to_string()),
            rounds: vec![],
        },
    )
    .expect("the test SSH server");
    app.write_server_config(server.port());
    let check = Check::new(Answer::Hold);
    let asked = check.asked();
    let password = Arc::new(Password("pw", Mutex::new(0)));
    let prompt: Arc<dyn SshPrompt> = password.clone();
    let net = app.net(vec![], Some(prompt), Check::of(&check));
    let held = ["a", "b", "c", "d"];
    for name in held.iter().chain(&["e"]) {
        register(&net, name, &format!("{name}.local"));
    }
    register(&net, "h", "h.example");
    let mut pw = target("h.example", None);
    pw.options = vec![
        "PreferredAuthentications=password".to_string(),
        "PubkeyAuthentication=no".to_string(),
    ];
    net.set_ssh_target("pw".to_string(), pw).expect("pw");

    let opening: Vec<_> = held
        .iter()
        .map(|&name| {
            let net = Arc::clone(&net);
            std::thread::spawn(move || exec(&net, name, None))
        })
        .collect();
    let mut hosts: Vec<String> = (0..held.len())
        .map(|_| asked.recv_timeout(STEP).expect("asked"))
        .collect();
    hosts.sort();
    assert_eq!(hosts, ["a.local", "b.local", "c.local", "d.local"]);

    for alias in ["h", "pw"] {
        let out = net
            .ssh_exec(
                alias.to_string(),
                "printf hi".to_string(),
                no_options(),
                None,
            )
            .unwrap_or_else(|e| panic!("exec {alias}: {e}"))
            .output(Some(STEP))
            .expect("output");
        assert_eq!(out.status, ExitRecord::Code { code: 0 }, "{alias}");
        assert_eq!(out.stdout, b"hi", "{alias}");
    }
    assert_eq!(*password.1.lock().unwrap(), 1);
    exec_denied(exec(&net, "e", None), "e.local");
    assert_eq!(check.calls().len(), held.len());

    check.release(false);
    for (name, opening) in held.iter().zip(opening) {
        exec_denied(opening.join().expect("opening"), &format!("{name}.local"));
    }
    server.stop();
}

/// L5: an error of the app's check, or a panic of a Rust one, is a refusal, and the app's error
/// text shows in no output of the bindings and no log record.
#[test]
fn an_error_or_a_panic_of_the_check_is_a_refusal_that_keeps_no_text() {
    let logs = logs();
    let app = App::new("ffi-lan-error");
    let check = Check::new(Answer::Fail);
    let net = app.net(vec![], None, Check::of(&check));
    let record = app.dir.path().join("no-record.json");
    net.set_ssh_target(
        "nas".to_string(),
        target("nas.local", Some(explicit(&record))),
    )
    .expect("target");
    let exec_error = match exec(&net, "nas", None) {
        Err(e @ ExecFailure::Ssh { .. }) => e,
        other => panic!("{other:?}"),
    };
    let attach_error = match net.open_ssh_attach("nas".to_string(), attach_options(), None) {
        Err(e) => e,
        Ok(_) => panic!("a refused attach opened"),
    };
    assert!(
        attach_denied(&attach_error, "nas.local"),
        "{attach_error:?}"
    );
    let mut shown = format!(
        "{exec_error}\n{exec_error:?}\n{attach_error}\n{attach_error:?}\n{:?}\n{:?}\n{:?}",
        net.connections(),
        net.ssh_sessions(),
        net
    );
    let events = net.events();
    while let Some(event) = events.next(Duration::ZERO) {
        shown.push_str(&format!("\n{event:?}"));
    }
    assert!(!shown.contains(MARKER), "{shown}");
    assert!(!logs.lock().unwrap().contains(MARKER));

    let panicking = Check::new(Answer::Panic);
    let net = app.net(vec![], None, Check::of(&panicking));
    register(&net, "nas", "nas.local");
    exec_denied(exec(&net, "nas", None), "nas.local");
    assert_eq!(panicking.calls().len(), 1);
}

/// L6: inside the check the app reads the same `TastyNet` (held weakly) and returns.
#[test]
fn the_check_reads_the_tasty_net_it_belongs_to() {
    let app = App::new("ffi-lan-reentry");
    let check = Check::new(Answer::Allow(false));
    let net = app.net(vec![], None, Check::of(&check));
    check.net.set(Arc::downgrade(&net)).expect("once");
    register(&net, "nas", "nas.local");
    exec_denied(exec(&net, "nas", None), "nas.local");
    assert_eq!(*check.reads.lock().unwrap(), 1);
}

/// L7: with a check held, the opening call cancelled and every handle let go, dropping the
/// `TastyNet` returns without waiting for the check; the check returns when let go.
#[test]
fn dropping_the_tasty_net_does_not_wait_for_a_held_check() {
    let app = App::new("ffi-lan-drop");
    let check = Check::new(Answer::Hold);
    let asked = check.asked();
    let returned = check.returned();
    let net = app.net(vec![], None, Check::of(&check));
    register(&net, "nas", "nas.local");
    let cancel = CancelHandle::new();
    let opening = {
        let (net, cancel) = (Arc::clone(&net), Arc::clone(&cancel));
        std::thread::spawn(move || exec(&net, "nas", Some(cancel)))
    };
    asked.recv_timeout(STEP).expect("asked");
    cancel.cancel();
    assert!(matches!(
        opening.join().expect("opening"),
        Err(ExecFailure::Cancelled)
    ));
    drop(cancel);
    drop(net);
    check.release(true);
    returned.recv_timeout(STEP).expect("the check returned");
}

/// The app's password answers: the first at once, the second after the test lets it go.
struct SecondHeld {
    calls: Mutex<usize>,
    asked: Mutex<Option<mpsc::Sender<()>>>,
    hold: Mutex<Option<mpsc::Receiver<()>>>,
}

impl SshPrompt for SecondHeld {
    fn passphrase(&self, _: String) -> Result<Option<String>, SshPromptError> {
        Ok(None)
    }

    fn password(&self, _: String, _: String) -> Result<Option<String>, SshPromptError> {
        let call = {
            let mut calls = self.calls.lock().unwrap();
            *calls += 1;
            *calls
        };
        if call > 1 {
            if let Some(asked) = self.asked.lock().unwrap().take() {
                asked.send(()).expect("the test waits for the question");
            }
            if let Some(hold) = self.hold.lock().unwrap().take() {
                // The test lets the answer go by dropping its sender.
                let _released: Result<(), mpsc::RecvTimeoutError> = hold.recv_timeout(STEP);
            }
        }
        Ok(Some("pw".to_string()))
    }

    fn keyboard_interactive(
        &self,
        _: KeyboardInteractiveRecord,
    ) -> Result<Option<Vec<String>>, SshPromptError> {
        Ok(None)
    }

    fn confirm_host_key(&self, _: HostKeyQuestionRecord) -> Result<bool, SshPromptError> {
        Ok(false)
    }
}

/// An attach whose discovery read the record, and whose tunnel waits for the app's password
/// on its new session, ends with `HandshakeFailure::Cancelled` when cancelled. The discovery's
/// session ends with the discovery (it holds no handle), so the tunnel signs in again.
#[test]
fn a_cancel_ends_an_attach_whose_tunnel_waits_for_the_app() {
    let app = App::new("ffi-tunnel-cancel");
    let server = RusshServer::start_with(
        &app.key(),
        Secrets {
            password: Some("pw".to_string()),
            rounds: vec![],
        },
    )
    .expect("the test SSH server");
    app.write_server_config(server.port());
    // A record no instance listens behind: the tunnel is cancelled before it forwards.
    let record = app.dir.path().join("record.json");
    let _publication = ConnectionRecord {
        port: 9,
        token: ConnectionToken::issue().expect("token"),
        instance_id: "peer".to_string(),
    }
    .publish(&record)
    .expect("the record");
    let (asked_tx, asked_rx) = mpsc::channel();
    let (hold_tx, hold_rx) = mpsc::channel::<()>();
    let prompt = Arc::new(SecondHeld {
        calls: Mutex::new(0),
        asked: Mutex::new(Some(asked_tx)),
        hold: Mutex::new(Some(hold_rx)),
    });
    let asking: Arc<dyn SshPrompt> = prompt.clone();
    let net = app.net(vec![], Some(asking), None);
    let mut t = target("h.example", Some(explicit(&record)));
    t.options = vec![
        "PreferredAuthentications=password".to_string(),
        "PubkeyAuthentication=no".to_string(),
    ];
    net.set_ssh_target("h".to_string(), t).expect("target");
    let cancel = CancelHandle::new();
    let opening = {
        let (net, cancel) = (Arc::clone(&net), Arc::clone(&cancel));
        std::thread::spawn(move || {
            net.open_ssh_attach("h".to_string(), attach_options(), Some(cancel))
                .map(|_| ())
                .map_err(Box::new)
        })
    };
    asked_rx
        .recv_timeout(STEP)
        .expect("the tunnel's password question");
    cancel.cancel();
    match opening.join().expect("opening") {
        Err(e) => assert!(matches!(*e, HandshakeFailure::Cancelled), "{e}"),
        Ok(()) => panic!("a cancelled tunnel attached"),
    }
    assert_eq!(*prompt.calls.lock().unwrap(), 2);
    // The question outlives the cancelled call until the app returns.
    drop(hold_tx);
    server.stop();
}
