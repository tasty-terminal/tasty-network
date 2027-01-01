//! The SSH bindings of `tasty-net-ffi` end to end, through the public `TastyNet` only
//! (docs/design/mobile.md "바인딩 API (2단계, SSH)"). The SSH server is the test-only Rust
//! server in this process (password, keyboard-interactive rounds, exec, forwarding), the peer
//! of an attach is a `demo-server` process of the scene, and SFTP runs on the test OpenSSH
//! sshd when one serves. Each test's files are in its own temporary folder, the app's SSH home.
#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use support::TempDir;
use support::russh_server::{RusshServer, Secrets};
use support::scene::{Scene, one_at_a_time};
use support::sshd::SshServer;
use tasty_net_ffi::{
    AppEvent, AttachOptions, CancelHandle, CauseKind, ConnectionStatus, ExecChannel,
    ExecEventRecord, ExecFailure, ExecOptionsInput, ExecStreamKind, ExitRecord, FrameTag,
    HandshakeFailure, HostKeyQuestionRecord, HostKeyReasonKind, KeyboardInteractiveRecord,
    LinkHolder, MemoryKeyFailure, PortDiscoveryInput, PortModeKind, RequestOptions, SftpFailure,
    SftpFileKindRecord, SftpRenameKind, SftpSession, SftpStampRecord, SftpWriteFailure,
    SftpWriteOptionsInput, SshBackendChoiceRecord, SshBackendKindRecord, SshFailure, SshKey,
    SshPrompt, SshPromptError, SshPurposeInput, SshSettingInput, SshSettingValue, SshSetup,
    SshTargetInput, TastyNet, TastyNetConfig,
};

/// How long a step that connects may take.
const STEP: Duration = Duration::from_secs(60);

/// Every record of `tracing` and `log` in this test process, at TRACE, as text (S4).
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

/// The app's folder: `home` with `.ssh/` (the configuration, the client key, the known hosts
/// the backend writes), and the device key folder beside it.
struct App {
    dir: TempDir,
}

impl App {
    fn new(what: &str) -> Self {
        let dir = TempDir::new(what);
        std::fs::create_dir_all(dir.path().join("home").join(".ssh")).expect("the SSH folder");
        Self { dir }
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    fn ssh_dir(&self) -> PathBuf {
        self.home().join(".ssh")
    }

    fn key(&self) -> PathBuf {
        self.ssh_dir().join("id_test")
    }

    fn config(&self) -> PathBuf {
        self.ssh_dir().join("config")
    }

    /// The configuration: `h.example` is the test server at `port` as `user`, with `more`
    /// lines in its block.
    fn write_config(&self, port: u16, user: &str, more: &str) {
        std::fs::write(
            self.config(),
            format!(
                "Host h.example\n  HostName 127.0.0.1\n  Port {port}\n  User {user}\n  \
                 IdentityFile \"{}\"\n  IdentitiesOnly yes\n  IdentityAgent none\n{more}",
                self.key().display()
            ),
        )
        .expect("the client configuration");
    }

    fn setup(&self, settings: Vec<SshSettingInput>) -> SshSetup {
        let mut all = vec![text("embedded.config_file", &self.config())];
        all.extend(settings);
        SshSetup {
            home: self.home().to_string_lossy().into_owned(),
            ssh_dir: None,
            settings: all,
        }
    }

    fn net(
        &self,
        settings: Vec<SshSettingInput>,
        prompt: Option<Arc<dyn SshPrompt>>,
    ) -> Arc<TastyNet> {
        let config = TastyNetConfig {
            key_dir: self.dir.path().join("keys").to_string_lossy().into_owned(),
            instance_id: "ffi-ssh-test".to_string(),
            caps: vec!["net.request".to_string()],
            p2p: None,
            settings: vec![],
        };
        TastyNet::new_with_ssh(config, self.setup(settings), None, prompt, None).expect("TastyNet")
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

fn target(discovery: Option<PortDiscoveryInput>) -> SshTargetInput {
    SshTargetInput {
        destination: "h.example".to_string(),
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

fn exec(net: &TastyNet, command: &str, cancel: Option<Arc<CancelHandle>>) -> Arc<ExecChannel> {
    net.ssh_exec("h".to_string(), command.to_string(), no_options(), cancel)
        .unwrap_or_else(|e| panic!("exec {command}: {e}"))
}

/// Everything the bindings show of `net` and of `extra`, as text, for the secret checks.
fn shown(net: &TastyNet, extra: &[String]) -> String {
    let mut all = format!(
        "{:?}\n{:?}\n{:?}\n{:?}",
        net,
        net.connections(),
        net.settings(),
        net.ssh_targets()
    );
    let events = net.events();
    while let Some(event) = events.next(Duration::ZERO) {
        all.push_str(&format!("\n{event:?}"));
    }
    for e in extra {
        all.push('\n');
        all.push_str(e);
    }
    all
}

/// The app's answers: each method records its call and answers as set. Inside a call it
/// reads the `TastyNet` back (`connections`, `ssh_targets`), as an app may.
#[derive(Default)]
struct Answers {
    calls: Mutex<Vec<String>>,
    password: Option<String>,
    rounds: Vec<String>,
    host_key: bool,
    /// When set, the password question waits for this before it answers (a cancel test).
    hold: Mutex<Option<mpsc::Receiver<()>>>,
    asked: Mutex<Option<mpsc::Sender<()>>>,
    net: OnceLock<Weak<TastyNet>>,
    questions: Mutex<Vec<HostKeyQuestionRecord>>,
}

impl Answers {
    fn record(&self, call: String) {
        if let Some(net) = self.net.get().and_then(Weak::upgrade) {
            let _ = net.connections();
            let _ = net.ssh_targets();
        }
        self.calls.lock().unwrap().push(call);
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl SshPrompt for Answers {
    fn passphrase(&self, key_file: String) -> Result<Option<String>, SshPromptError> {
        self.record(format!("passphrase {key_file}"));
        Ok(None)
    }

    fn password(&self, user: String, host: String) -> Result<Option<String>, SshPromptError> {
        self.record(format!("password {user}@{host}"));
        if let Some(asked) = self.asked.lock().unwrap().take() {
            asked.send(()).expect("the test waits for the question");
        }
        if let Some(hold) = self.hold.lock().unwrap().take() {
            // The test lets the answer go by dropping its sender.
            let _released: Result<(), mpsc::RecvTimeoutError> = hold.recv_timeout(STEP);
        }
        Ok(self.password.clone())
    }

    fn keyboard_interactive(
        &self,
        request: KeyboardInteractiveRecord,
    ) -> Result<Option<Vec<String>>, SshPromptError> {
        let round = self.calls().iter().filter(|c| c.starts_with("kbd")).count();
        self.record(format!("kbd {} {}", request.name, request.prompts.len()));
        Ok(self.rounds.get(round).map(|a| vec![a.clone()]))
    }

    fn confirm_host_key(&self, question: HostKeyQuestionRecord) -> Result<bool, SshPromptError> {
        self.record(format!("host key {}", question.host));
        self.questions.lock().unwrap().push(question);
        Ok(self.host_key)
    }
}

fn prompt_of(answers: &Arc<Answers>) -> Option<Arc<dyn SshPrompt>> {
    let prompt: Arc<dyn SshPrompt> = answers.clone();
    Some(prompt)
}

/// A server with the client key in the app's folder, and the app's configuration for it.
fn served(app: &App, secrets: Secrets, more: &str) -> RusshServer {
    let server = RusshServer::start_with(&app.key(), secrets).expect("the test SSH server");
    app.write_config(server.port(), "u", more);
    server
}

const ACCEPT_NEW: &str = "  StrictHostKeyChecking accept-new\n";

/// E1: the paths the bindings pick are under the app's home: the known hosts entry of a first
/// connection goes to `<home>/.ssh/known_hosts`.
#[test]
fn the_known_hosts_of_a_first_connection_go_to_the_app_folder() {
    let app = App::new("ffi-home");
    let server = served(&app, Secrets::default(), ACCEPT_NEW);
    let net = app.net(vec![], None);
    net.set_ssh_target("h".to_string(), target(None))
        .expect("target");
    let out = exec(&net, "printf hi", None)
        .output(Some(STEP))
        .expect("output");
    assert_eq!(out.status, ExitRecord::Code { code: 0 });
    assert_eq!(out.stdout, b"hi");
    let known = std::fs::read_to_string(app.ssh_dir().join("known_hosts")).expect("known_hosts");
    assert!(
        known.contains(&format!("[127.0.0.1]:{}", server.port())),
        "{known}"
    );
    server.stop();
}

/// E2 and S1: a password and keyboard-interactive rounds come from the app, and no answer
/// shows in what the bindings give.
#[test]
fn the_app_answers_a_password_and_keyboard_interactive_rounds() {
    let _logs = logs();
    let password = "pw-mark-71d3";
    let round_answers = ["kbd-mark-9a01".to_string(), "kbd-mark-2b7e".to_string()];
    let app = App::new("ffi-answers");
    let secrets = Secrets {
        password: Some(password.to_string()),
        rounds: vec![
            ("first: ".to_string(), round_answers[0].clone()),
            ("second: ".to_string(), round_answers[1].clone()),
        ],
    };
    let server = served(&app, secrets, ACCEPT_NEW);
    let mut seen = Vec::new();
    for (method, answers) in [
        (
            "password",
            Answers {
                password: Some(password.to_string()),
                ..Answers::default()
            },
        ),
        (
            "keyboard-interactive",
            Answers {
                rounds: round_answers.to_vec(),
                ..Answers::default()
            },
        ),
    ] {
        let answers = Arc::new(answers);
        let net = app.net(vec![], prompt_of(&answers));
        answers.net.set(Arc::downgrade(&net)).expect("once");
        let only = format!("PreferredAuthentications={method}");
        let mut t = target(None);
        t.options = vec![only.clone(), "PubkeyAuthentication=no".to_string()];
        net.set_ssh_target("h".to_string(), t).expect("target");
        let out = exec(&net, "printf ok", None)
            .output(Some(STEP))
            .expect("output");
        assert_eq!(out.stdout, b"ok", "{method}");
        let calls = answers.calls();
        match method {
            "password" => assert!(
                calls.iter().any(|c| c.starts_with("password u@")),
                "{calls:?}"
            ),
            _ => assert_eq!(
                calls.iter().filter(|c| c.starts_with("kbd")).count(),
                2,
                "{calls:?}"
            ),
        }
        seen.push(shown(&net, &[format!("{out:?}")]));

        // A wrong answer ends with the core's authentication failure.
        let wrong = Arc::new(Answers {
            password: Some("wrong".to_string()),
            rounds: vec!["wrong".to_string()],
            ..Answers::default()
        });
        let net = app.net(vec![], prompt_of(&wrong));
        let mut t = target(None);
        t.options = vec![only, "PubkeyAuthentication=no".to_string()];
        net.set_ssh_target("h".to_string(), t).expect("target");
        match net.ssh_exec("h".to_string(), "true".to_string(), no_options(), None) {
            Err(
                e @ ExecFailure::Ssh {
                    failure: SshFailure::AuthFailed { .. },
                },
            ) => seen.push(format!("{e}\n{e:?}\n{}", shown(&net, &[]))),
            Err(other) => panic!("{method}: {other}"),
            Ok(_) => panic!("{method}: a wrong answer was let in"),
        }
    }
    let all = seen.join("\n");
    let logged = logs().lock().unwrap().clone();
    assert!(!logged.is_empty(), "nothing was logged at TRACE");
    for secret in std::iter::once(password).chain(round_answers.iter().map(String::as_str)) {
        assert!(!all.contains(secret), "{secret} shows");
        assert!(!logged.contains(secret), "{secret} is logged");
    }
    server.stop();
}

/// E2: an unknown host key under `StrictHostKeyChecking ask` is the app's question, with the
/// key's fingerprint; a refusal is `HostKey { Unknown }`.
#[test]
fn an_unknown_host_key_is_the_apps_question() {
    let app = App::new("ffi-host-key");
    let server = served(&app, Secrets::default(), "  StrictHostKeyChecking ask\n");
    for accept in [false, true] {
        let answers = Arc::new(Answers {
            host_key: accept,
            ..Answers::default()
        });
        let net = app.net(vec![], prompt_of(&answers));
        net.set_ssh_target("h".to_string(), target(None))
            .expect("target");
        let result = net.ssh_exec("h".to_string(), "printf ok".to_string(), no_options(), None);
        let questions = answers.questions.lock().unwrap().clone();
        assert_eq!(questions.len(), 1, "{questions:?}");
        assert!(
            questions[0].fingerprint.starts_with("SHA256:"),
            "{questions:?}"
        );
        match (accept, result) {
            (true, Ok(exec)) => {
                let out = exec.output(Some(STEP)).expect("output");
                assert_eq!(out.stdout, b"ok");
            }
            (
                false,
                Err(ExecFailure::Ssh {
                    failure:
                        SshFailure::HostKey {
                            reason: HostKeyReasonKind::Unknown,
                            ..
                        },
                }),
            ) => {}
            (_, Err(e)) => panic!("accept={accept}: {e}"),
            (_, Ok(_)) => panic!("a refused host key was let in"),
        }
    }
    server.stop();
}

/// E3: output and exit, stdin fed from another thread while one waits for output, the rest
/// after some events, the deadline, `force_close` and the output buffer.
#[test]
fn an_exec_reads_writes_and_ends_from_two_threads() {
    let app = App::new("ffi-exec");
    let server = served(&app, Secrets::default(), ACCEPT_NEW);
    let limit = 4096;
    let net = app.net(
        vec![SshSettingInput {
            key: "exec.output_buffer".to_string(),
            value: SshSettingValue::Bytes { value: limit },
        }],
        None,
    );
    net.set_ssh_target("h".to_string(), target(None))
        .expect("target");

    let out = exec(&net, "printf out; printf err >&2; exit 3", None)
        .output(Some(STEP))
        .expect("output");
    assert_eq!(
        (out.status, out.stdout.as_slice(), out.stderr.as_slice()),
        (ExitRecord::Code { code: 3 }, &b"out"[..], &b"err"[..])
    );
    assert_eq!(
        exec(&net, "true", None).backend(),
        SshBackendKindRecord::Embedded
    );

    // One thread waits for output while this one writes.
    let cat = exec(&net, "cat", None);
    let reader = {
        let cat = Arc::clone(&cat);
        std::thread::spawn(move || {
            let mut got = Vec::new();
            loop {
                match cat.next(Some(STEP)).expect("next") {
                    Some(ExecEventRecord::Stdout { bytes }) => got.extend(bytes),
                    Some(ExecEventRecord::Exit { status }) => return (got, status),
                    other => panic!("{other:?}"),
                }
            }
        })
    };
    cat.write_stdin(b"abc".to_vec()).expect("write");
    cat.close_stdin().expect("eof");
    let (got, status) = reader.join().expect("reader");
    assert_eq!(
        (got.as_slice(), status),
        (&b"abc"[..], ExitRecord::Code { code: 0 })
    );
    assert!(matches!(
        cat.write_stdin(b"late".to_vec()),
        Err(ExecFailure::StdinClosed { .. })
    ));

    // A write while another thread waits for the end.
    let head = exec(&net, "head -c 3 >/dev/null", None);
    let waiter = {
        let head = Arc::clone(&head);
        std::thread::spawn(move || head.wait(Some(STEP)))
    };
    head.write_stdin(b"xyz".to_vec()).expect("write");
    assert_eq!(
        waiter.join().expect("waiter").expect("wait"),
        Some(ExitRecord::Code { code: 0 })
    );

    // `output` after `next` gives the rest only; afterwards the channel is taken.
    let cat = exec(&net, "cat", None);
    cat.write_stdin(b"a".to_vec()).expect("write");
    assert_eq!(
        cat.next(Some(STEP)).expect("next"),
        Some(ExecEventRecord::Stdout {
            bytes: b"a".to_vec()
        })
    );
    cat.write_stdin(b"b".to_vec()).expect("write");
    cat.close_stdin().expect("eof");
    let rest = cat.output(Some(STEP)).expect("output");
    assert_eq!(rest.stdout, b"b");
    assert!(matches!(cat.next(None), Err(ExecFailure::AlreadyClosed)));
    assert!(matches!(
        cat.write_stdin(vec![1]),
        Err(ExecFailure::AlreadyClosed)
    ));
    assert_eq!(cat.backend(), SshBackendKindRecord::Embedded);

    // The deadline.
    let late = net
        .ssh_exec(
            "h".to_string(),
            "sleep 30".to_string(),
            ExecOptionsInput {
                deadline: Some(Duration::from_secs(1)),
                ..no_options()
            },
            None,
        )
        .expect("exec");
    assert!(matches!(late.wait(Some(STEP)), Err(ExecFailure::TimedOut)));

    // `force_close` wakes a waiting `next`; another exec of the same handle goes on.
    let cancel = CancelHandle::new();
    let first = exec(&net, "cat", Some(Arc::clone(&cancel)));
    let second = exec(&net, "cat", Some(Arc::clone(&cancel)));
    let waiting = {
        let first = Arc::clone(&first);
        std::thread::spawn(move || first.next(None))
    };
    first.force_close();
    assert!(matches!(
        waiting.join().expect("waiting"),
        Err(ExecFailure::Cancelled)
    ));
    assert!(!cancel.is_cancelled());
    second.write_stdin(b"z".to_vec()).expect("write");
    second.close_stdin().expect("eof");
    assert_eq!(second.output(Some(STEP)).expect("output").stdout, b"z");

    // `output` without a timeout ends at `force_close` from another thread.
    let cat = exec(&net, "cat", None);
    let waiting = {
        let cat = Arc::clone(&cat);
        std::thread::spawn(move || cat.output(None))
    };
    while !waiting.is_finished() {
        cat.force_close();
        std::thread::yield_now();
    }
    assert!(matches!(
        waiting.join().expect("waiting"),
        Err(ExecFailure::Cancelled)
    ));

    // Unread output past `exec.output_buffer`.
    let big = exec(&net, &format!("head -c {} /dev/zero", limit * 4), None);
    match big.wait(Some(STEP)) {
        Err(ExecFailure::OutputLimitExceeded {
            stream: ExecStreamKind::Stdout,
        }) => {}
        other => panic!("{other:?}"),
    }
    server.stop();
}

/// E8: a cancel ends an exec that waits for the app's password, and an open that starts
/// cancelled.
#[test]
fn a_cancel_ends_an_open_that_waits_for_the_app() {
    let app = App::new("ffi-cancel");
    let server = served(
        &app,
        Secrets {
            password: Some("pw".to_string()),
            rounds: vec![],
        },
        ACCEPT_NEW,
    );
    let (asked_tx, asked_rx) = mpsc::channel();
    let (hold_tx, hold_rx) = mpsc::channel::<()>();
    let answers = Arc::new(Answers {
        password: Some("pw".to_string()),
        hold: Mutex::new(Some(hold_rx)),
        asked: Mutex::new(Some(asked_tx)),
        ..Answers::default()
    });
    let net = app.net(vec![], prompt_of(&answers));
    let mut t = target(None);
    t.options = vec![
        "PreferredAuthentications=password".to_string(),
        "PubkeyAuthentication=no".to_string(),
    ];
    net.set_ssh_target("h".to_string(), t).expect("target");
    let cancel = CancelHandle::new();
    let opening = {
        let (net, cancel) = (Arc::clone(&net), Arc::clone(&cancel));
        std::thread::spawn(move || {
            net.ssh_exec(
                "h".to_string(),
                "true".to_string(),
                no_options(),
                Some(cancel),
            )
            .map(|_| ())
        })
    };
    asked_rx.recv_timeout(STEP).expect("the password question");
    cancel.cancel();
    assert!(matches!(
        opening.join().expect("opening"),
        Err(ExecFailure::Cancelled)
    ));
    // The question outlives the cancelled call until the app returns.
    drop(hold_tx);

    let cancelled = CancelHandle::new();
    cancelled.cancel();
    assert!(matches!(
        net.ssh_exec(
            "h".to_string(),
            "true".to_string(),
            no_options(),
            Some(Arc::clone(&cancelled))
        ),
        Err(ExecFailure::Cancelled)
    ));
    assert!(matches!(
        net.sftp("h".to_string(), Some(cancelled)),
        Err(SftpFailure::Cancelled)
    ));
    server.stop();
}

/// E8: a cancel ends an attach whose port discovery waits for the app's password; a later
/// call with the same handle is cancelled at once. The record is never read.
#[test]
fn a_cancel_ends_a_port_discovery_that_waits_for_the_app() {
    let app = App::new("ffi-cancel-discovery");
    let server = served(
        &app,
        Secrets {
            password: Some("pw".to_string()),
            rounds: vec![],
        },
        ACCEPT_NEW,
    );
    let (asked_tx, asked_rx) = mpsc::channel();
    let (hold_tx, hold_rx) = mpsc::channel::<()>();
    let answers = Arc::new(Answers {
        password: Some("pw".to_string()),
        hold: Mutex::new(Some(hold_rx)),
        asked: Mutex::new(Some(asked_tx)),
        ..Answers::default()
    });
    let net = app.net(vec![], prompt_of(&answers));
    let mut t = target(Some(explicit(&app.dir.path().join("no-record.json"))));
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
    asked_rx.recv_timeout(STEP).expect("the password question");
    cancel.cancel();
    match opening.join().expect("opening") {
        Err(e) => assert!(matches!(*e, HandshakeFailure::Cancelled), "{e}"),
        Ok(()) => panic!("a cancelled discovery attached"),
    }
    let calls = answers.calls();
    assert!(
        calls.len() == 1 && calls[0].starts_with("password u@"),
        "{calls:?}"
    );
    // The question outlives the cancelled call until the app returns.
    drop(hold_tx);
    assert!(matches!(
        net.open_ssh_attach("h".to_string(), attach_options(), Some(cancel)),
        Err(HandshakeFailure::Cancelled)
    ));
    server.stop();
}

/// The record of the scene's `demo-server`, with its token.
fn token_of(record: &Path) -> String {
    let text = std::fs::read_to_string(record).expect("the record");
    let value: serde_json::Value = serde_json::from_str(&text).expect("the record's JSON");
    value["token"].as_str().expect("the token").to_string()
}

/// E5, E6, E7, S3, S4: attach and request over SSH to the scene's `demo-server`, each alias
/// with its own discovery; exec and the tunnel share one session; the token shows nowhere, the
/// TRACE log included. The bulk credential is the `demo-server`'s random value and no API gives
/// it to the test, so this test cannot look for it.
#[test]
fn attach_and_request_run_over_ssh_with_each_alias_discovery() {
    let _logs = logs();
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (server, ready) = scene.start_server();
    let app = App::new("ffi-attach");
    let ssh = served(&app, Secrets::default(), ACCEPT_NEW);
    let net = app.net(vec![], None);
    net.set_ssh_target("h".to_string(), target(Some(explicit(&scene.record))))
        .expect("h");
    net.set_ssh_target(
        "sub".to_string(),
        target(Some(PortDiscoveryInput {
            mode: PortModeKind::Subcommand,
            remote_program: "cat".to_string(),
            remote_args: vec![scene.record.display().to_string()],
            data_dir: String::new(),
            port_file: String::new(),
            explicit_port_file: None,
        })),
    )
    .expect("sub");
    net.set_ssh_target("bare".to_string(), target(None))
        .expect("bare");
    match net.open_ssh_attach("bare".to_string(), attach_options(), None) {
        Err(HandshakeFailure::NoPortDiscovery { alias }) => assert_eq!(alias, "bare"),
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("an alias without discovery attached"),
    }

    // One session for an exec held open, a second exec and the attach (E5).
    let held = exec(&net, "cat", None);
    let out = exec(&net, "printf two", None)
        .output(Some(STEP))
        .expect("output");
    assert_eq!(out.stdout, b"two");
    let link = net
        .open_ssh_attach("h".to_string(), attach_options(), None)
        .expect("attach");
    assert_eq!(
        ssh.connections(),
        1,
        "one session for two execs and the attach"
    );
    let ordered = link.ordered();
    let first = ordered.read_frame().expect("the Control snapshot");
    assert_eq!(first.tag, FrameTag::Control);
    ordered
        .write_frame(FrameTag::Data, b"over ssh".to_vec())
        .expect("write");
    let echoed = ordered.read_frame().expect("echo");
    assert_eq!(
        (echoed.tag, echoed.payload.as_slice()),
        (FrameTag::Data, &b"over ssh"[..])
    );
    let bulk = link.open_bulk(None).expect("bulk");
    let channel = bulk.channel();
    channel
        .write_frame(FrameTag::Data, b"bulk bytes".to_vec())
        .expect("bulk write");
    assert_eq!(
        channel.read_frame().expect("bulk echo").payload,
        b"bulk bytes"
    );
    let entries = net.connections();
    let entry = entries
        .iter()
        .find(|c| c.ssh.is_some())
        .unwrap_or_else(|| panic!("no SSH entry: {entries:?}"));
    let ssh_entry = entry.ssh.as_ref().expect("the SSH entry");
    assert_eq!(ssh_entry.backend, Some(SshBackendKindRecord::Embedded));
    assert!(ssh_entry.resolved.is_some(), "{ssh_entry:?}");

    // The other alias reads the record with its own discovery (E6).
    let request = net
        .open_ssh_request(
            "sub".to_string(),
            RequestOptions {
                name: None,
                peer_name: None,
            },
            None,
        )
        .expect("request");
    let info = request
        .call("system.info".to_string(), "{}".to_string(), STEP)
        .expect("system.info");
    assert!(info.contains(&ready.instance), "{info}");

    // A wrong token is refused and not retried (E7).
    let wrong = app.dir.path().join("wrong-record.json");
    let token = token_of(&scene.record);
    let flipped: String = token
        .chars()
        .map(|c| if c == '0' { '1' } else { '0' })
        .collect();
    std::fs::write(
        &wrong,
        std::fs::read_to_string(&scene.record)
            .expect("the record")
            .replace(&token, &flipped),
    )
    .expect("the wrong record");
    net.set_ssh_target("wrong".to_string(), target(Some(explicit(&wrong))))
        .expect("wrong");
    let refused = match net.open_ssh_attach("wrong".to_string(), attach_options(), None) {
        Err(e) => e,
        Ok(_) => panic!("a wrong token attached"),
    };
    assert!(!refused.is_retryable(), "{refused}");

    // The token shows in nothing the bindings give (S3).
    let all = shown(&net, &[format!("{refused}\n{refused:?}")]);
    assert!(!all.contains(&token), "the token shows");
    assert!(!all.contains(&flipped), "the wrong token shows");
    // Nor in the TRACE log (S4).
    let logged = logs().lock().unwrap().clone();
    assert!(!logged.is_empty(), "nothing was logged at TRACE");
    assert!(!logged.contains(&token), "the token is logged");
    assert!(!logged.contains(&flipped), "the wrong token is logged");
    for bytes in [bytes_of(&token), bytes_of(&flipped)] {
        assert!(!all.contains(&bytes), "a token's bytes show");
        assert!(!logged.contains(&bytes), "a token's bytes are logged");
    }

    drop((held, link, bulk, channel, request, ordered));
    ssh.stop();
    Scene::stop_server(server);
    scene.finish();
}

#[test]
fn a_network_change_retires_the_ssh_tunnel_and_allows_a_new_attach() {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (server, _ready) = scene.start_server();
    let app = App::new("ffi-network-change");
    let ssh = served(&app, Secrets::default(), ACCEPT_NEW);
    let net = app.net(vec![], None);
    net.set_ssh_target("h".to_string(), target(Some(explicit(&scene.record))))
        .expect("h");
    let attach = || {
        net.open_ssh_attach("h".to_string(), attach_options(), None)
            .expect("attach")
    };
    let connected_id = || {
        net.connections()
            .into_iter()
            .find(|c| c.ssh.is_some() && c.state == ConnectionStatus::Connected)
            .expect("connected SSH tunnel")
            .id
    };
    let first = attach();
    let id = connected_id();
    for event in [AppEvent::Background, AppEvent::NetworkLost] {
        net.app_event(event);
        assert_eq!(
            net.connection(id).expect("tunnel").state,
            ConnectionStatus::Connected
        );
    }
    net.app_event(AppEvent::NetworkChanged);
    let retired = net.connection(id).expect("retired tunnel");
    assert_eq!(retired.state, ConnectionStatus::Disconnected);
    let cause = retired.last_cause.expect("disconnect cause");
    assert_eq!(cause.kind, CauseKind::NetworkChanged);
    assert!(cause.retryable);
    let second = attach();
    assert_ne!(connected_id(), id);

    drop((first, second));
    ssh.stop();
    Scene::stop_server(server);
    scene.finish();
}

/// The `Debug` text of the bytes a hex string stands for (`[171, 205, ..]`).
fn bytes_of(hex: &str) -> String {
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("a hex token"))
        .collect();
    format!("{bytes:?}")
}

fn attach_options() -> AttachOptions {
    AttachOptions {
        holder: LinkHolder::Dialer,
        ext: None,
        name: Some("ffi".to_string()),
        peer_name: None,
    }
}

/// E7: a discovery and a tunnel that reach other targets end with `TargetMismatch`, whose
/// sentence names both.
#[test]
fn a_tunnel_to_another_target_than_the_discovery_is_a_target_mismatch() {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (server, _ready) = scene.start_server();
    let app = App::new("ffi-mismatch");
    let ssh = served(&app, Secrets::default(), ACCEPT_NEW);
    let net = app.net(vec![], None);
    net.set_ssh_target("h".to_string(), target(Some(explicit(&scene.record))))
        .expect("h");
    let link = net
        .open_ssh_attach("h".to_string(), attach_options(), None)
        .expect("attach");
    // The same alias now resolves to another user: the shared tunnel is not reused.
    app.write_config(ssh.port(), "other", ACCEPT_NEW);
    match net.open_ssh_attach("h".to_string(), attach_options(), None) {
        Err(e @ HandshakeFailure::TargetMismatch { .. }) => {
            let text = e.to_string();
            assert!(text.contains("other@127.0.0.1"), "{text}");
            assert!(text.contains("u@127.0.0.1"), "{text}");
            assert!(!e.is_retryable());
        }
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("the tunnel of user u was reused for user other"),
    }
    drop(link);
    ssh.stop();
    Scene::stop_server(server);
    scene.finish();
}

/// E11: a discovery whose login is refused ends with `Discovery` and the SSH failure.
#[test]
fn a_refused_login_in_the_discovery_keeps_its_ssh_failure() {
    let app = App::new("ffi-discovery-auth");
    let ssh = served(&app, Secrets::default(), ACCEPT_NEW);
    // A key of another server, which this one does not let in, is the only key offered.
    let other_key = app.ssh_dir().join("id_other");
    let other = RusshServer::start(&other_key).expect("a second server for another key");
    std::fs::write(
        app.config(),
        format!(
            "Host h.example\n  HostName 127.0.0.1\n  Port {}\n  User u\n  IdentityFile \"{}\"\n  \
             IdentitiesOnly yes\n  IdentityAgent none\n  PreferredAuthentications publickey\n\
             {ACCEPT_NEW}",
            ssh.port(),
            other_key.display()
        ),
    )
    .expect("the configuration");
    let net = app.net(vec![], None);
    let t = target(Some(explicit(&app.dir.path().join("no-record.json"))));
    net.set_ssh_target("h".to_string(), t).expect("h");
    match net.open_ssh_attach("h".to_string(), attach_options(), None) {
        Err(HandshakeFailure::Discovery { ssh: Some(ssh), .. })
            if matches!(*ssh, SshFailure::AuthFailed { .. }) => {}
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("a refused login attached"),
    }
    other.stop();
    ssh.stop();
}

/// An SFTP session of the bindings to the test OpenSSH sshd, and the folder of its files.
struct SftpScene {
    sshd: SshServer,
    _app: App,
    tree: TempDir,
    net: Arc<TastyNet>,
    session: Arc<SftpSession>,
}

impl SftpScene {
    /// None, with a line in the log, where no OpenSSH sshd serves.
    fn start(what: &str) -> Option<Self> {
        let sshd = SshServer::start();
        if sshd.kind() != "openssh" {
            support::process::log("ffi sftp: no OpenSSH sshd, the Rust server has no SFTP");
            let _gone = sshd.stop();
            return None;
        }
        let app = App::new(what);
        std::fs::write(app.config(), "").expect("the configuration");
        let tree = TempDir::new(&format!("{what}-tree"));
        let net = app.net(vec![], None);
        let mut options = sshd.client_options();
        options.extend([
            "BatchMode=yes".to_string(),
            "IdentityAgent=none".to_string(),
        ]);
        net.set_ssh_target(
            "s".to_string(),
            SshTargetInput {
                destination: sshd.destination(),
                port: Some(sshd.port),
                identity_file: Some(sshd.identity.display().to_string()),
                options,
                discovery: None,
                keys: vec![],
            },
        )
        .expect("target");
        let session = net.sftp("s".to_string(), None).expect("sftp");
        Some(Self {
            sshd,
            _app: app,
            tree,
            net,
            session,
        })
    }

    fn local(&self, name: &str) -> PathBuf {
        self.tree.path().join(name)
    }

    fn remote(&self, name: &str) -> String {
        self.local(name).display().to_string()
    }

    /// The names in the folder, as the session lists them.
    fn names(&self) -> Vec<String> {
        let root = self.tree.path().display().to_string();
        let mut names: Vec<String> = self
            .session
            .list(root)
            .expect("list")
            .into_iter()
            .map(|e| e.name)
            .collect();
        names.sort();
        names
    }

    fn stop(self) {
        let Self {
            sshd, net, session, ..
        } = self;
        drop((session, net));
        let _gone = sshd.stop();
    }
}

fn write_options() -> SftpWriteOptionsInput {
    SftpWriteOptionsInput {
        if_unchanged: None,
        deadline: None,
    }
}

/// E4: SFTP reads over the bindings on the test OpenSSH sshd, and `force_close`.
#[test]
fn sftp_reads_and_ends_at_force_close() {
    let Some(scene) = SftpScene::start("ffi-sftp") else {
        return;
    };
    let content: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(scene.local("f.bin"), &content).expect("f.bin");
    std::fs::create_dir(scene.local("d")).expect("d");
    std::os::unix::fs::symlink("f.bin", scene.local("link")).expect("link");
    let session = Arc::clone(&scene.session);
    let root = scene.tree.path().display().to_string();
    assert_eq!(scene.names(), ["d", "f.bin", "link"]);
    let file = format!("{root}/f.bin");
    assert_eq!(
        session.stat(file.clone()).expect("stat").size,
        Some(300_000)
    );
    assert_eq!(
        session.lstat(format!("{root}/link")).expect("lstat").kind,
        SftpFileKindRecord::Symlink
    );
    assert_eq!(
        session
            .read_link(format!("{root}/link"))
            .expect("read_link"),
        "f.bin"
    );
    assert!(
        session
            .canonicalize(".".to_string())
            .expect("canonicalize")
            .starts_with('/')
    );
    assert_eq!(
        session.read_all(file.clone(), 1_000_000).expect("read_all"),
        content
    );
    assert_eq!(
        session.read_at(file.clone(), 10, 200_000).expect("read_at"),
        content[10..200_010]
    );
    assert!(matches!(
        session.stat(format!("{root}/none")),
        Err(SftpFailure::NotFound)
    ));
    let reader = session.open_read(file.clone()).expect("open_read");
    let piece = reader.read(u64::MAX).expect("read");
    assert!(!piece.is_empty() && content.starts_with(&piece));
    let other = Arc::clone(&session);
    session.force_close().expect("force_close");
    assert!(matches!(
        other.stat(file.clone()),
        Err(SftpFailure::AlreadyClosed)
    ));
    assert!(matches!(reader.read(10), Err(SftpFailure::SessionLost)));
    drop((reader, other, session));
    scene.stop();
}

/// Why a write that left its target alone failed.
fn not_sent<T: std::fmt::Debug>(outcome: Result<T, SftpWriteFailure>) -> SftpFailure {
    match outcome {
        Err(SftpWriteFailure::NotSent { failure }) => *failure,
        other => panic!("{other:?}"),
    }
}

/// E5: whole-file writes over the bindings, with the check of a stamp and a cancel.
#[test]
fn sftp_writes_replace_a_file_and_refuse_one_that_changed() {
    let Some(scene) = SftpScene::start("ffi-sftp-write") else {
        return;
    };
    let session = &scene.session;
    let path = scene.remote("f");
    let write = |data: &[u8], options| session.write(path.clone(), data.to_vec(), options, None);
    let content: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    write(&content, write_options()).expect("a new file");
    assert_eq!(
        session.read_all(path.clone(), 1_000_000).expect("read_all"),
        content
    );
    write(b"short", write_options()).expect("replaced");
    assert_eq!(std::fs::read(scene.local("f")).expect("f"), b"short");

    let read = session
        .read_all_stamped(path.clone(), 100)
        .expect("read_all_stamped");
    assert_eq!(read.bytes, b"short");
    assert_eq!(read.stamp.size, Some(5));
    let part = session
        .read_at_stamped(path.clone(), 1, 3)
        .expect("read_at_stamped");
    assert_eq!((part.bytes, part.stamp), (b"hor".to_vec(), read.stamp));
    let checked = |stamp| SftpWriteOptionsInput {
        if_unchanged: Some(stamp),
        deadline: Some(STEP),
    };
    write(b"second", checked(read.stamp)).expect("unchanged");
    std::fs::write(scene.local("f"), b"another program").expect("a change");
    match not_sent(write(b"third", checked(read.stamp))) {
        SftpFailure::Changed { found: Some(found) } => assert_eq!(found.size, Some(15)),
        other => panic!("{other:?}"),
    }
    std::fs::remove_file(scene.local("f")).expect("gone");
    assert!(matches!(
        not_sent(write(b"third", checked(read.stamp))),
        SftpFailure::Changed { found: None }
    ));

    let cancel = CancelHandle::new();
    cancel.cancel();
    assert!(matches!(
        not_sent(session.write(path.clone(), vec![1], write_options(), Some(cancel))),
        SftpFailure::Cancelled
    ));
    assert!(matches!(
        not_sent(session.write(
            scene.remote("none/f"),
            vec![1],
            write_options(),
            Some(CancelHandle::new())
        )),
        SftpFailure::NotFound
    ));
    assert!(scene.names().is_empty());
    scene.stop();
}

/// E5: names are made, renamed and removed, each refusal with its own variant.
#[test]
fn sftp_makes_renames_and_removes_files_and_directories() {
    let Some(scene) = SftpScene::start("ffi-sftp-manage") else {
        return;
    };
    let session = &scene.session;
    let at = |name: &str| scene.remote(name);
    session.create_dir(at("d")).expect("create_dir");
    session.create_file(at("d/a")).expect("create_file");
    session.create_file(at("b")).expect("create_file");
    std::fs::write(scene.local("b"), b"b").expect("b");
    assert_eq!(scene.names(), ["b", "d"]);
    for again in [session.create_file(at("b")), session.create_dir(at("d"))] {
        assert!(
            matches!(again, Err(SftpFailure::AlreadyExists)),
            "{again:?}"
        );
    }
    let rename = |from: &str, to: &str, how| session.rename(at(from), at(to), how);
    assert!(matches!(
        rename("b", "d/a", SftpRenameKind::NoReplace),
        Err(SftpFailure::AlreadyExists)
    ));
    rename("b", "d/a", SftpRenameKind::Replace).expect("replace");
    assert_eq!(std::fs::read(scene.local("d/a")).expect("d/a"), b"b");
    assert!(matches!(
        session.remove_dir(at("d")),
        Err(SftpFailure::DirNotEmpty)
    ));
    rename("d/a", "c", SftpRenameKind::NoReplace).expect("move");
    session.remove_dir(at("d")).expect("remove_dir");
    session.remove_file(at("c")).expect("remove_file");
    assert!(scene.names().is_empty());
    for missing in [
        session.remove_file(at("none")),
        rename("none", "new", SftpRenameKind::NoReplace),
    ] {
        assert!(matches!(missing, Err(SftpFailure::NotFound)), "{missing:?}");
    }
    scene.stop();
}

/// E5: an upload in pieces, and the ways it ends without a file: a name that exists, `abort`,
/// a drop, the deadline while the app hands nothing over, and `force_close`.
#[test]
fn an_sftp_upload_takes_pieces_and_leaves_nothing_when_it_ends_early() {
    let Some(scene) = SftpScene::start("ffi-sftp-upload") else {
        return;
    };
    let session = &scene.session;
    let closed = |e: Result<(), SftpWriteFailure>| {
        assert!(matches!(not_sent(e), SftpFailure::AlreadyClosed));
    };
    let content: Vec<u8> = (0..900_000u32).map(|i| (i % 253) as u8).collect();
    let open = |name: &str| {
        session
            .open_upload(scene.remote(name), write_options())
            .expect("open_upload")
    };
    let writer = open("up");
    for piece in content.chunks(200_000) {
        writer.write(piece.to_vec()).expect("a piece");
        writer.write(vec![]).expect("an empty piece");
    }
    assert_eq!(writer.finish().expect("finish"), 900_000);
    assert!(std::fs::read(scene.local("up")).expect("up") == content);
    closed(writer.write(vec![1]));
    closed(writer.finish().map(|_| ()));

    let writer = open("up");
    assert!(matches!(
        not_sent(writer.write(b"again".to_vec())),
        SftpFailure::AlreadyExists
    ));
    closed(writer.write(vec![1]));

    // An upload with a stamp fails for a name that exists and for a new one.
    let with_stamp = |name: &str| {
        let options = SftpWriteOptionsInput {
            if_unchanged: Some(SftpStampRecord {
                modified: None,
                size: Some(1),
            }),
            deadline: Some(STEP),
        };
        let writer = session
            .open_upload(scene.remote(name), options)
            .expect("open_upload");
        not_sent(writer.finish())
    };
    assert!(matches!(with_stamp("up"), SftpFailure::AlreadyExists));
    assert!(matches!(
        with_stamp("new"),
        SftpFailure::Changed { found: None }
    ));
    assert_eq!(scene.names(), ["up"]);
    assert!(std::fs::read(scene.local("up")).expect("up") == content);

    // The upload reads its first piece once the temporary file is open.
    let writer = open("aborted");
    writer.write(content.clone()).expect("a piece");
    writer.abort();
    assert_eq!(scene.names(), ["up"]);
    closed(writer.write(vec![1]));
    writer.abort();

    // A dropped writer lets the next write of the session go on, after its file is gone.
    let writer = open("dropped");
    writer.write(content.clone()).expect("a piece");
    drop(writer);
    session
        .write(scene.remote("after"), vec![1], write_options(), None)
        .expect("write");
    assert_eq!(scene.names(), ["after", "up"]);

    let options = SftpWriteOptionsInput {
        if_unchanged: None,
        deadline: Some(Duration::from_millis(500)),
    };
    let writer = session
        .open_upload(scene.remote("late"), options)
        .expect("open_upload");
    std::thread::sleep(Duration::from_secs(1));
    assert!(matches!(
        not_sent(writer.write(vec![1])),
        SftpFailure::TimedOut
    ));
    assert_eq!(scene.names(), ["after", "up"]);

    let writer = open("lost");
    writer.write(vec![1]).expect("a piece");
    session.force_close().expect("force_close");
    let lost = writer.finish();
    assert!(matches!(not_sent(lost), SftpFailure::SessionLost));
    assert!(!scene.local("lost").exists());
    closed(session.write(scene.remote("x"), vec![1], write_options(), None));
    closed(
        session
            .open_upload(scene.remote("x"), write_options())
            .map(|_| ()),
    );
    assert!(matches!(
        session.create_dir(scene.remote("x")),
        Err(SftpFailure::AlreadyClosed)
    ));
    scene.stop();
}

/// An abort from another thread ends an upload that waits for the app or for its turn.
#[test]
fn an_abort_ends_an_upload_that_waits_for_another() {
    let Some(scene) = SftpScene::start("ffi-sftp-abort") else {
        return;
    };
    let open = |name: &str| {
        scene
            .session
            .open_upload(scene.remote(name), write_options())
            .expect("open_upload")
    };
    let first = open("first");
    first.write(vec![1]).expect("a piece");
    // Its write waits, as the first upload is the session's one write.
    let second = open("second");
    let (tx, rx) = mpsc::channel();
    let waiting = Arc::clone(&second);
    let app = std::thread::spawn(move || tx.send(waiting.write(vec![2])));
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    second.abort();
    let ended = rx.recv_timeout(STEP).expect("the write returns");
    assert!(matches!(not_sent(ended), SftpFailure::Cancelled));
    app.join().expect("the app's thread").expect("sent");
    assert_eq!(first.finish().expect("finish"), 1);
    assert_eq!(scene.names(), ["first"]);
    drop((first, second));
    scene.stop();
}

/// `force_close` ends the uploads that wait for the app and for their turn, with no other call
/// on their writers.
#[test]
fn a_force_close_ends_the_uploads_that_wait() {
    let Some(scene) = SftpScene::start("ffi-sftp-close") else {
        return;
    };
    let open = |name: &str| {
        scene
            .session
            .open_upload(scene.remote(name), write_options())
            .expect("open_upload")
    };
    let first = open("first");
    first.write(vec![1]).expect("a piece");
    // Its write waits, as the first upload is the session's one write.
    let second = open("second");
    let (tx, rx) = mpsc::channel();
    let (waiting, sender) = (Arc::clone(&second), tx.clone());
    let app = std::thread::spawn(move || sender.send(waiting.write(vec![2])));
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
    scene.session.force_close().expect("force_close");
    let ended = rx.recv_timeout(STEP).expect("the write returns");
    assert!(matches!(not_sent(ended), SftpFailure::SessionLost));
    app.join().expect("the app's thread").expect("sent");
    // The second upload got its turn, so the first one is over already.
    let finishing = Arc::clone(&first);
    let app = std::thread::spawn(move || tx.send(finishing.finish().map(|_| ())));
    let ended = rx.recv_timeout(STEP).expect("the finish returns");
    assert!(matches!(not_sent(ended), SftpFailure::SessionLost));
    app.join().expect("the app's thread").expect("sent");
    for name in ["first", "second"] {
        assert!(!scene.local(name).exists(), "{name}");
    }
    drop((first, second));
    scene.stop();
}

/// The middle line of a key file's text: a piece only that key has.
fn key_piece(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len() / 2].to_string()
}

/// E9, S2 and S5: a private key in memory signs in where the key file is gone, plain and
/// encrypted; the bindings show its fingerprint and nothing of its text or passphrase, in
/// their values, their `Debug` and the logs. More than 100 keys end in `ConfigRefused` at the
/// first step.
#[test]
fn a_memory_key_signs_in_and_shows_only_its_fingerprint() {
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::{Cipher, Kdf, LineEnding};

    let _logs = logs();
    let app = App::new("ffi-memory-key");
    let server = served(&app, Secrets::default(), ACCEPT_NEW);
    let plain = std::fs::read_to_string(app.key()).expect("the client key");
    // Only the key in memory can sign in now.
    std::fs::remove_file(app.key()).expect("the key file goes");
    let passphrase = "mk-pass-mark-5c2e";
    let encrypted = PrivateKey::from_openssh(&plain)
        .expect("decode")
        .encrypt_with(
            Cipher::Aes256Ctr,
            Kdf::Bcrypt {
                salt: vec![1; 16],
                rounds: 2,
            },
            7,
            passphrase,
        )
        .expect("encrypt")
        .to_openssh(LineEnding::LF)
        .expect("encode")
        .to_string();

    let mut seen = Vec::new();
    for e in [
        SshKey::new(encrypted.clone()).expect_err("no passphrase"),
        SshKey::new_encrypted(encrypted.clone(), "wrong".to_string()).expect_err("wrong"),
    ] {
        assert!(
            matches!(
                e,
                MemoryKeyFailure::PassphraseRequired | MemoryKeyFailure::WrongPassphrase
            ),
            "{e:?}"
        );
        seen.push(format!("{e}\n{e:?}"));
    }

    let keys = [
        SshKey::new(plain.clone()).expect("the plain key"),
        SshKey::new_encrypted(encrypted.clone(), passphrase.to_string())
            .expect("the encrypted key"),
    ];
    assert_eq!(keys[0].fingerprint(), keys[1].fingerprint());
    assert!(keys[0].fingerprint().fingerprint.starts_with("SHA256:"));
    for key in &keys {
        let net = app.net(vec![], None);
        let mut t = target(None);
        t.keys = vec![Arc::clone(key)];
        let input = format!("{t:?}");
        let fingerprints = net.set_ssh_target("h".to_string(), t).expect("target");
        assert_eq!(fingerprints, [key.fingerprint()]);
        assert_eq!(net.ssh_targets()[0].keys, [key.fingerprint()]);
        let out = exec(&net, "printf ok", None)
            .output(Some(STEP))
            .expect("output");
        assert_eq!(out.stdout, b"ok");
        seen.push(shown(
            &net,
            &[format!("{key:?}"), input, format!("{out:?}")],
        ));
    }

    // A target with more keys than the core takes is registered and refused on open.
    let net = app.net(vec![], None);
    let mut t = target(None);
    t.keys = vec![Arc::clone(&keys[0]); 101];
    net.set_ssh_target("h".to_string(), t).expect("target");
    match net.ssh_exec("h".to_string(), "true".to_string(), no_options(), None) {
        Err(
            e @ ExecFailure::Ssh {
                failure: SshFailure::ConfigRefused { .. },
            },
        ) => seen.push(format!("{e}\n{e:?}\n{}", shown(&net, &[]))),
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("101 keys were taken"),
    }
    // The settings query of that target says the same and shows no key, only the refusal.
    let inspection = net
        .ssh_inspect(Some("h".to_string()), SshPurposeInput::Tunnel)
        .expect("inspect");
    assert!(matches!(
        &inspection.backend,
        SshBackendChoiceRecord::Refused {
            failure: SshFailure::ConfigRefused { .. }
        }
    ));
    assert!(inspection.shown_backend.is_some());
    assert!(
        inspection
            .target
            .as_ref()
            .is_some_and(|t| t.refusal.is_some()),
        "{inspection:?}"
    );
    seen.push(format!("{inspection:?}"));

    let all = seen.join("\n");
    let logged = logs().lock().unwrap().clone();
    assert!(!logged.is_empty(), "nothing was logged at TRACE");
    for secret in [
        key_piece(&plain),
        key_piece(&encrypted),
        passphrase.to_string(),
    ] {
        assert!(!all.contains(&secret), "{secret} shows");
        assert!(!logged.contains(&secret), "{secret} is logged");
    }
    server.stop();
}

/// E10: a target's memory key is what its new sessions sign in with. After the key is
/// replaced, a new session signs in with the new key although a session of the old key is
/// open; after `remove_ssh_target`, a new session of the alias does not use the removed key.
/// The session the old key signed in keeps running.
#[test]
fn a_replaced_or_removed_key_is_not_used_by_a_new_session() {
    let app = App::new("ffi-key-change");
    let server = served(&app, Secrets::default(), ACCEPT_NEW);
    let known = std::fs::read_to_string(app.key()).expect("the client key");
    // Only a key in memory can sign in now.
    std::fs::remove_file(app.key()).expect("the key file goes");
    // Another key, which this server does not let in.
    let other_file = app.ssh_dir().join("id_other");
    RusshServer::start(&other_file).expect("another key").stop();
    let other = std::fs::read_to_string(&other_file).expect("the other key");
    std::fs::remove_file(&other_file).expect("the other key file goes");
    let known = SshKey::new(known).expect("the known key");
    let other = SshKey::new(other).expect("the other key");
    assert_ne!(known.fingerprint(), other.fingerprint());

    let net = app.net(vec![], None);
    let set = |key: Option<&Arc<SshKey>>| {
        let mut t = target(None);
        t.keys = key.into_iter().cloned().collect();
        net.set_ssh_target("h".to_string(), t).expect("target");
    };
    let refused = |what: &str| {
        let opened = net.ssh_exec("h".to_string(), "true".to_string(), no_options(), None);
        match opened {
            Err(ExecFailure::Ssh {
                failure: SshFailure::AuthFailed { .. },
            }) => {}
            Err(other) => panic!("{what}: {other}"),
            Ok(_) => panic!("{what}: signed in"),
        }
    };

    set(Some(&known));
    let held = exec(&net, "cat", None);
    let opened = server.connections();
    // Replaced: the new session offers the new key, not the open session's.
    set(Some(&other));
    refused("the replaced key");
    assert_eq!(server.connections(), opened + 1, "a new session");
    // Removed: a new session of the alias does not use the removed key.
    set(Some(&known));
    assert!(net.remove_ssh_target("h".to_string()));
    set(None);
    refused("the removed key");
    assert_eq!(server.connections(), opened + 2, "a new session");

    held.write_stdin(b"still".to_vec()).expect("write");
    held.close_stdin().expect("eof");
    assert_eq!(held.output(Some(STEP)).expect("output").stdout, b"still");
    server.stop();
}
