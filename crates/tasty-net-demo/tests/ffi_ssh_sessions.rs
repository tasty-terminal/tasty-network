//! The SSH session list of the bindings of `tasty-net-ffi`, end to end through the public
//! `TastyNet` only (docs/design/mobile.md "바인딩 API (2단계, SSH)"): `ssh_sessions()` and the
//! session events in the one `EventStream`. The SSH server is the test-only Rust server in this
//! process, and the peer of an attach is a `demo-server` process of the scene.
#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use support::TempDir;
use support::russh_server::{RusshServer, Secrets};
use support::scene::{Scene, one_at_a_time};
use tasty_net_ffi::{
    AttachOptions, ExecChannel, ExecOptionsInput, HostKeyQuestionRecord, KeyboardInteractiveRecord,
    LinkHolder, NetEvent, PortDiscoveryInput, PortModeKind, SshPrompt, SshPromptError,
    SshSessionCauseKind, SshSessionEventRecord, SshSessionRecord, SshSessionStateKind,
    SshSettingInput, SshSettingValue, SshSetup, SshTargetInput, TastyNet, TastyNetConfig,
};

/// How long a step that connects or waits may take.
const STEP: Duration = Duration::from_secs(60);

/// The app's folder: `home` with `.ssh/` and the device key folder beside it.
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

    fn key(&self) -> PathBuf {
        self.home().join(".ssh").join("id_test")
    }

    fn config(&self) -> PathBuf {
        self.home().join(".ssh").join("config")
    }

    /// The configuration: `h.example` is the test server at `port` as user `u`.
    fn write_config(&self, port: u16) {
        std::fs::write(
            self.config(),
            format!(
                "Host h.example\n  HostName 127.0.0.1\n  Port {port}\n  User u\n  \
                 IdentityFile \"{}\"\n  IdentitiesOnly yes\n  IdentityAgent none\n  \
                 StrictHostKeyChecking accept-new\n",
                self.key().display()
            ),
        )
        .expect("the client configuration");
    }

    fn net(
        &self,
        settings: Vec<SshSettingInput>,
        prompt: Option<Arc<dyn SshPrompt>>,
    ) -> Arc<TastyNet> {
        let config = TastyNetConfig {
            key_dir: self.dir.path().join("keys").to_string_lossy().into_owned(),
            instance_id: "ffi-sessions-test".to_string(),
            caps: vec!["net.request".to_string()],
            p2p: None,
            settings: vec![],
        };
        let mut all = vec![SshSettingInput {
            key: "embedded.config_file".to_string(),
            value: SshSettingValue::Text {
                value: self.config().to_string_lossy().into_owned(),
            },
        }];
        all.extend(settings);
        let setup = SshSetup {
            home: self.home().to_string_lossy().into_owned(),
            ssh_dir: None,
            settings: all,
        };
        TastyNet::new_with_ssh(config, setup, None, prompt, None).expect("TastyNet")
    }
}

/// A server that lets in the client key in the app's folder and `secrets`, and the app's
/// configuration for it.
fn served(app: &App, secrets: Secrets) -> RusshServer {
    let server = RusshServer::start_with(&app.key(), secrets).expect("the test SSH server");
    app.write_config(server.port());
    server
}

fn count(key: &str, value: u64) -> SshSettingInput {
    SshSettingInput {
        key: key.to_string(),
        value: SshSettingValue::Count { value },
    }
}

fn target(options: &[&str], discovery: Option<PortDiscoveryInput>) -> SshTargetInput {
    SshTargetInput {
        destination: "h.example".to_string(),
        port: None,
        identity_file: None,
        options: options.iter().map(|o| o.to_string()).collect(),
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

fn exec(net: &TastyNet, alias: &str, command: &str) -> Arc<ExecChannel> {
    let options = ExecOptionsInput {
        env: vec![],
        close_stdin: false,
        deadline: None,
    };
    net.ssh_exec(alias.to_string(), command.to_string(), options, None)
        .unwrap_or_else(|e| panic!("exec {command}: {e}"))
}

/// Runs `printf hi` on `alias` to its end and lets the channel go.
fn run(net: &TastyNet, alias: &str) {
    let out = exec(net, alias, "printf hi")
        .output(Some(STEP))
        .expect("output");
    assert_eq!(out.stdout, b"hi");
}

/// The session events of `net` up to the first one `last` takes, in order. The time bound
/// only keeps a broken test from waiting forever.
fn session_events(
    net: &TastyNet,
    last: impl Fn(&SshSessionEventRecord) -> bool,
) -> Vec<SshSessionEventRecord> {
    let events = net.events();
    let bound = Instant::now() + STEP;
    let mut seen = Vec::new();
    loop {
        let left = bound.saturating_duration_since(Instant::now());
        match events.next(left) {
            Some(NetEvent::SshSession { event }) => {
                let done = last(&event);
                seen.push(event);
                if done {
                    return seen;
                }
            }
            Some(_) => {}
            None => panic!("no session event in time; seen {seen:?}"),
        }
    }
}

fn is_closed(event: &SshSessionEventRecord) -> bool {
    matches!(event, SshSessionEventRecord::Closed { .. })
}

/// The one session of `net`.
fn only_session(net: &TastyNet) -> SshSessionRecord {
    let sessions = net.ssh_sessions();
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    sessions[0].clone()
}

/// S1: a session with one exec: `Opened` with the host, port and user, the exec handle counted
/// and let go, then `Closed` with `Released`; the list shows the same session closed.
#[test]
fn a_session_opens_counts_its_exec_and_closes_released() {
    let app = App::new("ffi-sessions-one");
    let server = served(&app, Secrets::default());
    let net = app.net(vec![], None);
    net.set_ssh_target("h".to_string(), target(&[], None))
        .expect("target");
    run(&net, "h");
    let events = session_events(&net, is_closed);

    let opened = match &events[0] {
        SshSessionEventRecord::Opened { session } => session.clone(),
        other => panic!("the first event is not Opened: {other:?}"),
    };
    assert_eq!(opened.host, "127.0.0.1");
    assert_eq!(opened.port, Some(server.port()));
    assert_eq!(opened.user.as_deref(), Some("u"));
    assert_eq!(opened.state, SshSessionStateKind::Open);
    assert_eq!(opened.cause, None);
    let execs: Vec<u32> = events
        .iter()
        .filter_map(|e| match e {
            SshSessionEventRecord::HandlesChanged { id, handles } => {
                assert_eq!(*id, opened.id);
                Some(handles.execs)
            }
            _ => None,
        })
        .collect();
    assert!(execs == [1] || execs == [1, 0], "{execs:?}");
    let cause = match events.last() {
        Some(SshSessionEventRecord::Closed { id, cause }) => {
            assert_eq!(*id, opened.id);
            cause.clone()
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(cause.kind, SshSessionCauseKind::Released);
    assert_eq!(cause.code, "released");
    assert!(!cause.retryable);

    let listed = only_session(&net);
    assert_eq!(listed.id, opened.id);
    assert_eq!(
        (&listed.host, listed.port, &listed.user),
        (&opened.host, opened.port, &opened.user)
    );
    assert_eq!(listed.state, SshSessionStateKind::Closed);
    assert_eq!(listed.cause, Some(cause));
    assert_eq!(listed.handles.execs, 0);
    server.stop();
}

fn attach_options() -> AttachOptions {
    AttachOptions {
        holder: LinkHolder::Dialer,
        ext: None,
        name: Some("ffi".to_string()),
        peer_name: None,
    }
}

/// S2: an exec and an attach of one target are one entry with both handles, and the attach's
/// connection names that entry by its `session_id`.
#[test]
fn an_exec_and_an_attach_share_one_listed_session() {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (server, _ready) = scene.start_server();
    let app = App::new("ffi-sessions-shared");
    let ssh = served(&app, Secrets::default());
    let net = app.net(vec![], None);
    net.set_ssh_target("h".to_string(), target(&[], Some(explicit(&scene.record))))
        .expect("target");
    let held = exec(&net, "h", "cat");
    let link = net
        .open_ssh_attach("h".to_string(), attach_options(), None)
        .expect("attach");
    let session = only_session(&net);
    assert_eq!(session.state, SshSessionStateKind::Open);
    assert_eq!(session.handles.execs, 1);
    assert!(session.handles.tunnels >= 1, "{session:?}");
    let ids: Vec<Option<u64>> = net
        .connections()
        .iter()
        .filter_map(|c| c.ssh.as_ref().map(|s| s.session_id))
        .collect();
    assert_eq!(ids, [Some(session.id)]);
    drop(link);
    drop(held);
    ssh.stop();
    Scene::stop_server(server);
    scene.finish();
}

/// S3: past `sessions.event_queue_limit` the first session event of the next read is the
/// session `Lagged`, not the connection list's, and the list is right when read again.
#[test]
fn unread_session_events_come_back_as_the_session_lagged() {
    let app = App::new("ffi-sessions-lagged");
    let server = served(&app, Secrets::default());
    let net = app.net(vec![count("sessions.event_queue_limit", 1)], None);
    net.set_ssh_target("h".to_string(), target(&[], None))
        .expect("target");
    run(&net, "h");
    run(&net, "h");
    // Both sessions closed before anything was read.
    let bound = Instant::now() + STEP;
    while net
        .ssh_sessions()
        .iter()
        .any(|s| s.state == SshSessionStateKind::Open)
    {
        assert!(Instant::now() < bound, "the sessions did not close");
        std::thread::sleep(Duration::from_millis(20));
    }
    let events = net.events();
    let mut first = None;
    while let Some(event) = events.next(Duration::ZERO) {
        assert!(!matches!(event, NetEvent::Lagged { .. }), "{event:?}");
        if let NetEvent::SshSession { event } = event {
            first = Some(event);
            break;
        }
    }
    match first {
        Some(SshSessionEventRecord::Lagged { dropped }) => assert!(dropped > 0),
        other => panic!("expected the session Lagged: {other:?}"),
    }
    let sessions = net.ssh_sessions();
    assert!(!sessions.is_empty());
    assert!(
        sessions
            .iter()
            .all(|s| s.state == SshSessionStateKind::Closed),
        "{sessions:?}"
    );
    server.stop();
}

/// S4: with `sessions.keep_closed` 0 a closed session comes as `Closed` but is not listed.
#[test]
fn a_closed_session_past_keep_closed_is_not_listed() {
    let app = App::new("ffi-sessions-keep");
    let server = served(&app, Secrets::default());
    let net = app.net(vec![count("sessions.keep_closed", 0)], None);
    net.set_ssh_target("h".to_string(), target(&[], None))
        .expect("target");
    run(&net, "h");
    let events = session_events(&net, is_closed);
    assert!(is_closed(events.last().expect("an event")));
    assert!(net.ssh_sessions().is_empty());
    server.stop();
}

/// S5: a session whose server ends while a handle is open closes `Lost`, which is retryable.
#[test]
fn a_session_the_server_ends_closes_lost() {
    let app = App::new("ffi-sessions-lost");
    let server = served(&app, Secrets::default());
    let net = app.net(vec![], None);
    net.set_ssh_target("h".to_string(), target(&[], None))
        .expect("target");
    let held = exec(&net, "h", "cat");
    server.stop();
    let events = session_events(&net, is_closed);
    match events.last() {
        Some(SshSessionEventRecord::Closed { cause, .. }) => {
            assert!(
                matches!(cause.kind, SshSessionCauseKind::Lost { .. }),
                "{cause:?}"
            );
            assert_eq!(cause.code, "lost");
            assert!(cause.retryable);
        }
        other => panic!("{other:?}"),
    }
    drop(held);
}

/// The app's answers to a password and keyboard-interactive rounds.
struct Answers;

/// The password and the keyboard-interactive answer: neither may show in a record or event.
const PASSWORD: &str = "session-password-marker";
const ROUND: &str = "session-round-marker";

impl SshPrompt for Answers {
    fn passphrase(&self, _: String) -> Result<Option<String>, SshPromptError> {
        Ok(None)
    }

    fn password(&self, _: String, _: String) -> Result<Option<String>, SshPromptError> {
        Ok(Some(PASSWORD.to_string()))
    }

    fn keyboard_interactive(
        &self,
        request: KeyboardInteractiveRecord,
    ) -> Result<Option<Vec<String>>, SshPromptError> {
        Ok(Some(vec![ROUND.to_string(); request.prompts.len()]))
    }

    fn confirm_host_key(&self, _: HostKeyQuestionRecord) -> Result<bool, SshPromptError> {
        Ok(false)
    }
}

/// S6: sessions signed in with a password and a keyboard-interactive round show neither
/// answer in the session list or its events.
#[test]
fn the_session_records_show_no_answer_of_the_app() {
    let app = App::new("ffi-sessions-secret");
    let server = served(
        &app,
        Secrets {
            password: Some(PASSWORD.to_string()),
            rounds: vec![("Code: ".to_string(), ROUND.to_string())],
        },
    );
    let prompt: Arc<dyn SshPrompt> = Arc::new(Answers);
    let net = app.net(vec![], Some(prompt));
    let password = [
        "PreferredAuthentications=password",
        "PubkeyAuthentication=no",
    ];
    let rounds = [
        "PreferredAuthentications=keyboard-interactive",
        "PubkeyAuthentication=no",
    ];
    net.set_ssh_target("pw".to_string(), target(&password, None))
        .expect("pw");
    net.set_ssh_target("kbd".to_string(), target(&rounds, None))
        .expect("kbd");
    let mut shown = String::new();
    for alias in ["pw", "kbd"] {
        run(&net, alias);
        let events = session_events(&net, is_closed);
        shown.push_str(&format!("{events:?}\n"));
    }
    shown.push_str(&format!("{:?}", net.ssh_sessions()));
    assert_eq!(net.ssh_sessions().len(), 2);
    assert!(!shown.contains(PASSWORD), "{shown}");
    assert!(!shown.contains(ROUND), "{shown}");
    server.stop();
}
