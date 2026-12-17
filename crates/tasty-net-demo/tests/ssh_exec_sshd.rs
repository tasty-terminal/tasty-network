//! `SshConnector::exec` over both SSH backends on the test OpenSSH sshd
//! (docs/design/ssh-backends.md "시험의 자리" exec 종료 상태, testing.md "SSH 통합 시험의
//! sshd"). Both backends get the same target options (the system `ssh` reads no test
//! configuration file, so the embedded backend's file holds only what a test puts before it).
//! Each test waits for the events it needs, never for a fixed time. The tests are of these
//! kinds:
//! - Most run the same `exec-probe` command with the system backend and with the embedded one
//!   and compare the results: exit codes, stdin and stderr, the output limit, option variables
//!   and `SetEnv`, the deadline and a cancel, a signal (Unix: its name on the embedded backend,
//!   255 on the system one) and a channel timeout (both backends on Linux, the embedded one
//!   only elsewhere).
//! - The empty command is refused on both backends before a backend is chosen; nothing runs.
//! - A configured `RemoteCommand` refuses an `exec-probe` command and port discovery on both
//!   backends before they run, and leaves a tunnel that carries bytes.
//! - The session key test runs on the embedded backend only: the system backend has no
//!   session to share.
//! - The Windows port discovery test tells the remote shell by `echo %OS%` and compares the
//!   port records both backends discover; it runs no `exec-probe`.
//! - One test checks the helper path rule ([`runs_unquoted`]) on this machine only, with no
//!   sshd.
#![cfg(feature = "embedded-ssh")]

mod support;

use std::io::{Read as _, Write as _};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::russh_server::ACCEPT_ENV;
use support::sshd::SshServer;
use support::{TempDir, ssh_path};
use tasty_net_ssh::settings::Value;
use tasty_net_ssh::{
    ExecError, ExecOptions, ExecOutput, ExecStream, ExitStatus, PortDiscoveryConfig, PortMode,
    SessionControl, SessionHook, SshBackendKind, SshCancel, SshConnector, SshExec, SshSessionCause,
    SshSessionEvent, SshSessionState, SshSettings, SshTarget,
};

/// The bound of every wait in these tests: none of them should come near it.
const BOUND: Duration = Duration::from_secs(20);
/// `exec.output_buffer` of the output limit tests (its smallest value).
const LIMIT: usize = 4096;
/// How long the PIDs of the sshd may take to go after it stopped.
const GONE: Duration = Duration::from_secs(10);

const BACKENDS: [SshBackendKind; 2] = [SshBackendKind::System, SshBackendKind::Embedded];

/// The test sshd and a connector of each backend to it.
struct Remote {
    server: Option<SshServer>,
    system: Option<SshConnector>,
    embedded: Option<SshConnector>,
    sessions: Arc<Mutex<Vec<SessionControl>>>,
    target: SshTarget,
    _dir: TempDir,
}

impl Remote {
    /// `front` is the embedded backend's whole configuration file; `options` go after the
    /// target options every test has.
    fn start(front: &str, settings: &[(&str, Value)], options: &[&str]) -> Self {
        let server = openssh();
        let dir = TempDir::new("exec-sshd");
        let config = dir.path().join("config");
        std::fs::write(&config, front).expect("the embedded configuration");
        let mut target = SshTarget::parse(&server.destination());
        target.ssh_port = Some(server.port);
        target.identity_file = Some(ssh_path(&server.identity));
        target.extra_options = server.client_options();
        target.extra_options.extend([
            "BatchMode=yes".to_string(),
            "IdentityAgent=none".to_string(),
            format!("SetEnv={ACCEPT_ENV}CONF=from-config"),
        ]);
        target
            .extra_options
            .extend(options.iter().map(|o| o.to_string()));
        let with = |backend: &str, more: &[(&str, &str)]| {
            let mut s = SshSettings::new();
            s.set_text("ssh.backend", backend).expect("backend");
            for (name, value) in more {
                s.set_text(name, value).expect(name);
            }
            for (name, value) in settings {
                s.set(name, *value).expect(name);
            }
            s
        };
        let home = dir.path().to_string_lossy().into_owned();
        let file = config.to_string_lossy().into_owned();
        let embedded = with(
            "embedded",
            &[
                ("embedded.config_file", file.as_str()),
                ("embedded.system_config_file", "none"),
                ("embedded.home", home.as_str()),
            ],
        );
        let sessions = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&sessions);
        let embedded = SshConnector::new(embedded).with_session_hook(SessionHook::new(move |c| {
            seen.lock().unwrap().push(c);
        }));
        Self {
            server: Some(server),
            system: Some(SshConnector::new(with("system", &[]))),
            embedded: Some(embedded),
            sessions,
            target,
            _dir: dir,
        }
    }

    fn connector(&self, backend: SshBackendKind) -> &SshConnector {
        match backend {
            SshBackendKind::System => self.system.as_ref(),
            SshBackendKind::Embedded => self.embedded.as_ref(),
        }
        .expect("the connector")
    }

    fn exec(
        &self,
        backend: SshBackendKind,
        command: &str,
        options: ExecOptions,
    ) -> Result<SshExec, ExecError> {
        self.connector(backend)
            .exec(&self.target, command, options)
            .inspect(|exec| assert_eq!(exec.backend(), backend))
    }

    fn run(&self, backend: SshBackendKind, args: &str) -> ExecOutput {
        let options = ExecOptions {
            close_stdin: true,
            ..ExecOptions::default()
        };
        self.exec(backend, &probe(args), options)
            .expect("exec")
            .wait_with_output(Some(BOUND))
            .unwrap_or_else(|e| panic!("{backend:?} {args}: {e}"))
    }

    fn session_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        // The embedded sessions end with their connector, before sshd is stopped.
        drop(self.embedded.take());
        drop(self.system.take());
        self.sessions.lock().unwrap().clear();
        let Some(server) = self.server.take() else {
            return;
        };
        if std::thread::panicking() {
            // Dropping it ends sshd and its sessions without another panic.
            drop(server);
            return;
        }
        let pids = server.stop();
        let left = support::process::wait_all_gone(&pids, GONE).expect("the sshd processes");
        assert!(left.is_empty(), "left after sshd stopped: {left:?}");
    }
}

/// How many times an OpenSSH sshd is started before the test gives up.
const STARTS: usize = 3;

/// An OpenSSH sshd: the exec tests run on it only (docs/design/testing.md). The helper's start
/// check picks a free port for its `-L` forward before `ssh` binds it, and another test can
/// take that port in between; the helper then falls back to the test-only Rust server. So a
/// fallback is tried again, up to [`STARTS`] times.
fn openssh() -> SshServer {
    for start in 1..=STARTS {
        let server = SshServer::start();
        if server.kind() == "openssh" {
            return server;
        }
        support::process::log(&format!(
            "start {start}: not OpenSSH sshd ({})",
            server.kind()
        ));
        drop(server.stop());
    }
    panic!("the exec tests run on OpenSSH sshd only, and it did not start {STARTS} times");
}

/// The command line of the helper with `args`. The path goes unquoted as the first word, so
/// it must be a word the remote shell runs as is ([`runs_unquoted`]; docs/design/ssh-backends.md
/// "exec·SFTP 시험 서버").
fn probe(args: &str) -> String {
    let path = env!("CARGO_BIN_EXE_exec-probe");
    assert!(
        runs_unquoted(path, cfg!(windows)),
        "the helper path {path:?} needs quotes in a remote shell; build in another folder"
    );
    format!("{path} {args}")
}

/// Whether `word` reaches the remote shell's command unchanged without quotes: letters, digits
/// and `_-./:` everywhere, which sh, PowerShell and cmd all leave as is, and `\` only when the
/// remote shell is a Windows one (`windows`: cmd or PowerShell, whose path separator it is). A
/// Unix sh drops an unquoted `\` (`/tmp/a\b/x` runs `/tmp/ab/x`).
fn runs_unquoted(word: &str, windows: bool) -> bool {
    !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:".contains(c) || (windows && c == '\\'))
}

#[test]
fn a_backslash_in_the_helper_path_runs_unquoted_only_in_a_windows_shell() {
    assert!(runs_unquoted("/tmp/cargo-target/debug/exec-probe", false));
    assert!(runs_unquoted(r"C:\a\target\debug\exec-probe.exe", true));
    // A Unix sh would run `/tmp/ab/exec-probe`.
    assert!(!runs_unquoted(r"/tmp/a\b/exec-probe", false));
    assert!(!runs_unquoted("/tmp/a b/exec-probe", false));
    assert!(!runs_unquoted("/tmp/a b/exec-probe", true));
    assert!(!runs_unquoted("/tmp/a'b/exec-probe", false));
    assert!(!runs_unquoted("", false));
}

#[test]
fn exit_codes_stdin_and_stderr_are_the_same_on_both_backends() {
    let remote = Remote::start("", &[], &[]);
    for backend in BACKENDS {
        assert_eq!(remote.run(backend, "--exit 0").status, ExitStatus::Code(0));
        let three = remote.run(backend, "--exit 3");
        assert_eq!(three.status, ExitStatus::Code(3), "{backend:?}");
        let err = remote.run(backend, "--stderr oops --exit 1");
        assert_eq!(
            (err.stdout.as_slice(), err.stderr.as_slice(), err.status),
            (&b""[..], &b"oops"[..], ExitStatus::Code(1)),
            "{backend:?}"
        );

        let mut exec = remote
            .exec(backend, &probe("--echo-stdin"), ExecOptions::default())
            .expect("exec");
        exec.stdin().write_all(b"hello\n").expect("stdin");
        let mut line = [0u8; 6];
        exec.stdout()
            .read_exact(&mut line)
            .expect("the echoed line");
        assert_eq!(&line, b"hello\n", "{backend:?}");
        exec.stdin().write_all(b"again").expect("stdin");
        exec.close_stdin().expect("EOF");
        assert!(exec.stdin().write_all(b"late").is_err(), "{backend:?}");
        let out = exec.wait_with_output(Some(BOUND)).expect("the end");
        assert_eq!(
            (out.stdout.as_slice(), out.status),
            (&b"again"[..], ExitStatus::Code(0)),
            "{backend:?}"
        );
    }
}

#[test]
fn an_exec_only_session_is_listed_and_released_with_its_command_on_both_backends() {
    let remote = Remote::start("", &[], &[]);
    for backend in BACKENDS {
        let connector = remote.connector(backend);
        let events = connector.session_events();
        let mut exec = remote
            .exec(backend, &probe("--echo-stdin"), ExecOptions::default())
            .expect("exec");
        let open: Vec<_> = connector
            .sessions()
            .into_iter()
            .filter(|s| s.state == SshSessionState::Open)
            .collect();
        let [entry] = open.try_into().expect("one open session");
        assert_eq!(entry.backend, backend);
        assert_eq!(
            (
                entry.handles.execs,
                entry.handles.tunnels,
                entry.handles.sftp
            ),
            (1, 0, 0),
            "{backend:?}"
        );
        exec.close_stdin().expect("EOF");
        let out = exec.wait_with_output(Some(BOUND)).expect("the end");
        assert_eq!(out.status, ExitStatus::Code(0), "{backend:?}");
        let deadline = Instant::now() + BOUND;
        let cause = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match events.next(Some(left)) {
                Some(SshSessionEvent::Closed { id, cause }) if id == entry.id => break cause,
                Some(_) => {}
                None => panic!("{backend:?}: no close of session {}", entry.id),
            }
        };
        assert_eq!(cause, SshSessionCause::Released, "{backend:?}");
    }
}

/// OpenSSH `ssh` does not take `exit-signal`: a signal ends it with 255 like its own errors.
#[cfg(unix)]
#[test]
fn a_signal_is_its_name_on_the_embedded_backend_and_255_on_the_system_one() {
    let remote = Remote::start("", &[], &[]);
    // `exec` makes the shell the helper, so the signal ends the session child itself.
    let command = format!("exec {}", probe("--kill-self TERM"));
    let ended = |backend| {
        let options = ExecOptions {
            close_stdin: true,
            ..ExecOptions::default()
        };
        remote
            .exec(backend, &command, options)
            .expect("exec")
            .wait_with_output(Some(BOUND))
            .expect("the end")
            .status
    };
    match ended(SshBackendKind::Embedded) {
        ExitStatus::Signal { name, .. } => assert_eq!(name, "TERM"),
        other => panic!("expected the TERM signal, got {other:?}"),
    }
    assert!(
        matches!(
            ended(SshBackendKind::System),
            ExitStatus::Ambiguous255 { .. }
        ),
        "the system backend"
    );
}

#[test]
fn output_of_exactly_the_limit_succeeds_and_past_it_fails_on_both_backends() {
    let remote = Remote::start(
        "",
        &[("exec.output_buffer", Value::Bytes(LIMIT as u64))],
        &[],
    );
    for backend in BACKENDS {
        for (name, stream) in [
            ("stdout", ExecStream::Stdout),
            ("stderr", ExecStream::Stderr),
        ] {
            let out = remote.run(backend, &format!("--bytes {LIMIT} --stream {name}"));
            assert_eq!(out.status, ExitStatus::Code(0), "{backend:?} {name}");
            let (full, empty) = match stream {
                ExecStream::Stdout => (&out.stdout, &out.stderr),
                ExecStream::Stderr => (&out.stderr, &out.stdout),
            };
            assert_eq!((full.len(), empty.len()), (LIMIT, 0), "{backend:?} {name}");

            let over = ExecError::OutputLimitExceeded { stream };
            let options = ExecOptions {
                close_stdin: true,
                ..ExecOptions::default()
            };
            let mut exec = remote
                .exec(
                    backend,
                    &probe(&format!("--bytes {} --stream {name}", LIMIT + 1)),
                    options,
                )
                .expect("exec");
            assert_eq!(
                exec.wait(Some(BOUND)),
                Err(over.clone()),
                "{backend:?} {name}"
            );
            // The bytes up to the limit are read first, then the error.
            let reader = match stream {
                ExecStream::Stdout => exec.stdout(),
                ExecStream::Stderr => exec.stderr(),
            };
            let (mut kept, mut buf) = (Vec::new(), [0u8; 1024]);
            let error = loop {
                match reader.read(&mut buf) {
                    Ok(0) => panic!("{backend:?} {name}: the stream ended without the error"),
                    Ok(n) => kept.extend_from_slice(&buf[..n]),
                    Err(e) => break e,
                }
            };
            assert_eq!(kept.len(), LIMIT, "{backend:?} {name}");
            let inner = error.get_ref().and_then(|e| e.downcast_ref::<ExecError>());
            assert_eq!(inner, Some(&over), "{backend:?} {name}");
        }
    }
}

#[test]
fn an_empty_command_is_refused_on_both_backends() {
    let remote = Remote::start("", &[], &[]);
    for backend in BACKENDS {
        let refused = remote.exec(backend, "", ExecOptions::default());
        assert!(
            matches!(refused, Err(ExecError::EmptyCommand)),
            "{backend:?}"
        );
    }
    assert_eq!(remote.session_count(), 0);
}

#[test]
fn option_variables_and_set_env_reach_the_command_on_both_backends() {
    let remote = Remote::start("", &[], &[]);
    for backend in BACKENDS {
        let options = ExecOptions {
            env: vec![
                (format!("{ACCEPT_ENV}ONE"), "1".into()),
                // sshd takes only the `AcceptEnv` names.
                ("TASTY_REFUSED".into(), "x".into()),
            ],
            close_stdin: true,
            ..ExecOptions::default()
        };
        let out = remote
            .exec(
                backend,
                &probe(&format!(
                    "--print-env {ACCEPT_ENV}ONE --print-env TASTY_REFUSED --print-env \
                     {ACCEPT_ENV}CONF"
                )),
                options,
            )
            .expect("exec")
            .wait_with_output(Some(BOUND))
            .expect("the end");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("{ACCEPT_ENV}ONE=1\nTASTY_REFUSED=\n{ACCEPT_ENV}CONF=from-config\n"),
            "{backend:?}"
        );
    }
}

#[test]
fn the_deadline_and_a_cancel_end_a_running_command_on_both_backends() {
    let remote = Remote::start("", &[], &[]);
    for backend in BACKENDS {
        let started = Instant::now();
        let options = ExecOptions {
            deadline: Some(started + Duration::from_secs(2)),
            ..ExecOptions::default()
        };
        // The command waits for input that never comes.
        let ended = remote
            .exec(backend, &probe("--echo-stdin"), options)
            .and_then(|mut exec| exec.wait(Some(BOUND)));
        assert_eq!(ended, Err(ExecError::TimedOut), "{backend:?}");
        assert!(started.elapsed() < BOUND, "{backend:?}");

        let cancel = SshCancel::new();
        let options = ExecOptions {
            cancel: Some(cancel.clone()),
            ..ExecOptions::default()
        };
        let mut exec = remote
            .exec(backend, &probe("--echo-stdin"), options)
            .expect("exec");
        cancel.cancel();
        assert_eq!(
            exec.wait(Some(BOUND)),
            Err(ExecError::Cancelled),
            "{backend:?}"
        );
        assert!(exec.stdin().write_all(b"late").is_err(), "{backend:?}");
    }
}

/// `ChannelTimeout` closes a command whose channel carries nothing. The embedded backend
/// owns the channel and names the limit; the system `ssh` closes it itself and ends with 255.
/// The system `ssh` can end up to a second before the limit (OpenSSH 9.6p1 ended a 1 s limit
/// after 0.48 s and 0.88 s), so its bound is a second less. The system half runs on Linux
/// only: the macOS client (OpenSSH 10.5p1) left the idle command open past the test's bound,
/// for a reason not found yet, and Windows has not been tried.
#[test]
fn a_channel_timeout_closes_an_idle_command_on_both_backends() {
    let limit = Duration::from_secs(2);
    let early = Duration::from_secs(1);
    let remote = Remote::start("", &[], &["ChannelTimeout=session=2"]);
    let backends: &[SshBackendKind] = if cfg!(target_os = "linux") {
        &BACKENDS
    } else {
        &[SshBackendKind::Embedded]
    };
    for &backend in backends {
        let started = Instant::now();
        // The command waits for input that never comes: nothing crosses the channel.
        let ended = remote
            .exec(backend, &probe("--echo-stdin"), ExecOptions::default())
            .expect("exec")
            .wait_with_output(Some(BOUND));
        let elapsed = started.elapsed();
        match (backend, ended) {
            (SshBackendKind::Embedded, Err(ExecError::ChannelTimeout { idle })) => {
                assert_eq!(idle, limit);
                assert!(elapsed >= limit, "ended after {elapsed:?}");
            }
            (
                SshBackendKind::System,
                Ok(ExecOutput {
                    status: ExitStatus::Ambiguous255 { stderr_tail },
                    ..
                }),
            ) => assert!(
                elapsed >= limit - early,
                "ended after {elapsed:?}: {stderr_tail}"
            ),
            (backend, other) => panic!("{backend:?}: {other:?}"),
        }
    }
}

/// A non-root sshd lets in its own user only, so the configuration picks another session key
/// value than `User` (the `User` case runs on the test-only Rust server, `ssh_exec.rs`
/// `a_user_only_exec_commands_choose_gets_its_own_session`). The system backend runs one `ssh`
/// per command and has no session to share.
#[test]
fn a_session_key_value_only_some_commands_choose_gets_its_own_session() {
    let remote = Remote::start("Match command *7\n  RequiredRSASize 2048\n", &[], &[]);
    let backend = SshBackendKind::Embedded;
    let first = remote
        .exec(backend, &probe("--echo-stdin"), ExecOptions::default())
        .expect("exec");
    let same = remote
        .exec(
            backend,
            &probe("--echo-stdin --exit 0"),
            ExecOptions::default(),
        )
        .expect("exec");
    assert_eq!(remote.session_count(), 1);
    let other = remote
        .exec(
            backend,
            &probe("--echo-stdin --exit 7"),
            ExecOptions::default(),
        )
        .expect("exec");
    assert_eq!(remote.session_count(), 2);
    for (mut exec, code) in [(first, 0), (same, 0), (other, 7)] {
        exec.close_stdin().expect("EOF");
        let out = exec.wait_with_output(Some(BOUND)).expect("the end");
        assert_eq!(out.status, ExitStatus::Code(code));
    }
}

/// The message OpenSSH ends with for a command and a `RemoteCommand` together.
const BOTH_COMMANDS: &str = "Cannot execute command-line and remote command.";

/// A `RemoteCommand` applied to the target refuses every purpose with a command before
/// connecting (docs/design/ssh-backends.md "지시어 처리" `RemoteCommand`). The system backend
/// leaves it to `ssh`, which ends with 255; the embedded backend refuses it in its resolution.
/// A tunnel has no command and connects on both.
#[test]
fn a_remote_command_refuses_exec_and_discovery_and_leaves_the_tunnel_on_both_backends() {
    let remote = Remote::start("", &[], &["RemoteCommand=echo configured"]);
    for backend in BACKENDS {
        let options = ExecOptions {
            close_stdin: true,
            ..ExecOptions::default()
        };
        let ran = remote
            .exec(backend, &probe("--exit 0"), options)
            .and_then(|exec| exec.wait_with_output(Some(BOUND)));
        match (backend, ran) {
            (
                SshBackendKind::System,
                Ok(ExecOutput {
                    status: ExitStatus::Ambiguous255 { stderr_tail },
                    ..
                }),
            ) => assert!(stderr_tail.contains(BOTH_COMMANDS), "{stderr_tail:?}"),
            (SshBackendKind::Embedded, Err(ExecError::Backend(e))) => {
                assert!(e.to_string().contains(BOTH_COMMANDS), "{e}");
            }
            (backend, other) => panic!("{backend:?}: not refused: {other:?}"),
        }

        let connector = remote.connector(backend);
        let selected = connector.select(&remote.target).expect("the backend");
        let discovery = PortDiscoveryConfig {
            remote_program: "tasty".into(),
            remote_args: vec!["port".into()],
            data_dir: ".tasty".into(),
            port_file: "port".into(),
            explicit_port_file: None,
        };
        let error = connector
            .discover_remote_port(
                &selected,
                &remote.target,
                PortMode::Auto,
                &discovery,
                tasty_net_ssh::decode_port,
            )
            .expect_err("refused");
        assert!(
            format!("{error} {error:?}").contains(BOTH_COMMANDS),
            "{backend:?}: {error} ({error:?})"
        );

        let echo = echo_listener();
        let tunnel = connector
            .tunnel(&selected, &remote.target, echo, None)
            .unwrap_or_else(|e| panic!("{backend:?}: the tunnel: {e}"));
        let mut local =
            std::net::TcpStream::connect(("127.0.0.1", tunnel.local_port())).expect("the tunnel");
        local.set_read_timeout(Some(BOUND)).expect("read timeout");
        let mut byte = [0u8; 1];
        local.write_all(b"x").expect("to the tunnel");
        local.read_exact(&mut byte).expect("the echo");
        assert_eq!(&byte, b"x", "{backend:?}");
        drop(local);
        tunnel.terminate_and_reap().expect("the tunnel's end");
    }
}

/// A folder this test made (it did not exist before), removed on drop.
#[cfg(windows)]
struct OwnDir(std::path::PathBuf);

#[cfg(windows)]
impl OwnDir {
    fn new(path: std::path::PathBuf) -> Self {
        std::fs::create_dir(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        Self(path)
    }
}

#[cfg(windows)]
impl Drop for OwnDir {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            support::process::log(&format!("removing {} failed: {e}", self.0.display()));
        }
    }
}

/// The remote default shell of Windows OpenSSH (`DefaultShell` in the registry, `cmd` when
/// unset) as `cmd` or `powershell`: cmd expands `%OS%`, PowerShell prints it as is.
#[cfg(windows)]
fn remote_shell(remote: &Remote, backend: SshBackendKind) -> &'static str {
    let options = ExecOptions {
        close_stdin: true,
        ..ExecOptions::default()
    };
    let out = remote
        .exec(backend, "echo %OS%", options)
        .expect("exec")
        .wait_with_output(Some(BOUND))
        .expect("the end");
    match String::from_utf8_lossy(&out.stdout).trim() {
        "Windows_NT" => "cmd",
        "%OS%" => "powershell",
        other => panic!("{backend:?}: an unknown remote shell printed {other:?}"),
    }
}

/// Request #11 of docs/design/ssh-backends.md "android 요구의 자리": on Windows OpenSSH with
/// cmd or PowerShell as the remote default shell, the port discovery of the embedded backend
/// reads the same record as the system one, from an explicit file and by the Auto chain from
/// the home folder. `TASTY_NET_TEST_REMOTE_SHELL` names the shell the server should have
/// (`cmd` when unset); CI runs this test once more with PowerShell set in the registry.
#[cfg(windows)]
#[test]
fn port_discovery_reads_the_same_record_on_both_backends_under_the_windows_shell() {
    let remote = Remote::start("", &[], &[]);
    let expected = std::env::var("TASTY_NET_TEST_REMOTE_SHELL").unwrap_or_else(|_| "cmd".into());
    for backend in BACKENDS {
        assert_eq!(remote_shell(&remote, backend), expected, "{backend:?}");
    }
    support::process::log(&format!("remote shell={expected}"));
    const PORT: u16 = 54321;
    let record = remote._dir.path().join("record");
    std::fs::write(&record, format!("{PORT}\n")).expect("the record");
    // The Auto chain reads `<home>/<data_dir>/<port_file>`; the folder is this test's own.
    let home = std::env::var_os("USERPROFILE").expect("USERPROFILE");
    let data_dir = format!(".tasty-net-test-{}", std::process::id());
    let home_dir = OwnDir::new(std::path::Path::new(&home).join(&data_dir));
    std::fs::write(home_dir.0.join("port"), format!("{PORT}\n")).expect("the home record");
    let configs = [
        PortDiscoveryConfig {
            remote_program: "tasty-net-no-such-program".into(),
            remote_args: Vec::new(),
            data_dir: String::new(),
            port_file: String::new(),
            explicit_port_file: Some(record.display().to_string()),
        },
        PortDiscoveryConfig {
            remote_program: "tasty-net-no-such-program".into(),
            remote_args: vec!["port".into()],
            data_dir: data_dir.clone(),
            port_file: "port".into(),
            explicit_port_file: None,
        },
    ];
    for config in &configs {
        for backend in BACKENDS {
            let connector = remote.connector(backend);
            let selected = connector.select(&remote.target).expect("the backend");
            let found = connector
                .discover_remote_port(
                    &selected,
                    &remote.target,
                    PortMode::Auto,
                    config,
                    tasty_net_ssh::decode_port,
                )
                .unwrap_or_else(|e| panic!("{backend:?} {config:?}: {e} ({e:?})"));
            assert_eq!(found.value, PORT, "{backend:?} {config:?}");
        }
    }
}

/// A loopback listener that echoes every connection back, for the rest of the test process.
fn echo_listener() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("the echo listener");
    let port = listener.local_addr().expect("its address").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let Ok(mut from) = stream.try_clone() else {
                    return;
                };
                let _echoed = std::io::copy(&mut from, &mut stream).is_ok();
            });
        }
    });
    port
}

#[cfg(unix)]
#[test]
fn embedded_shell_is_a_pty_and_tracks_window_changes() {
    let remote = Remote::start("", &[], &[]);
    let mut shell = remote
        .connector(SshBackendKind::Embedded)
        .shell(&remote.target, 81, 25, ExecOptions::default())
        .expect("shell");
    let input = shell.stdin_handle();
    for (cols, rows) in [(81, 25), (97, 31)] {
        if cols != 81 {
            input.resize(cols, rows).expect("resize");
        }
        input
            .write(b"printf 'tty=%s size=%s\\n' \"$TERM\" \"$(stty size)\"\r")
            .expect("send");
        let start = Instant::now();
        let mut bytes = Vec::new();
        let expected = format!("tty=xterm-256color size={rows} {cols}");
        while !String::from_utf8_lossy(&bytes).contains(&expected) {
            let wait = BOUND.saturating_sub(start.elapsed());
            match shell.next_event(Some(wait)).expect("read") {
                Some(tasty_net_ssh::ExecEvent::Stdout(data)) => bytes.extend(data),
                event => panic!("shell: {event:?}, {}", String::from_utf8_lossy(&bytes)),
            }
        }
    }
    input.write(b"exit\r").expect("exit");
    assert!(
        shell
            .wait_with_output(Some(BOUND))
            .expect("end")
            .status
            .success()
    );
}
