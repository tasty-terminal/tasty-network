//! `SshConnector::exec` over the embedded backend (docs/design/ssh-backends.md "공개 API",
//! "출력 상한과 세션 수신 루프", testing.md "exec 시험"). The remote command is the
//! `exec-probe` helper, run by the test-only Rust SSH server in this process the way sshd runs
//! it (`sh -c`, stdin from the channel, `exit-signal` for a signal). Each test waits for the
//! events it needs, never for a fixed time.
#![cfg(all(unix, feature = "embedded-ssh"))]

mod support;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use support::TempDir;
use support::russh_server::{ACCEPT_ENV, RusshServer};
use tasty_net_ssh::settings::Value;
use tasty_net_ssh::{
    ExecError, ExecEvent, ExecOptions, ExecStream, ExitStatus, SessionControl, SessionHook,
    SshCancel, SshConnector, SshExec, SshSettings, SshTarget,
};

/// The bound of every wait in these tests: none of them should come near it.
const BOUND: Duration = Duration::from_secs(20);
/// `exec.output_buffer` of the output limit tests (its smallest value).
const LIMIT: usize = 4096;

/// The test SSH server, a connector of the embedded backend to it, and the sessions the
/// connector opened.
struct Remote {
    ssh: Option<RusshServer>,
    connector: SshConnector,
    sessions: Arc<Mutex<Vec<SessionControl>>>,
    _dir: TempDir,
}

impl Remote {
    /// `front` comes before the `Host *` block of the client configuration (a `Match` block).
    fn start(front: &str, settings: &[(&str, Value)]) -> Self {
        let dir = TempDir::new("exec");
        let key = dir.path().join("id_test");
        let ssh = RusshServer::start(&key).expect("the test SSH server");
        let config = dir.path().join("config");
        write_config(
            &config,
            front,
            ssh.port(),
            &key,
            &dir.path().join("known_hosts"),
        );
        let mut s = SshSettings::new();
        let home = dir.path().to_string_lossy().into_owned();
        let file = config.to_string_lossy().into_owned();
        for (name, value) in [
            ("ssh.backend", "embedded"),
            ("embedded.config_file", file.as_str()),
            ("embedded.system_config_file", "none"),
            ("embedded.home", home.as_str()),
            ("embedded.local_user", "u"),
        ] {
            s.set_text(name, value).expect(name);
        }
        for (name, value) in settings {
            s.set(name, *value).expect(name);
        }
        let sessions = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&sessions);
        let connector = SshConnector::new(s).with_session_hook(SessionHook::new(move |c| {
            seen.lock().unwrap().push(c);
        }));
        Self {
            ssh: Some(ssh),
            connector,
            sessions,
            _dir: dir,
        }
    }

    fn exec(&self, args: &str, options: ExecOptions) -> Result<SshExec, ExecError> {
        self.connector
            .exec(&SshTarget::parse("h.example"), &probe(args), options)
            .inspect(|exec| {
                assert_eq!(exec.backend(), tasty_net_ssh::SshBackendKind::Embedded);
            })
    }

    fn run(&self, args: &str) -> tasty_net_ssh::ExecOutput {
        let options = ExecOptions {
            close_stdin: true,
            ..ExecOptions::default()
        };
        self.exec(args, options)
            .expect("exec")
            .wait_with_output(Some(BOUND))
            .expect("the command's end")
    }

    fn session_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        if let Some(ssh) = self.ssh.take() {
            ssh.stop();
        }
    }
}

/// The client configuration: every host is the test server.
fn write_config(path: &Path, front: &str, port: u16, key: &Path, known: &Path) {
    std::fs::write(
        path,
        format!(
            "{front}Host *\n  HostName 127.0.0.1\n  Port {port}\n  User first\n  IdentityFile \
             \"{}\"\n  IdentitiesOnly yes\n  IdentityAgent none\n  UserKnownHostsFile \"{}\"\n  \
             StrictHostKeyChecking accept-new\n  SetEnv {ACCEPT_ENV}CONF=from-config\n",
            key.display(),
            known.display()
        ),
    )
    .expect("the client configuration");
}

/// The command line of the helper with `args`.
fn probe(args: &str) -> String {
    format!("'{}' {args}", env!("CARGO_BIN_EXE_exec-probe"))
}

#[test]
fn exit_codes_stdin_and_stderr_come_back() {
    let remote = Remote::start("", &[]);
    let ok = remote.run("--exit 0");
    assert_eq!(ok.status, ExitStatus::Code(0));
    assert!(ok.status.success());
    let three = remote.run("--exit 3");
    assert_eq!(three.status, ExitStatus::Code(3));
    assert!(!three.status.success());
    let err = remote.run("--stderr oops --exit 1");
    assert_eq!(
        (err.stdout.as_slice(), err.stderr.as_slice()),
        (&b""[..], &b"oops"[..])
    );
    assert_eq!(err.status, ExitStatus::Code(1));

    let mut exec = remote
        .exec("--echo-stdin", ExecOptions::default())
        .expect("exec");
    exec.stdin().write_all(b"hello\n").expect("stdin");
    let mut line = [0u8; 6];
    exec.stdout()
        .read_exact(&mut line)
        .expect("the echoed line");
    assert_eq!(&line, b"hello\n");
    exec.stdin().write_all(b"again").expect("stdin");
    exec.close_stdin().expect("EOF");
    assert!(exec.stdin().write_all(b"late").is_err());
    let out = exec.wait_with_output(Some(BOUND)).expect("the end");
    assert_eq!(out.stdout, b"again");
    assert_eq!(out.status, ExitStatus::Code(0));
}

#[test]
fn events_come_in_order_and_end_with_the_exit() {
    let remote = Remote::start("", &[]);
    let mut exec = remote
        .exec("--stderr e --echo-stdin --exit 4", ExecOptions::default())
        .expect("exec");
    assert_eq!(
        exec.next_event(Some(BOUND)),
        Ok(Some(ExecEvent::Stderr(b"e".to_vec())))
    );
    exec.stdin().write_all(b"o").expect("stdin");
    assert_eq!(
        exec.next_event(Some(BOUND)),
        Ok(Some(ExecEvent::Stdout(b"o".to_vec())))
    );
    exec.close_stdin().expect("EOF");
    let exit = Ok(Some(ExecEvent::Exit(ExitStatus::Code(4))));
    assert_eq!(exec.next_event(Some(BOUND)), exit);
    assert_eq!(exec.next_event(Some(BOUND)), exit);
}

#[test]
fn a_signal_that_ends_the_command_is_its_exit_signal() {
    let remote = Remote::start("", &[]);
    // `exec` makes the shell the helper, so the signal ends the session child itself.
    let options = ExecOptions {
        close_stdin: true,
        ..ExecOptions::default()
    };
    let out = remote
        .connector
        .exec(
            &SshTarget::parse("h.example"),
            &format!("exec {}", probe("--kill-self TERM")),
            options,
        )
        .expect("exec")
        .wait_with_output(Some(BOUND))
        .expect("the end");
    match out.status {
        ExitStatus::Signal { name, .. } => assert_eq!(name, "TERM"),
        other => panic!("expected the TERM signal, got {other:?}"),
    }
}

#[test]
fn output_of_exactly_the_limit_succeeds() {
    let remote = Remote::start("", &[("exec.output_buffer", Value::Bytes(LIMIT as u64))]);
    for stream in ["stdout", "stderr"] {
        let out = remote.run(&format!("--bytes {LIMIT} --stream {stream}"));
        assert_eq!(out.status, ExitStatus::Code(0), "{stream}");
        let (full, empty) = if stream == "stdout" {
            (&out.stdout, &out.stderr)
        } else {
            (&out.stderr, &out.stdout)
        };
        assert_eq!(full.len(), LIMIT, "{stream}");
        assert!(empty.is_empty(), "{stream}");
    }
}

#[test]
fn output_past_the_limit_ends_that_exec_only() {
    let remote = Remote::start("", &[("exec.output_buffer", Value::Bytes(LIMIT as u64))]);
    // A command that runs on the same session the whole time.
    let mut other = remote
        .exec("--echo-stdin", ExecOptions::default())
        .expect("exec");
    for (name, stream) in [
        ("stdout", ExecStream::Stdout),
        ("stderr", ExecStream::Stderr),
    ] {
        let over = ExecError::OutputLimitExceeded { stream };
        let options = ExecOptions {
            close_stdin: true,
            ..ExecOptions::default()
        };
        let mut exec = remote
            .exec(&format!("--bytes {} --stream {name}", LIMIT + 1), options)
            .expect("exec");
        assert_eq!(exec.wait(Some(BOUND)), Err(over.clone()), "{name}");
        // The bytes up to the limit are read first, then the error.
        let reader = match stream {
            ExecStream::Stdout => exec.stdout(),
            ExecStream::Stderr => exec.stderr(),
        };
        let (mut kept, mut buf) = (Vec::new(), [0u8; 1024]);
        let error = loop {
            match reader.read(&mut buf) {
                Ok(0) => panic!("{name}: the stream ended without the error"),
                Ok(n) => kept.extend_from_slice(&buf[..n]),
                Err(e) => break e,
            }
        };
        assert_eq!(kept.len(), LIMIT, "{name}");
        let inner = error.get_ref().and_then(|e| e.downcast_ref::<ExecError>());
        assert_eq!(inner, Some(&over), "{name}");
    }
    other.stdin().write_all(b"still here").expect("stdin");
    other.close_stdin().expect("EOF");
    let out = other.wait_with_output(Some(BOUND)).expect("the other exec");
    assert_eq!(out.stdout, b"still here");
    assert_eq!(out.status, ExitStatus::Code(0));
    assert_eq!(remote.session_count(), 1);
}

#[test]
fn an_empty_command_is_refused_before_anything_connects() {
    let remote = Remote::start("", &[]);
    let refused = remote
        .connector
        .exec(&SshTarget::parse("h.example"), "", ExecOptions::default());
    assert!(matches!(refused, Err(ExecError::EmptyCommand)));
    assert_eq!(remote.session_count(), 0);
}

#[test]
fn env_requests_carry_the_options_and_the_configuration() {
    let remote = Remote::start("", &[]);
    let options = ExecOptions {
        env: vec![
            (format!("{ACCEPT_ENV}ONE"), "1".into()),
            ("TASTY_REFUSED".into(), "x".into()),
        ],
        close_stdin: true,
        ..ExecOptions::default()
    };
    let out = remote
        .exec(
            &format!(
                "--print-env {ACCEPT_ENV}ONE --print-env TASTY_REFUSED --print-env {ACCEPT_ENV}CONF"
            ),
            options,
        )
        .expect("exec")
        .wait_with_output(Some(BOUND))
        .expect("the end");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{ACCEPT_ENV}ONE=1\nTASTY_REFUSED=\n{ACCEPT_ENV}CONF=from-config\n")
    );
}

#[test]
fn the_deadline_ends_a_running_command() {
    let remote = Remote::start("", &[]);
    let started = Instant::now();
    let options = ExecOptions {
        deadline: Some(started + Duration::from_secs(2)),
        ..ExecOptions::default()
    };
    // The command waits for input that never comes.
    let ended = remote
        .exec("--echo-stdin", options)
        .and_then(|mut exec| exec.wait(Some(BOUND)));
    assert_eq!(ended, Err(ExecError::TimedOut));
    assert!(started.elapsed() < BOUND);
}

#[test]
fn a_cancel_ends_a_running_command() {
    let remote = Remote::start("", &[]);
    let cancel = SshCancel::new();
    let options = ExecOptions {
        cancel: Some(cancel.clone()),
        ..ExecOptions::default()
    };
    let mut exec = remote.exec("--echo-stdin", options).expect("exec");
    cancel.cancel();
    assert_eq!(exec.wait(Some(BOUND)), Err(ExecError::Cancelled));
    assert!(exec.stdin().write_all(b"late").is_err());

    let exec = remote
        .exec("--echo-stdin", ExecOptions::default())
        .expect("exec");
    exec.cancel();
    assert_eq!(
        exec.wait_with_output(Some(BOUND)),
        Err(ExecError::Cancelled)
    );
}

#[test]
fn a_session_that_ends_under_a_command_is_session_lost() {
    let remote = Remote::start("", &[]);
    let mut exec = remote
        .exec("--echo-stdin", ExecOptions::default())
        .expect("exec");
    let session = remote.sessions.lock().unwrap()[0].clone();
    session.disconnect();
    assert_eq!(exec.wait(Some(BOUND)), Ok(Some(ExitStatus::SessionLost)));
}

#[test]
fn a_user_only_exec_commands_choose_gets_its_own_session() {
    // `Match command` gives commands ending in 7 another user: another session key.
    let remote = Remote::start("Match command *7\n  User second\n", &[]);
    let first = remote
        .exec("--echo-stdin", ExecOptions::default())
        .expect("exec");
    let same = remote
        .exec("--echo-stdin --exit 0", ExecOptions::default())
        .expect("exec");
    assert_eq!(remote.session_count(), 1);
    let other = remote
        .exec("--echo-stdin --exit 7", ExecOptions::default())
        .expect("exec");
    assert_eq!(remote.session_count(), 2);
    for (mut exec, code) in [(first, 0), (same, 0), (other, 7)] {
        exec.close_stdin().expect("EOF");
        let out = exec.wait_with_output(Some(BOUND)).expect("the end");
        assert_eq!(out.status, ExitStatus::Code(code));
    }
}

#[test]
fn a_command_whose_channel_carries_nothing_for_its_channel_timeout_is_closed() {
    let second = Duration::from_secs(1);
    for line in [
        "ChannelTimeout session=1",
        "ChannelTimeout global=1",
        // The exec channel is relabelled `session:command`, as `ssh` does.
        "ChannelTimeout session=8 session:command=1",
        "ChannelTimeout session:command=1",
    ] {
        let remote = Remote::start(&format!("Host *\n  {line}\n"), &[]);
        let started = Instant::now();
        // The command waits for input that never comes: nothing crosses the channel.
        let mut exec = remote
            .exec("--echo-stdin", ExecOptions::default())
            .expect("exec");
        assert_eq!(
            exec.wait(Some(BOUND)),
            Err(ExecError::ChannelTimeout { idle: second }),
            "{line}"
        );
        assert!(started.elapsed() >= second, "{line}");
        assert!(exec.stdin().write_all(b"late").is_err(), "{line}");
        // The session goes on: another command runs on it.
        assert_eq!(remote.run("--exit 0").status, ExitStatus::Code(0), "{line}");
        assert_eq!(remote.session_count(), 1, "{line}");
    }
}

#[test]
fn empty_writes_do_not_keep_a_command_open_under_its_channel_timeout() {
    let second = Duration::from_secs(1);
    let remote = Remote::start("Host *\n  ChannelTimeout session=1\n", &[]);
    let mut exec = remote
        .exec("--echo-stdin", ExecOptions::default())
        .expect("exec");
    // Empty writes for three times the limit: none moves a byte, so the limit still passes.
    let started = Instant::now();
    let mut closed = false;
    while started.elapsed() < 3 * second {
        if exec.stdin().write(&[]).is_err() {
            closed = true;
            break;
        }
    }
    assert!(closed, "empty writes kept the channel open");
    assert_eq!(
        exec.wait(Some(BOUND)),
        Err(ExecError::ChannelTimeout { idle: second })
    );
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

/// A tunnel on the session of `remote`'s target to an echo listener, and one connection to it
/// whose first byte came back (its channel is open).
fn echo_tunnel(remote: &Remote) -> (tasty_net_ssh::SshTunnel, std::net::TcpStream) {
    use std::io::{Read as _, Write as _};
    let target = SshTarget::parse("h.example");
    let selected = remote.connector.select(&target).expect("the backend");
    let tunnel = remote
        .connector
        .tunnel(&selected, &target, echo_listener(), None)
        .expect("the tunnel");
    let mut local =
        std::net::TcpStream::connect(("127.0.0.1", tunnel.local_port())).expect("the tunnel");
    local.set_read_timeout(Some(BOUND)).expect("read timeout");
    let mut byte = [0u8; 1];
    local.write_all(b"x").expect("to the tunnel");
    local.read_exact(&mut byte).expect("the echo");
    (tunnel, local)
}

#[test]
fn a_busy_tunnel_keeps_an_idle_command_of_its_session_open_under_global() {
    use std::io::{Read as _, Write as _};
    let second = Duration::from_secs(1);
    let remote = Remote::start("Host *\n  ChannelTimeout global=1\n", &[]);
    let (_tunnel, mut local) = echo_tunnel(&remote);
    // The command waits for input: its channel carries nothing while the tunnel is busy.
    let mut exec = remote
        .exec("--echo-stdin", ExecOptions::default())
        .expect("exec");
    assert_eq!(remote.session_count(), 1);
    let started = Instant::now();
    let mut byte = [0u8; 1];
    while started.elapsed() < 3 * second {
        local.write_all(b"y").expect("to the tunnel");
        local.read_exact(&mut byte).expect("the echo");
    }
    exec.stdin().write_all(b"still here").expect("stdin");
    exec.close_stdin().expect("EOF");
    let out = exec.wait_with_output(Some(BOUND)).expect("the end");
    assert_eq!(out.stdout, b"still here");
    assert_eq!(out.status, ExitStatus::Code(0));
}

#[test]
fn a_tunnel_connection_that_carries_nothing_for_its_channel_timeout_is_closed() {
    use std::io::Read as _;
    let remote = Remote::start("Host *\n  ChannelTimeout direct-tcpip=1\n", &[]);
    let (tunnel, mut local) = echo_tunnel(&remote);
    // Nothing crosses the connection: its channel is closed and so is the connection.
    let mut rest = Vec::new();
    local
        .read_to_end(&mut rest)
        .expect("the end of the connection");
    assert!(rest.is_empty(), "{rest:?}");
    // The tunnel and its session go on: a command runs on the session.
    assert!(tunnel.is_alive());
    assert_eq!(remote.run("--exit 0").status, ExitStatus::Code(0));
    assert_eq!(remote.session_count(), 1);
}
