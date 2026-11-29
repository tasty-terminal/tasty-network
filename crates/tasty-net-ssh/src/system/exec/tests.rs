//! The system backend's exec with a fake `ssh`: a script that runs the command after `--` with
//! `sh -c` on this machine, as sshd runs it with the user's shell, and logs its arguments.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::exec::{ExecError, ExecOptions, ExecStream, ExitStatus};
use crate::settings::{SshSettings, Value};
use crate::{SshCancel, SshConnector, SshLauncher, SshTarget};

/// The bound of every wait here: none should come near it.
const BOUND: Duration = Duration::from_secs(20);

/// What the fake answers to the 8.7 options check (`ssh -G -F none -o SessionType=default -o
/// ForkAfterAuthentication=no`).
#[derive(Clone, Copy)]
enum Probe {
    /// It knows the option (OpenSSH 8.7 and later).
    Knows,
    /// It refuses the option name, as OpenSSH 8.6 does.
    Refuses,
}

struct FakeSsh {
    dir: PathBuf,
    script: PathBuf,
}

impl FakeSsh {
    fn new(name: &str, probe: Probe) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tasty-net-ssh-exec-{}-{}-{name}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let script = dir.join("ssh");
        let probe = match probe {
            Probe::Knows => "exit 0".to_string(),
            Probe::Refuses => "echo 'command-line: line 0: Bad configuration option: sessiontype' \
                               >&2; exit 255"
                .to_string(),
        };
        let body = format!(
            "#!/bin/sh\ncase \" $* \" in *\" -G \"*)\n  echo \"$*\" >> '{probes}'\n  {probe};;\nesac\n\
             echo \"$*\" >> '{log}'\n\
             while [ $# -gt 0 ]; do a=\"$1\"; shift; [ \"$a\" = -- ] && break; done\n\
             exec sh -c \"$1\"\n",
            probes = dir.join("probes.log").display(),
            log = dir.join("args.log").display(),
        );
        crate::write_test_script(&script, &body);
        Self { dir, script }
    }

    fn lines(&self, file: &str) -> Vec<String> {
        std::fs::read_to_string(self.dir.join(file))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The arguments of every command child, in order.
    fn runs(&self) -> Vec<String> {
        self.lines("args.log")
    }

    /// The `SessionType` checks it answered.
    fn probes(&self) -> Vec<String> {
        self.lines("probes.log")
    }

    fn connector(&self, settings: &[(&str, Value)]) -> SshConnector {
        connector(SshLauncher::new(&self.script), settings)
    }
}

impl Drop for FakeSsh {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            eprintln!("could not remove the test folder: {e}");
        }
    }
}

fn connector(launcher: SshLauncher, settings: &[(&str, Value)]) -> SshConnector {
    let mut s = SshSettings::new();
    s.set_text("ssh.backend", "system").expect("system");
    for (name, value) in settings {
        s.set(name, *value).expect(name);
    }
    SshConnector::new(s).with_launcher(launcher)
}

fn target() -> SshTarget {
    SshTarget::parse("me@box")
}

fn run(connector: &SshConnector, command: &str) -> crate::exec::ExecOutput {
    let options = ExecOptions {
        close_stdin: true,
        ..ExecOptions::default()
    };
    connector
        .exec(&target(), command, options)
        .expect("exec")
        .wait_with_output(Some(BOUND))
        .expect("the end")
}

#[test]
fn exit_codes_output_and_stdin_come_back() {
    let fake = FakeSsh::new("codes", Probe::Knows);
    let c = fake.connector(&[]);
    assert_eq!(run(&c, "exit 0").status, ExitStatus::Code(0));
    assert_eq!(run(&c, "exit 3").status, ExitStatus::Code(3));
    let out = run(&c, "printf out; printf oops >&2; exit 1");
    assert_eq!(out.status, ExitStatus::Code(1));
    assert_eq!(
        (out.stdout.as_slice(), out.stderr.as_slice()),
        (&b"out"[..], &b"oops"[..])
    );
    let mut exec = c
        .exec(&target(), "cat", ExecOptions::default())
        .expect("exec");
    assert_eq!(exec.backend(), crate::SshBackendKind::System);
    exec.stdin().write_all(b"hello\n").expect("stdin");
    let mut line = [0u8; 6];
    exec.stdout().read_exact(&mut line).expect("the echo");
    assert_eq!(&line, b"hello\n");
    exec.stdin().write_all(b"again").expect("stdin");
    exec.close_stdin().expect("EOF");
    assert!(exec.stdin().write_all(b"late").is_err());
    let out = exec.wait_with_output(Some(BOUND)).expect("the end");
    assert_eq!(out.stdout, b"again");
    assert_eq!(out.status, ExitStatus::Code(0));
}

#[test]
fn exit_255_is_ambiguous_with_the_end_of_stderr() {
    let fake = FakeSsh::new("255", Probe::Knows);
    // The tail keeps the last `discovery.stderr_detail_limit` bytes (its smallest value).
    let c = fake.connector(&[("discovery.stderr_detail_limit", Value::Count(64))]);
    let out = run(
        &c,
        "head -c 100 /dev/zero | tr '\\0' a >&2; printf END >&2; exit 255",
    );
    assert_eq!(
        out.status,
        ExitStatus::Ambiguous255 {
            stderr_tail: format!("{}END", "a".repeat(61))
        }
    );
    assert_eq!(out.stderr.len(), 103);
}

#[test]
fn the_command_follows_the_forced_options_and_a_double_dash() {
    let fake = FakeSsh::new("order", Probe::Knows);
    let c = fake.connector(&[]);
    let mut t = target();
    t.extra_options = vec![
        "ControlMaster=auto".into(),
        "SessionType=none".into(),
        "ForkAfterAuthentication=yes".into(),
        "StdinNull=yes".into(),
        "RequestTTY=force".into(),
    ];
    let out = c
        .exec(
            &t,
            "-x is no option of ssh",
            ExecOptions {
                close_stdin: true,
                ..ExecOptions::default()
            },
        )
        .expect("exec")
        .wait_with_output(Some(BOUND))
        .expect("the end");
    // `sh -c '-x …'` fails; what matters is that ssh got the command after `--`.
    assert_ne!(out.status, ExitStatus::Code(0));
    let args = fake.runs().join("\n");
    let at = |want: &str| args.find(want).unwrap_or_else(|| panic!("{want}: {args}"));
    assert!(at("SessionType=default") < at("ControlMaster=no"), "{args}");
    // The first value of an option wins: the user's fork after authentication, null stdin
    // and forced terminal lose, so the child this exec waits for runs the command, reads the
    // app's stdin pipe and keeps stdout and stderr apart.
    for forced in [
        "SessionType=default",
        "ForkAfterAuthentication=no",
        "StdinNull=no",
        "RequestTTY=no",
        "ControlMaster=no",
        "ControlPath=none",
    ] {
        for user in [
            "ControlMaster=auto",
            "SessionType=none",
            "ForkAfterAuthentication=yes",
            "StdinNull=yes",
            "RequestTTY=force",
        ] {
            assert!(at(forced) < at(user), "{forced} before {user}: {args}");
        }
    }
    assert!(args.ends_with("me@box -- -x is no option of ssh"), "{args}");
}

#[test]
fn option_variables_go_by_send_env_in_the_child_environment() {
    let fake = FakeSsh::new("env", Probe::Knows);
    let c = fake.connector(&[]);
    let options = ExecOptions {
        env: vec![
            ("TASTY_EXEC_ONE".into(), "1 and more".into()),
            ("NOT-A-NAME".into(), "x".into()),
        ],
        close_stdin: true,
        ..ExecOptions::default()
    };
    let out = c
        .exec(&target(), "printf '%s' \"$TASTY_EXEC_ONE\"", options)
        .expect("exec")
        .wait_with_output(Some(BOUND))
        .expect("the end");
    assert_eq!(out.stdout, b"1 and more");
    let args = fake.runs().join("\n");
    assert!(args.contains("-o SendEnv=TASTY_EXEC_ONE "), "{args}");
    assert!(!args.contains("NOT-A-NAME"), "{args}");
}

#[test]
fn output_of_exactly_the_limit_succeeds_and_past_it_fails() {
    const LIMIT: usize = 4096;
    let fake = FakeSsh::new("limit", Probe::Knows);
    let c = fake.connector(&[("exec.output_buffer", Value::Bytes(LIMIT as u64))]);
    for (name, stream, redirect) in [
        ("stdout", ExecStream::Stdout, ""),
        ("stderr", ExecStream::Stderr, " >&2"),
    ] {
        let exact = run(&c, &format!("head -c {LIMIT} /dev/zero{redirect}"));
        assert_eq!(exact.status, ExitStatus::Code(0), "{name}");
        let full = match stream {
            ExecStream::Stdout => &exact.stdout,
            ExecStream::Stderr => &exact.stderr,
        };
        assert_eq!(full.len(), LIMIT, "{name}");

        // Past the limit, the command would write on and on: the child is ended.
        let mut exec = c
            .exec(
                &target(),
                &format!("head -c {} /dev/zero{redirect}; sleep 30", LIMIT + 1),
                ExecOptions::default(),
            )
            .expect("exec");
        let started = Instant::now();
        let over = ExecError::OutputLimitExceeded { stream };
        assert_eq!(exec.wait(Some(BOUND)), Err(over.clone()), "{name}");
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
        assert!(started.elapsed() < BOUND, "{name}");
    }
}

#[test]
fn the_deadline_and_a_cancel_end_a_running_command() {
    let fake = FakeSsh::new("stop", Probe::Knows);
    let c = fake.connector(&[]);
    let started = Instant::now();
    let options = ExecOptions {
        deadline: Some(started + Duration::from_secs(1)),
        ..ExecOptions::default()
    };
    // `cat` waits for input that never comes.
    let ended = c
        .exec(&target(), "cat", options)
        .and_then(|mut exec| exec.wait(Some(BOUND)));
    assert_eq!(ended, Err(ExecError::TimedOut));
    assert!(started.elapsed() < BOUND);

    let cancel = SshCancel::new();
    let options = ExecOptions {
        cancel: Some(cancel.clone()),
        ..ExecOptions::default()
    };
    let mut exec = c.exec(&target(), "cat", options).expect("exec");
    cancel.cancel();
    assert_eq!(exec.wait(Some(BOUND)), Err(ExecError::Cancelled));

    let exec = c
        .exec(&target(), "cat", ExecOptions::default())
        .expect("exec");
    exec.cancel();
    assert_eq!(
        exec.wait_with_output(Some(BOUND)),
        Err(ExecError::Cancelled)
    );

    // A cancel or a deadline that already passed starts nothing.
    let cancelled = SshCancel::new();
    cancelled.cancel();
    let before = fake.runs().len();
    for options in [
        ExecOptions {
            cancel: Some(cancelled),
            ..ExecOptions::default()
        },
        ExecOptions {
            deadline: Some(Instant::now()),
            ..ExecOptions::default()
        },
    ] {
        assert!(c.exec(&target(), "exit 0", options).is_err());
    }
    assert_eq!(fake.runs().len(), before);
}

#[test]
fn the_deadline_and_a_cancel_hold_while_a_descendant_keeps_the_pipes() {
    // `ssh` exits at once; the `sleep` it leaves keeps stderr open past the grace.
    const HELD: &str = "printf x; sleep 8 >/dev/null & exit 0";
    let grace = Duration::from_secs(5);
    let fake = FakeSsh::new("grace", Probe::Knows);
    let c = fake.connector(&[("discovery.stderr_grace", Value::Duration(grace))]);

    let started = Instant::now();
    let options = ExecOptions {
        close_stdin: true,
        deadline: Some(started + Duration::from_secs(1)),
        ..ExecOptions::default()
    };
    let ended = c
        .exec(&target(), HELD, options)
        .and_then(|mut exec| exec.wait(Some(BOUND)));
    assert_eq!(ended, Err(ExecError::TimedOut));
    assert!(started.elapsed() < grace - Duration::from_secs(1));

    let cancel = SshCancel::new();
    let options = ExecOptions {
        close_stdin: true,
        cancel: Some(cancel.clone()),
        ..ExecOptions::default()
    };
    let started = Instant::now();
    let mut exec = c.exec(&target(), HELD, options).expect("exec");
    // Past the exit of `ssh`, inside the grace.
    std::thread::sleep(Duration::from_millis(500));
    cancel.cancel();
    assert_eq!(exec.wait(Some(BOUND)), Err(ExecError::Cancelled));
    assert!(started.elapsed() < grace - Duration::from_secs(1));

    // Against: with neither, the exit comes once the grace passed.
    let short = Duration::from_secs(1);
    let c = fake.connector(&[("discovery.stderr_grace", Value::Duration(short))]);
    let started = Instant::now();
    assert_eq!(run(&c, HELD).status, ExitStatus::Code(0));
    assert!(started.elapsed() >= short);
}

#[test]
fn an_ssh_before_8_7_runs_without_the_session_type_once() {
    let old = FakeSsh::new("old", Probe::Refuses);
    let c = old.connector(&[]);
    assert_eq!(run(&c, "exit 0").status, ExitStatus::Code(0));
    // The remote command writes the option error and exits 255: it still ran once.
    let out = run(
        &c,
        "echo 'command-line: line 0: Bad configuration option: sessiontype' >&2; exit 255",
    );
    assert!(
        matches!(out.status, ExitStatus::Ambiguous255 { .. }),
        "{:?}",
        out.status
    );
    let runs = old.runs();
    assert_eq!(runs.len(), 2, "{runs:?}");
    assert!(
        runs.iter().all(|r| {
            !r.contains("SessionType")
                && !r.contains("ForkAfterAuthentication")
                && !r.contains("StdinNull")
                && r.contains("RequestTTY=no")
        }),
        "{runs:?}"
    );
    // The answer is kept for the path: one check for both commands.
    assert_eq!(old.probes().len(), 1, "{:?}", old.probes());
    assert!(
        old.probes()[0].contains(
            "-G -F none -o SessionType=default -o ForkAfterAuthentication=no -o StdinNull=no tasty-probe"
        ),
        "{:?}",
        old.probes()
    );

    // Another program file is asked again; one that knows the option gets it.
    let new = FakeSsh::new("new", Probe::Knows);
    let c = new.connector(&[]);
    for _ in 0..2 {
        assert_eq!(run(&c, "exit 0").status, ExitStatus::Code(0));
    }
    assert_eq!(new.probes().len(), 1);
    assert!(new.runs().iter().all(|r| r.contains("SessionType=default")
        && r.contains("ForkAfterAuthentication=no")
        && r.contains("StdinNull=no")
        && r.contains("RequestTTY=no")));
}
