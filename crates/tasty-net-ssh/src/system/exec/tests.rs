//! The system backend's exec with a fake `ssh`: a script that runs the command after `--` with
//! `sh -c` on this machine, as sshd runs it with the user's shell, and logs its arguments.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::exec::{ExecError, ExecEvent, ExecOptions, ExecStream, ExitStatus};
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
fn a_zero_grace_still_ends_while_a_quiet_descendant_keeps_the_pipes() {
    // The `sleep` keeps both pipes open and writes nothing: once all `ssh` wrote was read,
    // the exec ends without their end.
    const HELD: &str = "printf x; sleep 8 & exit 0";
    let fake = FakeSsh::new("quiet", Probe::Knows);
    let c = fake.connector(&[("discovery.stderr_grace", Value::Duration(Duration::ZERO))]);
    let started = Instant::now();
    let out = run(&c, HELD);
    assert_eq!(out.status, ExitStatus::Code(0));
    assert_eq!(out.stdout, b"x");
    // Against the `sleep`: the exec did not wait for the pipes' end.
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

#[test]
fn output_that_goes_on_after_ssh_exited_is_waited_for_within_the_deadline() {
    // A descendant writes on stderr after `ssh` exited and leaves stdout to end with `ssh`.
    // The two runs differ only in how often it writes: faster than a read gives up
    // (`discovery.poll_max`), nothing tells its output from what `ssh` left before a read
    // after the exit finds stderr empty, so the exec takes the output on to its deadline;
    // slower, a read finds it empty and the exec ends.
    // `poll_max` at its largest, so writes 10 ms apart stay well inside a read's timeout
    // under load.
    let poll_max = Duration::from_secs(1);
    let window = Duration::from_secs(3);
    let fake = FakeSsh::new("on", Probe::Knows);
    let c = fake.connector(&[
        ("discovery.stderr_grace", Value::Duration(Duration::ZERO)),
        ("discovery.poll_max", Value::Duration(poll_max)),
    ]);
    // The options check runs once per connector and is kept: neither measured run has it.
    assert_eq!(run(&c, "exit 0").status, ExitStatus::Code(0));
    assert_eq!(fake.probes().len(), 1);
    // The descendant marks `Z` once `ssh` (the fake's shell) is gone, waiting for that at
    // most 500 times 10 ms and writing nothing if it is still there, then writes `times`
    // times, each `nap` apart: long enough to pass the window and no longer.
    let writer = |nap: &str, times: u32| {
        format!(
            "printf x; p=$$; (j=0; while kill -0 $p 2>/dev/null && [ $j -lt 500 ]; do \
             sleep 0.01; j=$((j+1)); done; kill -0 $p 2>/dev/null && exit 0; printf Z >&2; \
             i=0; while [ $i -lt {times} ]; do printf y >&2; sleep {nap}; i=$((i+1)); done) \
             >/dev/null & exit 0"
        )
    };
    let options = |started: Instant| ExecOptions {
        close_stdin: true,
        deadline: Some(started + window),
        ..ExecOptions::default()
    };

    let started = Instant::now();
    let mut exec = c
        .exec(&target(), &writer("0.01", 400), options(started))
        .expect("exec");
    // Read the output here with a bound on each wait; a failure drops the exec, which
    // cancels it.
    let (mut stderr, mut late) = (Vec::new(), 0);
    let ended = loop {
        let left = BOUND.saturating_sub(started.elapsed());
        match exec.next_event(Some(left)) {
            Ok(Some(ExecEvent::Stderr(data))) => {
                if started.elapsed() > window / 2 {
                    late += data.len();
                }
                stderr.extend_from_slice(&data);
            }
            Ok(Some(ExecEvent::Stdout(_))) => {}
            Ok(Some(ExecEvent::Exit(status))) => panic!("the exec ended as {status:?}"),
            Ok(None) => panic!("no end within {BOUND:?}"),
            Err(e) => break e,
        }
    };
    assert_eq!(ended, ExecError::TimedOut);
    // The output came after `ssh` was gone and still came well past the exit (where a
    // reader that gave up after two timeouts would have ended it), up to the deadline.
    assert!(
        stderr.starts_with(b"Z"),
        "{:?}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(
        late >= 20,
        "{late} bytes of stderr in the second half of the window"
    );
    assert!(started.elapsed() >= window);

    // Against: the same descendant, writing every 2 s, past `poll_max`.
    let started = Instant::now();
    let out = c
        .exec(&target(), &writer("2", 2), options(started))
        .expect("exec")
        .wait_with_output(Some(BOUND))
        .expect("the end");
    assert_eq!(out.status, ExitStatus::Code(0));
    assert_eq!(out.stdout, b"x");
    assert!(started.elapsed() < window, "{:?}", started.elapsed());
    assert_eq!(
        fake.probes().len(),
        1,
        "no measured run checked the options"
    );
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

#[test]
fn what_ssh_wrote_before_it_exited_comes_back_whatever_the_grace() {
    // A pipe still holds up to its size of what `ssh` wrote when it exits; a quick look at
    // the exit (`discovery.poll_min`/`poll_max` of 1 ms) and execs side by side, more threads
    // than the machine runs at once, make it likely that a reader has not read it yet.
    const BYTES: usize = 256 * 1024;
    const THREADS: usize = 32;
    const RUNS: usize = 10;
    let fake = FakeSsh::new("drain", Probe::Knows);
    let fast = [
        (
            "discovery.poll_min",
            Value::Duration(Duration::from_millis(1)),
        ),
        (
            "discovery.poll_max",
            Value::Duration(Duration::from_millis(1)),
        ),
    ];
    let zero = [
        fast[0],
        fast[1],
        ("discovery.stderr_grace", Value::Duration(Duration::ZERO)),
    ];
    let mut short = Vec::new();
    let mut total = 0;
    for (grace, settings) in [("0 ms", &zero[..]), ("default", &fast[..])] {
        let c = fake.connector(settings);
        for (name, redirect) in [("stdout", ""), ("stderr", " >&2")] {
            let command = format!("head -c {BYTES} /dev/zero{redirect}");
            std::thread::scope(|s| {
                let runs: Vec<_> = (0..THREADS)
                    .map(|t| {
                        let (c, command) = (&c, &command);
                        s.spawn(move || {
                            let mut short = Vec::new();
                            for i in 0..RUNS {
                                let out = run(c, command);
                                assert_eq!(out.status, ExitStatus::Code(0), "{grace} {name}");
                                let got = if redirect.is_empty() {
                                    out.stdout.len()
                                } else {
                                    out.stderr.len()
                                };
                                if got != BYTES {
                                    short.push(format!("{grace} {name} {t}/{i}: {got}"));
                                }
                            }
                            short
                        })
                    })
                    .collect();
                for r in runs {
                    short.extend(r.join().expect("a thread"));
                }
            });
            total += THREADS * RUNS;
        }
    }
    assert!(
        short.is_empty(),
        "{} of {total} runs short of {BYTES} bytes: {short:?}",
        short.len(),
    );
}

/// A child that already ended, for the parts that need one.
fn ended_child() -> std::sync::Arc<super::Running> {
    let mut child = std::process::Command::new("true").spawn().expect("true");
    child.wait().expect("wait");
    std::sync::Arc::new(super::Running {
        child: std::sync::Mutex::new(child),
        killed: std::sync::atomic::AtomicBool::new(false),
    })
}

/// The app side of an exec over `state` alone.
struct NoControl;

impl crate::exec::ExecControl for NoControl {
    fn write(&self, _data: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    fn close_stdin(&self) -> std::io::Result<()> {
        Ok(())
    }
    fn close(&self) {}
}

/// The waiting thread's part after the exit, over `flow`.
fn wait_pipes(flow: super::Flow, deadline: Option<Instant>) -> (bool, crate::exec::SshExec) {
    let state = crate::exec::ExecState::new(1024);
    let (_done, readers_done) = std::sync::mpsc::channel();
    let watch = super::Watch {
        running: ended_child(),
        state: std::sync::Arc::clone(&state),
        tail: std::sync::Arc::new(std::sync::Mutex::new(super::Tail {
            bytes: std::collections::VecDeque::new(),
            limit: 64,
        })),
        flow: std::sync::Arc::new(flow),
        readers_done,
        deadline,
        cancel: None,
        poll_min: Duration::from_millis(1),
        poll_max: Duration::from_millis(1),
        grace: Duration::ZERO,
    };
    let goes_on = watch.wait_pipes();
    let exec = crate::exec::SshExec::new(
        state,
        std::sync::Arc::new(NoControl),
        crate::SshBackendKind::System,
    );
    (goes_on, exec)
}

#[test]
fn pipes_seen_closed_after_the_deadline_end_the_exec_as_timed_out() {
    let closed = || {
        let flow = super::Flow::default();
        flow.stdout.closed.store(true, Ordering::Release);
        flow.stderr.closed.store(true, Ordering::Release);
        flow
    };
    // The waiting thread looks only after the deadline (it slept past it).
    let (goes_on, mut exec) = wait_pipes(closed(), Some(Instant::now()));
    assert!(!goes_on);
    assert_eq!(exec.wait(Some(BOUND)), Err(ExecError::TimedOut));
    // Against: before the deadline the same pipes end the wait.
    let (goes_on, _exec) = wait_pipes(closed(), Some(Instant::now() + BOUND));
    assert!(goes_on);
}

/// A pipe end that counts its reads.
struct Counted {
    inner: std::os::unix::net::UnixStream,
    reads: std::sync::Arc<AtomicUsize>,
}

impl std::io::Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.inner.read(buf)
    }
}

impl super::OutputRead for Counted {
    fn settle(&self) -> std::io::Result<()> {
        super::OutputRead::settle(&self.inner)
    }
}

/// How many reads a reader makes in `span` on a pipe a descendant holds and writes nothing
/// on, with a read timeout of 1 ms, after the exit and with the exec `ended` or not.
fn reads_on_a_quiet_pipe(ended: bool, span: Duration) -> usize {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair().expect("pair");
    ours.set_read_timeout(Some(Duration::from_millis(1)))
        .expect("timeout");
    let state = crate::exec::ExecState::new(1024);
    if ended {
        state.fail(ExecError::Cancelled);
    }
    let flow = std::sync::Arc::new(super::Flow::default());
    flow.exited.store(true, Ordering::Release);
    let (done, _readers_done) = std::sync::mpsc::channel();
    let reader = super::Reader {
        stream: ExecStream::Stdout,
        state,
        running: ended_child(),
        tail: None,
        flow,
        done,
    };
    let reads = std::sync::Arc::new(AtomicUsize::new(0));
    let pipe = Counted {
        inner: ours,
        reads: std::sync::Arc::clone(&reads),
    };
    let thread = std::thread::spawn(move || reader.run(Box::new(pipe)));
    std::thread::sleep(span);
    let seen = reads.load(Ordering::Relaxed);
    drop(theirs);
    thread.join().expect("the reader");
    seen
}

#[test]
fn a_reader_past_the_exec_end_sleeps_in_its_read() {
    let span = Duration::from_millis(300);
    let past = reads_on_a_quiet_pipe(true, span);
    // Against: while the exec goes on, each timeout is a new read.
    let running = reads_on_a_quiet_pipe(false, span);
    assert!(running > 20, "{running} reads while the exec goes on");
    assert!(past <= 3, "{past} reads past the end (against {running})");
}

#[test]
fn an_end_the_waiting_thread_sees_came_before_the_time_it_judges_by() {
    // A reader closes its pipe at a known time while the waiting thread looks on and on: a
    // look that sees the end must hold a time no earlier than it, or a deadline between the
    // two would let an end after the deadline pass as one before it.
    const TRIES: usize = 2000;
    let mut early = 0;
    for _ in 0..TRIES {
        let flow = std::sync::Arc::new(super::Flow::default());
        flow.stdout.closed.store(true, Ordering::Release);
        let closer = {
            let flow = std::sync::Arc::clone(&flow);
            std::thread::spawn(move || {
                let at = Instant::now();
                flow.stderr.closed.store(true, Ordering::Release);
                at
            })
        };
        let look = loop {
            let look = flow.look();
            if look.closed {
                break look;
            }
        };
        if look.now < closer.join().expect("the closer") {
            early += 1;
        }
    }
    assert_eq!(
        early, 0,
        "{early} of {TRIES} looks saw the end with an earlier time"
    );
}

#[test]
fn a_quiet_time_stands_only_up_to_its_byte_sample() {
    let ms = Duration::from_millis;
    let start = Instant::now();
    let mut quiet = super::Quiet::new((0, 0), start);
    // The counts read 49 ms in, the time after them 51 ms in (the waiting thread was put aside
    // between, while a reader may have counted a byte): quiet for 49 ms, not 51.
    assert_eq!(quiet.sample((0, 0), start + ms(49), start + ms(51)), ms(49));
    // A change starts it again at the time after the sample.
    assert_eq!(
        quiet.sample((0, 1), start + ms(60), start + ms(62)),
        Duration::ZERO
    );
    assert_eq!(
        quiet.sample((0, 1), start + ms(100), start + ms(101)),
        ms(38)
    );
}
