//! The system backend's exec with a fake `ssh` that logs its arguments and runs the command
//! after `--` on this machine, as sshd runs it with the user's shell. On Unix the fake is a
//! script that runs the command with `sh -c`. On Windows it is a batch file that runs this test
//! binary in one test, [`fake_ssh_entry`], which takes the command as a small helper command
//! (`exit:3`, `out:<bytes>`; [`sh_or`] gives each test its command for the OS).

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::exec::{ExecError, ExecOptions, ExecStream, ExitStatus};
use crate::settings::{SshSettings, Value};
use crate::{SshCancel, SshConnector, SshLauncher, SshTarget};

/// The bound of every wait here: none should come near it.
const BOUND: Duration = Duration::from_secs(20);

thread_local! {
    /// The readers' state of the last exec this thread started (set by `exec_with`), so a test
    /// sees when the waiting thread came to the wait on the pipes ([`waits_on_pipes`]).
    pub(super) static LAST_FLOW: std::cell::RefCell<Option<std::sync::Arc<super::Flow>>> =
        const { std::cell::RefCell::new(None) };
}

/// Takes [`LAST_FLOW`]: the state of the exec this thread started last, if any since.
fn last_flow() -> Option<std::sync::Arc<super::Flow>> {
    LAST_FLOW.with(|last| last.borrow_mut().take())
}

/// Waits until `until` for the waiting thread of the exec of `flow` to come to the wait on
/// the pipes: it saw the child exit and posted that (`Flow::exited`, the first step of
/// `Watch::wait_pipes`). Each pass loads the post first and reads the clock after it, so the
/// time it gives comes after the post. That time, or `None` when the post was not seen before
/// `until`.
fn waits_on_pipes(flow: &super::Flow, until: Instant) -> Option<Instant> {
    loop {
        let posted = flow.exited.load(Ordering::Acquire);
        let now = Instant::now();
        if posted {
            return (now < until).then_some(now);
        }
        if now >= until {
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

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
    fn dir(name: &str) -> PathBuf {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tasty-net-ssh-exec-{}-{}-{name}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    #[cfg(unix)]
    fn new(name: &str, probe: Probe) -> Self {
        let dir = Self::dir(name);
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

    /// A batch file that runs [`fake_ssh_entry`] with its arguments after `--`. std runs a
    /// `.cmd` program with `cmd.exe /c`, so the `ssh` child is that `cmd.exe` and the helper is
    /// its child: ending the child does not end the helper. The commands `type-out` and
    /// `type-err` are the batch file's own: `cmd.exe` itself writes the file `payload`
    /// ([`FakeSsh::payload`]) on stdout or stderr and exits, as `ssh` exits right after its
    /// last write (the helper exits before `cmd.exe` does, which gives a reader time).
    #[cfg(windows)]
    fn new(name: &str, probe: Probe) -> Self {
        let dir = Self::dir(name);
        let script = dir.join("ssh.cmd");
        let probe = match probe {
            Probe::Knows => "knows",
            Probe::Refuses => "refuses",
        };
        let exe = std::env::current_exe().expect("test binary path");
        // The paths go in the batch file as text, inside quotes; `%` is the one character of a
        // Windows path that `cmd.exe` still expands there, so each is doubled. The folder is
        // set once and named by its variable after that.
        let literal = |path: &std::path::Path| path.display().to_string().replace('%', "%%");
        let body = format!(
            "@echo off\r\nset \"{FAKE_DIR}={dir}\"\r\nset \"{FAKE_PROBE}={probe}\"\r\n\
             set \"command=\"\r\n\
             :last\r\nif not \"%~1\"==\"\" (set \"command=%~1\" & shift & goto last)\r\n\
             if \"%command%\"==\"type-out\" (type \"%{FAKE_DIR}%\\payload\" & exit /b 0)\r\n\
             if \"%command%\"==\"type-err\" (type \"%{FAKE_DIR}%\\payload\" 1>&2 & exit /b 0)\r\n\
             \"{exe}\" {FAKE_ENTRY} --exact --nocapture --test-threads=1 -- %*\r\n\
             exit /b %ERRORLEVEL%\r\n",
            dir = literal(&dir),
            exe = literal(&exe),
        );
        std::fs::write(&script, body).expect("the fake");
        Self { dir, script }
    }

    /// Writes `bytes` bytes to the file the Windows fake's `type-out` and `type-err` write.
    #[cfg(windows)]
    fn payload(&self, bytes: usize) {
        std::fs::write(self.dir.join("payload"), vec![b'x'; bytes]).expect("payload");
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

    /// A launcher of the fake with the default settings, for [`super::exec_with`].
    fn launcher(&self) -> SshLauncher {
        SshLauncher::new(&self.script)
    }
}

impl Drop for FakeSsh {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            eprintln!("could not remove the test folder: {e}");
        }
    }
}

/// The Windows fake's folder, for its logs.
#[cfg(windows)]
const FAKE_DIR: &str = "TASTY_NET_SSH_EXEC_FAKE";
/// How the Windows fake answers the options check: `knows` or `refuses`.
#[cfg(windows)]
const FAKE_PROBE: &str = "TASTY_NET_SSH_EXEC_FAKE_PROBE";
#[cfg(windows)]
const FAKE_ENTRY: &str = "system::exec::tests::fake_ssh_entry";
/// What the Windows fake writes on stdout before the command's output: the test harness
/// writes its own lines first ([`stdout_of`]).
const MARK: &[u8] = b"\x1efake ssh output\x1e";

/// The Windows fake, when the batch file runs this binary with its variables set: it logs
/// its arguments as the Unix fake does, answers the options check, writes [`MARK`] on stdout
/// and runs the command after `--`, one of:
/// - `exit:<code>`
/// - `out:<n>`, `err:<n>`: writes `n` bytes on stdout or stderr
/// - `print:<stdout>:<stderr>:<code>`
/// - `cat`: copies stdin to stdout
/// - `env:<name>`: writes the variable `name`
/// - `orphan:<pid file>`: writes `x` on stdout and leaves a helper that sleeps 8 s with
///   stderr open (its PID in `<pid file>`, for [`crate::test_helper::Orphan`])
/// - `hold:<pid file>`: writes its own PID in `<pid file>` and sleeps 60 s
///
/// In a normal test run it returns at once.
#[cfg(windows)]
#[test]
fn fake_ssh_entry() {
    use std::io::Write;
    let Ok(dir) = std::env::var(FAKE_DIR) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let args: Vec<String> = std::env::args().collect();
    let ssh: Vec<&str> = args
        .iter()
        .skip_while(|a| *a != "--")
        .skip(1)
        .map(String::as_str)
        .collect();
    let log = |file: &str| {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(file))
            .expect("the log");
        f.write_all(format!("{}\n", ssh.join(" ")).as_bytes())
            .expect("the log");
    };
    if ssh.contains(&"-G") {
        log("probes.log");
        if std::env::var(FAKE_PROBE).as_deref() == Ok("refuses") {
            eprint!("command-line: line 0: Bad configuration option: sessiontype");
            std::process::exit(255);
        }
        std::process::exit(0);
    }
    log("args.log");
    let command = ssh
        .iter()
        .skip_while(|a| **a != "--")
        .nth(1)
        .copied()
        .unwrap_or_default();
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    out.write_all(MARK)
        .and_then(|()| out.flush())
        .expect("mark");
    let (op, arg) = command.split_once(':').unwrap_or((command, ""));
    let code = match op {
        "exit" => arg.parse().expect("exit code"),
        "out" | "err" => {
            let mut left: usize = arg.parse().expect("byte count");
            let chunk = [b'x'; 4096];
            while left > 0 {
                let n = left.min(chunk.len());
                let written = if op == "out" {
                    out.write_all(&chunk[..n])
                } else {
                    err.write_all(&chunk[..n])
                };
                written.expect("the output");
                left -= n;
            }
            0
        }
        "print" => {
            let mut parts = arg.splitn(3, ':');
            out.write_all(parts.next().unwrap_or_default().as_bytes())
                .expect("stdout");
            err.write_all(parts.next().unwrap_or_default().as_bytes())
                .expect("stderr");
            parts.next().unwrap_or("0").parse().expect("exit code")
        }
        "cat" => {
            std::io::copy(&mut std::io::stdin().lock(), &mut out).expect("cat");
            0
        }
        "env" => {
            let value = std::env::var(arg).unwrap_or_default();
            out.write_all(value.as_bytes()).expect("stdout");
            0
        }
        "orphan" => {
            let pid_file = PathBuf::from(arg);
            let held = crate::test_helper::helper_command("sleep:8")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("the descendant");
            // Write then rename, so the test never reads a partial PID.
            let partial = pid_file.with_extension("partial");
            std::fs::write(&partial, held.id().to_string()).expect("pid file");
            std::fs::rename(&partial, &pid_file).expect("pid file");
            // Exits here, leaving the descendant to the test ([`crate::test_helper::Orphan`]).
            let _written = out.write_all(b"x").and_then(|()| out.flush());
            std::process::exit(0);
        }
        "hold" => {
            let pid_file = PathBuf::from(arg);
            let partial = pid_file.with_extension("partial");
            std::fs::write(&partial, std::process::id().to_string()).expect("pid file");
            std::fs::rename(&partial, &pid_file).expect("pid file");
            std::thread::sleep(Duration::from_secs(60));
            0
        }
        _ => {
            let _written = write!(err, "fake ssh: unknown command {command}");
            127
        }
    };
    let _flushed = out.flush().and_then(|()| err.flush());
    std::process::exit(code);
}

/// The command for this OS: `unix` for the shell of the Unix fake, `windows` for the helper of
/// the Windows fake ([`fake_ssh_entry`]).
fn sh_or(unix: &str, windows: &str) -> String {
    if cfg!(windows) { windows } else { unix }.to_string()
}

/// What the command wrote on stdout: on Windows, what follows [`MARK`].
fn stdout_of(stdout: &[u8]) -> &[u8] {
    if !cfg!(windows) {
        return stdout;
    }
    let at = stdout
        .windows(MARK.len())
        .position(|w| w == MARK)
        .unwrap_or_else(|| panic!("no mark in {:?}", String::from_utf8_lossy(stdout)));
    &stdout[at + MARK.len()..]
}

/// Reads an exec's stdout up to the command's output (past [`MARK`] on Windows).
fn skip_to_output(stdout: &mut dyn std::io::Read) {
    if !cfg!(windows) {
        return;
    }
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    while !seen.ends_with(MARK) {
        stdout.read_exact(&mut byte).expect("the mark");
        seen.push(byte[0]);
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

/// Runs `command` to its end, with the command's stdout ([`stdout_of`]).
fn run(connector: &SshConnector, command: &str) -> crate::exec::ExecOutput {
    let mut out = run_raw(connector, command);
    out.stdout = stdout_of(&out.stdout).to_vec();
    out
}

/// [`run`] with all that came on stdout.
fn run_raw(connector: &SshConnector, command: &str) -> crate::exec::ExecOutput {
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
    assert_eq!(
        run(&c, &sh_or("exit 0", "exit:0")).status,
        ExitStatus::Code(0)
    );
    assert_eq!(
        run(&c, &sh_or("exit 3", "exit:3")).status,
        ExitStatus::Code(3)
    );
    let out = run(
        &c,
        &sh_or("printf out; printf oops >&2; exit 1", "print:out:oops:1"),
    );
    assert_eq!(out.status, ExitStatus::Code(1));
    assert_eq!(
        (out.stdout.as_slice(), out.stderr.as_slice()),
        (&b"out"[..], &b"oops"[..])
    );
    let mut exec = c
        .exec(&target(), &sh_or("cat", "cat"), ExecOptions::default())
        .expect("exec");
    assert_eq!(exec.backend(), crate::SshBackendKind::System);
    skip_to_output(exec.stdout());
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
        &sh_or(
            "head -c 100 /dev/zero | tr '\\0' a >&2; printf END >&2; exit 255",
            &format!("print::{}END:255", "a".repeat(100)),
        ),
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
        .exec(
            &target(),
            &sh_or("printf '%s' \"$TASTY_EXEC_ONE\"", "env:TASTY_EXEC_ONE"),
            options,
        )
        .expect("exec")
        .wait_with_output(Some(BOUND))
        .expect("the end");
    assert_eq!(stdout_of(&out.stdout), b"1 and more");
    let args = fake.runs().join("\n");
    assert!(args.contains("-o SendEnv=TASTY_EXEC_ONE "), "{args}");
    assert!(!args.contains("NOT-A-NAME"), "{args}");
}

#[test]
fn output_of_exactly_the_limit_succeeds_and_past_it_fails() {
    const LIMIT: usize = 4096;
    let fake = FakeSsh::new("limit", Probe::Knows);
    let c = fake.connector(&[("exec.output_buffer", Value::Bytes(LIMIT as u64))]);
    // What the Windows fake writes on stdout before the command counts against the limit.
    let before = run_raw(&c, &sh_or("exit 0", "exit:0")).stdout.len();
    for (name, stream, redirect, op, ahead) in [
        ("stdout", ExecStream::Stdout, "", "out", before),
        ("stderr", ExecStream::Stderr, " >&2", "err", 0),
    ] {
        let bytes = |n: usize| {
            sh_or(
                &format!("head -c {n} /dev/zero{redirect}"),
                &format!("{op}:{n}"),
            )
        };
        let exact = run_raw(&c, &bytes(LIMIT - ahead));
        assert_eq!(exact.status, ExitStatus::Code(0), "{name}");
        let full = match stream {
            ExecStream::Stdout => &exact.stdout,
            ExecStream::Stderr => &exact.stderr,
        };
        assert_eq!(full.len(), LIMIT, "{name}");

        // Past the limit, the command would write on and on: the child is ended. (The Windows
        // helper ends by itself, as ending the child does not end it.)
        let mut exec = c
            .exec(
                &target(),
                &sh_or(
                    &format!("{}; sleep 30", bytes(LIMIT + 1 - ahead)),
                    &bytes(LIMIT + 1 - ahead),
                ),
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

// Unix only: on Windows ending the fake (`cmd.exe`) leaves its helper, which may still log its
// run after the count below is taken.
#[cfg(unix)]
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

/// On Windows, the helper a [`held`] command leaves, for the test to end; the Unix shell's job
/// ends by itself.
fn descendant(name: &str) -> Option<crate::test_helper::Orphan> {
    cfg!(windows).then(|| crate::test_helper::Orphan::new(name))
}

/// A command that writes `x` and leaves a descendant that sleeps 8 s with stderr open (and
/// stdout not), `orphan` on Windows.
fn held(orphan: &Option<crate::test_helper::Orphan>) -> String {
    match orphan {
        Some(orphan) => format!("orphan:{}", orphan.pid_file().display()),
        None => "printf x; sleep 8 >/dev/null & exit 0".to_string(),
    }
}

/// Ends the descendants the Windows helper left.
fn end_descendants(orphans: impl IntoIterator<Item = Option<crate::test_helper::Orphan>>) {
    for mut orphan in orphans.into_iter().flatten() {
        assert!(orphan.end(), "the descendant did not end");
    }
}

/// A command that writes `x`, leaves a descendant that sleeps 8 s with stderr open (and
/// stdout not) and records the descendant's PID in `orphan`'s file, on both systems (`orphan`
/// on Windows).
fn held_recorded(orphan: &crate::test_helper::Orphan) -> String {
    let pid = orphan.pid_file().display();
    sh_or(
        &format!(
            "printf x; sleep 8 >/dev/null & echo $! > '{pid}.partial' && mv '{pid}.partial' \
             '{pid}'; exit 0"
        ),
        &format!("orphan:{pid}"),
    )
}

#[test]
fn the_deadline_and_a_cancel_hold_while_a_descendant_keeps_the_pipes() {
    // `ssh` exits at once; the `sleep` it leaves keeps stderr open past the grace. The deadline
    // and the cancel are tested only once the waiting thread came to the wait on the pipes
    // ([`waits_on_pipes`]). The descendant's PID file is for ending it after.
    let grace = Duration::from_secs(5);
    let fake = FakeSsh::new("grace", Probe::Knows);
    let c = fake.connector(&[("discovery.stderr_grace", Value::Duration(grace))]);
    // The options check runs once and is kept, so no run below has it.
    assert_eq!(
        run(&c, &sh_or("exit 0", "exit:0")).status,
        ExitStatus::Code(0)
    );

    // The deadline is fixed before the exec starts. A run that did not come to the wait on
    // the pipes before it (its start or `ssh` slower than the deadline, the exec failing as
    // `TimedOut` before it started included) did not test the deadline there, so it goes
    // again with a later deadline; each deadline is well inside the grace.
    let mut tried = Vec::new();
    for window in [Duration::from_secs(1), Duration::from_secs(2)] {
        let orphan =
            crate::test_helper::Orphan::new(&format!("exec-grace-deadline-{}", tried.len()));
        let _stale = last_flow();
        let started = Instant::now();
        let options = ExecOptions {
            close_stdin: true,
            deadline: Some(started + window),
            ..ExecOptions::default()
        };
        let ready = match c.exec(&target(), &held_recorded(&orphan), options) {
            Err(ExecError::TimedOut) => None,
            Err(e) => panic!("the exec did not start: {e:?}"),
            Ok(mut exec) => {
                let flow = last_flow().expect("the exec's flow");
                let ready = waits_on_pipes(&flow, started + window);
                assert_eq!(exec.wait(Some(BOUND)), Err(ExecError::TimedOut));
                ready
            }
        };
        tried.push((window, ready.map(|at| at - started)));
        if ready.is_some() {
            assert!(started.elapsed() < grace - Duration::from_secs(1));
            end_descendants([Some(orphan)]);
            break;
        }
    }
    assert!(
        tried.last().is_some_and(|(_, ready)| ready.is_some()),
        "no run came to the wait on the pipes before its deadline: {tried:?}"
    );

    let cancel = SshCancel::new();
    let options = ExecOptions {
        close_stdin: true,
        cancel: Some(cancel.clone()),
        ..ExecOptions::default()
    };
    let cancelled = crate::test_helper::Orphan::new("exec-grace-cancel");
    let mut exec = c
        .exec(&target(), &held_recorded(&cancelled), options)
        .expect("exec");
    let flow = last_flow().expect("the exec's flow");
    let ready = waits_on_pipes(&flow, Instant::now() + BOUND).expect("the wait on the pipes");
    cancel.cancel();
    assert_eq!(exec.wait(Some(BOUND)), Err(ExecError::Cancelled));
    assert!(ready.elapsed() < grace - Duration::from_secs(1));

    // Against: with neither, the exit comes once the grace passed.
    let short = Duration::from_secs(1);
    let c = fake.connector(&[("discovery.stderr_grace", Value::Duration(short))]);
    let started = Instant::now();
    let neither = crate::test_helper::Orphan::new("exec-grace-neither");
    assert_eq!(
        run(&c, &held_recorded(&neither)).status,
        ExitStatus::Code(0)
    );
    assert!(started.elapsed() >= short);
    end_descendants([Some(cancelled), Some(neither)]);
}

#[test]
fn a_zero_grace_still_ends_while_a_quiet_descendant_keeps_the_pipes() {
    // The `sleep` keeps both pipes open (stderr only on Windows) and writes nothing: once all
    // `ssh` wrote was read, the exec ends without their end.
    let orphan = descendant("exec-quiet");
    let command = match &orphan {
        Some(_) => held(&orphan),
        None => "printf x; sleep 8 & exit 0".to_string(),
    };
    let fake = FakeSsh::new("quiet", Probe::Knows);
    let c = fake.connector(&[("discovery.stderr_grace", Value::Duration(Duration::ZERO))]);
    let started = Instant::now();
    let out = run(&c, &command);
    assert_eq!(out.status, ExitStatus::Code(0));
    assert_eq!(out.stdout, b"x");
    // Against the `sleep`: the exec did not wait for the pipes' end.
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    end_descendants([orphan]);
}

// Unix only: the descendant waits for `ssh` to be gone (`kill -0`) and writes on a timer, which
// the Windows helper has no command for.
#[cfg(unix)]
#[test]
fn output_that_goes_on_after_ssh_exited_is_waited_for_within_the_deadline() {
    use crate::exec::ExecEvent;
    // A descendant writes on stderr after `ssh` exited and leaves stdout to end with `ssh`.
    // The two runs differ only in how its writes come: one right after the other (each once
    // the last came out of the exec, well inside a read's timeout, `discovery.poll_max`),
    // nothing tells its output from what `ssh` left before a read after the exit finds
    // stderr empty, so the exec takes the output on to its deadline; 2 s apart, a read finds
    // it empty and the exec ends.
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
    // most 500 times 10 ms and writing nothing if it is still there.
    let after_exit = "printf x; p=$$; (j=0; while kill -0 $p 2>/dev/null && [ $j -lt 500 ]; do \
                      sleep 0.01; j=$((j+1)); done; kill -0 $p 2>/dev/null && exit 0; \
                      printf Z >&2;";
    let options = |started: Instant| ExecOptions {
        close_stdin: true,
        deadline: Some(started + window),
        ..ExecOptions::default()
    };

    // The fast run, in step with this side: the descendant logs `i` in `written`, writes the
    // line `y<i>` and writes the next only once this side took `y<i>` out of the exec and made
    // the file `ack.<i>` (or `stop` is there); it logs `end` when it stops.
    let (written, ack, stop) = (
        fake.dir.join("written"),
        fake.dir.join("ack"),
        fake.dir.join("stop"),
    );
    let fast = format!(
        "{after_exit} i=1; while [ ! -e '{stop}' ]; do echo $i >> '{written}'; \
         printf 'y%d\\n' $i >&2; k=0; while [ ! -e '{ack}.'$i ] && [ ! -e '{stop}' ] && \
         [ $k -lt 1000 ]; do sleep 0.01; k=$((k+1)); done; [ -e '{ack}.'$i ] || break; \
         i=$((i+1)); done; echo end >> '{written}') >/dev/null & exit 0",
        stop = stop.display(),
        written = written.display(),
        ack = ack.display(),
    );
    let started = Instant::now();
    let mut exec = c.exec(&target(), &fast, options(started)).expect("exec");
    // Take the output here with a bound on each wait, acking each whole line; a failure drops
    // the exec, which cancels it.
    let (mut stderr, mut acked) = (Vec::new(), 0);
    let ended = loop {
        let left = BOUND.saturating_sub(started.elapsed());
        match exec.next_event(Some(left)) {
            Ok(Some(ExecEvent::Stderr(data))) => {
                stderr.extend_from_slice(&data);
                let whole = stderr.iter().filter(|b| **b == b'\n').count();
                while acked < whole {
                    acked += 1;
                    std::fs::write(format!("{}.{acked}", ack.display()), b"").expect("ack");
                }
            }
            Ok(Some(ExecEvent::Stdout(_))) => {}
            Ok(Some(ExecEvent::Exit(status))) => panic!("the exec ended as {status:?}"),
            Ok(None) => panic!("no end within {BOUND:?}"),
            Err(e) => break e,
        }
    };
    assert_eq!(ended, ExecError::TimedOut);
    // This thread's time after the exec's end, which comes no earlier than that end.
    assert!(started.elapsed() >= window);
    let lines = numbered_lines(&stderr);
    assert_eq!(lines, acked);
    assert!(lines > 0, "{:?}", String::from_utf8_lossy(&stderr));
    // Once the descendant waits for the ack of the line past the last one the exec gave,
    // stop it and read what it wrote.
    while fake.lines("written").len() <= lines && started.elapsed() < BOUND {
        std::thread::sleep(Duration::from_millis(10));
    }
    std::fs::write(&stop, b"").expect("stop");
    let log = loop {
        let log = fake.lines("written");
        if log.last().map(String::as_str) == Some("end") || started.elapsed() > BOUND {
            break log;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // What this run tells, and what it does not. The descendant writes each line only after
    // the one before came out of the exec, so a line the exec lost is always the last one
    // written, the one after the last ack: the log then reads `1..=lines + 1` as it does with
    // no loss, and the log check cannot see the loss. The check shows that the descendant
    // went in step to the end, and the numbered lines show that what came out has no gap and
    // is in order. A loss is told by the end instead: the descendant waits for an ack that
    // does not come and writes nothing more, so the next read after the exit finds stderr
    // empty for `poll_max` and, the grace being 0, the exec ends with a status, which fails
    // the event loop above ("the exec ended as …"). That catches a loss before the last
    // `poll_max` of the window (dropping all past a first part, say). It cannot tell a loss
    // within the last `poll_max` before the deadline, whose empty read ends past the
    // deadline, nor a waiting thread that wakes late, past the deadline, after a drain: both
    // end as `TimedOut` with the lines and the log as without them. That the exec waits to
    // its deadline while output goes on is what the `TimedOut` above fixes.
    let want: Vec<String> = (1..=lines + 1)
        .map(|i| i.to_string())
        .chain(["end".to_string()])
        .collect();
    assert_eq!(
        log, want,
        "the descendant's lines against {lines} the exec gave"
    );

    // Against: the same start, writing `y1` and `y2` 2 s apart (past `poll_max`), and exiting
    // 2 s after (past the window). It ended with a status, so before its deadline (a deadline
    // seen first ends it as `TimedOut`), with what came before the read that found stderr
    // empty: the mark and the first line.
    let slow = format!(
        "{after_exit} i=1; while [ $i -le 2 ]; do printf 'y%d\\n' $i >&2; sleep 2; \
         i=$((i+1)); done) >/dev/null & exit 0"
    );
    let started = Instant::now();
    let out = c
        .exec(&target(), &slow, options(started))
        .expect("exec")
        .wait_with_output(Some(BOUND))
        .expect("the end");
    assert_eq!(out.status, ExitStatus::Code(0));
    assert_eq!(out.stdout, b"x");
    assert_eq!(
        out.stderr,
        b"Zy1\n",
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fake.probes().len(),
        1,
        "no measured run checked the options"
    );
}

/// How many whole lines `y1`, `y2`, … follow the `Z` that starts `stderr`, with none missing
/// or out of order; the last may be cut short. Panics otherwise.
#[cfg(unix)]
fn numbered_lines(stderr: &[u8]) -> usize {
    let text = String::from_utf8_lossy(stderr);
    let rest = text
        .strip_prefix('Z')
        .unwrap_or_else(|| panic!("no Z first: {text:?}"));
    let mut lines: Vec<&str> = rest.split('\n').collect();
    // What follows the last newline: empty, or the start of the next line.
    let cut = lines.pop().unwrap_or_default();
    for (i, line) in lines.iter().enumerate() {
        assert_eq!(*line, format!("y{}", i + 1), "line {} of {text:?}", i + 1);
    }
    assert!(
        format!("y{}", lines.len() + 1).starts_with(cut),
        "the cut line {cut:?} of {text:?}"
    );
    lines.len()
}

#[test]
fn an_ssh_before_8_7_runs_without_the_session_type_once() {
    let old = FakeSsh::new("old", Probe::Refuses);
    let c = old.connector(&[]);
    let exit_0 = sh_or("exit 0", "exit:0");
    assert_eq!(run(&c, &exit_0).status, ExitStatus::Code(0));
    // The remote command writes the option error and exits 255: it still ran once.
    let out = run(
        &c,
        &sh_or(
            "echo 'command-line: line 0: Bad configuration option: sessiontype' >&2; exit 255",
            "print::Bad configuration option sessiontype:255",
        ),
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
        assert_eq!(run(&c, &exit_0).status, ExitStatus::Code(0));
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
    #[cfg(windows)]
    fake.payload(BYTES);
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
        for (name, redirect, op) in [("stdout", "", "out"), ("stderr", " >&2", "err")] {
            let command = sh_or(
                &format!("head -c {BYTES} /dev/zero{redirect}"),
                &format!("type-{op}"),
            );
            std::thread::scope(|s| {
                let runs: Vec<_> = (0..THREADS)
                    .map(|t| {
                        let (c, command) = (&c, &command);
                        s.spawn(move || {
                            let mut short = Vec::new();
                            for i in 0..RUNS {
                                let out = run_raw(c, command);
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
    let mut exits = if cfg!(windows) {
        let mut c = std::process::Command::new("cmd");
        c.args(["/c", "exit 0"]);
        c
    } else {
        std::process::Command::new("true")
    };
    let mut child = exits.spawn().expect("a child that exits");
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
    inner: Box<dyn super::OutputRead>,
    reads: std::sync::Arc<AtomicUsize>,
}

impl std::io::Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.inner.read(buf)
    }
}

impl super::OutputRead for Counted {
    fn settle(&mut self) -> std::io::Result<()> {
        self.inner.settle()
    }
}

/// How many reads a reader makes in `span` on a pipe a descendant holds and writes nothing
/// on, with a read timeout of 1 ms, after the exit and with the exec `ended` or not.
fn reads_on_a_quiet_pipe(ended: bool, span: Duration) -> usize {
    let (ours, theirs) = super::output_pair(Duration::from_millis(1)).expect("pair");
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
    // Long enough for 20 timeouts on Windows too, where a wait of 1 ms takes up to a timer
    // tick (about 16 ms).
    let span = Duration::from_secs(1);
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

/// What the spawn hook of [`counted_launcher`] saw, on this side.
#[derive(Default)]
struct Spawns {
    /// Calls of the hook, counted as it is entered, whether the child starts or not.
    calls: AtomicUsize,
    /// The PIDs of the children it started.
    pids: std::sync::Mutex<Vec<u32>>,
}

impl Spawns {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn last_pid(&self) -> u32 {
        *self.pids.lock().expect("pids").last().expect("a child")
    }
}

/// A launcher of the fake with the default settings, for [`super::exec_with`], whose spawn
/// hook counts its calls and records the PID of each child it starts.
fn counted_launcher(fake: &FakeSsh) -> (SshLauncher, std::sync::Arc<Spawns>) {
    let spawns = std::sync::Arc::new(Spawns::default());
    let hook = {
        let spawns = std::sync::Arc::clone(&spawns);
        crate::SpawnHook::new(move |mut cmd| {
            spawns.calls.fetch_add(1, Ordering::SeqCst);
            let child = cmd.spawn()?;
            spawns.pids.lock().expect("pids").push(child.id());
            Ok(child)
        })
    };
    (fake.launcher().with_spawn_hook(hook), spawns)
}

/// Polls `done` every 20 ms up to `BOUND` from `started`; whether it came.
fn comes(started: Instant, mut done: impl FnMut() -> bool) -> bool {
    loop {
        if done() {
            return true;
        }
        if started.elapsed() > BOUND {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// This side's end of a pipe whose reads fail as a pipe's I/O can (not its end). It holds
/// the real end, so the child's writes go on, and its first read fails only once `ready`
/// (or after `BOUND`).
struct Failing {
    _real: Box<dyn super::OutputRead>,
    ready: Box<dyn Fn() -> bool + Send>,
}

impl std::io::Read for Failing {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        let _ready = comes(Instant::now(), &self.ready);
        Err(std::io::Error::other("an injected read failure"))
    }
}

impl super::OutputRead for Failing {
    fn settle(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failed_read_ends_the_exec_as_an_error() {
    let fake = FakeSsh::new("failed-read", Probe::Knows);
    let (launcher, spawns) = counted_launcher(&fake);
    let options = || ExecOptions {
        close_stdin: true,
        ..ExecOptions::default()
    };
    // A child that runs on (60 s) once it wrote: on Unix the fake's shell itself, on Windows
    // the helper under `cmd.exe`. Its PID file says it got there.
    let mut held = crate::test_helper::Orphan::new("exec-failed-read");
    let pid = held.pid_file().to_path_buf();
    let command = sh_or(
        &format!(
            "printf out; echo $$ > '{p}.partial' && mv '{p}.partial' '{p}'; exec sleep 60",
            p = pid.display()
        ),
        &format!("hold:{}", pid.display()),
    );
    // The real pipes, with this side's stdout end failing at its first read once the child
    // got there: what `ssh` wrote on stdout is never read, so the exec must not end as
    // `Code(0)`, and the child must not be left running.
    let failing = |timeout| {
        let super::OutputPipes {
            stdout,
            stderr,
            ours: (out, err),
        } = super::OutputPipes::open(timeout)?;
        let ready = pid.clone();
        let out: Box<dyn super::OutputRead> = Box::new(Failing {
            _real: out,
            ready: Box::new(move || ready.exists()),
        });
        Ok(super::OutputPipes {
            stdout,
            stderr,
            ours: (out, err),
        })
    };
    let started = Instant::now();
    let ended = super::exec_with(&launcher, &target(), &command, options(), failing)
        .and_then(|mut exec| exec.wait(Some(BOUND)));
    match ended {
        Err(ExecError::Backend(crate::SshBackendError::Session { detail })) => {
            assert!(detail.contains("ssh stdout"), "{detail}");
            assert!(detail.contains("not whole"), "{detail}");
        }
        other => panic!("the exec ended as {other:?}"),
    }
    // Apart from the error: the `ssh` child (the last one the hook started) was ended long
    // before its 60 s, by the exec, and on Unix reaped too (no zombie is left).
    let child = spawns.last_pid();
    assert!(
        comes(started, || !crate::test_helper::process_runs(child)),
        "the ssh child still runs"
    );
    if cfg!(unix) {
        assert!(
            comes(started, || !crate::test_helper::process_exists(child)),
            "the ssh child was not reaped"
        );
    }
    assert!(held.end(), "the held child did not end");
    // Against: the same pipes read as they are.
    let out = super::exec_with(
        &launcher,
        &target(),
        &sh_or("printf out; exit 0", "print:out::0"),
        options(),
        super::OutputPipes::open,
    )
    .expect("exec")
    .wait_with_output(Some(BOUND))
    .expect("the end");
    assert_eq!(out.status, ExitStatus::Code(0));
    assert_eq!(stdout_of(&out.stdout), b"out");
}

#[test]
fn a_deadline_or_a_cancel_during_the_pipes_goes_before_the_child_and_their_failure() {
    let fake = FakeSsh::new("pipes-stop", Probe::Knows);
    let (launcher, spawns) = counted_launcher(&fake);
    let command = sh_or("exit 0", "exit:0");
    let options = || ExecOptions {
        close_stdin: true,
        ..ExecOptions::default()
    };
    // The options check runs once and is kept, so no child of it runs while the pipes are
    // made below.
    let out = super::exec_with(
        &launcher,
        &target(),
        &command,
        options(),
        super::OutputPipes::open,
    )
    .expect("exec")
    .wait_with_output(Some(BOUND))
    .expect("the end");
    assert_eq!(out.status, ExitStatus::Code(0));
    let calls = spawns.calls();
    assert!(calls > 0);
    let failed = || -> std::io::Result<super::OutputPipes> {
        Err(std::io::Error::other("an injected pipe failure"))
    };

    // A cancel that comes while the pipes are made, whether they open or not.
    for open in [true, false] {
        let cancel = SshCancel::new();
        let made = AtomicUsize::new(0);
        let pipes = |timeout| {
            made.fetch_add(1, Ordering::Relaxed);
            cancel.cancel();
            if open {
                super::OutputPipes::open(timeout)
            } else {
                failed()
            }
        };
        let options = ExecOptions {
            cancel: Some(cancel.clone()),
            ..options()
        };
        let ended = super::exec_with(&launcher, &target(), &command, options, pipes);
        assert_eq!(made.load(Ordering::Relaxed), 1, "open {open}");
        assert!(matches!(ended, Err(ExecError::Cancelled)), "open {open}");
    }

    // A deadline that passes while the pipes are made, whether they open or not. The pipes
    // wait for it to pass; the deadline is far enough for the steps before to reach them.
    for open in [true, false] {
        let deadline = Instant::now() + Duration::from_secs(1);
        let made = AtomicUsize::new(0);
        let pipes = |timeout| {
            made.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            if open {
                super::OutputPipes::open(timeout)
            } else {
                failed()
            }
        };
        let options = ExecOptions {
            deadline: Some(deadline),
            ..options()
        };
        let ended = super::exec_with(&launcher, &target(), &command, options, pipes);
        assert_eq!(made.load(Ordering::Relaxed), 1, "open {open}");
        assert!(matches!(ended, Err(ExecError::TimedOut)), "open {open}");
    }
    // The hook, on this side, was not called once the deadline or the cancel came.
    assert_eq!(spawns.calls(), calls);

    // Against: with neither, a failure of the pipes is the exec's error, and pipes as they
    // are start the child through the hook.
    let ended = super::exec_with(&launcher, &target(), &command, options(), |_timeout| {
        failed()
    });
    match ended {
        Err(ExecError::Backend(crate::SshBackendError::Session { detail })) => {
            assert!(detail.contains("the output pipes did not open"), "{detail}");
        }
        other => panic!("the exec ended as {:?}", other.map(|_| ())),
    }
    assert_eq!(spawns.calls(), calls);
    let out = super::exec_with(
        &launcher,
        &target(),
        &command,
        options(),
        super::OutputPipes::open,
    )
    .expect("exec")
    .wait_with_output(Some(BOUND))
    .expect("the end");
    assert_eq!(out.status, ExitStatus::Code(0));
    assert_eq!(spawns.calls(), calls + 1);
}

#[test]
fn each_system_exec_is_a_session_of_its_own_in_the_list() {
    use crate::{SshSessionCause, SshSessionEvent, SshSessionState};
    let fake = FakeSsh::new("sessions", Probe::Knows);
    let c = fake.connector(&[]);
    let events = c.session_events();
    let first = c
        .exec(&target(), &sh_or("cat", "cat"), ExecOptions::default())
        .expect("the first exec");
    let second = c
        .exec(&target(), &sh_or("cat", "cat"), ExecOptions::default())
        .expect("the second exec");
    let open = c.sessions();
    assert_eq!(open.len(), 2, "{open:#?}");
    for entry in &open {
        assert_eq!(entry.backend, crate::SshBackendKind::System);
        // `ssh` resolves the target itself: the list shows the target's own values.
        assert_eq!(
            (entry.host.as_str(), entry.user.as_deref(), entry.port),
            ("box", Some("me"), None)
        );
        assert_eq!((entry.handles.execs, entry.handles.total()), (1, 1));
        assert_eq!(entry.state, SshSessionState::Open);
    }
    assert_ne!(open[0].id, open[1].id);
    drop(first);
    let entries = c.sessions();
    assert_eq!(entries[0].cause, Some(SshSessionCause::Released));
    assert_eq!(entries[1].state, SshSessionState::Open);
    drop(second);
    let got: Vec<SshSessionEvent> =
        std::iter::from_fn(|| events.next(Some(Duration::ZERO))).collect();
    let closed: Vec<u64> = got
        .iter()
        .filter_map(|e| match e {
            SshSessionEvent::Closed { id, cause } => {
                assert_eq!(*cause, SshSessionCause::Released);
                Some(*id)
            }
            _ => None,
        })
        .collect();
    assert_eq!(closed, [open[0].id, open[1].id]);
}
