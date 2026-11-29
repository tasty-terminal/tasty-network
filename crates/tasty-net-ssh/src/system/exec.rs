//! Remote commands over the system backend (docs/design/ssh-backends.md "시스템 ssh 백엔드:
//! 기능마다 자식 하나", "출력 상한과 세션 수신 루프"): one `ssh` child per command. Two threads
//! always read the child's stdout and stderr into the exec's [`ExecState`], whether the app
//! reads or not, and a third waits for the child, ends it at the deadline, the cancel or the
//! exec's end on the app's side, and records how it ended.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::process::{Child, ChildStdin, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::backend::{SshBackendError, SshBackendKind};
use crate::cancel::{SshCancel, current_cancel};
use crate::discovery::LOG_TARGET;
use crate::exec::{
    ExecControl, ExecError, ExecOptions, ExecState, ExecStream, ExitStatus, SshExec,
};
use crate::system::discovery::{ForcedStdin, command_forced};
use crate::system::spawn::SSH_OWN_EXIT_CODE;
use crate::{SshLauncher, SshTarget};

/// Starts `command` as `ssh <options> <destination> -- <command>`. The session type check
/// ([`SshLauncher::knows_session_type`]) runs within `discovery.step_timeout` and the options'
/// deadline, and stops at their cancel; so does the command once started.
pub(crate) fn exec(
    launcher: &SshLauncher,
    target: &SshTarget,
    command: &str,
    options: ExecOptions,
) -> Result<SshExec, ExecError> {
    let ExecOptions {
        env,
        close_stdin,
        deadline,
        cancel,
    } = options;
    let cancel = cancel.or_else(current_cancel);
    let settings = launcher.settings();
    let stopped = |cancel: &Option<SshCancel>| {
        if cancel.as_ref().is_some_and(SshCancel::is_cancelled) {
            Some(ExecError::Cancelled)
        } else if deadline.is_some_and(|d| Instant::now() >= d) {
            Some(ExecError::TimedOut)
        } else {
            None
        }
    };
    if let Some(e) = stopped(&cancel) {
        return Err(e);
    }
    let step = settings.step_timeout();
    let budget = deadline.map_or(step, |d| {
        d.saturating_duration_since(Instant::now()).min(step)
    });
    let forced = {
        let _scope = cancel.as_ref().map(SshCancel::scope);
        command_forced(launcher, budget, ForcedStdin::App)
    };
    if let Some(e) = stopped(&cancel) {
        return Err(e);
    }
    // The options' variables go to the child's environment, and `SendEnv` names each one, so
    // `ssh` sends them as `env` requests after its own `SendEnv` matches (OpenSSH sends
    // `SetEnv` after those). A name that is not an environment variable name in OpenSSH's sense
    // would become another pattern of `SendEnv`, so it is not sent.
    let mut send_env = Vec::new();
    let mut child_env = Vec::new();
    for (name, value) in env {
        if !valid_env_name(&name) {
            tracing::debug!(
                target: LOG_TARGET,
                "exec: the variable name {name:?} is not sent (letters, digits and _ only)"
            );
            continue;
        }
        send_env.push("-o".to_string());
        send_env.push(format!("SendEnv={name}"));
        child_env.push((name, value));
    }
    let mut cmd = launcher.command(target, &forced, &send_env, &["--", command]);
    cmd.envs(child_env)
        .stdin(if close_stdin {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = launcher
        .spawn_hook()
        .spawn(cmd)
        .map_err(|e| SshBackendError::Session {
            detail: format!("ssh did not start: {e}"),
        })?;
    let stdin = child.stdin.take();
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let running = Arc::new(Running {
        child: Mutex::new(child),
        killed: AtomicBool::new(false),
    });
    let state = ExecState::new(settings.exec_output_buffer());
    let tail = Arc::new(Mutex::new(Tail {
        bytes: VecDeque::new(),
        limit: settings.stderr_detail_limit(),
    }));
    let (done, readers_done) = mpsc::channel();
    for (pipe, stream) in [
        (
            stdout.map(|p| Box::new(p) as Box<dyn Read + Send>),
            ExecStream::Stdout,
        ),
        (
            stderr.map(|p| Box::new(p) as Box<dyn Read + Send>),
            ExecStream::Stderr,
        ),
    ] {
        let Some(pipe) = pipe else { continue };
        let reader = Reader {
            stream,
            state: Arc::clone(&state),
            running: Arc::clone(&running),
            tail: (stream == ExecStream::Stderr).then(|| Arc::clone(&tail)),
            done: done.clone(),
        };
        if let Err(e) = std::thread::Builder::new()
            .name(format!("ssh-exec-{}", stream.name()))
            .spawn(move || reader.run(pipe))
        {
            running.kill();
            running.reap();
            return Err(ExecError::Backend(SshBackendError::Session {
                detail: format!("the output reader did not start: {e}"),
            }));
        }
    }
    drop(done);
    let watch = Watch {
        running: Arc::clone(&running),
        state: Arc::clone(&state),
        tail,
        readers_done,
        deadline,
        cancel,
        poll_min: settings.poll_min(),
        poll_max: settings.poll_max(),
        grace: settings.stderr_grace(),
    };
    if let Err(e) = std::thread::Builder::new()
        .name("ssh-exec-wait".into())
        .spawn(move || watch.run())
    {
        running.kill();
        running.reap();
        return Err(ExecError::Backend(SshBackendError::Session {
            detail: format!("the waiting thread did not start: {e}"),
        }));
    }
    let control = SystemControl {
        stdin: Mutex::new(stdin),
        running,
    };
    Ok(SshExec::new(
        state,
        Arc::new(control),
        SshBackendKind::System,
    ))
}

/// OpenSSH's `valid_env_name` (`misc.c`): letters, digits and `_`, not empty.
fn valid_env_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// The `ssh` child of one exec.
struct Running {
    child: Mutex<Child>,
    /// The child was told to end once already.
    killed: AtomicBool,
}

impl Running {
    fn child(&self) -> MutexGuard<'_, Child> {
        // Each use is one call on the child, so a poisoned lock still holds a whole child.
        self.child
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Ends the child (once): its pipes close and the waiting thread reaps it.
    fn kill(&self) {
        if self.killed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Err(e) = self.child().kill() {
            tracing::debug!(
                target: LOG_TARGET,
                "exec: ssh child kill failed (it may have exited): {e}"
            );
        }
    }

    /// Waits for the child after a kill, so no zombie is left.
    fn reap(&self) {
        if let Err(e) = self.child().wait() {
            tracing::debug!(target: LOG_TARGET, "exec: reaping the ssh child failed: {e}");
        }
    }
}

/// The last bytes of the child's stderr, for [`ExitStatus::Ambiguous255`].
struct Tail {
    bytes: VecDeque<u8>,
    /// `discovery.stderr_detail_limit`.
    limit: usize,
}

impl Tail {
    fn push(&mut self, data: &[u8]) {
        let keep = &data[data.len().saturating_sub(self.limit)..];
        self.bytes.extend(keep);
        let over = self.bytes.len().saturating_sub(self.limit);
        self.bytes.drain(..over);
    }

    fn text(&self) -> String {
        let bytes: Vec<u8> = self.bytes.iter().copied().collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// Reads one pipe of the child to its end.
struct Reader {
    stream: ExecStream,
    state: Arc<ExecState>,
    running: Arc<Running>,
    tail: Option<Arc<Mutex<Tail>>>,
    done: mpsc::Sender<()>,
}

impl Reader {
    /// Puts what comes in the exec's buffer. Past the output limit (or once the exec ended)
    /// the child is ended and the rest is read and dropped, so the child never blocks on it.
    fn run(self, mut pipe: Box<dyn Read + Send>) {
        let mut buf = [0u8; 8192];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let data = &buf[..n];
                    if let Some(tail) = &self.tail {
                        tail.lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(data);
                    }
                    if !self.state.push(self.stream, data) {
                        self.running.kill();
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    tracing::debug!(
                        target: LOG_TARGET,
                        "exec: reading the ssh {} ended: {e}",
                        self.stream.name()
                    );
                    break;
                }
            }
        }
        // The waiting thread may have stopped waiting for it.
        let _unwanted = self.done.send(());
    }
}

/// Waits for the child and records the exec's end.
struct Watch {
    running: Arc<Running>,
    state: Arc<ExecState>,
    tail: Arc<Mutex<Tail>>,
    readers_done: mpsc::Receiver<()>,
    deadline: Option<Instant>,
    cancel: Option<SshCancel>,
    poll_min: Duration,
    poll_max: Duration,
    /// `discovery.stderr_grace`: how long the pipes are waited for after the child exited.
    grace: Duration,
}

impl Watch {
    fn run(self) {
        let status = self.wait_exit();
        if !self.wait_pipes() {
            return;
        }
        let tail = self
            .tail
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .text();
        match status.and_then(|status| exit_status(status, tail)) {
            Some(status) => {
                self.state.status(status);
                self.state.closed();
            }
            None => self.state.lost(),
        }
    }

    /// Waits for both pipes to end after the child exited. A descendant of `ssh` (a
    /// `ProxyCommand`) may hold them; what `ssh` wrote before it exited is in them already, so
    /// they are waited for up to `discovery.stderr_grace` only. The exec's deadline and cancel
    /// still hold in that wait: a cancel ends the exec as `Cancelled` at once, and a deadline
    /// that comes before the pipes end ends it as `TimedOut`, as while the child runs. `false`
    /// when the exec ended so.
    fn wait_pipes(&self) -> bool {
        let grace_end = Instant::now() + self.grace;
        let until = self.deadline.map_or(grace_end, |d| d.min(grace_end));
        loop {
            if self.cancel.as_ref().is_some_and(SshCancel::is_cancelled) {
                self.state.fail(ExecError::Cancelled);
                return false;
            }
            let now = Instant::now();
            if now >= until {
                break;
            }
            // Each reader holds a sender: the channel disconnects once both pipes ended.
            match self
                .readers_done
                .recv_timeout((until - now).min(self.poll_max))
            {
                Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return true,
            }
        }
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            self.state.fail(ExecError::TimedOut);
            return false;
        }
        true
    }

    /// Polls the child's exit (from `discovery.poll_min`, doubling up to `discovery.poll_max`)
    /// and ends it at the deadline, at the cancel, and once the exec ended on the app's side.
    /// `None` when the child's status could not be read.
    fn wait_exit(&self) -> Option<std::process::ExitStatus> {
        let mut nap = self.poll_min.min(self.poll_max);
        loop {
            if self.cancel.as_ref().is_some_and(SshCancel::is_cancelled) {
                self.state.fail(ExecError::Cancelled);
                self.running.kill();
            } else if self.deadline.is_some_and(|d| Instant::now() >= d) {
                self.state.fail(ExecError::TimedOut);
                self.running.kill();
            } else if self.state.ended() {
                self.running.kill();
            }
            let polled = self.running.child().try_wait();
            match polled {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {}
                Err(e) => {
                    tracing::debug!(target: LOG_TARGET, "exec: ssh try_wait failed: {e}");
                    self.running.kill();
                    self.running.reap();
                    return None;
                }
            }
            // Cut to the deadline while it is ahead; past it the child is already told to end.
            let sleep = match self
                .deadline
                .map(|d| d.saturating_duration_since(Instant::now()))
            {
                Some(left) if !left.is_zero() => nap.min(left),
                _ => nap,
            };
            std::thread::sleep(sleep);
            nap = (nap * 2).min(self.poll_max);
        }
    }
}

/// How the exec ended, from the exit of `ssh`. 255 is the remote command's 255 or an error of
/// `ssh` itself; `ssh` does not pass on `exit-signal`, so a signal is 255 too. `None` for a
/// child that ended without an exit code (a signal on this side): it took the session with it
/// ([`ExitStatus::SessionLost`]).
fn exit_status(status: std::process::ExitStatus, stderr_tail: String) -> Option<ExitStatus> {
    match status.code()? {
        SSH_OWN_EXIT_CODE => Some(ExitStatus::Ambiguous255 { stderr_tail }),
        code => Some(ExitStatus::Code(code.cast_unsigned())),
    }
}

/// The input side of a system exec: the child's stdin pipe.
struct SystemControl {
    stdin: Mutex<Option<ChildStdin>>,
    running: Arc<Running>,
}

impl SystemControl {
    fn stdin(&self) -> MutexGuard<'_, Option<ChildStdin>> {
        self.stdin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl ExecControl for SystemControl {
    fn write(&self, data: &[u8]) -> io::Result<()> {
        match self.stdin().as_mut() {
            Some(pipe) => pipe.write_all(data),
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the remote command's input is closed",
            )),
        }
    }

    fn close_stdin(&self) -> io::Result<()> {
        // Closing the pipe is the `EOF`; `ssh` sends it on.
        drop(self.stdin().take());
        Ok(())
    }

    fn close(&self) {
        self.running.kill();
    }
}

#[cfg(all(test, unix))]
mod tests;
