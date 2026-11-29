//! Remote commands over the system backend (docs/design/ssh-backends.md "시스템 ssh 백엔드:
//! 기능마다 자식 하나", "출력 상한과 세션 수신 루프"): one `ssh` child per command. Two threads
//! always read the child's stdout and stderr into the exec's [`ExecState`], whether the app
//! reads or not, and a third waits for the child, ends it at the deadline, the cancel or the
//! exec's end on the app's side, and records how it ended once the readers took what the child
//! wrote.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::process::{Child, ChildStdin, Stdio};
#[cfg(not(unix))]
use std::sync::atomic::AtomicU64;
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
    let pipes = OutputPipes::open(settings.poll_max()).map_err(|e| SshBackendError::Session {
        detail: format!("the output pipes did not open: {e}"),
    })?;
    let mut cmd = launcher.command(target, &forced, &send_env, &["--", command]);
    cmd.envs(child_env)
        .stdin(if close_stdin {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(pipes.stdout)
        .stderr(pipes.stderr);
    let mut child = launcher
        .spawn_hook()
        .spawn(cmd)
        .map_err(|e| SshBackendError::Session {
            detail: format!("ssh did not start: {e}"),
        })?;
    let stdin = child.stdin.take();
    let (stdout, stderr) = match pipes.ours {
        Some((stdout, stderr)) => (Some(stdout), Some(stderr)),
        None => (
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn OutputRead>),
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn OutputRead>),
        ),
    };
    let running = Arc::new(Running {
        child: Mutex::new(child),
        killed: AtomicBool::new(false),
    });
    let state = ExecState::new(settings.exec_output_buffer());
    let tail = Arc::new(Mutex::new(Tail {
        bytes: VecDeque::new(),
        limit: settings.stderr_detail_limit(),
    }));
    let flow = Arc::new(Flow::default());
    let (done, readers_done) = mpsc::channel();
    for (pipe, stream) in [(stdout, ExecStream::Stdout), (stderr, ExecStream::Stderr)] {
        let Some(pipe) = pipe else {
            flow.pipe(stream).closed.store(true, Ordering::Release);
            continue;
        };
        let reader = Reader {
            stream,
            state: Arc::clone(&state),
            running: Arc::clone(&running),
            tail: (stream == ExecStream::Stderr).then(|| Arc::clone(&tail)),
            flow: Arc::clone(&flow),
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
        flow,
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

/// The ends of the child's stdout and stderr.
struct OutputPipes {
    stdout: Stdio,
    stderr: Stdio,
    /// The ends this side reads, when they are not the child's own pipes.
    ours: Option<(Box<dyn OutputRead>, Box<dyn OutputRead>)>,
}

/// The end of one output of the child on this side.
trait OutputRead: Read + Send {
    /// Takes the read timeout away once the exec's end is settled, so a reader that reads on
    /// to the pipe's end sleeps in its read instead of waking every `discovery.poll_max`.
    fn settle(&self) -> io::Result<()>;
}

#[cfg(unix)]
impl OutputRead for std::os::unix::net::UnixStream {
    fn settle(&self) -> io::Result<()> {
        self.set_read_timeout(None)
    }
}

/// The child's own pipes (not Unix) have no read timeout.
impl OutputRead for std::process::ChildStdout {
    fn settle(&self) -> io::Result<()> {
        Ok(())
    }
}

impl OutputRead for std::process::ChildStderr {
    fn settle(&self) -> io::Result<()> {
        Ok(())
    }
}

impl OutputPipes {
    /// Socket pairs rather than pipes: a read on this side gives up after `read_timeout`
    /// (`discovery.poll_max`), so a reader can tell that nothing is left of what `ssh` wrote
    /// once it exited although a descendant still holds the other end ([`Flow`]).
    #[cfg(unix)]
    fn open(read_timeout: Duration) -> io::Result<Self> {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        let pair = || -> io::Result<(Stdio, Box<dyn OutputRead>)> {
            let (ours, theirs) = UnixStream::pair()?;
            ours.set_read_timeout(Some(read_timeout))?;
            Ok((Stdio::from(OwnedFd::from(theirs)), Box::new(ours)))
        };
        let (stdout, out) = pair()?;
        let (stderr, err) = pair()?;
        Ok(Self {
            stdout,
            stderr,
            ours: Some((out, err)),
        })
    }

    /// The child's own pipes: a read waits until something comes, so the waiting thread
    /// judges by how long nothing came ([`Watch::wait_pipes`]).
    #[cfg(not(unix))]
    fn open(_read_timeout: Duration) -> io::Result<Self> {
        Ok(Self {
            stdout: Stdio::piped(),
            stderr: Stdio::piped(),
            ours: None,
        })
    }
}

/// Where the readers stand, for the waiting thread.
#[derive(Default)]
struct Flow {
    /// The waiting thread saw the child exit: all `ssh` wrote is in the pipes.
    exited: AtomicBool,
    stdout: PipeFlow,
    stderr: PipeFlow,
}

#[derive(Default)]
struct PipeFlow {
    /// The pipe ended (or could not be read on).
    closed: AtomicBool,
    /// A read that began after the exit found nothing for a whole read timeout: all `ssh`
    /// wrote on this pipe was read, and what comes now is a descendant's.
    drained: AtomicBool,
    /// The bytes read, for the waiting thread to see that output still comes.
    #[cfg(not(unix))]
    bytes: AtomicU64,
}

impl Flow {
    fn pipe(&self, stream: ExecStream) -> &PipeFlow {
        match stream {
            ExecStream::Stdout => &self.stdout,
            ExecStream::Stderr => &self.stderr,
        }
    }

    /// What the readers came to, and the time read after it: an end seen in it came before
    /// that time, so a deadline that passed by then is not missed for it.
    /// The byte counts (not Unix) come with the time read before them, which is as far as
    /// they show that nothing came.
    fn look(&self) -> Look {
        #[cfg(not(unix))]
        let bytes_at = Instant::now();
        #[cfg(not(unix))]
        let bytes = self.bytes();
        let closed = self.closed();
        let drained = self.drained();
        Look {
            closed,
            drained,
            #[cfg(not(unix))]
            bytes,
            #[cfg(not(unix))]
            bytes_at,
            now: Instant::now(),
        }
    }

    fn closed(&self) -> bool {
        self.stdout.is_closed() && self.stderr.is_closed()
    }

    fn drained(&self) -> bool {
        self.stdout.is_drained() && self.stderr.is_drained()
    }

    #[cfg(not(unix))]
    fn bytes(&self) -> (u64, u64) {
        (
            self.stdout.bytes.load(Ordering::Acquire),
            self.stderr.bytes.load(Ordering::Acquire),
        )
    }
}

/// One look of the waiting thread at the readers ([`Flow::look`]).
struct Look {
    /// Both pipes ended.
    closed: bool,
    /// Each pipe ended or gave all `ssh` wrote.
    drained: bool,
    /// The bytes read on each pipe.
    #[cfg(not(unix))]
    bytes: (u64, u64),
    /// The time read just before `bytes`.
    #[cfg(not(unix))]
    bytes_at: Instant,
    /// The time read after all of it.
    now: Instant,
}

/// How long nothing came on pipes without a read timeout (not Unix), from samples of both
/// byte counts: one quiet time for both pipes.
#[cfg(any(not(unix), test))]
struct Quiet {
    bytes: (u64, u64),
    since: Instant,
}

#[cfg(any(not(unix), test))]
impl Quiet {
    /// From `bytes`, read before `at`.
    fn new(bytes: (u64, u64), at: Instant) -> Self {
        Self { bytes, since: at }
    }

    /// Takes `bytes`, read after `before` and before `after`, and gives how long nothing came
    /// as far as it shows. A change starts the time again at `after`; an unchanged sample
    /// stands only up to `before`, as a byte may have come between the sample and `after`.
    fn sample(&mut self, bytes: (u64, u64), before: Instant, after: Instant) -> Duration {
        if bytes != self.bytes {
            // `before` comes before `after`, so this sample stands for no quiet time.
            (self.bytes, self.since) = (bytes, after);
        }
        before.saturating_duration_since(self.since)
    }
}

impl PipeFlow {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn is_drained(&self) -> bool {
        self.is_closed() || self.drained.load(Ordering::Acquire)
    }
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
    flow: Arc<Flow>,
    done: mpsc::Sender<()>,
}

impl Reader {
    /// Puts what comes in the exec's buffer. Past the output limit (or once the exec ended)
    /// the child is ended and the rest is read and dropped, so the child never blocks on it.
    fn run(self, mut pipe: Box<dyn OutputRead>) {
        let mut buf = [0u8; 8192];
        let flow = self.flow.pipe(self.stream);
        loop {
            // Loaded before the read: a read that times out began after the exit.
            let exited = self.flow.exited.load(Ordering::Acquire);
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    #[cfg(not(unix))]
                    flow.bytes.fetch_add(n as u64, Ordering::AcqRel);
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
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    if exited && !flow.drained.swap(true, Ordering::AcqRel) {
                        let _unwanted = self.done.send(());
                    }
                    // Past the exec's end nothing waits for this pipe any more: what comes is
                    // read and dropped to its end, without a timeout (once, as no read times out
                    // after it).
                    if self.state.ended()
                        && let Err(e) = pipe.settle()
                    {
                        tracing::debug!(
                            target: LOG_TARGET,
                            "exec: the ssh {} keeps its read timeout: {e}",
                            self.stream.name()
                        );
                    }
                }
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
        flow.closed.store(true, Ordering::Release);
        // The waiting thread may have stopped waiting for it.
        let _unwanted = self.done.send(());
    }
}

/// Waits for the child and records the exec's end.
struct Watch {
    running: Arc<Running>,
    state: Arc<ExecState>,
    tail: Arc<Mutex<Tail>>,
    flow: Arc<Flow>,
    /// A reader's pipe ended or was drained.
    readers_done: mpsc::Receiver<()>,
    deadline: Option<Instant>,
    cancel: Option<SshCancel>,
    poll_min: Duration,
    poll_max: Duration,
    /// `discovery.stderr_grace`: how long the pipes' end is waited for after the child exited,
    /// once what it wrote was read.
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
    /// `ProxyCommand`) may hold them. What `ssh` wrote before it exited is in them already and
    /// is always read: the wait ends only once each pipe ended or gave all of it
    /// ([`PipeFlow::drained`]), so output that keeps coming before a pipe's first drain keeps
    /// the exec open (the mark stays; what comes after it does not hold the end). Past that it
    /// waits for the pipes' end up to `discovery.stderr_grace` from the exit. The exec's
    /// deadline and cancel hold in all of it: a cancel ends the exec as `Cancelled` at once, a
    /// deadline that comes before ends it as `TimedOut`, as while the child runs, and so does
    /// the exec's end on the app's side. `false` when the exec ended so.
    ///
    /// Without a read timeout on the pipes (not Unix), both pipes count as drained together
    /// once nothing came on either for `discovery.stderr_grace`, and no less than
    /// `discovery.poll_max` (one quiet time over both byte counts): a reader that did not get
    /// to run for that long loses what was left (docs/design/ssh-backends.md "시스템 백엔드
    /// exec").
    fn wait_pipes(&self) -> bool {
        self.flow.exited.store(true, Ordering::Release);
        let grace_end = Instant::now() + self.grace;
        #[cfg(not(unix))]
        let mut quiet = {
            let bytes = self.flow.bytes();
            Quiet::new(bytes, Instant::now())
        };
        loop {
            if self.cancel.as_ref().is_some_and(SshCancel::is_cancelled) {
                self.state.fail(ExecError::Cancelled);
                return false;
            }
            // The deadline before the pipes' end: an end seen after it is `TimedOut`, as is a
            // drain or an exit seen after it.
            let look = self.flow.look();
            let now = look.now;
            if self.deadline.is_some_and(|d| now >= d) {
                self.state.fail(ExecError::TimedOut);
                return false;
            }
            if look.closed {
                return true;
            }
            if self.state.ended() {
                return false;
            }
            let drained = look.drained;
            // The quiet time and the grace by the time the byte counts stand for, not by the
            // later `now`.
            #[cfg(not(unix))]
            let drained = drained
                || (quiet.sample(look.bytes, look.bytes_at, now) >= self.grace.max(self.poll_max)
                    && look.bytes_at >= grace_end);
            if drained && now >= grace_end {
                return true;
            }
            let mut nap = self.poll_max;
            if drained {
                nap = nap.min(grace_end - now);
            }
            if let Some(d) = self.deadline {
                nap = nap.min(d - now);
            }
            // A reader's news or the nap's end. Readers that are gone marked their pipes
            // closed first, so the next turn ends.
            let _woken = self.readers_done.recv_timeout(nap);
        }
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
