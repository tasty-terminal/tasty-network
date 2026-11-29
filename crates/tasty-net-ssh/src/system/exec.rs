//! Remote commands over the system backend (docs/design/ssh-backends.md "시스템 ssh 백엔드:
//! 기능마다 자식 하나", "출력 상한과 세션 수신 루프"): one `ssh` child per command. Two threads
//! always read the child's stdout and stderr into the exec's [`ExecState`], whether the app
//! reads or not, and a third waits for the child, ends it at the deadline, the cancel or the
//! exec's end on the app's side, and records how it ended once the readers took what the child
//! wrote.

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
use crate::system::spawn::{SSH_OWN_EXIT_CODE, is_inherited_fd_state};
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
    exec_with(launcher, target, command, options, OutputPipes::open)
}

/// [`exec`] with the child's output pipes from `open_pipes` (given the read timeout).
fn exec_with(
    launcher: &SshLauncher,
    target: &SshTarget,
    command: &str,
    options: ExecOptions,
    open_pipes: impl FnOnce(Duration) -> io::Result<OutputPipes>,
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
        if is_inherited_fd_state(&name) {
            tracing::debug!(
                target: LOG_TARGET,
                "exec: the variable {name:?} is neither given to ssh nor sent (an sshd session's descriptor state)"
            );
            continue;
        }
        send_env.push("-o".to_string());
        send_env.push(format!("SendEnv={name}"));
        child_env.push((name, value));
    }
    // The pipes and the command take a while (on Windows two named pipes, their files and
    // polls): a deadline or a cancel that came meanwhile goes before a failure of the pipes,
    // and is seen once more right before the child starts.
    let pipes = match open_pipes(settings.poll_max()) {
        Ok(pipes) => pipes,
        Err(e) => {
            return Err(stopped(&cancel).unwrap_or_else(|| {
                ExecError::Backend(SshBackendError::Session {
                    detail: format!("the output pipes did not open: {e}"),
                })
            }));
        }
    };
    let mut cmd = launcher.command(target, &forced, &send_env, &["--", command]);
    cmd.envs(child_env)
        .stdin(if close_stdin {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(pipes.stdout)
        .stderr(pipes.stderr);
    if let Some(e) = stopped(&cancel) {
        return Err(e);
    }
    let mut child = launcher
        .spawn_hook()
        .spawn(cmd)
        .map_err(|e| SshBackendError::Session {
            detail: format!("ssh did not start: {e}"),
        })?;
    let stdin = child.stdin.take();
    let (stdout, stderr) = pipes.ours;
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
    #[cfg(test)]
    tests::LAST_FLOW.with(|last| *last.borrow_mut() = Some(Arc::clone(&flow)));
    let (done, readers_done) = mpsc::channel();
    for (pipe, stream) in [(stdout, ExecStream::Stdout), (stderr, ExecStream::Stderr)] {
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
    /// The ends this side reads.
    ours: (Box<dyn OutputRead>, Box<dyn OutputRead>),
}

/// The end of one output of the child on this side. A read gives up with `WouldBlock` or
/// `TimedOut` once nothing came for its read timeout (`discovery.poll_max`), so a reader can
/// tell that nothing is left of what `ssh` wrote once it exited although a descendant still
/// holds the other end ([`Flow`]).
trait OutputRead: Read + Send {
    /// Takes the read timeout away once the exec's end is settled, so a reader that reads on
    /// to the pipe's end sleeps in its read instead of waking every `discovery.poll_max`.
    fn settle(&mut self) -> io::Result<()>;
}

#[cfg(unix)]
impl OutputRead for std::os::unix::net::UnixStream {
    fn settle(&mut self) -> io::Result<()> {
        self.set_read_timeout(None)
    }
}

impl OutputPipes {
    fn open(read_timeout: Duration) -> io::Result<Self> {
        let (out, stdout) = output_pair(read_timeout)?;
        let (err, stderr) = output_pair(read_timeout)?;
        Ok(Self {
            stdout,
            stderr,
            ours: (out, err),
        })
    }
}

/// One output of the child: this side's end, with `read_timeout`, and the child's. A socket
/// pair rather than a pipe, as a pipe has no read timeout.
#[cfg(unix)]
fn output_pair(read_timeout: Duration) -> io::Result<(Box<dyn OutputRead>, Stdio)> {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    let (ours, theirs) = UnixStream::pair()?;
    ours.set_read_timeout(Some(read_timeout))?;
    Ok((Box::new(ours), Stdio::from(OwnedFd::from(theirs))))
}

/// One output of the child: a named pipe, as std makes for `Stdio::piped`. The child's end is
/// a plain file handle opened on the pipe's name. This side's end is mio's overlapped pipe with
/// a poll of its own ([`PipeEnd`]), as a std pipe read has no timeout.
///
/// What the pipe keeps out: mio makes the first instance of the name (a name taken already
/// fails) with the default security and no limit on instances, and does not reject remote
/// clients. A client of another user or of another machine that opens the name first takes
/// the one instance, so the open here or the connect fails and the exec does not start. A
/// process of the same user or an administrator may make another instance of the name and
/// take the child's output; such a process can work on this process already, so that is not
/// kept out. The child's end is opened with the server's impersonation at identification
/// only, so a server that is not this one cannot act as this process.
#[cfg(windows)]
fn output_pair(read_timeout: Duration) -> io::Result<(Box<dyn OutputRead>, Stdio)> {
    use std::hash::{BuildHasher, Hasher};
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};
    // A name no other pipe has: the process and a random number.
    let name = format!(
        r"\\.\pipe\tasty-net-ssh-exec-{}-{:016x}",
        std::process::id(),
        std::hash::RandomState::new().build_hasher().finish()
    );
    let mut pipe = mio::windows::NamedPipe::new(&name)?;
    let theirs = std::fs::OpenOptions::new()
        .write(true)
        .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
        .open(&name)?;
    let poll = mio::Poll::new()?;
    poll.registry()
        .register(&mut pipe, mio::Token(0), mio::Interest::READABLE)?;
    // The child opened its end already, so this is the connect `Ok` says happened.
    match pipe.connect() {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            return Err(io::Error::other("the output pipe did not connect at once"));
        }
        Err(e) => return Err(e),
    }
    let ours = PipeEnd {
        pipe,
        poll,
        events: mio::Events::with_capacity(1),
        timeout: Some(read_timeout),
    };
    Ok((Box::new(ours), Stdio::from(theirs)))
}

/// This side's end of a named pipe of the child's output, read with a timeout. mio keeps one
/// overlapped read in flight: the system completes it as soon as the pipe holds a byte, whether
/// this thread runs or not, and queues its completion for the poll. So a poll that ran to the
/// end of the timeout and took nothing means the pipe held nothing in that time, as a socket's
/// read timeout does on Unix. A read gives up only after such a poll, never on the clock alone:
/// a thread put aside past the end may not have taken a completion that was waiting.
#[cfg(windows)]
struct PipeEnd {
    pipe: mio::windows::NamedPipe,
    poll: mio::Poll,
    events: mio::Events,
    /// The read timeout; `None` once settled.
    timeout: Option<Duration>,
}

#[cfg(windows)]
impl Read for PipeEnd {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let end = self.timeout.map(|t| Instant::now() + t);
        loop {
            match self.pipe.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                // The end of the pipe comes as `Ok(0)`.
                done => return done,
            }
            // A read in flight and nothing read: wait for its completion up to the end. A poll
            // that comes back early (with nothing, or with another event) waits again; one
            // that ran to the end and took nothing ends the read. The read above came after
            // that poll, so nothing it took is left unread.
            let left = end.map(|end| end.saturating_duration_since(Instant::now()));
            self.poll.poll(&mut self.events, left)?;
            if self.events.is_empty() && end.is_some_and(|end| Instant::now() >= end) {
                match self.pipe.read(buf) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    done => return done,
                }
            }
        }
    }
}

#[cfg(windows)]
impl OutputRead for PipeEnd {
    fn settle(&mut self) -> io::Result<()> {
        self.timeout = None;
        Ok(())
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
    /// The pipe ended (or could not be read on, which ends the exec as an error).
    closed: AtomicBool,
    /// A read that began after the exit found nothing for a whole read timeout: all `ssh`
    /// wrote on this pipe was read, and what comes now is a descendant's.
    drained: AtomicBool,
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
    fn look(&self) -> Look {
        let closed = self.closed();
        let drained = self.drained();
        Look {
            closed,
            drained,
            now: Instant::now(),
        }
    }

    fn closed(&self) -> bool {
        self.stdout.is_closed() && self.stderr.is_closed()
    }

    fn drained(&self) -> bool {
        self.stdout.is_drained() && self.stderr.is_drained()
    }
}

/// One look of the waiting thread at the readers ([`Flow::look`]).
struct Look {
    /// Both pipes ended.
    closed: bool,
    /// Each pipe ended or gave all `ssh` wrote.
    drained: bool,
    /// The time read after all of it.
    now: Instant,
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
                // Not the pipe's end (that is `Ok(0)`, a broken pipe on Windows too): what is
                // left in it is lost, so the exec ends as an error instead of as all that came.
                Err(e) => {
                    self.state
                        .fail(ExecError::Backend(SshBackendError::Session {
                            detail: format!(
                                "reading the ssh {} failed, so its output is not whole: {e}",
                                self.stream.name()
                            ),
                        }));
                    self.running.kill();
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
    fn wait_pipes(&self) -> bool {
        self.flow.exited.store(true, Ordering::Release);
        let grace_end = Instant::now() + self.grace;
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

#[cfg(test)]
mod tests;
