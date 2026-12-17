//! Remote commands over SSH, the types both backends share (docs/design/ssh-backends.md "공개
//! API", "출력 상한과 세션 수신 루프"). A backend's exec fills an [`ExecState`] from its own
//! reader (the embedded backend's channel task, the system backend's pipe threads) and gives
//! the app an [`SshExec`] over it.

// A build without a backend has no exec to fill these.
#![cfg_attr(
    not(any(feature = "system-ssh", feature = "embedded-ssh")),
    allow(dead_code)
)]

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::backend::{SshBackendError, SshBackendKind};
use crate::cancel::SshCancel;

/// The options of one [`crate::SshConnector::exec`].
#[derive(Clone, Default)]
pub struct ExecOptions {
    /// Environment variables for the command. The embedded backend sends them as `env`
    /// requests after the ones of the configuration's `SetEnv` and `SendEnv`, so an option wins
    /// over a `SetEnv` of the same name. The system backend gives them to `ssh` by `SendEnv`
    /// and `ssh` sends the configuration's `SetEnv` after them, so there the `SetEnv` value
    /// wins. The server may refuse them (sshd `AcceptEnv`); a refused one is not an error, as
    /// with `ssh`. On Windows the system backend leaves out
    /// `c28fc6f98a2c44abbbd89d6a3037d0d9_POSIX_FD_STATE` (any ASCII case): it neither gives it
    /// to `ssh` nor sends it, because with it `ssh.exe` can fail to end
    /// (docs/design/ssh-backends.md "시스템 ssh 백엔드: 기능마다 자식 하나").
    pub env: Vec<(String, String)>,
    /// Ends the command's stdin as soon as it starts (the command reads no input).
    pub close_stdin: bool,
    /// When the exec ends at the latest, its connection included. Past it the channel is
    /// closed and the exec ends with [`ExecError::TimedOut`]. `None` is no deadline. The
    /// embedded backend leaves the time of answering a question while it connects out of it;
    /// the system backend measures wall time from the start of its `ssh`, the questions of
    /// `ssh` included.
    pub deadline: Option<Instant>,
    /// A cancel that ends the exec, its connection included, like [`SshExec::cancel`]: the
    /// exec ends with [`ExecError::Cancelled`].
    pub cancel: Option<SshCancel>,
}

impl fmt::Debug for ExecOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecOptions")
            .field("env", &self.env)
            .field("close_stdin", &self.close_stdin)
            .field("deadline", &self.deadline)
            .field("cancel", &self.cancel.is_some())
            .finish()
    }
}

/// One output stream of an exec.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExecStream {
    Stdout,
    Stderr,
}

impl ExecStream {
    /// `stdout` or `stderr`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

/// How the remote command ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitStatus {
    /// It exited with this code (`exit-status`).
    Code(u32),
    /// A signal ended it (`exit-signal`): the signal's name without `SIG` (`TERM`), whether
    /// it dumped core, and the server's message.
    Signal {
        name: String,
        core_dumped: bool,
        message: String,
    },
    /// The system `ssh` exited with 255, which the remote command's own 255 and an error of
    /// `ssh` itself both give; the end of its stderr comes with it.
    Ambiguous255 { stderr_tail: String },
    /// The SSH session ended before the command did.
    SessionLost,
    /// The server closed the channel without `exit-status` or `exit-signal` (RFC 4254 6.10
    /// has it send one, but does not require it).
    NoStatus,
}

impl ExitStatus {
    /// Whether the command exited with code 0.
    pub fn success(&self) -> bool {
        matches!(self, Self::Code(0))
    }
}

/// One piece of what the command gave, in the order it came ([`SshExec::next_event`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    /// The command ended; no output comes after it.
    Exit(ExitStatus),
}

/// The whole output and the end of a command ([`SshExec::wait_with_output`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Why an exec did not start or did not end with a status.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExecError {
    /// The command is empty. OpenSSH would open a shell then; this API opens none.
    EmptyCommand,
    /// The resolution refused the target, or the session or the channel did not open, or (on
    /// the embedded backend) the server refused the `exec` request. The system backend gives
    /// that refusal as the exit of its `ssh` ([`ExitStatus`]).
    Backend(SshBackendError),
    /// The app left more than `exec.output_buffer` bytes of this stream unread. The channel
    /// is closed; the bytes up to the limit can still be read.
    OutputLimitExceeded { stream: ExecStream },
    /// [`ExecOptions::deadline`] passed (or the timeout of [`SshExec::wait_with_output`]).
    TimedOut,
    /// [`SshExec::cancel`] or [`ExecOptions::cancel`].
    Cancelled,
    /// The channel carried no data for the `ChannelTimeout` of the configuration (its
    /// `session` value or `global`), and was closed.
    ChannelTimeout { idle: Duration },
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCommand => write!(f, "the remote command is empty"),
            Self::Backend(e) => write!(f, "{e}"),
            Self::OutputLimitExceeded { stream } => write!(
                f,
                "the remote command's {} went past exec.output_buffer unread",
                stream.name()
            ),
            Self::TimedOut => write!(f, "the remote command did not end in time"),
            Self::Cancelled => write!(f, "the remote command was cancelled"),
            Self::ChannelTimeout { idle } => write!(
                f,
                "the channel carried nothing for {idle:?} (ChannelTimeout) and was closed"
            ),
        }
    }
}

impl std::error::Error for ExecError {}

impl From<SshBackendError> for ExecError {
    fn from(e: SshBackendError) -> Self {
        Self::Backend(e)
    }
}

/// The input side a backend gives an [`SshExec`]: writes to the command's stdin and the ends
/// of the exec. Each call may block (the backend waits for its runtime).
pub(crate) trait ExecControl: Send + Sync {
    fn resize(&self, _cols: u32, _rows: u32) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no terminal on this channel",
        ))
    }
    /// Sends `data` to the command's stdin.
    fn write(&self, data: &[u8]) -> io::Result<()>;
    /// Ends the command's stdin (`EOF`).
    fn close_stdin(&self) -> io::Result<()>;
    /// Closes the channel without waiting. The exec's end is already recorded.
    fn close(&self);
}

/// What an exec gave so far, shared by the backend's reader and the [`SshExec`].
#[derive(Default)]
pub(crate) struct ExecState {
    inner: Mutex<Received>,
    changed: Condvar,
}

#[derive(Default)]
struct Received {
    /// Output not read yet, in the order it came.
    queue: VecDeque<(ExecStream, Vec<u8>)>,
    /// Bytes in `queue` per stream.
    unread: Unread,
    limit: usize,
    /// The `exit-status` or `exit-signal` the server sent.
    status: Option<ExitStatus>,
    /// The command's end, once the channel ended.
    end: Option<ExitStatus>,
    /// The error that ended the exec first.
    error: Option<ExecError>,
}

/// Unread bytes of each stream.
#[derive(Default)]
struct Unread {
    stdout: usize,
    stderr: usize,
}

impl Unread {
    fn of(&mut self, stream: ExecStream) -> &mut usize {
        match stream {
            ExecStream::Stdout => &mut self.stdout,
            ExecStream::Stderr => &mut self.stderr,
        }
    }
}

impl ExecState {
    /// A state whose streams each hold up to `limit` unread bytes.
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        let state = Self::default();
        lock(&state.inner).limit = limit;
        Arc::new(state)
    }

    /// Whether the exec has ended (a status or an error): the reader stops.
    pub(crate) fn ended(&self) -> bool {
        let r = lock(&self.inner);
        r.end.is_some() || r.error.is_some()
    }

    /// Adds output that came. Up to the limit of unread bytes it is kept; the first byte past
    /// it ends the exec with [`ExecError::OutputLimitExceeded`] and the part that fits is kept.
    /// Returns whether the exec goes on (the reader closes the channel when it does not).
    pub(crate) fn push(&self, stream: ExecStream, data: &[u8]) -> bool {
        let mut r = lock(&self.inner);
        if r.end.is_some() || r.error.is_some() {
            return false;
        }
        let room = r.limit.saturating_sub(*r.unread.of(stream));
        let kept = &data[..data.len().min(room)];
        if !kept.is_empty() {
            *r.unread.of(stream) += kept.len();
            r.queue.push_back((stream, kept.to_vec()));
        }
        let goes_on = data.len() <= room;
        if !goes_on {
            r.error = Some(ExecError::OutputLimitExceeded { stream });
        }
        drop(r);
        self.changed.notify_all();
        goes_on
    }

    /// The error that ended the exec, if one did.
    #[cfg(feature = "embedded-ssh")]
    pub(crate) fn error(&self) -> Option<ExecError> {
        lock(&self.inner).error.clone()
    }

    /// The `exit-status` or `exit-signal` of the command.
    pub(crate) fn status(&self, status: ExitStatus) {
        lock(&self.inner).status = Some(status);
    }

    /// The channel closed: the command's end is its status, or [`ExitStatus::NoStatus`].
    pub(crate) fn closed(&self) {
        let mut r = lock(&self.inner);
        if r.end.is_none() && r.error.is_none() {
            r.end = Some(r.status.take().unwrap_or(ExitStatus::NoStatus));
        }
        drop(r);
        self.changed.notify_all();
    }

    /// The session ended under the channel: [`ExitStatus::SessionLost`], unless the status
    /// came already.
    pub(crate) fn lost(&self) {
        let mut r = lock(&self.inner);
        if r.end.is_none() && r.error.is_none() {
            r.end = Some(r.status.take().unwrap_or(ExitStatus::SessionLost));
        }
        drop(r);
        self.changed.notify_all();
    }

    /// Ends the exec with `error` unless it ended already. Returns whether this ended it.
    pub(crate) fn fail(&self, error: ExecError) -> bool {
        let mut r = lock(&self.inner);
        let first = r.end.is_none() && r.error.is_none();
        if first {
            r.error = Some(error);
        }
        drop(r);
        self.changed.notify_all();
        first
    }

    /// Waits until `ready` gives a value or `until` passes (`None`: no end).
    fn wait_for<T>(
        &self,
        until: Option<Instant>,
        mut ready: impl FnMut(&mut Received) -> Option<T>,
    ) -> Option<T> {
        let mut r = lock(&self.inner);
        loop {
            if let Some(out) = ready(&mut r) {
                return Some(out);
            }
            match until {
                None => {
                    r = self
                        .changed
                        .wait(r)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                Some(until) => {
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return None;
                    }
                    r = self
                        .changed
                        .wait_timeout(r, left)
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .0;
                }
            }
        }
    }
}

/// The state behind its lock. A panic while it was held leaves whole values only (every change
/// is one assignment or one queue operation), so a poisoned lock is still read.
fn lock(m: &Mutex<Received>) -> MutexGuard<'_, Received> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Received {
    /// The next output piece, of `stream` only when given.
    fn take(&mut self, stream: Option<ExecStream>) -> Option<(ExecStream, Vec<u8>)> {
        let at = self
            .queue
            .iter()
            .position(|(s, _)| stream.is_none_or(|want| *s == want))?;
        let (s, data) = self.queue.remove(at)?;
        *self.unread.of(s) -= data.len();
        Some((s, data))
    }

    /// Reads the front of the next piece of `stream` into `buf`, leaving the rest of the piece
    /// where it is in the queue, so the order the output came in holds for later reads and
    /// events. `None` when no piece of `stream` waits.
    fn read_into(&mut self, stream: ExecStream, buf: &mut [u8]) -> Option<usize> {
        let at = self.queue.iter().position(|(s, _)| *s == stream)?;
        let (_, data) = self.queue.get_mut(at)?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        if n == data.len() {
            self.queue.remove(at);
        } else {
            data.drain(..n);
        }
        *self.unread.of(stream) -= n;
        Some(n)
    }

    /// The end of the exec once no output is left to read: its status, or its error.
    fn finished(&self) -> Option<Result<ExitStatus, ExecError>> {
        if !self.queue.is_empty() {
            return None;
        }
        self.outcome()
    }

    /// The end of the exec, read or not.
    fn outcome(&self) -> Option<Result<ExitStatus, ExecError>> {
        match (&self.error, &self.end) {
            (Some(e), _) => Some(Err(e.clone())),
            (None, Some(end)) => Some(Ok(end.clone())),
            (None, None) => None,
        }
    }
}

/// When a wait of `timeout` from now ends; `None` (no end) when that time cannot be
/// represented, as for `Duration::MAX`.
fn until(timeout: Duration) -> Option<Instant> {
    Instant::now().checked_add(timeout)
}

/// A remote command started by [`crate::SshConnector::exec`]. Dropping it closes the channel
/// (the command gets no more input and its output is dropped).
pub struct SshExec {
    /// The handle's place in the session list ([`crate::SshConnector::sessions`]). It goes
    /// first, so the handle count changes before the session it holds may close.
    listed: Option<crate::sessions::Listed>,
    state: Arc<ExecState>,
    control: Arc<dyn ExecControl>,
    backend: SshBackendKind,
    stdin: ExecStdin,
    stdout: ExecReader,
    stderr: ExecReader,
}

/// The input side of an exec, shared by [`SshExec::stdin`], [`SshExec::close_stdin`] and every
/// [`ExecStdinHandle`]: one lock puts their writes and the `EOF` in one order, as `&mut self`
/// does for the first two alone. Reading the output does not take it.
struct ExecInput {
    control: Arc<dyn ExecControl>,
    state: Arc<ExecState>,
    order: Mutex<()>,
}

impl ExecInput {
    fn order(&self) -> MutexGuard<'_, ()> {
        self.order.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self, data: &[u8]) -> io::Result<()> {
        let _order = self.order();
        if self.state.ended() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the remote command ended",
            ));
        }
        self.control.write(data)
    }

    fn close_stdin(&self) -> io::Result<()> {
        let _order = self.order();
        self.control.close_stdin()
    }
}

/// Ends the exec with [`ExecError::Cancelled`] and closes its channel, unless it ended already.
fn cancel(state: &ExecState, control: &dyn ExecControl) {
    if state.fail(ExecError::Cancelled) {
        control.close();
    }
}

/// The stdin of an [`SshExec`] for another thread ([`SshExec::stdin_handle`]): it writes and
/// ends the input while the exec's owner waits for output. Writes and the `EOF` through it,
/// through other handles and through the exec itself keep the order they were made in. It
/// holds the exec's session while it lives.
#[derive(Clone)]
pub struct ExecStdinHandle {
    input: Arc<ExecInput>,
}

impl fmt::Debug for ExecStdinHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecStdinHandle").finish_non_exhaustive()
    }
}

impl ExecStdinHandle {
    /// Resize a remote PTY while another thread is reading the shell output.
    pub fn resize(&self, cols: u32, rows: u32) -> io::Result<()> {
        let _order = self.input.order();
        if self.input.state.ended() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.input.control.resize(cols, rows)
    }

    /// Sends all of `data` to the command's stdin, as a write to [`SshExec::stdin`]: it blocks
    /// until the channel takes the data, and fails with `BrokenPipe` once the exec ended (or
    /// its stdin was closed).
    pub fn write(&self, data: &[u8]) -> io::Result<()> {
        self.input.write(data)
    }

    /// Ends the command's stdin, as [`SshExec::close_stdin`].
    pub fn close_stdin(&self) -> io::Result<()> {
        self.input.close_stdin()
    }
}

/// Ends an [`SshExec`] from another thread ([`SshExec::closer`]), as [`SshExec::cancel`]
/// does: a wait of the exec's owner ([`SshExec::wait_with_output`] included) wakes. An exec
/// that ended already keeps its end. It holds the exec's session while it lives.
#[derive(Clone)]
pub struct ExecCloser {
    state: Arc<ExecState>,
    control: Arc<dyn ExecControl>,
}

impl fmt::Debug for ExecCloser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecCloser").finish_non_exhaustive()
    }
}

impl ExecCloser {
    /// Ends the exec with [`ExecError::Cancelled`] and closes the channel, unless it ended
    /// already.
    pub fn cancel(&self) {
        cancel(&self.state, self.control.as_ref());
    }
}

impl fmt::Debug for SshExec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshExec")
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}

impl SshExec {
    pub(crate) fn new(
        state: Arc<ExecState>,
        control: Arc<dyn ExecControl>,
        backend: SshBackendKind,
    ) -> Self {
        Self {
            stdin: ExecStdin {
                input: Arc::new(ExecInput {
                    control: Arc::clone(&control),
                    state: Arc::clone(&state),
                    order: Mutex::new(()),
                }),
            },
            stdout: ExecReader {
                state: Arc::clone(&state),
                stream: ExecStream::Stdout,
            },
            stderr: ExecReader {
                state: Arc::clone(&state),
                stream: ExecStream::Stderr,
            },
            state,
            control,
            backend,
            listed: None,
        }
    }

    /// Counts the exec in the session list until it is dropped.
    pub(crate) fn listed(mut self, listed: crate::sessions::Listed) -> Self {
        self.listed = Some(listed);
        self
    }

    /// The backend that runs the command.
    pub fn backend(&self) -> SshBackendKind {
        self.backend
    }

    /// The command's stdin. A write blocks until the channel takes the data; once the exec
    /// ended (or its stdin was closed) it fails with `BrokenPipe`.
    pub fn stdin(&mut self) -> &mut (dyn io::Write + Send) {
        &mut self.stdin
    }

    /// Ends the command's stdin (`EOF`); later writes fail. A call that failed sent no `EOF`
    /// and can be made again.
    pub fn close_stdin(&mut self) -> io::Result<()> {
        self.stdin.input.close_stdin()
    }

    /// A handle that writes and ends the command's stdin from another thread, in one order with
    /// [`Self::stdin`] and [`Self::close_stdin`].
    pub fn stdin_handle(&self) -> ExecStdinHandle {
        ExecStdinHandle {
            input: Arc::clone(&self.stdin.input),
        }
    }

    /// A handle that ends the exec from another thread, as [`Self::cancel`].
    pub fn closer(&self) -> ExecCloser {
        ExecCloser {
            state: Arc::clone(&self.state),
            control: Arc::clone(&self.control),
        }
    }

    /// The command's stdout. A read gives the bytes that came and blocks until more come; it
    /// gives `Ok(0)` once the command ended and everything was read. After an exec that
    /// ended with an error, the bytes kept so far are still given first, then the error
    /// ([`ExecError`] inside the `io::Error`).
    pub fn stdout(&mut self) -> &mut (dyn io::Read + Send) {
        &mut self.stdout
    }

    /// The command's stderr, read as [`Self::stdout`].
    pub fn stderr(&mut self) -> &mut (dyn io::Read + Send) {
        &mut self.stderr
    }

    /// The next piece of output in the order it came, then the command's end
    /// ([`ExecEvent::Exit`], given again on every later call). `Ok(None)` when `timeout` passed
    /// first (`None`: no timeout, as is one too far to represent); the exec goes on. An exec
    /// that ended with an error gives the output kept so far, then the error on this and
    /// every later call.
    pub fn next_event(
        &mut self,
        timeout: Option<Duration>,
    ) -> Result<Option<ExecEvent>, ExecError> {
        let until = timeout.and_then(until);
        let got = self.state.wait_for(until, |r| {
            if let Some((stream, data)) = r.take(None) {
                return Some(Ok(match stream {
                    ExecStream::Stdout => ExecEvent::Stdout(data),
                    ExecStream::Stderr => ExecEvent::Stderr(data),
                }));
            }
            r.finished().map(|end| end.map(ExecEvent::Exit))
        });
        got.transpose()
    }

    /// Waits for the command's end. `Ok(None)` when `timeout` passed first (`None`: no
    /// timeout, as is one too far to represent): only the wait stops, the exec goes on. Output not read stays to be read
    /// after the end. An exec that ended with an error gives it at once, unread output or not.
    pub fn wait(&mut self, timeout: Option<Duration>) -> Result<Option<ExitStatus>, ExecError> {
        let until = timeout.and_then(until);
        self.state.wait_for(until, |r| r.outcome()).transpose()
    }

    /// Waits for the command's end and gives it with all its output. When `timeout` passes
    /// first (`None`: no timeout) the channel is closed and it ends with
    /// [`ExecError::TimedOut`]. Each stream holds at most `exec.output_buffer` bytes here too.
    pub fn wait_with_output(mut self, timeout: Option<Duration>) -> Result<ExecOutput, ExecError> {
        let Some(status) = self.wait(timeout)? else {
            self.state.fail(ExecError::TimedOut);
            self.control.close();
            return Err(ExecError::TimedOut);
        };
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let mut r = lock(&self.state.inner);
        while let Some((stream, data)) = r.take(None) {
            match stream {
                ExecStream::Stdout => stdout.extend_from_slice(&data),
                ExecStream::Stderr => stderr.extend_from_slice(&data),
            }
        }
        Ok(ExecOutput {
            status,
            stdout,
            stderr,
        })
    }

    /// Ends the exec with [`ExecError::Cancelled`] and closes the channel, unless it ended
    /// already.
    pub fn cancel(&self) {
        cancel(&self.state, self.control.as_ref());
    }
}

impl Drop for SshExec {
    fn drop(&mut self) {
        if self.state.fail(ExecError::Cancelled) {
            self.control.close();
        }
    }
}

/// [`SshExec::stdin`].
struct ExecStdin {
    input: Arc<ExecInput>,
}

impl io::Write for ExecStdin {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.input.write(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// [`SshExec::stdout`], [`SshExec::stderr`].
struct ExecReader {
    state: Arc<ExecState>,
    stream: ExecStream,
}

impl io::Read for ExecReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let stream = self.stream;
        let got = self.state.wait_for(None, |r| {
            if let Some(n) = r.read_into(stream, buf) {
                return Some(Ok(n));
            }
            r.outcome().map(|end| match end {
                Ok(_) => Ok(0),
                Err(e) => Err(io::Error::other(e)),
            })
        });
        got.unwrap_or(Ok(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A control that records nothing: these tests look at the state only.
    struct Quiet;

    impl ExecControl for Quiet {
        fn write(&self, _data: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn close_stdin(&self) -> io::Result<()> {
            Ok(())
        }
        fn close(&self) {}
    }

    fn exec_over(state: &Arc<ExecState>) -> SshExec {
        SshExec::new(Arc::clone(state), Arc::new(Quiet), SshBackendKind::Embedded)
    }

    #[test]
    fn output_of_exactly_the_limit_succeeds() {
        let state = ExecState::new(8);
        assert!(state.push(ExecStream::Stdout, b"0123"));
        assert!(state.push(ExecStream::Stdout, b"4567"));
        assert!(state.push(ExecStream::Stderr, b"abcdefgh"));
        state.status(ExitStatus::Code(0));
        state.closed();
        let out = exec_over(&state).wait_with_output(None).unwrap();
        assert_eq!(out.status, ExitStatus::Code(0));
        assert_eq!(out.stdout, b"01234567");
        assert_eq!(out.stderr, b"abcdefgh");
    }

    #[test]
    fn the_first_byte_past_the_limit_ends_the_exec_after_the_kept_bytes_are_read() {
        for stream in [ExecStream::Stdout, ExecStream::Stderr] {
            let state = ExecState::new(4);
            assert!(state.push(stream, b"012"));
            assert!(!state.push(stream, b"345"));
            // Later output and the status do not change the end.
            assert!(!state.push(stream, b"6"));
            state.status(ExitStatus::Code(0));
            state.closed();
            let mut exec = exec_over(&state);
            let over = ExecError::OutputLimitExceeded { stream };
            assert_eq!(exec.wait(None), Err(over.clone()));
            let reader = match stream {
                ExecStream::Stdout => exec.stdout(),
                ExecStream::Stderr => exec.stderr(),
            };
            let (mut kept, mut buf) = (Vec::new(), [0u8; 16]);
            let e = loop {
                match reader.read(&mut buf) {
                    Ok(n) => kept.extend_from_slice(&buf[..n]),
                    Err(e) => break e,
                }
            };
            assert_eq!(kept, b"0123");
            let inner = e.get_ref().and_then(|e| e.downcast_ref::<ExecError>());
            assert_eq!(inner, Some(&over));
        }
    }

    #[test]
    fn unread_output_of_one_stream_does_not_count_for_the_other() {
        let state = ExecState::new(4);
        assert!(state.push(ExecStream::Stdout, b"0123"));
        assert!(state.push(ExecStream::Stderr, b"0123"));
        assert!(!state.push(ExecStream::Stderr, b"4"));
    }

    #[test]
    fn read_bytes_make_room_again() {
        let state = ExecState::new(4);
        let mut exec = exec_over(&state);
        assert!(state.push(ExecStream::Stdout, b"0123"));
        let mut two = [0u8; 2];
        exec.stdout().read_exact(&mut two).unwrap();
        assert_eq!(&two, b"01");
        assert!(state.push(ExecStream::Stdout, b"45"));
        let mut rest = [0u8; 4];
        exec.stdout().read_exact(&mut rest).unwrap();
        assert_eq!(&rest, b"2345");
    }

    #[test]
    fn events_come_in_order_and_the_exit_repeats() {
        let state = ExecState::new(16);
        let mut exec = exec_over(&state);
        assert_eq!(exec.next_event(Some(Duration::from_millis(10))), Ok(None));
        assert!(state.push(ExecStream::Stderr, b"e"));
        assert!(state.push(ExecStream::Stdout, b"o"));
        state.status(ExitStatus::Code(3));
        state.closed();
        assert_eq!(
            exec.next_event(None),
            Ok(Some(ExecEvent::Stderr(b"e".to_vec())))
        );
        assert_eq!(
            exec.next_event(None),
            Ok(Some(ExecEvent::Stdout(b"o".to_vec())))
        );
        let exit = Ok(Some(ExecEvent::Exit(ExitStatus::Code(3))));
        assert_eq!(exec.next_event(None), exit);
        assert_eq!(exec.next_event(None), exit);
    }

    #[test]
    fn an_exec_that_ended_with_an_error_gives_its_pieces_then_the_error() {
        let state = ExecState::new(4);
        assert!(state.push(ExecStream::Stdout, b"ab"));
        assert!(state.push(ExecStream::Stderr, b"e"));
        // Two more bytes fit; the third ends the exec.
        assert!(!state.push(ExecStream::Stdout, b"cde"));
        let mut exec = exec_over(&state);
        for piece in [
            ExecEvent::Stdout(b"ab".to_vec()),
            ExecEvent::Stderr(b"e".to_vec()),
            ExecEvent::Stdout(b"cd".to_vec()),
        ] {
            assert_eq!(exec.next_event(None), Ok(Some(piece)));
        }
        let over = ExecError::OutputLimitExceeded {
            stream: ExecStream::Stdout,
        };
        assert_eq!(exec.next_event(None), Err(over.clone()));
        assert_eq!(exec.next_event(None), Err(over));
    }

    #[test]
    fn a_partial_read_keeps_the_rest_of_its_piece_in_its_place() {
        let state = ExecState::new(16);
        assert!(state.push(ExecStream::Stdout, b"ab"));
        assert!(state.push(ExecStream::Stderr, b"X"));
        assert!(state.push(ExecStream::Stdout, b"c"));
        state.status(ExitStatus::Code(0));
        state.closed();
        let mut exec = exec_over(&state);
        let mut one = [0u8; 1];
        assert_eq!(exec.stdout().read(&mut one).unwrap(), 1);
        assert_eq!(&one, b"a");
        for piece in [
            ExecEvent::Stdout(b"b".to_vec()),
            ExecEvent::Stderr(b"X".to_vec()),
            ExecEvent::Stdout(b"c".to_vec()),
            ExecEvent::Exit(ExitStatus::Code(0)),
        ] {
            assert_eq!(exec.next_event(None), Ok(Some(piece)));
        }
    }

    #[test]
    fn a_timeout_too_far_to_represent_waits_without_end() {
        let state = ExecState::new(16);
        assert!(state.push(ExecStream::Stdout, b"o"));
        state.status(ExitStatus::Code(0));
        state.closed();
        let mut exec = exec_over(&state);
        assert_eq!(
            exec.next_event(Some(Duration::MAX)),
            Ok(Some(ExecEvent::Stdout(b"o".to_vec())))
        );
        assert_eq!(
            exec.wait(Some(Duration::MAX)),
            Ok(Some(ExitStatus::Code(0)))
        );
        let out = exec.wait_with_output(Some(Duration::MAX)).expect("the end");
        assert_eq!(out.status, ExitStatus::Code(0));
    }

    #[test]
    fn a_wait_that_times_out_leaves_the_exec_running() {
        let state = ExecState::new(16);
        let mut exec = exec_over(&state);
        assert_eq!(exec.wait(Some(Duration::from_millis(10))), Ok(None));
        assert!(!state.ended());
        state.lost();
        assert_eq!(exec.wait(None), Ok(Some(ExitStatus::SessionLost)));
    }

    /// A control that logs each call; a write waits `write_pause` between its start and its end,
    /// and tells `started`, when there is one, that it started (its "write" is logged).
    #[derive(Default)]
    struct Log {
        calls: Mutex<Vec<String>>,
        write_pause: Duration,
        started: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    }

    impl Log {
        fn push(&self, call: String) {
            self.calls.lock().unwrap().push(call);
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl ExecControl for Log {
        fn write(&self, data: &[u8]) -> io::Result<()> {
            let data = String::from_utf8_lossy(data);
            self.push(format!("write {data}"));
            if let Some(started) = &*self.started.lock().unwrap() {
                started.send(()).expect("the test waits for the write");
            }
            std::thread::sleep(self.write_pause);
            self.push(format!("wrote {data}"));
            Ok(())
        }
        fn close_stdin(&self) -> io::Result<()> {
            self.push("eof".to_string());
            Ok(())
        }
        fn close(&self) {
            self.push("close".to_string());
        }
    }

    fn exec_logged(state: &Arc<ExecState>, log: &Arc<Log>) -> SshExec {
        let control: Arc<dyn ExecControl> = log.clone();
        SshExec::new(Arc::clone(state), control, SshBackendKind::Embedded)
    }

    #[test]
    fn a_handle_writes_while_another_thread_waits_for_output() {
        let state = ExecState::new(16);
        let log = Arc::new(Log::default());
        let mut exec = exec_logged(&state, &log);
        let stdin = exec.stdin_handle();
        // The reader hands the exec back, so its drop (which closes the channel) comes after the
        // log is read.
        let reader = std::thread::spawn(move || (exec.next_event(None), exec));
        std::thread::sleep(Duration::from_millis(20));
        stdin.write(b"a").expect("write");
        stdin.close_stdin().expect("eof");
        assert!(!reader.is_finished());
        state.push(ExecStream::Stdout, b"out");
        let (event, exec) = reader.join().expect("reader");
        assert_eq!(event, Ok(Some(ExecEvent::Stdout(b"out".to_vec()))));
        assert_eq!(log.calls(), ["write a", "wrote a", "eof"]);
        drop(exec);
        assert_eq!(log.calls(), ["write a", "wrote a", "eof", "close"]);
    }

    #[test]
    fn writes_and_the_eof_of_handles_and_the_exec_keep_one_order() {
        let state = ExecState::new(16);
        let (started, write_started) = std::sync::mpsc::channel();
        let log = Arc::new(Log {
            write_pause: Duration::from_millis(50),
            started: Mutex::new(Some(started)),
            ..Log::default()
        });
        let mut exec = exec_logged(&state, &log);
        let first = exec.stdin_handle();
        let writer = std::thread::spawn(move || first.write(b"a"));
        write_started.recv().expect("the write of a started");
        // The write of `a` is under way: the EOF waits for it.
        exec.stdin_handle().close_stdin().expect("eof");
        writer.join().expect("writer").expect("write");
        assert_eq!(log.calls(), ["write a", "wrote a", "eof"]);

        let second = exec.stdin_handle();
        let writer = std::thread::spawn(move || second.write(b"b"));
        write_started.recv().expect("the write of b started");
        exec.close_stdin().expect("eof");
        writer.join().expect("writer").expect("write");
        io::Write::write_all(exec.stdin(), b"c").expect("write");
        assert_eq!(
            log.calls()[3..],
            ["write b", "wrote b", "eof", "write c", "wrote c"]
        );
    }

    #[test]
    fn the_closer_wakes_a_wait_for_the_whole_output() {
        let state = ExecState::new(16);
        let log = Arc::new(Log::default());
        let exec = exec_logged(&state, &log);
        let closer = exec.closer();
        let waiter = std::thread::spawn(move || exec.wait_with_output(None));
        std::thread::sleep(Duration::from_millis(20));
        closer.cancel();
        assert_eq!(waiter.join().expect("waiter"), Err(ExecError::Cancelled));
        assert_eq!(log.calls(), ["close"]);
        assert!(
            exec_logged(&state, &log)
                .stdin_handle()
                .write(b"x")
                .is_err()
        );
    }

    #[test]
    fn the_closer_leaves_an_ended_exec_as_it_ended() {
        let state = ExecState::new(16);
        let log = Arc::new(Log::default());
        let mut exec = exec_logged(&state, &log);
        state.status(ExitStatus::Code(0));
        state.closed();
        exec.closer().cancel();
        assert!(log.calls().is_empty());
        assert_eq!(exec.wait(None), Ok(Some(ExitStatus::Code(0))));
    }

    #[test]
    fn a_close_without_a_status_is_no_status_and_the_first_end_stays() {
        let state = ExecState::new(16);
        state.closed();
        assert!(!state.fail(ExecError::Cancelled));
        assert_eq!(exec_over(&state).wait(None), Ok(Some(ExitStatus::NoStatus)));
    }
}
