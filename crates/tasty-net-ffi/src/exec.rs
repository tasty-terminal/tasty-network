//! Remote commands over SSH (android #3, docs/design/mobile.md "바인딩 API (2단계, SSH)").
//!
//! An [`ExecChannel`] reads the command's output on one thread while another writes its stdin
//! or closes it: reads go through the exec, writes through its input handle and the close
//! through its closer, each with its own lock.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tasty_net_ssh::{
    ExecCloser, ExecError, ExecEvent, ExecOutput, ExecStdinHandle, ExecStream, ExitStatus, SshExec,
};

use crate::records::SshBackendKindRecord;
use crate::ssh_error::SshFailure;

/// One environment variable for a remote command.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EnvVar {
    /// The name.
    pub name: String,
    /// The value.
    pub value: String,
}

/// The options of [`TastyNet::ssh_exec`](crate::TastyNet::ssh_exec) (`ExecOptions`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ExecOptionsInput {
    /// Environment variables for the command; the server may refuse them (sshd `AcceptEnv`),
    /// which is no error.
    pub env: Vec<EnvVar>,
    /// Ends the command's stdin as soon as it starts.
    pub close_stdin: bool,
    /// When the exec ends at the latest, from the call, its connection included; past it the
    /// exec ends with `TimedOut`. None, or a time too far to represent, is no deadline.
    pub deadline: Option<Duration>,
}

/// The time `deadline` from now; none when it cannot be represented (no deadline, as the core
/// does for a timeout).
pub(crate) fn deadline_of(deadline: Option<Duration>) -> Option<Instant> {
    deadline.and_then(|d| Instant::now().checked_add(d))
}

/// An output stream of a command (`ExecStream`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
#[non_exhaustive]
pub enum ExecStreamKind {
    /// Its stdout.
    Stdout,
    /// Its stderr.
    Stderr,
}

impl From<ExecStream> for ExecStreamKind {
    fn from(stream: ExecStream) -> Self {
        match stream {
            ExecStream::Stdout => Self::Stdout,
            ExecStream::Stderr => Self::Stderr,
        }
    }
}

/// How the command ended (`ExitStatus`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
#[non_exhaustive]
pub enum ExitRecord {
    /// It exited with this code.
    Code {
        /// The code.
        code: u32,
    },
    /// A signal ended it.
    Signal {
        /// The signal's name without `SIG` (`TERM`).
        name: String,
        /// Whether it dumped core.
        core_dumped: bool,
        /// The server's message.
        message: String,
    },
    /// The system `ssh` exited with 255 (workspace builds only).
    Ambiguous255 {
        /// The end of its stderr, as the remote side wrote it.
        stderr_tail: String,
    },
    /// The SSH session ended before the command did.
    SessionLost,
    /// The server closed the channel without a status.
    NoStatus,
}

impl From<&ExitStatus> for ExitRecord {
    fn from(status: &ExitStatus) -> Self {
        match status {
            ExitStatus::Code(code) => Self::Code { code: *code },
            ExitStatus::Signal {
                name,
                core_dumped,
                message,
            } => Self::Signal {
                name: name.clone(),
                core_dumped: *core_dumped,
                message: message.clone(),
            },
            ExitStatus::Ambiguous255 { stderr_tail } => Self::Ambiguous255 {
                stderr_tail: stderr_tail.clone(),
            },
            ExitStatus::SessionLost => Self::SessionLost,
            ExitStatus::NoStatus => Self::NoStatus,
        }
    }
}

/// One piece of what the command gave, in the order it came (`ExecEvent`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
#[non_exhaustive]
pub enum ExecEventRecord {
    /// Output on stdout.
    Stdout {
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// Output on stderr.
    Stderr {
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// The command ended; given again on every later call.
    Exit {
        /// How.
        status: ExitRecord,
    },
}

impl From<ExecEvent> for ExecEventRecord {
    fn from(event: ExecEvent) -> Self {
        match event {
            ExecEvent::Stdout(bytes) => Self::Stdout { bytes },
            ExecEvent::Stderr(bytes) => Self::Stderr { bytes },
            ExecEvent::Exit(status) => Self::Exit {
                status: ExitRecord::from(&status),
            },
        }
    }
}

/// The end of a command with the output left to read (`ExecOutput`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ExecOutputRecord {
    /// How it ended.
    pub status: ExitRecord,
    /// The stdout not read before.
    pub stdout: Vec<u8>,
    /// The stderr not read before.
    pub stderr: Vec<u8>,
}

impl From<ExecOutput> for ExecOutputRecord {
    fn from(output: ExecOutput) -> Self {
        Self {
            status: ExitRecord::from(&output.status),
            stdout: output.stdout,
            stderr: output.stderr,
        }
    }
}

/// Why a remote command did not start or did not end with a status (`ExecError`, and the
/// bindings' own cases).
#[uniffi::export(Display)]
#[derive(Debug, uniffi::Error)]
#[non_exhaustive]
pub enum ExecFailure {
    /// The command is empty.
    EmptyCommand,
    /// The resolution refused the target, the session or the channel did not open, or the
    /// server refused the command.
    Ssh {
        /// The SSH failure.
        failure: SshFailure,
    },
    /// The app left more than `exec.output_buffer` bytes of this stream unread.
    OutputLimitExceeded {
        /// The stream.
        stream: ExecStreamKind,
    },
    /// The deadline (or the timeout of [`ExecChannel::output`]) passed.
    TimedOut,
    /// The exec was cancelled ([`ExecChannel::force_close`], the `CancelHandle`).
    Cancelled,
    /// The channel carried nothing for the `ChannelTimeout` of the configuration.
    ChannelTimeout {
        /// The idle time.
        idle: Duration,
    },
    /// The stdin did not take the input: the command ended or its stdin was closed.
    StdinClosed {
        /// The I/O error's text.
        detail: String,
    },
    /// No SSH target is registered under this alias.
    UnknownSshTarget {
        /// The alias.
        alias: String,
    },
    /// The [`TastyNet`](crate::TastyNet) was made without SSH.
    NoSshSetup,
    /// [`ExecChannel::output`] already took the exec.
    AlreadyClosed,
    /// A failure this version does not know.
    Other {
        /// The core error's text.
        detail: String,
    },
}

impl From<&ExecError> for ExecFailure {
    fn from(e: &ExecError) -> Self {
        match e {
            ExecError::EmptyCommand => Self::EmptyCommand,
            ExecError::Backend(e) => Self::Ssh {
                failure: SshFailure::from(e),
            },
            ExecError::OutputLimitExceeded { stream } => Self::OutputLimitExceeded {
                stream: ExecStreamKind::from(*stream),
            },
            ExecError::TimedOut => Self::TimedOut,
            ExecError::Cancelled => Self::Cancelled,
            ExecError::ChannelTimeout { idle } => Self::ChannelTimeout { idle: *idle },
            other => Self::Other {
                detail: other.to_string(),
            },
        }
    }
}

impl fmt::Display for ExecFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyCommand => write!(f, "{}", ExecError::EmptyCommand),
            Self::Ssh { failure } => write!(f, "{failure}"),
            Self::OutputLimitExceeded { stream } => write!(
                f,
                "the remote command's {} went past exec.output_buffer unread",
                match stream {
                    ExecStreamKind::Stdout => ExecStream::Stdout.name(),
                    ExecStreamKind::Stderr => ExecStream::Stderr.name(),
                }
            ),
            Self::TimedOut => write!(f, "{}", ExecError::TimedOut),
            Self::Cancelled => write!(f, "{}", ExecError::Cancelled),
            Self::ChannelTimeout { idle } => {
                write!(f, "{}", ExecError::ChannelTimeout { idle: *idle })
            }
            Self::StdinClosed { .. } => f.write_str("the remote command's stdin is closed"),
            Self::UnknownSshTarget { alias } => {
                write!(f, "no SSH target is registered as {alias}")
            }
            Self::NoSshSetup => f.write_str("this TastyNet was made without SSH"),
            Self::AlreadyClosed => f.write_str("the object was closed"),
            Self::Other { detail } => f.write_str(detail),
        }
    }
}

impl std::error::Error for ExecFailure {}

/// A remote command started by [`TastyNet::ssh_exec`](crate::TastyNet::ssh_exec).
///
/// Its output is read with [`ExecChannel::next`], [`ExecChannel::wait`] or once with
/// [`ExecChannel::output`]; [`ExecChannel::write_stdin`], [`ExecChannel::close_stdin`] and
/// [`ExecChannel::force_close`] can be called from another thread meanwhile. The object holds
/// the SSH session until it is closed (`close()` in Kotlin, `use {}`), also after the command
/// ended; dropping it before the end ends the command.
#[derive(uniffi::Object)]
pub struct ExecChannel {
    exec: Mutex<Option<SshExec>>,
    /// Set once [`ExecChannel::output`] took the exec.
    taken: AtomicBool,
    stdin: ExecStdinHandle,
    closer: ExecCloser,
    backend: SshBackendKindRecord,
}

impl fmt::Debug for ExecChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecChannel")
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}

impl ExecChannel {
    pub(crate) fn new(exec: SshExec) -> Self {
        Self {
            stdin: exec.stdin_handle(),
            closer: exec.closer(),
            backend: SshBackendKindRecord::from(exec.backend()),
            exec: Mutex::new(Some(exec)),
            taken: AtomicBool::new(false),
        }
    }

    fn exec(&self) -> MutexGuard<'_, Option<SshExec>> {
        self.exec.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn open(&self) -> Result<(), ExecFailure> {
        if self.taken.load(Ordering::SeqCst) {
            Err(ExecFailure::AlreadyClosed)
        } else {
            Ok(())
        }
    }
}

#[uniffi::export]
impl ExecChannel {
    /// Sends SSH window-change on a PTY channel, independently of output reads.
    pub fn resize_pty(&self, cols: u32, rows: u32) -> Result<(), ExecFailure> {
        self.open()?;
        self.stdin
            .resize(cols, rows)
            .map_err(|e| ExecFailure::StdinClosed {
                detail: e.to_string(),
            })
    }

    /// Sends `bytes` to the command's stdin. Blocks until the channel takes them; fails with
    /// `StdinClosed` once the command ended or its stdin was closed.
    pub fn write_stdin(&self, bytes: Vec<u8>) -> Result<(), ExecFailure> {
        self.open()?;
        self.stdin
            .write(&bytes)
            .map_err(|e| ExecFailure::StdinClosed {
                detail: e.to_string(),
            })
    }

    /// Ends the command's stdin (`EOF`). A call that failed sent no `EOF` and can be made
    /// again.
    pub fn close_stdin(&self) -> Result<(), ExecFailure> {
        self.open()?;
        self.stdin
            .close_stdin()
            .map_err(|e| ExecFailure::StdinClosed {
                detail: e.to_string(),
            })
    }

    /// The next piece of output in the order it came, then the command's end (given again on
    /// every later call). None when `timeout` passed first; only this wait stops, the command
    /// goes on. A command that ended with an error gives the output kept so far, then the
    /// error.
    pub fn next(&self, timeout: Option<Duration>) -> Result<Option<ExecEventRecord>, ExecFailure> {
        self.open()?;
        let mut exec = self.exec();
        let exec = exec.as_mut().ok_or(ExecFailure::AlreadyClosed)?;
        exec.next_event(timeout)
            .map(|event| event.map(ExecEventRecord::from))
            .map_err(|e| ExecFailure::from(&e))
    }

    /// Waits for the command's end. None when `timeout` passed first; only this wait stops.
    /// Output not read stays to be read.
    pub fn wait(&self, timeout: Option<Duration>) -> Result<Option<ExitRecord>, ExecFailure> {
        self.open()?;
        let mut exec = self.exec();
        let exec = exec.as_mut().ok_or(ExecFailure::AlreadyClosed)?;
        exec.wait(timeout)
            .map(|status| status.as_ref().map(ExitRecord::from))
            .map_err(|e| ExecFailure::from(&e))
    }

    /// Waits for the command's end and gives it with the output not read before. When
    /// `timeout` passes first the command is ended and this fails with `TimedOut`. While it
    /// waits nothing is read, so each stream's output left must fit in `exec.output_buffer`.
    /// It can be called once: afterwards the other methods fail with `AlreadyClosed`, but
    /// [`ExecChannel::backend`] still answers and [`ExecChannel::force_close`] ends a wait of
    /// this call.
    pub fn output(&self, timeout: Option<Duration>) -> Result<ExecOutputRecord, ExecFailure> {
        self.taken.store(true, Ordering::SeqCst);
        let exec = self.exec().take().ok_or(ExecFailure::AlreadyClosed)?;
        exec.wait_with_output(timeout)
            .map(ExecOutputRecord::from)
            .map_err(|e| ExecFailure::from(&e))
    }

    /// Ends the command with `Cancelled` and closes its channel, unless it ended already. The
    /// `CancelHandle` given to `ssh_exec` is not touched.
    pub fn force_close(&self) {
        self.closer.cancel();
    }

    /// The backend that runs the command.
    pub fn backend(&self) -> SshBackendKindRecord {
        self.backend
    }
}
