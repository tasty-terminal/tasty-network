//! The output ends of a system `ssh` child and their reading (docs/design/ssh-backends.md, the
//! system exec paragraph): this side's end of the child's stdout and of its stderr, read with
//! a timeout, and the reading that tells when all `ssh` wrote before it exited was read
//! although a descendant still holds the other end. The system exec (`system/exec.rs`) and
//! the system SFTP (`system/sftp.rs`) read their child's outputs with these.

use std::io::{self, Read};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::discovery::LOG_TARGET;
use crate::exec::ExecStream;

/// The ends of the child's stdout and stderr.
pub(crate) struct OutputPipes {
    pub(crate) stdout: Stdio,
    pub(crate) stderr: Stdio,
    /// The ends this side reads.
    pub(crate) ours: (Box<dyn OutputRead>, Box<dyn OutputRead>),
}

/// The end of one output of the child on this side. A read gives up with `WouldBlock` or
/// `TimedOut` once nothing came for its read timeout (`discovery.poll_max`), so a reader can
/// tell that nothing is left of what `ssh` wrote once it exited although a descendant still
/// holds the other end ([`Flow`]).
pub(crate) trait OutputRead: Read + Send {
    /// Takes the read timeout away once the end is settled, so a reader that reads on to the
    /// pipe's end sleeps in its read instead of waking every `discovery.poll_max`.
    fn settle(&mut self) -> io::Result<()>;
}

#[cfg(unix)]
impl OutputRead for std::os::unix::net::UnixStream {
    fn settle(&mut self) -> io::Result<()> {
        self.set_read_timeout(None)
    }
}

impl OutputPipes {
    pub(crate) fn open(read_timeout: Duration) -> io::Result<Self> {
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
pub(crate) fn output_pair(read_timeout: Duration) -> io::Result<(Box<dyn OutputRead>, Stdio)> {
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
/// the one instance, so the open here or the connect fails and the child does not start. A
/// process of the same user or an administrator may make another instance of the name and
/// take the child's output; such a process can work on this process already, so that is not
/// kept out. The child's end is opened with the server's impersonation at identification
/// only, so a server that is not this one cannot act as this process.
#[cfg(windows)]
pub(crate) fn output_pair(read_timeout: Duration) -> io::Result<(Box<dyn OutputRead>, Stdio)> {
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
pub(crate) struct Flow {
    /// The waiting thread saw the child exit: all `ssh` wrote is in the pipes.
    pub(crate) exited: AtomicBool,
    pub(crate) stdout: PipeFlow,
    pub(crate) stderr: PipeFlow,
}

#[derive(Default)]
pub(crate) struct PipeFlow {
    /// The pipe ended (or could not be read on, which ends the child's use as an error).
    pub(crate) closed: AtomicBool,
    /// A read that began after the exit found nothing for a whole read timeout: all `ssh`
    /// wrote on this pipe was read, and what comes now is a descendant's.
    pub(crate) drained: AtomicBool,
}

impl Flow {
    pub(crate) fn pipe(&self, stream: ExecStream) -> &PipeFlow {
        match stream {
            ExecStream::Stdout => &self.stdout,
            ExecStream::Stderr => &self.stderr,
        }
    }

    /// What the readers came to, and the time read after it: an end seen in it came before
    /// that time, so a deadline that passed by then is not missed for it.
    pub(crate) fn look(&self) -> Look {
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
pub(crate) struct Look {
    /// Both pipes ended.
    pub(crate) closed: bool,
    /// Each pipe ended or gave all `ssh` wrote.
    pub(crate) drained: bool,
    /// The time read after all of it.
    pub(crate) now: Instant,
}

impl PipeFlow {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn is_drained(&self) -> bool {
        self.is_closed() || self.drained.load(Ordering::Acquire)
    }
}

/// What a reader does with one output ([`read_output`]).
pub(crate) trait OutputSink {
    /// Takes what one read gave.
    fn take(&self, data: &[u8]);
    /// The end is settled: nothing waits for this output any more.
    fn ended(&self) -> bool;
    /// A read failed with what is not the pipe's end: what is left in it is lost.
    fn failed(&self, e: io::Error);
    /// The feature, for the log (`exec`, `sftp`).
    fn feature(&self) -> &'static str;
}

/// Reads one output of the child to its end into `sink`, and tells the waiting thread through
/// `flow` and `done` when the pipe ended and when it gave all `ssh` wrote. Once the end is
/// settled ([`OutputSink::ended`]) the read timeout goes at the next timeout and what comes is
/// read and handed on to the pipe's end, so a descendant that holds the other end never
/// blocks on it. A read that fails otherwise than with the pipe's end (`Ok(0)`, a broken pipe
/// on Windows too) goes to [`OutputSink::failed`] and ends the reading.
pub(crate) fn read_output(
    mut pipe: Box<dyn OutputRead>,
    stream: ExecStream,
    flow: &Flow,
    done: &mpsc::Sender<()>,
    sink: &impl OutputSink,
) {
    let mut buf = [0u8; 8192];
    let pipe_flow = flow.pipe(stream);
    loop {
        // Loaded before the read: a read that times out began after the exit.
        let exited = flow.exited.load(Ordering::Acquire);
        match pipe.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => sink.take(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if exited && !pipe_flow.drained.swap(true, Ordering::AcqRel) {
                    let _unwanted = done.send(());
                }
                // Past the end nothing waits for this pipe any more: what comes is read and
                // dropped to its end, without a timeout (once, as no read times out after it).
                if sink.ended()
                    && let Err(e) = pipe.settle()
                {
                    tracing::debug!(
                        target: LOG_TARGET,
                        "{}: the ssh {} keeps its read timeout: {e}",
                        sink.feature(),
                        stream.name()
                    );
                }
            }
            Err(e) => {
                sink.failed(e);
                break;
            }
        }
    }
    pipe_flow.closed.store(true, Ordering::Release);
    // The waiting thread may have stopped waiting for it.
    let _unwanted = done.send(());
}
