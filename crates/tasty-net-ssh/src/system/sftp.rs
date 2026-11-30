//! SFTP over the system backend (docs/design/ssh-backends.md "시스템 ssh 백엔드: 기능마다 자식
//! 하나"): one `ssh -s … sftp` child per session, which russh-sftp talks to over the child's
//! stdin and stdout. `ssh` writes its own messages to a log file (`-E`), apart from what the
//! remote side writes on stderr, so the server's refusal of the subsystem is told apart
//! ([`SftpError::SubsystemUnavailable`]).
//!
//! The output side is the system exec's (`system/output.rs`): two threads always read the
//! child's stdout and stderr from the same output ends (Unix socket pairs, Windows named
//! pipes, both with a read timeout) and tell when all `ssh` wrote was read in the same way,
//! and a third waits for the child and records how the stream ended once the readers took
//! what `ssh` wrote.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::AsyncWrite;
use tokio::sync::mpsc as async_mpsc;
use tokio::sync::oneshot;

use crate::backend::{SelectedBackend, SshBackendError};
use crate::cancel::{SshCancel, current_cancel};
use crate::discovery::LOG_TARGET;
use crate::embedded::Embedded;
use crate::exec::{ExecStream, ExitStatus};
use crate::sftp::{
    Backside, Cut, Feed, Keep, Link, LinkEnd, LinkLimits, LinkState, Negotiation, Refused,
    SftpClient, SftpError, Stream, Tail, start,
};
use crate::system::discovery::{ForcedStdin, command_forced};
use crate::system::output::{Flow, OutputPipes, OutputRead, OutputSink, read_output};
use crate::system::spawn::SESSION_TYPE_DEFAULT;
use crate::{SshLauncher, SshTarget};

/// The subsystem `ssh -s` asks for (`sftp.c` runs `ssh -s <target> sftp`).
const SFTP_SUBSYSTEM: &str = "sftp";

/// The start of the line OpenSSH's `ssh` logs when the server refused the subsystem
/// (`clientloop.c` `client_status_confirm`: `fatal("%s request failed on channel %d")`). With
/// `-E` the log has no level or program name before a fatal message (`log.c` `do_log`), so the
/// line is this and the channel number, then `\r\n`.
const SUBSYSTEM_REFUSED: &str = "subsystem request failed on channel ";

/// The starts of the records `ssh` logs at [`SFTP_LOG_LEVEL`] or above with a string the remote
/// side chose (OpenSSH 10.6p2, the files of the `ssh` program), which may hold line feeds:
/// - `packet.c:1888` the server's disconnect reason (`error`, at most 400 bytes of it),
/// - `packet.c:2098` the server's offer that no algorithm of this side matched (`error`),
/// - `sshconnect2.c:701` the signature type of a server's `PK_OK` (`error_f`),
/// - `channels.c:4938` the path of a forwarding the server opens (`error`, at most 100 bytes).
///
/// Two more do not start the record with fixed words: [`CHANNEL_OPEN_FAILED`] and
/// [`PERMISSION_DENIED`]. The server's identification string (`kex.c:1426`) holds no line end
/// (`kex.c:1369`–`:1378` refuse one), and the server's banner and prompts go to stderr, not to
/// the log (`fmprintf`).
const SERVER_TEXT_STARTS: &[&str] = &[
    "Received disconnect from ",
    "Unable to negotiate with ",
    "input_userauth_pk_ok: server replied to PK_OK with signature type ",
    "WARNING: Server requests forwarding for unknown path ",
];

/// The record of a channel the server did not open, with the server's reason after these words
/// (`channels.c:3785`, `logit`): `channel <number>: open failed: <reason>: <the server's text>`.
const CHANNEL_OPEN_FAILED: &str = ": open failed: ";

/// The start of the record of a channel's number (`channel <number>`).
const CHANNEL: &str = "channel ";

/// The fatal record of a refused authentication, with the methods the server named after these
/// words (`sshconnect2.c:543`): `<user>@<host>: Permission denied (<methods>).`.
const PERMISSION_DENIED: &str = ": Permission denied (";

/// The log level of the SFTP child, forced before the target's options and the ssh config
/// (`ssh` keeps the first value it gets, and the command line comes first): the lowest that
/// keeps the refusal (a `fatal`) and `ssh`'s errors for the end's tail. The log is this
/// library's file, so a user's `LogLevel` has no reader there; a debug level would write the
/// server's debug messages (`debug1: Remote: …`) and the server's other text (the
/// authentication methods it offers) as records of their own, whose lines could not be told
/// from the refusal's.
const SFTP_LOG_LEVEL: &str = "LogLevel=INFO";

/// No message logged past [`SFTP_LOG_LEVEL`], and no source place before a message: a user's
/// `LogVerbose` would log the debug messages it matches at any level, each after its place
/// (`log.c:461`–`:484`), the refusal too. `none` is the value that names nothing (the first
/// value is kept, `readconf.c:1713`–`:1726`, and `ssh.c:1375`–`:1377` adds no pattern for it).
/// Given only to an `ssh` that knows `SessionType` (8.7 and later, which know `LogVerbose`):
/// an older one refuses a name it does not know.
const SFTP_LOG_VERBOSE: &str = "LogVerbose=none";

/// What an SFTP child needs none of from the user's config, forced off before the target's
/// options and the ssh config (the first value of each is kept, `readconf.c:1286`–`:1287`;
/// every `ssh` knows these names):
/// - `ClearAllForwardings=yes`: no `LocalForward`, `RemoteForward`, `DynamicForward` (a local
///   forward, `readconf.c:1731`–`:1775`) or `Tunnel`. They are cleared once all the config is
///   read (`readconf.c:2881`–`:2885`, `clear_forwardings` `:424`–`:451`, which sets the
///   tunnel mode to none too), so a forward's records (`channel N: open failed: …`, at every
///   connection a forward takes) neither hide the refusal nor grow the log.
/// - `PermitLocalCommand=no`: no `LocalCommand` (`ssh.c:2323`–`:2325`, `sshconnect.c:1749`),
///   whose shell gets the child's stdin as its own (`sshconnect.c:1757`–`:1761`, no redirection) and could
///   leave a descendant holding it, so the stdin writes would not end with the child.
/// - `ForwardAgent=no` and `ForwardX11=no`: the session asks the server for neither
///   (`ssh.c:2163`–`:2200`), and `ssh` runs no `xauth` (`clientloop.c:403`, a `popen` that
///   gets the child's stdin as well).
const SFTP_NOTHING_ELSE: &[&str] = &[
    "ClearAllForwardings=yes",
    "PermitLocalCommand=no",
    "ForwardAgent=no",
    "ForwardX11=no",
];

/// The longest record of the log: `log.c` `do_log` writes a message of at most `MSGBUFSIZ`
/// (1024) bytes less three, then `\r\n`.
const LOG_RECORD_MAX: u64 = 1023;

/// The line feed that ends a line of the log.
const LINE_FEED_LEN: u64 = 1;

/// Opens an SFTP session to `target` with an `ssh -s <options> <destination> sftp` child.
/// The session type check ([`SshLauncher::knows_session_type`]) runs within
/// `discovery.step_timeout`; connecting and authenticating happen during the version
/// exchange, which stops at the calling thread's cancel and at the child's end only: a
/// server that took the subsystem and never answers `SSH_FXP_INIT`, or a question of `ssh`
/// no one answers, holds the open until one of the two.
pub(crate) fn sftp(
    launcher: &SshLauncher,
    embedded: &Embedded,
    target: &SshTarget,
    backend: SelectedBackend,
) -> Result<SftpClient, SftpError> {
    sftp_with(launcher, embedded, target, backend, OutputPipes::open)
}

/// [`sftp`] with the child's output ends from `open_pipes` (given the read timeout), as the
/// system exec's `exec_with`.
fn sftp_with(
    launcher: &SshLauncher,
    embedded: &Embedded,
    target: &SshTarget,
    backend: SelectedBackend,
    open_pipes: impl FnOnce(Duration) -> io::Result<OutputPipes>,
) -> Result<SftpClient, SftpError> {
    // Before the session type check, which starts an `ssh` too (as `exec_with`).
    crate::backend::system_refusal(target)?;
    let cancel = current_cancel();
    let cancelled =
        |cancel: &Option<SshCancel>| cancel.as_ref().is_some_and(SshCancel::is_cancelled);
    if cancelled(&cancel) {
        return Err(SftpError::Cancelled);
    }
    let settings = launcher.settings();
    let runtime = embedded.runtime(settings)?;
    let forced = {
        let _scope = cancel.as_ref().map(SshCancel::scope);
        command_forced(launcher, settings.step_timeout(), ForcedStdin::App)
    };
    if cancelled(&cancel) {
        return Err(SftpError::Cancelled);
    }
    let forced = sftp_forced(&forced);
    let log = LogFile::create().map_err(|e| SshBackendError::Session {
        detail: format!("the ssh log file did not open: {e}"),
    })?;
    let before = sftp_before(&log.path);
    let pipes = open_pipes(settings.poll_max()).map_err(|e| SshBackendError::Session {
        detail: format!("the output pipes did not open: {e}"),
    })?;
    let mut cmd = launcher.command_os(target, &forced, &before, &[SFTP_SUBSYSTEM]);
    cmd.stdin(Stdio::piped())
        .stdout(pipes.stdout)
        .stderr(pipes.stderr);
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
    let stop = |running: &Running, e: io::Error, what: &str| {
        running.kill();
        running.reap();
        SftpError::Backend(SshBackendError::Session {
            detail: format!("the {what} did not start: {e}"),
        })
    };
    let state = Arc::new(LinkState::default());
    // An end out of bounds, which either side of the stream finds, ends the child.
    let cut: Cut = {
        let running = Arc::clone(&running);
        Box::new(move || running.kill())
    };
    let (to_link, incoming) = crate::sftp::feed(Arc::clone(&state), LinkLimits::of(settings), cut);
    let tail = Arc::new(Mutex::new(Tail::new(settings.stderr_detail_limit())));
    let flow = Arc::new(Flow::default());
    let (done, readers_done) = mpsc::channel();
    for (pipe, stream) in [(stdout, ExecStream::Stdout), (stderr, ExecStream::Stderr)] {
        let reader = Reader {
            stream,
            to_link: (stream == ExecStream::Stdout).then(|| to_link.clone()),
            tail: (stream == ExecStream::Stderr).then(|| Arc::clone(&tail)),
            state: Arc::clone(&state),
            running: Arc::clone(&running),
            flow: Arc::clone(&flow),
            done: done.clone(),
        };
        if let Err(e) = std::thread::Builder::new()
            .name(format!("ssh-sftp-{}", stream.name()))
            .spawn(move || reader.run(pipe))
        {
            return Err(stop(&running, e, "output reader"));
        }
    }
    drop(done);
    let (to_stdin, from_link) = async_mpsc::unbounded_channel::<ToChild>();
    if let Some(stdin) = stdin
        && let Err(e) = std::thread::Builder::new()
            .name("ssh-sftp-stdin".into())
            .spawn(move || write_stdin(stdin, from_link))
    {
        return Err(stop(&running, e, "input writer"));
    }
    let watch = Watch {
        running: Arc::clone(&running),
        state: Arc::clone(&state),
        to_link,
        tail,
        flow,
        readers_done,
        log,
        poll_min: settings.poll_min(),
        poll_max: settings.poll_max(),
        grace: settings.stderr_grace(),
        tail_limit: settings.stderr_detail_limit(),
    };
    if let Err(e) = std::thread::Builder::new()
        .name("ssh-sftp-wait".into())
        .spawn(move || watch.run())
    {
        return Err(stop(&running, e, "waiting thread"));
    }
    let link = Link::new(incoming, Box::pin(ToStdin::new(to_stdin)));
    let keep: Keep = Box::new(Holder(running));
    start(
        runtime,
        Stream { link, state, keep },
        settings,
        backend,
        cancel,
        Negotiation::UntilTheStreamEnds,
    )
}

/// The forced options of an exec child without its session type (`-s` gives the subsystem
/// one), and [`SFTP_LOG_LEVEL`] (and [`SFTP_LOG_VERBOSE`] for an `ssh` that knows
/// `SessionType`, whose exec options had it). `ControlMaster=no` and `ControlPath=none` stay,
/// all before the target's options.
fn sftp_forced<'a>(forced: &[&'a str]) -> Vec<&'a str> {
    let knows_log_verbose = forced.contains(&SESSION_TYPE_DEFAULT);
    let mut forced: Vec<&'a str> = forced
        .iter()
        .copied()
        .filter(|o| *o != SESSION_TYPE_DEFAULT)
        .collect();
    forced.extend_from_slice(SFTP_NOTHING_ELSE);
    forced.push(SFTP_LOG_LEVEL);
    if knows_log_verbose {
        forced.push(SFTP_LOG_VERBOSE);
    }
    forced
}

/// The purpose's flags: the subsystem, and `ssh`'s own messages to the log file, whose path
/// goes as the system has it (one that is not UTF-8 too: it is the file made for the log).
fn sftp_before(log: &Path) -> Vec<OsString> {
    vec!["-s".into(), "-E".into(), log.as_os_str().to_os_string()]
}

/// What keeps the child for the client: dropping it (or [`Backside::end_now`]) ends the
/// child, which the waiting thread then reaps and records as lost.
struct Holder(Arc<Running>);

impl Backside for Holder {
    fn end_now(&self) {
        self.0.kill();
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        self.end_now();
    }
}

/// russh-sftp's writes, handed to the stdin thread one at a time: a write is done once the
/// thread wrote it to the child, so russh-sftp's answer timer starts after the real write
/// (`client/rawsession.rs` `Queued::written`) and nothing piles up for a child that does not
/// read its input. A write that failed (the child closed its input, or exited) stays undone
/// rather than failing: russh-sftp would end its reading with its writing, before it read what
/// already came (the version of a child that exits right after it, the stream's end). The
/// stream ends such a write, and one the child does not take, by its own rules ([`Link`]: at
/// the stream's end once russh-sftp read it, or once it did not move for
/// `sftp.request_timeout` after the version). A shutdown closes the child's stdin.
struct ToStdin {
    to_thread: async_mpsc::UnboundedSender<ToChild>,
    /// The write the thread has: its length, and the thread's word once it is written.
    writing: Option<(usize, oneshot::Receiver<io::Result<()>>)>,
    /// A write failed: no write is done from then on.
    stuck: bool,
}

/// What [`ToStdin`] hands the stdin thread.
enum ToChild {
    /// Bytes to write, and where to tell how the write went.
    Write(Vec<u8>, oneshot::Sender<io::Result<()>>),
    /// Close the input.
    Close,
}

impl ToStdin {
    fn new(to_thread: async_mpsc::UnboundedSender<ToChild>) -> Self {
        Self {
            to_thread,
            writing: None,
            stuck: false,
        }
    }
}

impl AsyncWrite for ToStdin {
    /// Hands `buf` on and waits for the thread to write it. The write is asked again with the
    /// same bytes until it is done (as `write_all` does): they went to the thread once.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(usize::MIN));
        }
        let this = self.get_mut();
        if this.stuck {
            return Poll::Pending;
        }
        let (len, written) = match &mut this.writing {
            Some(writing) => writing,
            None => {
                let (done, written) = oneshot::channel();
                if this
                    .to_thread
                    .send(ToChild::Write(buf.to_vec(), done))
                    .is_err()
                {
                    // The thread ended at a failed write.
                    this.stuck = true;
                    return Poll::Pending;
                }
                this.writing.insert((buf.len(), written))
            }
        };
        let len = *len;
        let wrote = std::task::ready!(Pin::new(written).poll(cx));
        this.writing = None;
        if let Ok(Ok(())) = wrote {
            return Poll::Ready(Ok(len));
        }
        // The thread logged why.
        this.stuck = true;
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A thread that ended at a failed write left the input as it is.
        let _closed = self.to_thread.send(ToChild::Close);
        Poll::Ready(Ok(()))
    }
}

/// Writes what russh-sftp sent to the child's stdin and tells how each write went, until the
/// client is gone, the input is shut, or a write failed (the child stopped reading).
fn write_stdin(mut stdin: impl Write, mut from_link: async_mpsc::UnboundedReceiver<ToChild>) {
    while let Some(ToChild::Write(piece, done)) = from_link.blocking_recv() {
        let wrote = stdin.write_all(&piece).and_then(|()| stdin.flush());
        let failed = wrote.is_err();
        if let Err(e) = &wrote {
            tracing::debug!(target: LOG_TARGET, "sftp: writing to the ssh child ended: {e}");
        }
        // The write may have been given up (the client is gone): no one to tell then.
        let _told = done.send(wrote);
        if failed {
            break;
        }
    }
}

/// The log file `ssh -E` writes: made new (`create_new`, owner only on Unix) in the temp
/// directory, and removed once the child was reaped.
struct LogFile {
    path: PathBuf,
}

impl LogFile {
    fn create() -> io::Result<Self> {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MIN);
        let dir = std::env::temp_dir();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(u128::MIN, |d| d.as_nanos());
        let mut tried = io::Error::other("no log file name was tried");
        for _ in u8::MIN..LOG_FILE_TRIES {
            let n = NEXT.fetch_add(1, Ordering::AcqRel);
            let path = dir.join(format!(
                "tasty-net-ssh-sftp-{}-{n}-{nanos}.log",
                std::process::id()
            ));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, LOG_FILE_MODE);
            match options.open(&path) {
                Ok(_file) => return Ok(Self { path }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => tried = e,
                Err(e) => return Err(e),
            }
        }
        Err(tried)
    }

    /// Reads the log in pieces: whether one of its records is the refusal, and its last
    /// `limit` bytes (never the whole file in memory).
    fn scan(&self, limit: usize) -> LogScan {
        let mut scan = LogScan {
            refused: false,
            tail: Tail::new(limit),
            lines: Lines::default(),
        };
        if let Err(e) = File::open(&self.path).and_then(|file| scan.read(file)) {
            tracing::debug!(target: LOG_TARGET, "sftp: the ssh log could not be read: {e}");
        }
        scan
    }
}

/// What [`LogFile::scan`] found.
struct LogScan {
    /// A record of the log is the refusal ([`is_refusal`]).
    refused: bool,
    tail: Tail,
    lines: Lines,
}

/// Where the scan stands in the log's lines and records. `ssh` ends each record with
/// `\r\n` (`log.c` `do_log`) and writes the text of a server's message as it is but for
/// unsafe bytes, so a line feed (and a carriage return) of that text is in the log too
/// (`VIS_SAFE`): a line is a record's start only after a line that ended with `\r\n`, and the
/// lines that start within [`LOG_RECORD_MAX`] bytes of a record that carries the remote side's
/// text ([`carries_server_text`]) may be that text.
struct Lines {
    /// The line the last piece ended in, so a line cut between two pieces is still whole;
    /// `None` once it is longer than a piece, which no record of the log is.
    line: Option<Vec<u8>>,
    /// The last byte of the line so far was `\r`.
    ends_in_cr: bool,
    /// The line starts a record.
    starts_record: bool,
    /// Where the line starts in the log.
    start: u64,
    /// Where the log is read up to.
    at: u64,
    /// The lines that start before this may be the text of a server's message.
    server_text_until: u64,
}

impl Default for Lines {
    fn default() -> Self {
        Self {
            line: Some(Vec::new()),
            ends_in_cr: false,
            starts_record: true,
            start: u64::MIN,
            at: u64::MIN,
            server_text_until: u64::MIN,
        }
    }
}

impl LogScan {
    fn read(&mut self, mut file: File) -> io::Result<()> {
        let mut buf = vec![u8::MIN; READ_BUFFER];
        loop {
            let n = match file.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let Some(piece) = buf.get(..n).filter(|piece| !piece.is_empty()) else {
                // The last line, without its line feed.
                self.line_ended();
                return Ok(());
            };
            self.tail.push(piece);
            let mut parts = piece.split(|b| *b == b'\n').peekable();
            while let Some(part) = parts.next() {
                let lines = &mut self.lines;
                if let Some(kept) = &mut lines.line {
                    kept.extend_from_slice(part);
                    if kept.len() > READ_BUFFER {
                        lines.line = None;
                    }
                }
                if let Some(last) = part.last() {
                    lines.ends_in_cr = *last == b'\r';
                }
                lines.at = lines.at.saturating_add(part.len() as u64);
                // Each part but the last ended at a line feed.
                if parts.peek().is_some() {
                    self.line_ended();
                    let lines = &mut self.lines;
                    lines.at = lines.at.saturating_add(LINE_FEED_LEN);
                    lines.start = lines.at;
                }
            }
        }
    }

    /// The line read so far is whole: whether it is the refusal, and where the next one
    /// stands.
    fn line_ended(&mut self) {
        let lines = &mut self.lines;
        if let Some(line) = lines.line.as_deref()
            && lines.starts_record
        {
            if lines.start >= lines.server_text_until && is_refusal(line) {
                self.refused = true;
            }
            if carries_server_text(line) {
                lines.server_text_until = lines.start.saturating_add(LOG_RECORD_MAX);
            }
        }
        lines.starts_record = lines.ends_in_cr;
        lines.ends_in_cr = false;
        lines.line = Some(Vec::new());
    }
}

/// Whether the record that starts with `line` carries a string the remote side chose, which
/// may hold line feeds: those of [`SERVER_TEXT_STARTS`], [`CHANNEL_OPEN_FAILED`] and
/// [`PERMISSION_DENIED`]. The server's debug messages are not logged at [`SFTP_LOG_LEVEL`]
/// with [`SFTP_LOG_VERBOSE`].
fn carries_server_text(line: &[u8]) -> bool {
    let has = |words: &str| line.windows(words.len()).any(|w| w == words.as_bytes());
    SERVER_TEXT_STARTS
        .iter()
        .any(|start| line.starts_with(start.as_bytes()))
        || (line.starts_with(CHANNEL.as_bytes()) && has(CHANNEL_OPEN_FAILED))
        || has(PERMISSION_DENIED)
}

/// Whether `line` (without its line feed) is the whole line `ssh` logs for a refused
/// subsystem: [`SUBSYSTEM_REFUSED`] and the channel number, then the `\r` of the log's line
/// ends. The same words inside another line (a server message `ssh` logs, the remote side's
/// own text) are not it, nor are they on a line that does not start a record ([`Lines`]).
fn is_refusal(line: &[u8]) -> bool {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    line.strip_prefix(SUBSYSTEM_REFUSED.as_bytes())
        .is_some_and(|channel| !channel.is_empty() && channel.iter().all(u8::is_ascii_digit))
}

impl Drop for LogFile {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_file(&self.path) {
            tracing::debug!(target: LOG_TARGET, "sftp: the ssh log was not removed: {e}");
        }
    }
}

/// How many names [`LogFile::create`] tries when one is taken.
const LOG_FILE_TRIES: u8 = 8;

/// Owner read and write only: the log can name the user, the host and key files.
#[cfg(unix)]
const LOG_FILE_MODE: u32 = 0o600;

/// The `ssh` child of one SFTP session.
struct Running {
    child: Mutex<Child>,
    /// The child was told to end once already.
    killed: AtomicBool,
}

impl Running {
    fn child(&self) -> MutexGuard<'_, Child> {
        self.child
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn is_killed(&self) -> bool {
        self.killed.load(Ordering::Acquire)
    }

    /// Ends the child (once): its pipes close and the waiting thread reaps it.
    fn kill(&self) {
        if self.killed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Err(e) = self.child().kill() {
            tracing::debug!(
                target: LOG_TARGET,
                "sftp: ssh child kill failed (it may have exited): {e}"
            );
        }
    }

    /// Waits for the child after a kill, so no zombie is left.
    fn reap(&self) {
        if let Err(e) = self.child().wait() {
            tracing::debug!(target: LOG_TARGET, "sftp: reaping the ssh child failed: {e}");
        }
    }
}

/// Reads one output of the child to its end ([`read_output`], as the system exec's readers):
/// stdout to russh-sftp, stderr to the tail.
struct Reader {
    stream: ExecStream,
    to_link: Option<Feed>,
    tail: Option<Arc<Mutex<Tail>>>,
    state: Arc<LinkState>,
    running: Arc<Running>,
    flow: Arc<Flow>,
    done: mpsc::Sender<()>,
}

impl Reader {
    fn run(self, pipe: Box<dyn OutputRead>) {
        read_output(pipe, self.stream, &self.flow, &self.done, &self);
    }
}

impl OutputSink for Reader {
    fn take(&self, data: &[u8]) {
        if let Some(tail) = &self.tail {
            tail.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(data);
        }
        // What comes after the recorded end is a descendant's (the end waits for all `ssh`
        // wrote), and the stream gave its end already: it is dropped, so it does not pile up
        // for a client that reads no more. Nor does the stream take output that is not SFTP:
        // the child's end tells why. What no request asked for ends the stream out of bounds,
        // and the stream ends the child then ([`Cut`]), as a failed read does. Once russh-sftp
        // is gone from an SFTP stream nothing reads the session any more: the child is ended
        // too (the embedded backend closes its channel).
        if let Some(to_link) = &self.to_link
            && !self.state.is_ended()
            && to_link.data(data) == Err(Refused::Gone)
        {
            self.running.kill();
        }
    }

    /// The stream's end is recorded (by the waiting thread, or by a failed read).
    fn ended(&self) -> bool {
        self.state.is_ended()
    }

    // Not the pipe's end: what is left in it is lost, so the stream ends as not whole (before
    // the end the waiting thread records), and the child is ended.
    fn failed(&self, e: io::Error) {
        self.state.end(LinkEnd::OutputLost {
            detail: format!(
                "reading the ssh {} failed, so its output is not whole: {e}",
                self.stream.name()
            ),
        });
        self.running.kill();
    }

    fn feature(&self) -> &'static str {
        "sftp"
    }
}

/// The size of one read of the log file.
const READ_BUFFER: usize = 8192;

/// Waits for the child and records how the stream ended.
struct Watch {
    running: Arc<Running>,
    state: Arc<LinkState>,
    to_link: Feed,
    tail: Arc<Mutex<Tail>>,
    flow: Arc<Flow>,
    readers_done: mpsc::Receiver<()>,
    log: LogFile,
    poll_min: Duration,
    poll_max: Duration,
    /// `discovery.stderr_grace`.
    grace: Duration,
    /// `discovery.stderr_detail_limit`.
    tail_limit: usize,
}

impl Watch {
    fn run(self) {
        let status = self.wait_exit();
        self.wait_pipes();
        let log = self.log.scan(self.tail_limit);
        let end = if log.refused {
            LinkEnd::SubsystemRefused
        } else if self.running.is_killed() {
            LinkEnd::Lost
        } else {
            // The log's end, then the child's stderr, cut on bytes before they become text.
            let mut tail = log.tail;
            let stderr = self
                .tail
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .raw();
            tail.push(&stderr);
            LinkEnd::Ended {
                // As the system exec: a Windows exit code with its top bit set comes back as
                // a negative `i32`; the code is the same 32 bits.
                exit: status
                    .and_then(|s| s.code())
                    .map(|code| ExitStatus::Code(code.cast_unsigned())),
                stderr_tail: tail.text(),
            }
        };
        // The end is recorded before the stream gives its end to russh-sftp.
        self.state.end(end);
        self.to_link.end();
        // The log goes with `self`, once the child was reaped.
    }

    /// Waits for both outputs to end after the child exited, as the system exec's wait: what
    /// `ssh` wrote before it exited is in them already and is always read, so the wait ends
    /// once each output ended, or once each gave all of it ([`Flow`]) and
    /// `discovery.stderr_grace` from the exit passed. The client's end (its close or drop, a
    /// cancelled open) and a failed read end the child; nothing waits for the rest then, so the
    /// wait ends at once, as the exec's at its end on the app's side. A descendant of `ssh`
    /// that keeps writing faster than the read timeout holds the wait (that output and what
    /// `ssh` left cannot be told apart), as an exec without a deadline, until it stops or the
    /// client ends.
    fn wait_pipes(&self) {
        self.flow.exited.store(true, Ordering::Release);
        let grace_end = Instant::now() + self.grace;
        loop {
            let look = self.flow.look();
            if look.closed || self.running.is_killed() {
                return;
            }
            let now = look.now;
            if look.drained && now >= grace_end {
                return;
            }
            let nap = if look.drained {
                self.poll_max.min(grace_end - now)
            } else {
                self.poll_max
            };
            // A reader's news or the nap's end. Readers that are gone marked their outputs
            // closed first, so the next turn ends.
            let _woken = self.readers_done.recv_timeout(nap);
        }
    }

    /// Polls the child's exit (from `discovery.poll_min`, doubling up to
    /// `discovery.poll_max`). `None` when the child's status could not be read.
    fn wait_exit(&self) -> Option<std::process::ExitStatus> {
        let mut nap = self.poll_min.min(self.poll_max);
        loop {
            let polled = self.running.child().try_wait();
            match polled {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {}
                Err(e) => {
                    tracing::debug!(target: LOG_TARGET, "sftp: ssh try_wait failed: {e}");
                    self.running.kill();
                    self.running.reap();
                    return None;
                }
            }
            std::thread::sleep(nap);
            nap = (nap * 2).min(self.poll_max);
        }
    }
}

#[cfg(test)]
mod tests;
