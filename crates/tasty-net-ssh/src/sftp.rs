//! SFTP over either backend (docs/design/ssh-backends.md "공개 API", "android 요구의 자리" #4):
//! russh-sftp runs on a byte stream each backend gives ([`Link`]), the embedded backend's
//! `subsystem sftp` channel or the system backend's `ssh -s … sftp` child. Both build the
//! russh-sftp `Config` from the `sftp.*` settings ([`sftp_config`]) and end in the same
//! [`SftpClient`]. The calls block like the rest of this crate's API; they run on the embedded
//! backend's runtime.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, SeekFrom};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as RawError;
use russh_sftp::client::fs::{DirEntry, File, Metadata, ReadDir};
use russh_sftp::protocol::{FileType, Status, StatusCode};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};

use crate::backend::{SelectedBackend, SshBackendError};
use crate::cancel::SshCancel;
use crate::embedded::{Bounded, Paused, Runtime, run_blocking, within};
use crate::exec::ExitStatus;
use crate::settings::SshSettings;

mod link;
mod write;

pub use write::{SftpRename, SftpRenameState, SftpWriteError, SftpWriteOptions};

pub(crate) use link::{Cut, Feed, Link, LinkLimits, Refused, feed};

/// The stack one entry of a listing may take on the thread that leaves out `.` and `..`
/// ([`without_dots`]): russh-sftp's iterator calls itself once for each of them, and one call
/// of it takes far less than this, also unoptimized.
const LISTING_STACK_PER_ENTRY: usize = 2048;

/// The stack of that thread besides its calls for the entries: its start and the gathering.
const LISTING_STACK_BASE: usize = 256 * 1024;

/// The permission bits of an SFTP mode (`S_ISUID`, `S_ISGID`, `S_ISVTX` and the nine `rwx`
/// bits); the bits above them are the file type.
const PERMISSION_BITS: u32 = 0o7777;

/// What kind of file an entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SftpFileKind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
    /// A symbolic link (only `symlink_metadata` and `read_dir` see one).
    Symlink,
    /// Anything else, or a server that sent no mode.
    Other,
}

/// What the server tells of a file (`SSH_FXP_ATTRS`). The optional fields (`size`,
/// `modified`, `permissions`) are `None` when the server did not send them; `kind` is not
/// optional: without a mode it is [`SftpFileKind::Other`] and `permissions` is `None`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpMetadata {
    pub kind: SftpFileKind,
    pub size: Option<u64>,
    /// The modification time (whole seconds).
    pub modified: Option<SystemTime>,
    /// The permission bits of the mode (`mode & 0o7777`).
    pub permissions: Option<u32>,
}

impl SftpMetadata {
    /// What [`SftpWriteOptions::if_unchanged`] compares.
    pub fn stamp(&self) -> SftpStamp {
        SftpStamp {
            modified: self.modified,
            size: self.size,
        }
    }
}

/// What tells one state of a file from a later one: its modification time and its size, each
/// `None` when the server did not send it. The time is in whole seconds, so a change within the
/// second of the last one that keeps the size is not seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SftpStamp {
    pub modified: Option<SystemTime>,
    pub size: Option<u64>,
}

/// What [`SftpClient::read_stamped`] and [`SftpClient::read_at_stamped`] read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpRead {
    pub bytes: Vec<u8>,
    /// The file's stamp from before the bytes were read (`SSH_FXP_FSTAT` of the open file): a
    /// change while they were read makes a later write with it [`SftpError::Changed`].
    pub stamp: SftpStamp,
}

/// One entry of [`SftpClient::read_dir`] (`.` and `..` are left out).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpEntry {
    /// The name in the directory. A name that is not UTF-8 has its bad bytes replaced
    /// (U+FFFD), as russh-sftp reads every string of the protocol.
    pub name: String,
    pub kind: SftpFileKind,
    pub size: Option<u64>,
    pub modified: Option<SystemTime>,
    pub permissions: Option<u32>,
    /// What a symbolic link points to (`SSH_FXP_READLINK`), `None` for other kinds and when
    /// the server does not say.
    pub link_target: Option<String>,
}

/// Why an SFTP call failed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SftpError {
    /// `SSH_FX_PERMISSION_DENIED`.
    PermissionDenied,
    /// `SSH_FX_NO_SUCH_FILE`.
    NotFound,
    /// The server refused the `sftp` subsystem, seen apart from what the remote side printed:
    /// the embedded backend's `SSH_MSG_CHANNEL_FAILURE` answer to the request, the system
    /// backend's `subsystem request failed on channel` line in the log `ssh -E` wrote.
    SubsystemUnavailable,
    /// The stream ended before the SFTP version exchange: the system `ssh` exited (refused
    /// authentication or host key, no connection, a remote program that ended, …) or the
    /// embedded backend's channel closed. `ssh_exit` is the system `ssh`'s exit code
    /// ([`ExitStatus::Code`], `None` for a signal) or the embedded channel's `exit-status`
    /// or `exit-signal` (`None` without one). `stderr_tail` is the end of what came on
    /// stderr: on the system backend the log of `ssh -E` followed by the child's stderr,
    /// on the embedded one the channel's stderr, at most `discovery.stderr_detail_limit` bytes.
    EndedBeforeSftp {
        ssh_exit: Option<ExitStatus>,
        stderr_tail: String,
    },
    /// The stream ended after the version exchange (the session or the `ssh` child ended, or
    /// the stream was cut as a write to it did not move): the client is to be opened again.
    SessionLost,
    /// An answer did not come within `sftp.request_timeout`, or the request was not written
    /// within it (the stream is cut then, and the calls after it are
    /// [`SftpError::SessionLost`]).
    Timeout,
    /// The embedded backend's channel carried nothing for the `ChannelTimeout` of the
    /// configuration and was closed.
    ChannelTimeout { idle: Duration },
    /// A cancel of the calling thread's [`crate::SshCancelScope`] stopped the open, or that one
    /// or [`SftpWriteOptions::cancel`] stopped a write.
    Cancelled,
    /// [`SftpWriteOptions::deadline`] passed ([`SftpError::Timeout`] is the bound of one
    /// request).
    TimedOut,
    /// Something is at the name already.
    AlreadyExists,
    /// The directory to remove has entries.
    DirNotEmpty,
    /// The server's file system (or the user's quota, when the server tells it) has no room.
    NoSpace,
    /// The server does not do the operation: `SSH_FX_OP_UNSUPPORTED`, or it does not tell the
    /// extension a replacing rename needs (`posix-rename@openssh.com`).
    Unsupported,
    /// The file is not the one [`SftpWriteOptions::if_unchanged`] tells: what is there now
    /// (`None`: nothing).
    Changed { found: Option<SftpMetadata> },
    /// The resolution refused the target, or the session or the channel did not open.
    Backend(SshBackendError),
    /// Any other failure: an SFTP status with its code as the server sent it (a code past
    /// `SSH_FX_OP_UNSUPPORTED` (8) too), or `None` for one of this side. An [`SftpFile`]'s reads
    /// and its close give `None` for a status too: russh-sftp hands those on as text.
    Other { code: Option<u32>, message: String },
}

impl fmt::Display for SftpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionDenied => write!(f, "SFTP: permission denied"),
            Self::NotFound => write!(f, "SFTP: no such file"),
            Self::SubsystemUnavailable => write!(f, "the server refused the sftp subsystem"),
            Self::EndedBeforeSftp {
                ssh_exit,
                stderr_tail,
            } => write!(
                f,
                "the SFTP stream ended before the version exchange ({ssh_exit:?}): {stderr_tail}"
            ),
            Self::SessionLost => write!(f, "the SFTP session ended"),
            Self::Timeout => write!(f, "the SFTP answer did not come in time"),
            Self::ChannelTimeout { idle } => write!(
                f,
                "the SFTP channel carried nothing for {idle:?} (ChannelTimeout)"
            ),
            Self::Cancelled => write!(f, "the SFTP call was cancelled"),
            Self::TimedOut => write!(f, "the SFTP call's deadline passed"),
            Self::AlreadyExists => write!(f, "SFTP: the name exists already"),
            Self::DirNotEmpty => write!(f, "SFTP: the directory is not empty"),
            Self::NoSpace => write!(f, "SFTP: no space left on the server"),
            Self::Unsupported => write!(f, "SFTP: the server does not support the operation"),
            Self::Changed { found: Some(_) } => write!(f, "SFTP: the file changed"),
            Self::Changed { found: None } => write!(f, "SFTP: the file is gone"),
            Self::Backend(e) => write!(f, "{e}"),
            Self::Other {
                code: Some(code),
                message,
            } => write!(f, "SFTP status {code}: {message}"),
            Self::Other {
                code: None,
                message,
            } => write!(f, "SFTP: {message}"),
        }
    }
}

impl std::error::Error for SftpError {}

impl From<SshBackendError> for SftpError {
    fn from(e: SshBackendError) -> Self {
        Self::Backend(e)
    }
}

/// The russh-sftp configuration of both backends: every field from its setting, with no
/// default of the crate's own (a new field of a later russh-sftp does not build here).
pub(crate) fn sftp_config(settings: &SshSettings) -> russh_sftp::client::Config {
    russh_sftp::client::Config {
        max_packet_len: settings.sftp_max_packet(),
        max_concurrent_reads: settings.sftp_max_concurrent_reads(),
        max_concurrent_writes: settings.sftp_max_concurrent_writes(),
        max_write_packet_len: settings.sftp_max_write_packet(),
        request_timeout_secs: settings.sftp_request_timeout().as_secs(),
    }
}

/// How the stream under an SFTP session ended, as its backend saw it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LinkEnd {
    /// The channel closed or the `ssh` child exited, with the exit and the stderr's end.
    Ended {
        exit: Option<ExitStatus>,
        stderr_tail: String,
    },
    /// The system `ssh` logged that the server refused the subsystem.
    SubsystemRefused,
    /// The session under the channel ended, or this side ended the stream.
    Lost,
    /// A `ChannelTimeout` limit passed.
    Idle(Duration),
    /// The embedded channel's `EOF`: nothing more comes on the stream, and the channel's
    /// close (with its exit) has not come yet. A later end takes its place.
    OutputEnded { stderr_tail: String },
    /// A read of the system `ssh` child's output failed otherwise than with its end: what was
    /// left in it is lost, so the stream is not whole ([`SftpError::Backend`] with
    /// [`SshBackendError::Session`] and `detail`).
    #[cfg(feature = "system-ssh")]
    OutputLost { detail: String },
    /// The server sent what no request asked for ([`Link`]): more than the answers of the
    /// requests waiting can hold, a DATA past its READ's range, a listing past its bound, or
    /// more requests waiting than the stream keeps. The stream was cut before russh-sftp read
    /// it ([`SftpError::Other`] with `detail`).
    OutOfBounds { detail: String },
    /// A write to the stream did not move for `sftp.request_timeout` after the version
    /// exchange (an `ssh` child that does not read its input, a channel whose window stays
    /// shut): the stream was cut. The requests it held are [`SftpError::Timeout`], the calls
    /// after the end [`SftpError::SessionLost`].
    Stalled { waited: Duration },
}

/// The first end of a stream, which its backend records before the stream gives its end to
/// russh-sftp: a failure seen after it can tell why. Also what the stream saw of the answers
/// that russh-sftp does not keep.
#[derive(Default)]
pub(crate) struct LinkState {
    end: Mutex<Option<LinkEnd>>,
    recorded: Condvar,
    /// The head of `SSH_FXP_VERSION` was read (a stored permit): the system backend's version
    /// exchange is over, and what follows of the open is bounded ([`start`]).
    version: tokio::sync::Notify,
    /// The stream saw the head of `SSH_FXP_VERSION`: what the open's failure is (one after the
    /// version exchange), whatever russh-sftp and the version's notice were polled first.
    versioned: AtomicBool,
    /// The status codes past those russh-sftp knows, by the id of their request, with when
    /// they stop being kept.
    codes: Mutex<HashMap<u32, (u32, Instant)>>,
    /// The entries and bytes of the listing that runs, since [`Self::start_listing`] (none
    /// between listings).
    listing: Mutex<Option<(u64, u64)>>,
    /// The extensions of `SSH_FXP_VERSION`, once it came whole.
    extensions: OnceLock<HashMap<String, String>>,
    /// The WRITEs and the CLOSE of the write that runs.
    writes: Mutex<Writes>,
}

/// What the stream keeps of the WRITEs and the CLOSE, for the write that runs ([`Shared::writing`]).
#[derive(Default)]
struct Writes {
    /// Which write runs: one more at each [`LinkState::start_writing`].
    write: u64,
    /// The WRITEs that went out so far.
    asked: u64,
    /// Of the refused WRITEs of the write that runs, the one that went out first: its place
    /// and its status code.
    refused: Option<(u64, u32)>,
    /// The temporary file of the write that runs, until its OPEN goes out.
    temporary: Option<String>,
    /// The handle of that file, from the answer to its OPEN until its CLOSE goes out (the
    /// server may give the same bytes to another file after that).
    handle: Option<Vec<u8>>,
    /// The status code of that CLOSE, once it was refused.
    close_refused: Option<u32>,
}

/// A WRITE as the stream saw it go out.
#[derive(Clone, Copy)]
pub(crate) struct WriteAsked {
    /// [`Writes::write`] then.
    write: u64,
    /// Its place among all WRITEs (not its request id, which starts again after `u32`).
    order: u64,
}

impl LinkState {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<LinkEnd>> {
        self.end
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records `end` unless an end was recorded before ([`LinkEnd::OutputEnded`] gives way to
    /// any later end).
    pub(crate) fn end(&self, end: LinkEnd) {
        let mut kept = self.lock();
        if matches!(*kept, None | Some(LinkEnd::OutputEnded { .. })) {
            *kept = Some(end);
            self.recorded.notify_all();
        }
    }

    /// The stream saw the version's head ([`Self::versioned`]).
    pub(crate) fn version_came(&self) {
        self.versioned.store(true, Ordering::Release);
        self.version.notify_one();
    }

    /// The end recorded so far, for the tests ([`Self::settled`] without a bound otherwise).
    #[cfg(test)]
    pub(crate) fn ended(&self) -> Option<LinkEnd> {
        self.lock().clone()
    }

    fn codes(&self) -> std::sync::MutexGuard<'_, HashMap<u32, (u32, Instant)>> {
        self.codes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keeps `code`, the status the answer to request `id` carries, for `keep` (the call that
    /// gets the status takes it at once; one that never does lets it go then).
    pub(crate) fn keep_status_code(&self, id: u32, code: u32, keep: Duration) {
        let now = Instant::now();
        let mut codes = self.codes();
        codes.retain(|_, (_, until)| *until > now);
        codes.insert(id, (code, now + keep));
    }

    /// The status code the server sent for request `id`, if it is one russh-sftp does not
    /// know.
    fn status_code(&self, id: u32) -> Option<u32> {
        self.codes().remove(&id).map(|(code, _)| code)
    }

    /// A listing starts: its entries and bytes count from none ([`SftpClient::read_dir`] runs
    /// one at a time, its pages and its links' targets).
    pub(crate) fn start_listing(&self) {
        *self.listing() = Some((u64::MIN, u64::MIN));
    }

    /// The listing ended: the `SSH_FXP_NAME` answers count for none until the next.
    fn end_listing(&self) {
        *self.listing() = None;
    }

    fn listing(&self) -> std::sync::MutexGuard<'_, Option<(u64, u64)>> {
        self.listing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The entries the listing that runs counted so far.
    fn listed_entries(&self) -> u64 {
        self.listing().map_or(u64::MIN, |(entries, _)| entries)
    }

    /// An `SSH_FXP_NAME` came while a listing runs, in a packet of `length` (its length
    /// field): a page of the listing with `count` entries (an answer with none counts as one,
    /// so empty answers do not go on without end), or with `None` another answer (a link's
    /// target), whose bytes count as well. The entries and bytes of the listing so far, or
    /// `None` while no listing runs.
    pub(crate) fn listed(&self, count: Option<u32>, length: u32) -> Option<(u64, u64)> {
        let mut listing = self.listing();
        let (entries, bytes) = listing.as_mut()?;
        if let Some(count) = count {
            *entries = entries.saturating_add(u64::from(count.max(1)));
        }
        *bytes = bytes.saturating_add(u64::from(length));
        *listing
    }

    /// What the first `SSH_FXP_VERSION` tells (russh-sftp refuses another).
    pub(crate) fn set_extensions(&self, extensions: HashMap<String, String>) {
        self.extensions.get_or_init(|| extensions);
    }

    /// The server told the extension `name` at `version`.
    fn has_extension(&self, name: &str, version: &str) -> bool {
        self.extensions
            .get()
            .and_then(|told| told.get(name))
            .is_some_and(|told| told == version)
    }

    fn writes(&self) -> std::sync::MutexGuard<'_, Writes> {
        self.writes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A file's write starts (one at a time, [`Shared::writing`]): no refusal of it came yet,
    /// and one that still comes for a WRITE that went out before is not its own. The WRITEs of
    /// the write before all went out by then: the requests go in order, and this write had an
    /// answer (its look at the target) already. `temporary` is the file it is about to open.
    fn start_writing(&self, temporary: &str) {
        let mut writes = self.writes();
        writes.write += 1;
        writes.refused = None;
        writes.temporary = Some(temporary.to_string());
        writes.handle = None;
        writes.close_refused = None;
    }

    /// A WRITE goes out.
    pub(crate) fn write_asked(&self) -> WriteAsked {
        let mut writes = self.writes();
        writes.asked += 1;
        WriteAsked {
            write: writes.write,
            order: writes.asked,
        }
    }

    /// The server refused the WRITE `asked` with `code`. It is kept for the write that runs if
    /// it is of that write and no WRITE before it was refused, in whatever order the answers
    /// come: russh-sftp tells the failure of the oldest WRITE.
    pub(crate) fn write_refused(&self, asked: WriteAsked, code: u32) {
        let mut writes = self.writes();
        if asked.write == writes.write
            && writes.refused.is_none_or(|(order, _)| asked.order < order)
        {
            writes.refused = Some((asked.order, code));
        }
    }

    /// The code of the refusal that ended the write that runs.
    fn take_write_refusal(&self) -> Option<u32> {
        self.writes().refused.take().map(|(_, code)| code)
    }

    /// An OPEN of `name` goes out: the write it is of, if it opens the temporary file of the
    /// write that runs. Only the first one does.
    pub(crate) fn temporary_opened(&self, name: &[u8]) -> Option<u64> {
        let mut writes = self.writes();
        writes
            .temporary
            .take_if(|temporary| temporary.as_bytes() == name)?;
        Some(writes.write)
    }

    /// The server gave `handle` for the temporary file of `write`, which is kept while that
    /// write runs.
    pub(crate) fn keep_temporary_handle(&self, write: u64, handle: Vec<u8>) {
        let mut writes = self.writes();
        if write == writes.write {
            writes.handle = Some(handle);
        }
    }

    /// A CLOSE of `handle` goes out: the write it is of, if it closes the temporary file of the
    /// write that runs.
    pub(crate) fn temporary_closed(&self, handle: &[u8]) -> Option<u64> {
        let mut writes = self.writes();
        writes.handle.take_if(|kept| kept.as_slice() == handle)?;
        Some(writes.write)
    }

    /// The server refused the CLOSE of the temporary file of `write` with `code`, which is kept
    /// while that write runs.
    pub(crate) fn close_refused(&self, write: u64, code: u32) {
        let mut writes = self.writes();
        if write == writes.write {
            writes.close_refused = Some(code);
        }
    }

    /// The code the CLOSE of the write that runs was refused with.
    fn take_close_refusal(&self) -> Option<u32> {
        self.writes().close_refused.take()
    }

    /// An end is recorded.
    #[cfg(feature = "system-ssh")]
    pub(crate) fn is_ended(&self) -> bool {
        self.lock().is_some()
    }

    /// The end, waiting up to `bound` while none, or only [`LinkEnd::OutputEnded`], is
    /// recorded: the backend records how the stream ended a little after the stream's bytes
    /// stopped (the child's exit, the channel's close).
    fn settled(&self, bound: Option<Duration>) -> Option<LinkEnd> {
        let kept = self.lock();
        let Some(bound) = bound else {
            return kept.clone();
        };
        let (kept, _timed_out) = self
            .recorded
            .wait_timeout_while(kept, bound, |end| {
                matches!(end, None | Some(LinkEnd::OutputEnded { .. }))
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        kept.clone()
    }

    /// [`Self::settled`] within `bound` for a call with bounds of its own: it also ends at
    /// `deadline`, and `stopped`, looked at then and every `poll`, tells the failure that ends
    /// it. An end that is recorded comes before that failure.
    fn settled_unless(
        &self,
        bound: Duration,
        poll: Duration,
        deadline: Option<Instant>,
        stopped: impl Fn() -> Result<(), SftpError>,
    ) -> Result<Option<LinkEnd>, SftpError> {
        let started = Instant::now();
        loop {
            let left = bound.saturating_sub(started.elapsed());
            let step = deadline.map_or(poll, |at| {
                poll.min(at.saturating_duration_since(Instant::now()))
            });
            let end = self.settled(Some(left.min(step)));
            if !matches!(end, None | Some(LinkEnd::OutputEnded { .. })) {
                return Ok(end);
            }
            stopped()?;
            if left <= step {
                return Ok(end);
            }
        }
    }
}

/// The last bytes of a stderr, for [`SftpError::EndedBeforeSftp`].
pub(crate) struct Tail {
    bytes: VecDeque<u8>,
    /// `discovery.stderr_detail_limit`.
    limit: usize,
}

impl Tail {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            bytes: VecDeque::new(),
            limit,
        }
    }

    pub(crate) fn push(&mut self, data: &[u8]) {
        let keep = data
            .get(data.len().saturating_sub(self.limit)..)
            .unwrap_or_default();
        self.bytes.extend(keep);
        let over = self.bytes.len().saturating_sub(self.limit);
        self.bytes.drain(..over);
    }

    /// The kept bytes as they came (the tail of a tail is cut on bytes, not characters).
    pub(crate) fn raw(&self) -> Vec<u8> {
        self.bytes.iter().copied().collect()
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.raw()).into_owned()
    }
}

/// The stream's backend side (the channel and its session, or the `ssh` child): dropping it
/// ends that side, and [`Backside::end_now`] ends it while files still hold it.
pub(crate) trait Backside: Send + Sync {
    /// Ends the backend side now; its end is recorded as [`LinkEnd::Lost`].
    fn end_now(&self);
}

/// What keeps the stream's backend side open.
pub(crate) type Keep = Box<dyn Backside>;

/// What a client and its files share: the runtime, why the stream ended, the stream's
/// backend side (which ends once the client and every file are gone), and the bounds of the
/// layer.
struct Shared {
    runtime: Arc<Runtime>,
    state: Arc<LinkState>,
    keep: Keep,
    /// How long a failure waits for the backend to record the stream's end
    /// ([`LinkState::settled`]).
    settle: Duration,
    /// The most one answer to a read carries: `sftp.max_packet`.
    read_chunk: usize,
    /// [`SftpClient::close`] ran: the files' calls fail, although russh-sftp still holds
    /// bytes of an answer or the end of a file it read before.
    closed: AtomicBool,
    /// One listing at a time, so the stream counts the entries of one ([`LinkState::listed`]).
    listing: Arc<tokio::sync::Mutex<()>>,
    /// One file is written at a time, so a WRITE's refusal is that file's
    /// ([`LinkState::write_refused`]).
    writing: Arc<tokio::sync::Mutex<()>>,
    /// The bytes of a file one WRITE carries ([`write::chunk`]).
    write_chunk: usize,
    /// `sftp.request_timeout`.
    request_timeout: Duration,
    /// `discovery.poll_max`: how often a write looks at its cancel, also while a failure of it
    /// waits for the stream's end.
    poll: Duration,
}

impl Shared {
    /// [`SftpError::SessionLost`] once the client was closed, and the failure of the
    /// stream's end once one is recorded (a `ChannelTimeout` as [`SftpError::ChannelTimeout`]):
    /// a file's call checks it first, so what russh-sftp read ahead before does not come
    /// after the end.
    fn open(&self) -> Result<(), SftpError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SftpError::SessionLost);
        }
        match self.state.settled(None) {
            None => Ok(()),
            Some(end) => Err(after_end(end)),
        }
    }

    /// Runs `call` on the runtime and tells its failure apart; a stream that ended (or a
    /// client that was closed) fails it at once.
    fn run<T, F>(&self, call: F) -> Result<T, SftpError>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, RawError>> + Send + 'static,
    {
        self.open()?;
        self.run_anyway(call)
    }

    /// [`Self::run`] without the look at the stream's end ([`SftpClient::close`]).
    fn run_anyway<T, F>(&self, call: F) -> Result<T, SftpError>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, RawError>> + Send + 'static,
    {
        let done = run_blocking(&self.runtime, async move { Ok(call.await) })?;
        done.map_err(|e| self.failed(e))
    }

    fn failed(&self, e: RawError) -> SftpError {
        failed(e, &self.state, Some(self.settle))
    }

    /// [`Self::failed`] for a call with bounds of its own, which end the wait for the stream's
    /// end too ([`LinkState::settled_unless`]).
    fn failed_unless(
        &self,
        e: RawError,
        deadline: Option<Instant>,
        stopped: impl Fn() -> Result<(), SftpError>,
    ) -> SftpError {
        if !matches!(e, RawError::Status(_) | RawError::Timeout)
            && let Err(stopped) =
                self.state
                    .settled_unless(self.settle, self.poll, deadline, stopped)
        {
            return stopped;
        }
        // The wait above was the one for the end.
        failed(e, &self.state, None)
    }

    /// [`Self::failed_unless`] for a failure that russh-sftp gave as text.
    fn failed_text_unless(
        &self,
        message: String,
        deadline: Option<Instant>,
        stopped: impl Fn() -> Result<(), SftpError>,
    ) -> SftpError {
        match self
            .state
            .settled_unless(self.settle, self.poll, deadline, stopped)
        {
            Ok(end) => ended_or_text(end, message),
            Err(stopped) => stopped,
        }
    }
}

/// The wait of [`LinkState::settled`]: what the system backend takes at most from the
/// child's exit to the recorded end, which is the longer one (the embedded backend records the
/// end at the channel's close). `discovery.stderr_grace` from the exit's detection, and
/// [`SETTLE_LOOKS`] times `discovery.poll_max`.
fn settle_bound(settings: &SshSettings) -> Duration {
    settings.stderr_grace() + settings.poll_max().saturating_mul(SETTLE_LOOKS)
}

/// The `discovery.poll_max` steps from the child's exit to its recorded end when a descendant
/// holds the outputs (`system/output.rs`): the exit's detection (the waiting thread polls at
/// most that far apart), the read that began before it (it counts for nothing and runs to its
/// timeout), the read after it that times out (all `ssh` wrote is read then), and one for the
/// waiting thread's turn and its read of the log. `discovery.stderr_grace` runs from the
/// detection beside the two reads, so the sum bounds the wait however the two are set.
const SETTLE_LOOKS: u32 = 4;

/// A failure after the version exchange: an SFTP status as its kind, any other failure as
/// what ended the stream when it ended. A failure that came before the end was recorded (a
/// write to an `ssh` child that just exited fails before its end is seen) waits up to `settle`
/// for it; a timeout does not wait.
fn failed(e: RawError, state: &LinkState, settle: Option<Duration>) -> SftpError {
    let settle = settle.filter(|_| !matches!(e, RawError::Timeout));
    match e {
        RawError::Status(status) => from_status(&status, state),
        other => match state.settled(settle) {
            // A request the stalled write held: its own time ran out.
            Some(LinkEnd::Stalled { .. }) => SftpError::Timeout,
            Some(end) => after_end(end),
            None if matches!(other, RawError::Timeout) => SftpError::Timeout,
            None => SftpError::Other {
                code: None,
                message: other.to_string(),
            },
        },
    }
}

/// A failure of the version exchange: the stream's end tells why when it ended first. A
/// failure that came before the end was recorded (output that is not SFTP, then the end)
/// waits up to `settle` for it; a timeout does not wait.
fn failed_before(e: RawError, state: &LinkState, settle: Option<Duration>) -> SftpError {
    let settle = settle.filter(|_| !matches!(e, RawError::Timeout));
    match state.settled(settle) {
        Some(LinkEnd::Ended { exit, stderr_tail }) => SftpError::EndedBeforeSftp {
            ssh_exit: exit,
            stderr_tail,
        },
        // `EOF` without the close in the bound: no exit to tell.
        Some(LinkEnd::OutputEnded { stderr_tail }) => SftpError::EndedBeforeSftp {
            ssh_exit: None,
            stderr_tail,
        },
        Some(LinkEnd::SubsystemRefused) => SftpError::SubsystemUnavailable,
        Some(LinkEnd::Lost) => SftpError::SessionLost,
        Some(LinkEnd::Idle(idle)) => SftpError::ChannelTimeout { idle },
        #[cfg(feature = "system-ssh")]
        Some(LinkEnd::OutputLost { detail }) => output_lost(detail),
        Some(LinkEnd::OutOfBounds { detail }) => out_of_bounds(detail),
        Some(LinkEnd::Stalled { .. }) => SftpError::Timeout,
        // The wait above was the one for the end.
        None => failed(e, state, None),
    }
}

/// The failure of a call after the version exchange once the stream ended with `end`.
fn after_end(end: LinkEnd) -> SftpError {
    match end {
        LinkEnd::Idle(idle) => SftpError::ChannelTimeout { idle },
        #[cfg(feature = "system-ssh")]
        LinkEnd::OutputLost { detail } => output_lost(detail),
        LinkEnd::OutOfBounds { detail } => out_of_bounds(detail),
        // A stalled stream (`LinkEnd::Stalled`) too: the session is gone.
        _ => SftpError::SessionLost,
    }
}

/// [`LinkEnd::OutputLost`]: the session's output is not whole, before or after the version
/// exchange.
#[cfg(feature = "system-ssh")]
fn output_lost(detail: String) -> SftpError {
    SftpError::Backend(SshBackendError::Session { detail })
}

/// [`LinkEnd::OutOfBounds`]: a failure of this side's, with what the server sent.
fn out_of_bounds(detail: String) -> SftpError {
    SftpError::Other {
        code: None,
        message: detail,
    }
}

/// The stream ended before the version exchange was asked for (the backend's open saw it):
/// why, from the stream's end.
pub(crate) fn ended_before(state: &LinkState) -> SftpError {
    failed_before(
        RawError::UnexpectedBehavior("the SFTP stream ended".into()),
        state,
        None,
    )
}

/// An SFTP status as its kind. A code russh-sftp does not know comes as `SSH_FX_FAILURE`;
/// the stream kept the one the server sent ([`LinkState::status_code`]).
fn from_status(status: &Status, state: &LinkState) -> SftpError {
    match status.status_code {
        StatusCode::NoSuchFile => SftpError::NotFound,
        StatusCode::PermissionDenied => SftpError::PermissionDenied,
        code => {
            let sent = state.status_code(status.id);
            SftpError::Other {
                code: Some(sent.unwrap_or(code as u32)),
                message: status.error_message.clone(),
            }
        }
    }
}

/// A failure that russh-sftp gave as an `io::Error` (a file's reads), waiting for the end as
/// [`failed`] does.
fn failed_io(e: io::Error, state: &LinkState, settle: Duration) -> SftpError {
    match e.into_inner() {
        Some(inner) => match inner.downcast::<RawError>() {
            Ok(raw) => failed(*raw, state, Some(settle)),
            Err(other) => failed_io_text(other.to_string(), state, settle),
        },
        None => failed_io_text("an I/O error".into(), state, settle),
    }
}

fn failed_io_text(message: String, state: &LinkState, settle: Duration) -> SftpError {
    ended_or_text(state.settled(Some(settle)), message)
}

/// A failure given as text: the stream's `end` when it ended, or `message`.
fn ended_or_text(end: Option<LinkEnd>, message: String) -> SftpError {
    match end {
        Some(end) => after_end(end),
        None => SftpError::Other {
            code: None,
            message,
        },
    }
}

fn kind(file_type: FileType) -> SftpFileKind {
    match file_type {
        FileType::File => SftpFileKind::File,
        FileType::Dir => SftpFileKind::Dir,
        FileType::Symlink => SftpFileKind::Symlink,
        FileType::Other => SftpFileKind::Other,
    }
}

fn metadata(attrs: &Metadata) -> SftpMetadata {
    SftpMetadata {
        kind: kind(attrs.file_type()),
        size: attrs.size,
        modified: attrs
            .mtime
            .map(|secs| UNIX_EPOCH + Duration::from_secs(secs.into())),
        permissions: attrs.permissions.map(|mode| mode & PERMISSION_BITS),
    }
}

/// An SFTP session over the backend [`crate::SshConnector::sftp`] chose. Dropping it (and
/// every [`SftpFile`] it opened) closes the session: the embedded backend closes its
/// channel, the system one ends its `ssh` child.
pub struct SftpClient {
    session: Arc<Held>,
    shared: Arc<Shared>,
    backend: SelectedBackend,
}

impl fmt::Debug for SftpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpClient")
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}

/// The SFTP session and the client's place in the session list
/// ([`crate::SshConnector::sessions`]), held by the client and every file it opened: the
/// place goes with the last of them (or at [`SftpClient::close`]), so the list counts the
/// client as one SFTP handle for as long as the session can be used.
struct Held {
    listed: Mutex<Option<crate::sessions::Listed>>,
    session: SftpSession,
    /// What owns the backend side (the embedded session, the `ssh` child): held here, so it
    /// cannot go before the place, whatever order a holder's own fields are dropped in.
    _shared: Arc<Shared>,
}

impl Drop for Held {
    /// The place goes first, so the handle count changes before the backend side may close
    /// the session's entry; the session and the backend side go after it.
    fn drop(&mut self) {
        drop(
            self.listed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
    }
}

impl std::ops::Deref for Held {
    type Target = SftpSession;

    fn deref(&self) -> &SftpSession {
        &self.session
    }
}

/// How long the version exchange of [`start`] waits: the embedded backend's channel is open
/// already, so `sftp.request_timeout` bounds it; the system backend's child still connects
/// and authenticates then, which only its own end (or a cancel) bounds, as an exec without a
/// deadline. On both, what the open asks after the version (`limits@openssh.com`) waits for
/// its answer `sftp.request_timeout` at most from the version's head.
pub(crate) enum Negotiation {
    WithinRequestTimeout,
    #[cfg(feature = "system-ssh")]
    UntilTheStreamEnds,
}

/// The stream a backend gives [`start`]: the bytes (`link`), where the backend records why
/// the stream ended (`state`), and what holds the backend side open (`keep`).
pub(crate) struct Stream {
    pub(crate) link: Link,
    pub(crate) state: Arc<LinkState>,
    pub(crate) keep: Keep,
}

/// Runs the SFTP version exchange on the stream and gives the client. A cancel stops the
/// exchange ([`SftpError::Cancelled`]). Whether a failure came before or after the exchange is
/// what the stream saw ([`LinkState::versioned`]), not which future was polled first: an end
/// after the version's head (while the open asks for `limits@openssh.com`, or with the
/// version at once) is one after the exchange ([`SftpError::SessionLost`]). An open that
/// needs nothing past the version (no `limits@openssh.com`) succeeds although the stream ends
/// right after it: the end is one after the exchange, and the first call is `SessionLost`.
pub(crate) fn start(
    runtime: Arc<Runtime>,
    stream: Stream,
    settings: &SshSettings,
    backend: SelectedBackend,
    cancel: Option<SshCancel>,
    negotiation: Negotiation,
) -> Result<SftpClient, SftpError> {
    let Stream { link, state, keep } = stream;
    let mut config = sftp_config(settings);
    let request_timeout = config.request_timeout_secs;
    // The exchange's own bound is the one above; russh-sftp's timer of the `SSH_FXP_INIT`
    // answer starts once it is written, before the system `ssh` has connected.
    config.request_timeout_secs = u64::MAX;
    let deadline = match negotiation {
        Negotiation::WithinRequestTimeout => {
            Instant::now().checked_add(settings.sftp_request_timeout())
        }
        #[cfg(feature = "system-ssh")]
        Negotiation::UntilTheStreamEnds => None,
    };
    let poll = settings.poll_max();
    let settle = settle_bound(settings);
    let shared = Arc::new(Shared {
        runtime: Arc::clone(&runtime),
        state: Arc::clone(&state),
        keep,
        settle,
        // The range of `sftp.max_packet` (at most 256 KiB) fits usize on every platform.
        read_chunk: usize::try_from(settings.sftp_max_packet()).unwrap_or(usize::MAX),
        closed: AtomicBool::new(false),
        listing: Arc::new(tokio::sync::Mutex::new(())),
        writing: Arc::new(tokio::sync::Mutex::new(())),
        write_chunk: write::chunk(settings.sftp_max_write_packet()),
        request_timeout: settings.sftp_request_timeout(),
        poll,
    });
    let watch = cancel.clone();
    let versioned = Arc::clone(&state);
    let after_version = settings.sftp_request_timeout();
    let exchanged = run_blocking(&runtime, async move {
        let paused = Paused::default();
        let mut open = std::pin::pin!(SftpSession::new_with_config(link, config));
        let mut version = std::pin::pin!(versioned.version.notified());
        // The exchange up to the version's head, within the deadline of the negotiation (none
        // on the system backend). The version's head is looked at first: the open may end
        // with it (an end right after the version), which is an end after the exchange.
        let before = std::future::poll_fn(|cx| {
            if version.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            open.as_mut().poll(cx).map(Some)
        });
        let first = within(before, deadline, &paused, watch.as_ref(), poll).await;
        Ok(match first {
            Bounded::Done(Some(out)) => Bounded::Done(out),
            // The rest of the open (the `limits@openssh.com` request) is a request as any,
            // after the version exchange.
            Bounded::Done(None) => {
                let rest = Instant::now().checked_add(after_version);
                let rest = match (rest, deadline) {
                    (Some(rest), Some(deadline)) => Some(rest.min(deadline)),
                    (rest, deadline) => rest.or(deadline),
                };
                within(open, rest, &paused, watch.as_ref(), poll).await
            }
            Bounded::Expired => Bounded::Expired,
            Bounded::Cancelled => Bounded::Cancelled,
        })
    })?;
    // What the stream saw: the version's head came before any failure of the open could
    // (the stream looks at each packet before russh-sftp reads it).
    let after = state.versioned.load(Ordering::Acquire);
    let session = match exchanged {
        Bounded::Done(Ok(session)) => session,
        Bounded::Cancelled => return Err(SftpError::Cancelled),
        // An end then is one after the version exchange (`SessionLost`, as for any call).
        Bounded::Done(Err(e)) if after => return Err(failed(e, &state, Some(settle))),
        Bounded::Expired if after => return Err(failed(RawError::Timeout, &state, None)),
        Bounded::Done(Err(e)) => return Err(failed_before(e, &state, Some(settle))),
        Bounded::Expired => return Err(failed_before(RawError::Timeout, &state, None)),
    };
    session.set_timeout(request_timeout);
    Ok(SftpClient {
        session: Arc::new(Held {
            listed: Mutex::new(None),
            session,
            _shared: Arc::clone(&shared),
        }),
        shared,
        backend,
    })
}

impl SftpClient {
    /// What the stream shares with its backend, to see when all that holds it is gone.
    #[cfg(all(test, feature = "system-ssh", unix))]
    pub(crate) fn state_weak(&self) -> std::sync::Weak<LinkState> {
        Arc::downgrade(&self.shared.state)
    }

    /// Counts the client in the session list until it and every file it opened are dropped
    /// (or it is closed).
    pub(crate) fn listed(self, listed: crate::sessions::Listed) -> Self {
        *self
            .session
            .listed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(listed);
        self
    }

    /// The backend this session runs over, and why it was chosen.
    pub fn backend(&self) -> &SelectedBackend {
        &self.backend
    }

    /// Opens `path` for reading.
    pub fn open(&self, path: &str) -> Result<SftpFile, SftpError> {
        let (session, path) = (Arc::clone(&self.session), path.to_string());
        let file = self.shared.run(async move { session.open(path).await })?;
        Ok(SftpFile {
            file: Arc::new(tokio::sync::Mutex::new(file)),
            shared: Arc::clone(&self.shared),
            _session: Arc::clone(&self.session),
        })
    }

    /// The bytes of `path` from its start, at most `limit` of them.
    pub fn read(&self, path: &str, limit: u64) -> Result<Vec<u8>, SftpError> {
        self.read_at(path, u64::MIN, limit)
    }

    /// At most `len` bytes of `path` from `offset`: fewer only at the end of the file. `len`
    /// is the caller's bound of the memory the answer takes (the bytes are gathered as they
    /// come, not set aside first). A range past the largest offset (`offset + len` over
    /// `u64::MAX`) fails before anything is sent.
    pub fn read_at(&self, path: &str, offset: u64, len: u64) -> Result<Vec<u8>, SftpError> {
        within_offsets(offset, len)?;
        let file = self.open(path)?;
        let read = file.read_at(offset, len);
        let closed = file.close();
        let bytes = read?;
        closed?;
        Ok(bytes)
    }

    /// [`Self::read`] with the file's stamp, for [`SftpWriteOptions::if_unchanged`].
    pub fn read_stamped(&self, path: &str, limit: u64) -> Result<SftpRead, SftpError> {
        self.read_at_stamped(path, u64::MIN, limit)
    }

    /// [`Self::read_at`] with the file's stamp, for [`SftpWriteOptions::if_unchanged`].
    pub fn read_at_stamped(
        &self,
        path: &str,
        offset: u64,
        len: u64,
    ) -> Result<SftpRead, SftpError> {
        within_offsets(offset, len)?;
        let file = self.open(path)?;
        let read = file
            .metadata()
            .and_then(|m| Ok((m.stamp(), file.read_at(offset, len)?)));
        let closed = file.close();
        let (stamp, bytes) = read?;
        closed?;
        Ok(SftpRead { bytes, stamp })
    }

    /// The entries of the directory `path` (`SSH_FXP_READDIR`), with the target of each
    /// symbolic link (`SSH_FXP_READLINK` for each). One listing holds at most
    /// `sftp.max_packet` / 4 entries in 256 times `sftp.max_packet` bytes: past either the
    /// session ends ([`SftpError::Other`] with `code` `None`, for its calls from then on).
    pub fn read_dir(&self, path: &str) -> Result<Vec<SftpEntry>, SftpError> {
        let (session, path) = (Arc::clone(&self.session), path.to_string());
        let listing = Arc::clone(&self.shared.listing);
        // One listing at a time, its pages and its links' targets, until it returns.
        let one = self
            .shared
            .run(async move { Ok(listing.lock_owned().await) })?;
        let _listing = Listing::start(one, Arc::clone(&self.shared.state));
        let state = Arc::clone(&self.shared.state);
        let (dir, listed) = self.shared.run(async move {
            let dir = session.read_dir(path).await?;
            Ok((dir, state.listed_entries()))
        })?;
        let entries = without_dots(dir, listed)?;
        let session = Arc::clone(&self.session);
        let listed = self.shared.run(async move {
            let mut listed = Vec::with_capacity(entries.len());
            for entry in entries {
                let link_target = if entry.file_type() == FileType::Symlink {
                    match session.read_link(entry.path()).await {
                        Ok(target) => Some(target),
                        Err(RawError::Status(_)) => None,
                        Err(e) => return Err(e),
                    }
                } else {
                    None
                };
                listed.push((entry.file_name(), entry.metadata(), link_target));
            }
            Ok(listed)
        })?;
        Ok(listed
            .into_iter()
            .map(|(name, attrs, link_target)| {
                let m = metadata(&attrs);
                SftpEntry {
                    name,
                    kind: m.kind,
                    size: m.size,
                    modified: m.modified,
                    permissions: m.permissions,
                    link_target,
                }
            })
            .collect())
    }

    /// What `path` is, following a symbolic link (`SSH_FXP_STAT`).
    pub fn metadata(&self, path: &str) -> Result<SftpMetadata, SftpError> {
        let (session, path) = (Arc::clone(&self.session), path.to_string());
        let attrs = self
            .shared
            .run(async move { session.metadata(path).await })?;
        Ok(metadata(&attrs))
    }

    /// What `path` is, not following a symbolic link (`SSH_FXP_LSTAT`).
    pub fn symlink_metadata(&self, path: &str) -> Result<SftpMetadata, SftpError> {
        let (session, path) = (Arc::clone(&self.session), path.to_string());
        let attrs = self
            .shared
            .run(async move { session.symlink_metadata(path).await })?;
        Ok(metadata(&attrs))
    }

    /// What the symbolic link `path` points to (`SSH_FXP_READLINK`).
    pub fn read_link(&self, path: &str) -> Result<String, SftpError> {
        let (session, path) = (Arc::clone(&self.session), path.to_string());
        let target = self
            .shared
            .run(async move { session.read_link(path).await })?;
        Ok(target)
    }

    /// The absolute form of `path` on the server (`SSH_FXP_REALPATH`; `.` is the starting
    /// directory).
    pub fn canonicalize(&self, path: &str) -> Result<String, SftpError> {
        let (session, path) = (Arc::clone(&self.session), path.to_string());
        let absolute = self
            .shared
            .run(async move { session.canonicalize(path).await })?;
        Ok(absolute)
    }

    /// Ends the session now, although files are still open: the embedded backend closes its
    /// channel, the system one ends its `ssh` child. The files' calls fail with
    /// [`SftpError::SessionLost`] after it, also for what russh-sftp read ahead for them.
    pub fn close(self) -> Result<(), SftpError> {
        self.shutdown()
    }

    /// [`Self::close`] through a shared reference: other references to the client (a call
    /// under way on another thread) do not keep the session open. Calls of the client and its
    /// files that start after it fail with [`SftpError::SessionLost`]; a call already under
    /// way can still give its result or the server's status. It blocks until the backend
    /// records the end, `discovery.stderr_grace` and four `discovery.poll_max` at most. A
    /// later call does nothing and gives `Ok`.
    pub fn shutdown(&self) -> Result<(), SftpError> {
        if self.shared.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let session = Arc::clone(&self.session);
        // The end of the input first (the server's own way to end), then the backend side.
        let closed = self.shared.run_anyway(async move { session.close().await });
        self.shared.keep.end_now();
        let _end = self.shared.state.settled(Some(self.shared.settle));
        // The session is over although files may still hold it: so is its place in the list.
        drop(
            self.session
                .listed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
        closed
    }
}

/// A listing that runs: the stream counts its `SSH_FXP_NAME` answers while it is held, and
/// no other listing of the client starts.
struct Listing {
    _one: tokio::sync::OwnedMutexGuard<()>,
    state: Arc<LinkState>,
}

impl Listing {
    fn start(one: tokio::sync::OwnedMutexGuard<()>, state: Arc<LinkState>) -> Self {
        state.start_listing();
        Self { _one: one, state }
    }
}

impl Drop for Listing {
    fn drop(&mut self) {
        self.state.end_listing();
    }
}

/// The entries of a listing without `.` and `..`. russh-sftp's iterator leaves each of them out
/// by calling itself (`client/fs/dir.rs` `ReadDir::next`), as deep as the longest run of them,
/// which the server chooses; this crate cannot reach the entries otherwise (the iterator's
/// fields and the session under `SftpSession` are private to russh-sftp). So it runs on a
/// thread whose stack bears one such call for each entry the stream counted (`listed`, at most
/// what one listing holds).
fn without_dots(dir: ReadDir, listed: u64) -> Result<Vec<DirEntry>, SftpError> {
    let stack = usize::try_from(listed)
        .unwrap_or(usize::MAX)
        .saturating_mul(LISTING_STACK_PER_ENTRY)
        .saturating_add(LISTING_STACK_BASE);
    let failed = |message: String| SftpError::Other {
        code: None,
        message,
    };
    std::thread::Builder::new()
        .name("ssh-sftp-list".into())
        .stack_size(stack)
        .spawn(move || dir.collect::<Vec<_>>())
        .map_err(|e| failed(format!("the listing's thread did not start: {e}")))?
        .join()
        .map_err(|_| failed("the listing's thread failed".into()))
}

/// `offset + len` stays within the offsets of a file: russh-sftp adds the lengths of the
/// answers to the offset without a check of its own.
fn within_offsets(offset: u64, len: u64) -> Result<(), SftpError> {
    match offset.checked_add(len) {
        Some(_) => Ok(()),
        None => Err(SftpError::Other {
            code: None,
            message: format!("the range {len} bytes from {offset} is past the largest offset"),
        }),
    }
}

/// A file [`SftpClient::open`] opened for reading. Dropping it closes the handle without
/// waiting for the answer.
pub struct SftpFile {
    file: Arc<tokio::sync::Mutex<File>>,
    shared: Arc<Shared>,
    _session: Arc<Held>,
}

impl fmt::Debug for SftpFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpFile").finish_non_exhaustive()
    }
}

impl SftpFile {
    /// At most `max_len` bytes from where the last `read` ended (the start at first), and no
    /// more than one answer of the server carries (`sftp.max_packet`); an empty answer is the
    /// end of the file. `max_len` 0 fails (it would be told from the end otherwise).
    pub fn read(&self, max_len: usize) -> Result<Vec<u8>, SftpError> {
        self.shared.open()?;
        if max_len == usize::MIN {
            return Err(SftpError::Other {
                code: None,
                message: "a read of 0 bytes asks for nothing".into(),
            });
        }
        let file = Arc::clone(&self.file);
        let (state, settle) = (Arc::clone(&self.shared.state), self.shared.settle);
        let size = max_len.min(self.shared.read_chunk);
        let read = run_blocking(&self.shared.runtime, async move {
            let mut file = file.lock().await;
            let mut buf = vec![u8::MIN; size];
            Ok(file.read(&mut buf).await.map(|n| {
                buf.truncate(n);
                buf
            }))
        })?;
        read.map_err(|e| failed_io(e, &state, settle))
    }

    /// At most `len` bytes from `offset`, fewer only at the end of the file. The place of
    /// [`Self::read`] stays where it was. `len` bounds the memory of the answer as for
    /// [`SftpClient::read_at`], and a range past the largest offset fails before anything is
    /// sent.
    pub fn read_at(&self, offset: u64, len: u64) -> Result<Vec<u8>, SftpError> {
        self.shared.open()?;
        within_offsets(offset, len)?;
        let file = Arc::clone(&self.file);
        let (state, settle) = (Arc::clone(&self.shared.state), self.shared.settle);
        let read = run_blocking(&self.shared.runtime, async move {
            let mut file = file.lock().await;
            let read = async {
                let place = file.stream_position().await?;
                file.seek(SeekFrom::Start(offset)).await?;
                let mut bytes = Vec::new();
                let got = (&mut *file).take(len).read_to_end(&mut bytes).await;
                file.seek(SeekFrom::Start(place)).await?;
                got.map(|_| bytes)
            };
            Ok(read.await)
        })?;
        read.map_err(|e| failed_io(e, &state, settle))
    }

    /// What the open file is (`SSH_FXP_FSTAT`).
    pub fn metadata(&self) -> Result<SftpMetadata, SftpError> {
        self.shared.open()?;
        let file = Arc::clone(&self.file);
        let attrs = self
            .shared
            .run(async move { file.lock().await.metadata().await })?;
        Ok(metadata(&attrs))
    }

    /// Closes the handle and waits for the server's answer.
    pub fn close(self) -> Result<(), SftpError> {
        self.shared.open()?;
        let (state, settle) = (Arc::clone(&self.shared.state), self.shared.settle);
        let Some(file) = Arc::into_inner(self.file) else {
            return Ok(());
        };
        let closed = run_blocking(&self.shared.runtime, async move {
            Ok(file.into_inner().close().await)
        })?;
        closed.map_err(|e| failed_io(e, &state, settle))
    }
}

#[cfg(test)]
mod tests;
