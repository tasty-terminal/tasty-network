//! SFTP writes, uploads and file management (android #5, docs/design/mobile.md "바인딩 API
//! (2단계, SSH)"). The rules of a write (a temporary name, then one rename) are the core's:
//! docs/design/ssh-backends.md "SFTP 쓰기".
//!
//! The core's upload reads a `Read` on its calling thread, which an app cannot hand over. So
//! [`SftpWriter`] runs that upload on a thread of its own and feeds it the app's pieces one at
//! a time: nothing queues up here.

use std::fmt;
use std::io::{self, BufRead as _, Cursor, Read};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use tasty_net_ssh::{
    SftpRead, SftpRename, SftpRenameState, SftpStamp, SftpWriteError, SftpWriteOptions, SshCancel,
};

use crate::channel::CancelHandle;
use crate::exec::deadline_of;
use crate::sftp::{SftpFailure, SftpSession, failure};

/// The name of an upload's thread.
const UPLOAD_THREAD: &str = "tasty-sftp-upload";

/// What tells one state of a file from a later one (`SftpStamp`). The time is in whole
/// seconds, so a change within the second of the last one that keeps the size is not seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SftpStampRecord {
    /// The modification time (whole seconds), when the server sent it.
    pub modified: Option<SystemTime>,
    /// The size in bytes, when the server sent it.
    pub size: Option<u64>,
}

impl From<SftpStamp> for SftpStampRecord {
    fn from(s: SftpStamp) -> Self {
        Self {
            modified: s.modified,
            size: s.size,
        }
    }
}

impl From<SftpStampRecord> for SftpStamp {
    fn from(s: SftpStampRecord) -> Self {
        Self {
            modified: s.modified,
            size: s.size,
        }
    }
}

/// Bytes of a file with its stamp from before they were read (`SftpRead`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SftpReadRecord {
    /// The bytes.
    pub bytes: Vec<u8>,
    /// What [`SftpWriteOptionsInput::if_unchanged`] takes.
    pub stamp: SftpStampRecord,
}

impl From<SftpRead> for SftpReadRecord {
    fn from(read: SftpRead) -> Self {
        Self {
            bytes: read.bytes,
            stamp: read.stamp.into(),
        }
    }
}

/// The options of [`SftpSession::write`] and [`SftpSession::open_upload`]
/// (`SftpWriteOptions`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SftpWriteOptionsInput {
    /// Writes only while the target is the file this stamp tells
    /// ([`SftpSession::read_all_stamped`]), looked at before anything is written; otherwise
    /// `Changed`. A change after that look is not seen. None does not compare.
    ///
    /// Give None for an upload, which goes to a new name only. With a stamp it never succeeds:
    /// it fails with `NotSent` and `AlreadyExists` when the name exists, and with `NotSent` and
    /// `Changed` (`found` none) when it does not.
    pub if_unchanged: Option<SftpStampRecord>,
    /// When the write ends at the latest, from the call; past it it ends with `TimedOut`. For
    /// an upload it covers the app's pieces too. None, or a time too far to represent, is no
    /// deadline.
    pub deadline: Option<Duration>,
}

impl SftpWriteOptionsInput {
    /// The core options that end at `deadline` or with `cancel`.
    fn core(&self, deadline: Option<Instant>, cancel: Option<SshCancel>) -> SftpWriteOptions {
        SftpWriteOptions {
            if_unchanged: self.if_unchanged.map(SftpStamp::from),
            deadline,
            cancel,
            progress: None,
        }
    }
}

/// What [`SftpSession::rename`] does when the new name exists (`SftpRename`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SftpRenameKind {
    /// Fails with `AlreadyExists`.
    NoReplace,
    /// Replaces it in one step, or fails with `Unsupported` on a server that cannot.
    Replace,
}

impl From<SftpRenameKind> for SftpRename {
    fn from(kind: SftpRenameKind) -> Self {
        match kind {
            SftpRenameKind::NoReplace => Self::NoReplace,
            SftpRenameKind::Replace => Self::Replace,
        }
    }
}

/// Why a write or an upload failed, by what that means for the target (`SftpWriteError`). The
/// failures are boxed to keep a `Result` small; UniFFI hands a `Box<T>` over as a `T`.
#[uniffi::export(Display)]
#[derive(Debug, uniffi::Error)]
#[non_exhaustive]
pub enum SftpWriteFailure {
    /// The rename that puts the file in its place was not asked for: the target is as it was.
    NotSent {
        /// Why.
        failure: Box<SftpFailure>,
    },
    /// The server refused that rename: the target is as it was.
    Refused {
        /// Why.
        failure: Box<SftpFailure>,
    },
    /// The rename was asked for and no answer came: the target may be the old file or the new
    /// one, so look at it again.
    Unanswered {
        /// Why.
        failure: Box<SftpFailure>,
    },
}

impl From<&SftpWriteError> for SftpWriteFailure {
    fn from(e: &SftpWriteError) -> Self {
        let failure = Box::new(SftpFailure::from(&e.error));
        match e.rename {
            SftpRenameState::NotSent => Self::NotSent { failure },
            SftpRenameState::Refused => Self::Refused { failure },
            SftpRenameState::Unanswered => Self::Unanswered { failure },
        }
    }
}

impl fmt::Display for SftpWriteFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSent { failure } | Self::Refused { failure } => write!(f, "{failure}"),
            Self::Unanswered { failure } => write!(
                f,
                "{failure} (whether the file was put in its place is not known)"
            ),
        }
    }
}

impl std::error::Error for SftpWriteFailure {}

fn write_failure(e: SftpWriteError) -> SftpWriteFailure {
    SftpWriteFailure::from(&e)
}

/// A failure before the core was asked for anything.
fn not_sent(failure: SftpFailure) -> SftpWriteFailure {
    SftpWriteFailure::NotSent {
        failure: Box::new(failure),
    }
}

/// A failure of this side.
fn own_failure(detail: String) -> SftpFailure {
    SftpFailure::Other { code: None, detail }
}

/// Where the app's side of an upload hands its pieces to the reading side, one at a time. All
/// that ends a wait of either side changes this state under its lock, so no wake is missed.
#[derive(Debug, Default)]
pub(crate) struct HandOver {
    state: Mutex<HandOverState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct HandOverState {
    /// Handed over and not taken yet.
    piece: Option<Vec<u8>>,
    /// Nothing is taken any more: the app ended the file, the upload ended, or the session was
    /// closed.
    over: bool,
}

impl HandOver {
    fn state(&self) -> MutexGuard<'_, HandOverState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the hand-over and wakes both sides. The reader takes it for the end of the file, so
    /// a session that is closed must refuse the rename before this
    /// ([`SftpSession::force_close`]).
    pub(crate) fn end(&self) {
        self.state().over = true;
        self.changed.notify_all();
    }
}

/// The app's side of a [`HandOver`]; dropping it ends the file.
pub(crate) struct Feed(Arc<HandOver>);

impl Feed {
    /// Hands `piece` over and waits until the reader takes it. False when it did not, as the
    /// hand-over is over.
    pub(crate) fn send(&mut self, piece: Vec<u8>) -> bool {
        let mut state = self.0.state();
        if state.over {
            return false;
        }
        state.piece = Some(piece);
        self.0.changed.notify_all();
        let mut state = self
            .0
            .changed
            .wait_while(state, |s| s.piece.is_some() && !s.over)
            .unwrap_or_else(PoisonError::into_inner);
        state.piece.take().is_none()
    }

    /// What the session ends when it is closed.
    pub(crate) fn hand_over(&self) -> &Arc<HandOver> {
        &self.0
    }
}

impl Drop for Feed {
    fn drop(&mut self) {
        self.0.end();
    }
}

/// The app's pieces as the stream the core's upload reads. The end of the hand-over is the end
/// of the file, unless the upload was cancelled.
///
/// The core looks at its deadline and cancel between two reads, not while one blocks, and
/// again after an `Interrupted` one. So a wait that either of them ends is `Interrupted` here.
/// A closed session is neither, and the core would read again without end: there the stream
/// ends, and the core's next request fails with `SessionLost`.
pub(crate) struct Pieces {
    from: Arc<HandOver>,
    piece: Cursor<Vec<u8>>,
    deadline: Option<Instant>,
    cancel: SshCancel,
}

/// The two sides of a new hand-over.
pub(crate) fn pieces(deadline: Option<Instant>, cancel: SshCancel) -> (Feed, Pieces) {
    let feed = Feed(Arc::default());
    let pieces = Pieces {
        from: Arc::clone(feed.hand_over()),
        piece: Cursor::default(),
        deadline,
        cancel,
    };
    (feed, pieces)
}

impl Pieces {
    /// The next piece; none at the end of the hand-over.
    fn next(&self) -> io::Result<Option<Vec<u8>>> {
        let state = self.from.state();
        let waits = |s: &mut HandOverState| s.piece.is_none() && !s.over;
        let changed = &self.from.changed;
        let mut state = match self.deadline {
            Some(at) => {
                let left = at.saturating_duration_since(Instant::now());
                changed
                    .wait_timeout_while(state, left, waits)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
            }
            None => changed
                .wait_while(state, waits)
                .unwrap_or_else(PoisonError::into_inner),
        };
        if state.over {
            // A piece still here was not taken: its `send` tells so.
            return if self.cancel.is_cancelled() {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(None)
            };
        }
        let piece = state.piece.take().ok_or(io::ErrorKind::Interrupted)?;
        changed.notify_all();
        Ok(Some(piece))
    }
}

impl Drop for Pieces {
    fn drop(&mut self) {
        self.from.end();
    }
}

impl Read for Pieces {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // An empty piece of the app is not the end.
        while self.piece.fill_buf()?.is_empty() {
            match self.next()? {
                Some(piece) => self.piece = Cursor::new(piece),
                None => break,
            }
        }
        self.piece.read(buf)
    }
}

/// An upload under way: its feed, and the thread that runs it.
struct Upload {
    feed: Feed,
    thread: JoinHandle<Result<u64, SftpWriteError>>,
}

impl Upload {
    /// Ends the feed and waits for the outcome.
    fn end(self) -> Result<u64, SftpWriteFailure> {
        drop(self.feed);
        match self.thread.join() {
            Ok(outcome) => outcome.map_err(write_failure),
            // How far a panicked upload went is not known.
            Err(_) => Err(SftpWriteFailure::Unanswered {
                failure: Box::new(own_failure("the upload stopped unexpectedly".to_string())),
            }),
        }
    }
}

/// An upload opened by [`SftpSession::open_upload`]: the app hands it the new file in pieces,
/// and [`SftpWriter::finish`] puts the file in its place. Until then no file has the name.
///
/// It uses one thread, which ends with `finish`, [`SftpWriter::abort`], a failure or
/// [`SftpSession::force_close`]. Dropping the writer before `finish` aborts the upload without
/// waiting for its end. Its calls run one after the other; `abort` also ends one under way.
///
/// `force_close` ends an unfinished upload without a further call, and lets go a `write` or
/// `finish` that is blocked, waiting for the upload to take a piece or for its turn. That call,
/// or else the first `write` or `finish` after it, tells how the upload really ended:
///
/// - usually `NotSent` and `SessionLost`;
/// - the failure of an upload that had failed before the close, such as `NotSent` and
///   `TimedOut` when its `deadline` had ended it. A `deadline` that passes during the close can
///   give `TimedOut` too;
/// - for a `finish` whose rename was already asked for, how that went: success, `Refused` (the
///   server answered with a refusal) or `Unanswered`.
///
/// The temporary file may stay at the server. Calls after that one fail with `NotSent` and
/// `AlreadyClosed`.
#[derive(uniffi::Object)]
pub struct SftpWriter {
    upload: Mutex<Option<Upload>>,
    cancel: SshCancel,
}

impl fmt::Debug for SftpWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpWriter").finish_non_exhaustive()
    }
}

impl SftpWriter {
    fn upload(&self) -> MutexGuard<'_, Option<Upload>> {
        self.upload.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for SftpWriter {
    fn drop(&mut self) {
        // Before the feed goes with the fields: its end is then no end of the file.
        self.cancel.request_cancel();
    }
}

#[uniffi::export]
impl SftpWriter {
    /// Hands over the next bytes of the file and blocks until the upload takes them. The upload
    /// gathers pieces until they fill one transfer unit, or until `finish` ends them, and only
    /// then goes on to write them to the server. So a `write` can succeed with nothing sent to
    /// the server (a short piece, an empty one). A failure of the bytes of such a `write`, or a
    /// connection lost while the upload waits for the app's next piece, shows only after the
    /// upload went on to write: in a later call, or in the `finish` that ended the pieces. A lost
    /// connection can show there before any request is sent.
    ///
    /// The first `write` differs: before the upload takes a piece it waits for its turn, looks
    /// the target up and opens the temporary file. A failure there, a lost connection too, comes
    /// from that first `write` (or `finish`), with no piece taken.
    ///
    /// Only the success of [`SftpWriter::finish`] tells that all is there. A failure ends the
    /// upload, and later calls fail with `NotSent` and `AlreadyClosed`.
    pub fn write(&self, bytes: Vec<u8>) -> Result<(), SftpWriteFailure> {
        let mut upload = self.upload();
        let running = upload
            .as_mut()
            .ok_or_else(|| not_sent(SftpFailure::AlreadyClosed))?;
        if running.feed.send(bytes) {
            return Ok(());
        }
        // The upload ended before the end of its feed or its session was closed, so it failed.
        match upload.take().map(Upload::end) {
            Some(Err(e)) => Err(e),
            Some(Ok(_)) | None => Err(not_sent(SftpFailure::AlreadyClosed)),
        }
    }

    /// Ends the file: waits for the server's answer to every byte, gives the file its name and
    /// returns its length. Later calls fail with `NotSent` and `AlreadyClosed`.
    pub fn finish(&self) -> Result<u64, SftpWriteFailure> {
        let mut upload = self.upload();
        let running = upload
            .take()
            .ok_or_else(|| not_sent(SftpFailure::AlreadyClosed))?;
        running.end()
    }

    /// Gives the upload up, also while another call waits, and blocks until it ended and its
    /// temporary file was removed as far as the session allows (a bounded wait). The temporary
    /// file of an upload that ends while that file is being opened may go a little later. A
    /// `finish` whose rename was already asked for can still have put the file in its place:
    /// that call tells. Later calls fail with `NotSent` and `AlreadyClosed`; a second `abort`
    /// does nothing.
    pub fn abort(&self) {
        // First, so that a call under way ends and lets the lock go.
        self.cancel.request_cancel();
        let mut upload = self.upload();
        if let Some(running) = upload.take() {
            let _given_up = running.end();
        }
    }
}

/// Writing and managing. Only `write` and `open_upload` take a deadline and can be cancelled;
/// each request of the others is bounded by `sftp.request_timeout`, and after a `Timeout` or a
/// `SessionLost` of theirs the server may have done what was asked.
#[uniffi::export]
impl SftpSession {
    /// The file `path` from its start, `limit` bytes at most (the caller's memory bound), with
    /// the stamp a later write checks.
    pub fn read_all_stamped(
        &self,
        path: String,
        limit: u64,
    ) -> Result<SftpReadRecord, SftpFailure> {
        let read = self.client()?.read_stamped(&path, limit);
        read.map(SftpReadRecord::from).map_err(failure)
    }

    /// `len` bytes of the file `path` from `offset`, as [`SftpSession::read_at`], with the
    /// stamp a later write checks.
    pub fn read_at_stamped(
        &self,
        path: String,
        offset: u64,
        len: u64,
    ) -> Result<SftpReadRecord, SftpFailure> {
        let read = self.client()?.read_at_stamped(&path, offset, len);
        read.map(SftpReadRecord::from).map_err(failure)
    }

    /// Writes `data` as the whole file `path`, new or in place of the one there. The target is
    /// the old file or the new one at any moment; a server that cannot replace in one step is
    /// `Unsupported`, with nothing written. The new file keeps the old one's `rwx` bits, and a
    /// symbolic link stays. `cancel` ends the write with `Cancelled`.
    ///
    /// One write or upload of a session runs at a time, and another waits for it, within its
    /// own deadline and cancel. So a write waits for an open [`SftpWriter`] of this session
    /// until that one ends.
    pub fn write(
        &self,
        path: String,
        data: Vec<u8>,
        options: SftpWriteOptionsInput,
        cancel: Option<Arc<CancelHandle>>,
    ) -> Result<(), SftpWriteFailure> {
        let client = self.client().map_err(not_sent)?;
        let cancel = cancel.map(|c| c.inner.ssh_cancel().clone());
        let options = options.core(deadline_of(options.deadline), cancel);
        client.write(&path, &data, options).map_err(write_failure)
    }

    /// Starts the upload of the new file `path`, which the app then hands over in pieces. It
    /// does not wait for the server: a name that exists (`AlreadyExists`) and every other
    /// failure comes from the first [`SftpWriter::write`] or [`SftpWriter::finish`] after it.
    ///
    /// The upload counts as the session's one write until it ends (see [`SftpSession::write`]):
    /// a writer that is left open holds up the others. [`SftpSession::force_close`] ends it, and
    /// those that wait for it.
    ///
    /// An upload that waits for the app's next piece does not end by itself when the connection
    /// is lost. What ends it is the `finish` or `abort` of its writer (or its drop), the
    /// `deadline` of its options, or [`SftpSession::force_close`]. A `write` alone cannot be
    /// relied on to end it: until the pieces fill one transfer unit no request goes out, so the
    /// `write` succeeds and the lost connection does not show (see [`SftpWriter::write`]). Until
    /// the upload ends, the writes and uploads that wait for their turn keep waiting too, unless
    /// their own deadline or cancel ends them. So an app that learns that the connection is gone
    /// calls `force_close`, or `abort` on the writer it has open.
    ///
    /// `if_unchanged` must be None: with a stamp the upload always fails, with `AlreadyExists`
    /// when the name exists and with `Changed` (`found` none) when it does not, both in
    /// `NotSent`.
    pub fn open_upload(
        &self,
        path: String,
        options: SftpWriteOptionsInput,
    ) -> Result<Arc<SftpWriter>, SftpWriteFailure> {
        let client = Arc::clone(self.client().map_err(not_sent)?);
        let cancel = SshCancel::new();
        let deadline = deadline_of(options.deadline);
        let (feed, mut source) = pieces(deadline, cancel.clone());
        self.admit(feed.hand_over()).map_err(not_sent)?;
        let options = options.core(deadline, Some(cancel.clone()));
        let thread = std::thread::Builder::new()
            .name(UPLOAD_THREAD.to_string())
            .spawn(move || client.upload(&path, &mut source, options))
            .map_err(|e| not_sent(own_failure(format!("no thread for the upload: {e}"))))?;
        Ok(Arc::new(SftpWriter {
            upload: Mutex::new(Some(Upload { feed, thread })),
            cancel,
        }))
    }

    /// Makes the empty file `path`; `AlreadyExists` when the name is taken.
    pub fn create_file(&self, path: String) -> Result<(), SftpFailure> {
        self.client()?.create_file(&path).map_err(failure)
    }

    /// Makes the directory `path`, in a folder that exists; `AlreadyExists` when the name is
    /// taken.
    pub fn create_dir(&self, path: String) -> Result<(), SftpFailure> {
        self.client()?.create_dir(&path).map_err(failure)
    }

    /// Renames (moves) the file or directory `from` to `to`, within one file system of the
    /// server. A symbolic link itself is renamed.
    pub fn rename(&self, from: String, to: String, how: SftpRenameKind) -> Result<(), SftpFailure> {
        self.client()?
            .rename(&from, &to, how.into())
            .map_err(failure)
    }

    /// Removes the file or symbolic link `path` (the link, not what it points to).
    pub fn remove_file(&self, path: String) -> Result<(), SftpFailure> {
        self.client()?.remove_file(&path).map_err(failure)
    }

    /// Removes the empty directory `path`; `DirNotEmpty` when it has entries. Nothing is
    /// removed recursively.
    pub fn remove_dir(&self, path: String) -> Result<(), SftpFailure> {
        self.client()?.remove_dir(&path).map_err(failure)
    }
}
