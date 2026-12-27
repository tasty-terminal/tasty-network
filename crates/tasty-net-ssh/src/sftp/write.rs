//! Writing files and managing names over SFTP (docs/design/ssh-backends.md "SFTP 쓰기"), over
//! either backend.
//!
//! - A file is written whole to a new name beside the target and renamed to it, so the target
//!   is the old file or the new one at any moment. [`SftpClient::write`] replaces the target
//!   with `posix-rename@openssh.com` only: a server without it is [`SftpError::Unsupported`]
//!   before anything is written, and the target is never removed first.
//!   [`SftpClient::upload`] does not replace.
//! - A failure tells whether the rename was asked for ([`SftpRenameState`]): once it was and no
//!   answer came, the target may be either file.
//! - Most servers answer `SSH_FX_FAILURE` for a name that exists, a directory with entries and
//!   a full disk alike, so that answer is followed by one question that tells them apart.

use std::fmt;
use std::io::{self, Read};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as RawError;
use russh_sftp::client::fs::File;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use tokio::io::AsyncWriteExt as _;
use tokio::sync::oneshot;

use super::{SftpClient, SftpError, SftpFile, SftpFileKind, SftpMetadata, SftpStamp};
use crate::cancel::{SshCancel, current_cancel};
use crate::embedded::{Bounded, Paused, run_blocking, within};

/// The extension of a rename that replaces its target, and the version of it.
const POSIX_RENAME: (&str, &str) = ("posix-rename@openssh.com", "1");

const NO_SUCH_FILE: u32 = StatusCode::NoSuchFile as u32;
const PERMISSION_DENIED: u32 = StatusCode::PermissionDenied as u32;
const FAILURE: u32 = StatusCode::Failure as u32;
const OP_UNSUPPORTED: u32 = StatusCode::OpUnsupported as u32;
/// Status codes of the later drafts of the protocol, which some servers send in version 3 too.
const SSH_FX_FILE_ALREADY_EXISTS: u32 = 11;
const SSH_FX_NO_SPACE_ON_FILESYSTEM: u32 = 14;
const SSH_FX_QUOTA_EXCEEDED: u32 = 15;
const SSH_FX_DIR_NOT_EMPTY: u32 = 18;

/// The nine `rwx` bits, which a file that replaces another takes from it. The set-ID bits are
/// left out, as a write to a file in place clears them.
const RWX_BITS: u32 = 0o777;
/// What a WRITE packet holds besides its data at most: 25 bytes (its length, type and id, and
/// the lengths and the offset) and the longest handle of the protocol (256 bytes).
const WRITE_HEAD: u32 = 281;
/// The longest file name of the common file systems, in bytes.
const NAME_MAX: usize = 255;
/// The random bytes of a temporary name.
const RANDOM_LEN: usize = size_of::<u128>();

/// The bytes of a file handed to russh-sftp at a time: what one WRITE of at most
/// `sftp.max_write_packet` carries.
pub(super) fn chunk(max_write_packet: u32) -> usize {
    usize::try_from(max_write_packet.saturating_sub(WRITE_HEAD)).unwrap_or(usize::MAX)
}

/// The options of [`SftpClient::write`] and [`SftpClient::upload`].
#[derive(Default)]
pub struct SftpWriteOptions {
    /// Writes only while the target is the file this stamp tells
    /// ([`SftpClient::read_stamped`]), looked at before anything is written; otherwise
    /// [`SftpError::Changed`]. A change after that look is not seen.
    pub if_unchanged: Option<SftpStamp>,
    /// When the write ends at the latest ([`SftpError::TimedOut`]). `None` is no deadline.
    pub deadline: Option<Instant>,
    /// A cancel that ends the write ([`SftpError::Cancelled`]); without one, that of the calling
    /// thread's [`crate::SshCancelScope`].
    pub cancel: Option<SshCancel>,
    /// Called on the calling thread with the bytes handed to the session so far, after each
    /// piece. The server's answer for the last ones comes later: only the write's `Ok` tells
    /// that all is there.
    pub progress: Option<Box<dyn FnMut(u64) + Send>>,
}

impl fmt::Debug for SftpWriteOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpWriteOptions")
            .field("if_unchanged", &self.if_unchanged)
            .field("deadline", &self.deadline)
            .field("cancel", &self.cancel.is_some())
            .field("progress", &self.progress.is_some())
            .finish()
    }
}

/// How far the rename that puts a written file in its place went when the write failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SftpRenameState {
    /// It was not asked for: the target is as it was. The temporary file was removed as far as
    /// the session allowed; that of a write that ended while the file was being opened is
    /// removed once the server answers, which may be after the call returned.
    NotSent,
    /// The server refused it: the target is as it was. The temporary file was removed as above.
    Refused,
    /// It was asked for and no answer came (a cancel, the deadline, `sftp.request_timeout`, the
    /// end of the session): the target may be the old file or the new one, so look at it again.
    /// The temporary file is left as it is.
    Unanswered,
}

/// Why [`SftpClient::write`] or [`SftpClient::upload`] failed, and what that means for the
/// target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SftpWriteError {
    pub error: SftpError,
    pub rename: SftpRenameState,
}

impl fmt::Display for SftpWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.error)?;
        match self.rename {
            SftpRenameState::NotSent | SftpRenameState::Refused => Ok(()),
            SftpRenameState::Unanswered => {
                write!(f, " (whether the file was put in its place is not known)")
            }
        }
    }
}

impl std::error::Error for SftpWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

fn not_sent(error: SftpError) -> SftpWriteError {
    SftpWriteError {
        error,
        rename: SftpRenameState::NotSent,
    }
}

/// What [`SftpClient::rename`] does when the new name exists.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SftpRename {
    /// Fails with [`SftpError::AlreadyExists`].
    #[default]
    NoReplace,
    /// Replaces it in one step (`posix-rename@openssh.com`), or fails with
    /// [`SftpError::Unsupported`] on a server without that.
    Replace,
}

/// What bounds the steps of one call besides `sftp.request_timeout`.
#[derive(Default)]
struct Bounds {
    deadline: Option<Instant>,
    cancel: Option<SshCancel>,
}

impl Bounds {
    fn check(&self) -> Result<(), SftpError> {
        if self.cancel.as_ref().is_some_and(SshCancel::is_cancelled) {
            return Err(SftpError::Cancelled);
        }
        if self.deadline.is_some_and(|at| at <= Instant::now()) {
            return Err(SftpError::TimedOut);
        }
        Ok(())
    }
}

/// Where a write goes.
struct Target {
    path: String,
    /// The `rwx` bits of the file that is there.
    mode: Option<u32>,
}

/// A failure while the temporary file was written.
struct Unfilled {
    error: SftpError,
    /// The temporary file may be there, and its removal is the write's: that of an OPEN still
    /// under way is not ([`SftpClient::open_temporary`]).
    made: bool,
}

impl From<SftpError> for Unfilled {
    fn from(error: SftpError) -> Self {
        Self { error, made: true }
    }
}

/// A status as the kind the writing calls tell.
fn of_code(code: u32, message: String) -> SftpError {
    match code {
        NO_SUCH_FILE => SftpError::NotFound,
        PERMISSION_DENIED => SftpError::PermissionDenied,
        OP_UNSUPPORTED => SftpError::Unsupported,
        SSH_FX_FILE_ALREADY_EXISTS => SftpError::AlreadyExists,
        SSH_FX_NO_SPACE_ON_FILESYSTEM | SSH_FX_QUOTA_EXCEEDED => SftpError::NoSpace,
        SSH_FX_DIR_NOT_EMPTY => SftpError::DirNotEmpty,
        code => SftpError::Other {
            code: Some(code),
            message,
        },
    }
}

fn own_failure(message: String) -> SftpError {
    SftpError::Other {
        code: None,
        message,
    }
}

/// The server said no more than that it failed.
fn says_nothing(error: &SftpError) -> bool {
    matches!(
        error,
        SftpError::Other {
            code: Some(FAILURE),
            ..
        }
    )
}

/// The folder of `path` as a prefix of its names (empty for a name alone), and its name.
fn split(path: &str) -> Result<(&str, &str), SftpError> {
    let name = path.rsplit('/').next().unwrap_or_default();
    match path.strip_suffix(name) {
        Some(folder) if !name.is_empty() => Ok((folder, name)),
        _ => Err(own_failure(format!("the path {path:?} names no file"))),
    }
}

/// A new name in `folder` for what is written to `name`: `.<name>.tasty-<random>.tmp`, with the
/// end of a long name left out.
fn temporary(folder: &str, name: &str) -> Result<String, SftpError> {
    let mut random = [u8::MIN; RANDOM_LEN];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random)
        .map_err(|_| own_failure("no random temporary name".into()))?;
    let end = format!(".tasty-{:032x}.tmp", u128::from_be_bytes(random));
    let mut start = String::from(".");
    for c in name.chars() {
        if start.len() + c.len_utf8() + end.len() > NAME_MAX {
            break;
        }
        start.push(c);
    }
    Ok(format!("{folder}{start}{end}"))
}

/// The next bytes of the application's stream, `size` of them unless it ends before.
fn next_piece(source: &mut dyn Read, size: usize, bounds: &Bounds) -> Result<Vec<u8>, SftpError> {
    let mut piece = vec![u8::MIN; size];
    let mut filled = usize::MIN;
    while let Some(rest) = piece.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        bounds.check()?;
        match source.read(rest) {
            Ok(usize::MIN) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                return Err(own_failure(format!(
                    "reading what is to be written failed: {e}"
                )));
            }
        }
    }
    piece.truncate(filled);
    Ok(piece)
}

/// Writing and managing. Of these calls only [`Self::write`] and [`Self::upload`] take a
/// deadline and a cancel; the others are bounded by `sftp.request_timeout` for each request,
/// and after a [`SftpError::Timeout`] or [`SftpError::SessionLost`] of theirs the server may
/// have done what was asked.
impl SftpClient {
    /// Writes `data` as the whole file `path`, replacing the file that is there. The bytes go to
    /// a temporary name in the same folder, which then takes the target's place in one step
    /// (`posix-rename@openssh.com`; without it [`SftpError::Unsupported`], with nothing
    /// written). The new file keeps the old one's `rwx` bits, not its owner, its other names
    /// (hard links) or its extended attributes. A symbolic link stays, and the file it points to
    /// is replaced. A target that is not a regular file is refused.
    ///
    /// One write or upload of a client runs at a time, and another waits for it, within its own
    /// deadline and cancel. So the progress callback must not start one.
    pub fn write(
        &self,
        path: &str,
        data: &[u8],
        options: SftpWriteOptions,
    ) -> Result<(), SftpWriteError> {
        let mut data = data;
        self.put(path, &mut data, true, options).map(|_| ())
    }

    /// Writes what `source` gives, to its end, as the new file `path`, and gives its length. A
    /// `path` that exists is [`SftpError::AlreadyExists`], looked at before the first byte is
    /// read and again before the file takes its name. As [`Self::write`] otherwise.
    ///
    /// `source` is read on the calling thread, one piece at a time; besides it, at most
    /// `sftp.max_concurrent_writes` WRITEs of `sftp.max_write_packet` wait in memory. The
    /// deadline and the cancel are not looked at while a `read` of `source` blocks. `source`
    /// must not start a write or an upload of this client.
    pub fn upload(
        &self,
        path: &str,
        source: &mut dyn Read,
        options: SftpWriteOptions,
    ) -> Result<u64, SftpWriteError> {
        self.put(path, source, false, options)
    }

    /// Makes the empty file `path`; [`SftpError::AlreadyExists`] when the name is taken, by a
    /// dangling symbolic link too.
    pub fn create_file(&self, path: &str) -> Result<(), SftpError> {
        let (session, name) = (Arc::clone(&self.session), path.to_string());
        let flags = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE;
        let bounds = Bounds::default();
        let made = self.step(&bounds, async move {
            session.open_with_flags(name, flags).await
        })?;
        let file = made.map_err(|e| self.taken(self.refused(e, &bounds), path, &bounds))?;
        SftpFile {
            file: Arc::new(tokio::sync::Mutex::new(file)),
            shared: Arc::clone(&self.shared),
            _session: Arc::clone(&self.session),
        }
        .close()
    }

    /// Makes the directory `path`; [`SftpError::AlreadyExists`] when the name is taken. The
    /// folder it is in must exist.
    pub fn create_dir(&self, path: &str) -> Result<(), SftpError> {
        let (session, name) = (Arc::clone(&self.session), path.to_string());
        let bounds = Bounds::default();
        self.step(&bounds, async move { session.create_dir(name).await })?
            .map_err(|e| self.taken(self.refused(e, &bounds), path, &bounds))
    }

    /// Renames (moves) the file or directory `from` to `to`, within one file system of the
    /// server. A symbolic link itself is renamed.
    ///
    /// Without replacing it is `SSH_FXP_RENAME` after a look at `to`: a server that replaces on
    /// that request against the protocol can still replace a `to` made in between.
    pub fn rename(&self, from: &str, to: &str, how: SftpRename) -> Result<(), SftpError> {
        let bounds = Bounds::default();
        let (session, old, new) = (Arc::clone(&self.session), from.to_string(), to.to_string());
        match how {
            SftpRename::NoReplace => {
                if self.look(to, &bounds)?.is_some() {
                    return Err(SftpError::AlreadyExists);
                }
                self.step(&bounds, async move { session.rename(old, new).await })?
                    .map_err(|e| self.taken(self.refused(e, &bounds), to, &bounds))
            }
            SftpRename::Replace => {
                self.replaces()?;
                self.step(&bounds, async move { session.posix_rename(old, new).await })?
                    .map(|_| ())
                    .map_err(|e| self.refused(e, &bounds))
            }
        }
    }

    /// Removes the file or symbolic link `path` (the link, not what it points to).
    pub fn remove_file(&self, path: &str) -> Result<(), SftpError> {
        let (session, path) = (Arc::clone(&self.session), path.to_string());
        let bounds = Bounds::default();
        self.step(&bounds, async move { session.remove_file(path).await })?
            .map_err(|e| self.refused(e, &bounds))
    }

    /// Removes the empty directory `path`; [`SftpError::DirNotEmpty`] when it has entries.
    /// Nothing is removed recursively.
    pub fn remove_dir(&self, path: &str) -> Result<(), SftpError> {
        let (session, name) = (Arc::clone(&self.session), path.to_string());
        let bounds = Bounds::default();
        let removed = self.step(&bounds, async move { session.remove_dir(name).await })?;
        removed.map_err(|e| {
            let error = self.refused(e, &bounds);
            if says_nothing(&error) && self.read_dir(path).is_ok_and(|entries| !entries.is_empty())
            {
                return SftpError::DirNotEmpty;
            }
            error
        })
    }

    /// Runs `call` within `bounds`. A call that is stopped is dropped before this returns, and a
    /// file it holds sends its CLOSE then, ahead of any later request. Only what `call` spawned
    /// goes on without it: the OPEN of a temporary file ([`Self::open_temporary`]).
    fn step<T, E, F>(&self, bounds: &Bounds, call: F) -> Result<Result<T, E>, SftpError>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: Future<Output = Result<T, E>> + Send + 'static,
    {
        self.shared.open()?;
        bounds.check()?;
        let (deadline, cancel, poll) = (bounds.deadline, bounds.cancel.clone(), self.shared.poll);
        let ended = run_blocking(&self.shared.runtime, async move {
            let paused = Paused::default();
            Ok(within(call, deadline, &paused, cancel.as_ref(), poll).await)
        })?;
        match ended {
            Bounded::Done(done) => Ok(done),
            Bounded::Expired => Err(SftpError::TimedOut),
            Bounded::Cancelled => Err(SftpError::Cancelled),
        }
    }

    /// [`Self::step`] of a write, flush or close of the file being written, whose failure
    /// russh-sftp gives as an `io::Error`.
    fn file_step<T, F>(&self, bounds: &Bounds, call: F) -> Result<T, SftpError>
    where
        T: Send + 'static,
        F: Future<Output = io::Result<T>> + Send + 'static,
    {
        self.step(bounds, call)?.map_err(|e| {
            let text = e.to_string();
            match e.into_inner().map(|inner| inner.downcast::<RawError>()) {
                Some(Ok(raw)) => self.refused(*raw, bounds),
                // The status of a WRITE or a CLOSE comes as its message alone; the stream kept
                // its code.
                _ => match self
                    .shared
                    .state
                    .take_write_refusal()
                    .or_else(|| self.shared.state.take_close_refusal())
                {
                    Some(code) => of_code(code, text),
                    None => self
                        .shared
                        .failed_text_unless(text, bounds.deadline, || bounds.check()),
                },
            }
        })
    }

    /// The failure of a request: its status as [`of_code`] tells it, or why no status came. That
    /// may wait for the stream's end, within `bounds`: past them it is their failure.
    fn refused(&self, e: RawError, bounds: &Bounds) -> SftpError {
        match e {
            RawError::Status(status) => {
                let sent = self.shared.state.status_code(status.id);
                of_code(
                    sent.unwrap_or(status.status_code as u32),
                    status.error_message,
                )
            }
            other => self
                .shared
                .failed_unless(other, bounds.deadline, || bounds.check()),
        }
    }

    /// What is at `path` itself (`SSH_FXP_LSTAT`), `None` for nothing.
    fn look(&self, path: &str, bounds: &Bounds) -> Result<Option<SftpMetadata>, SftpError> {
        let (session, path) = (Arc::clone(&self.session), path.to_string());
        let looked = self.step(bounds, async move { session.symlink_metadata(path).await })?;
        match looked.map_err(|e| self.refused(e, bounds)) {
            Ok(attrs) => Ok(Some(super::metadata(&attrs))),
            Err(SftpError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `error`, the server's refusal to make `path`, or [`SftpError::AlreadyExists`] when it
    /// says nothing and something is there. A look that `bounds` stop, or that fails, leaves
    /// `error`.
    fn taken(&self, error: SftpError, path: &str, bounds: &Bounds) -> SftpError {
        if says_nothing(&error) && matches!(self.look(path, bounds), Ok(Some(_))) {
            return SftpError::AlreadyExists;
        }
        error
    }

    /// `error`, a failure of writing a file in `folder`, or [`SftpError::NoSpace`] when it says
    /// nothing and the file system has no block left (`statvfs@openssh.com`). A question that `bounds` stop, or that fails, leaves `error`.
    fn full(&self, error: SftpError, folder: &str, bounds: &Bounds) -> SftpError {
        if !says_nothing(&error) {
            return error;
        }
        let folder = if folder.is_empty() { "." } else { folder };
        let (session, folder) = (Arc::clone(&self.session), folder.to_string());
        match self.step(bounds, async move { session.fs_info(folder).await }) {
            Ok(Ok(Some(fs))) if fs.blocks_avail == u64::MIN => SftpError::NoSpace,
            _ => error,
        }
    }

    /// The server can replace a file in one step.
    fn replaces(&self) -> Result<(), SftpError> {
        let (name, version) = POSIX_RENAME;
        if self.shared.state.has_extension(name, version) {
            Ok(())
        } else {
            Err(SftpError::Unsupported)
        }
    }

    fn put(
        &self,
        path: &str,
        source: &mut dyn Read,
        replace: bool,
        options: SftpWriteOptions,
    ) -> Result<u64, SftpWriteError> {
        let SftpWriteOptions {
            if_unchanged,
            deadline,
            cancel,
            mut progress,
        } = options;
        let bounds = Bounds {
            deadline,
            cancel: cancel.or_else(current_cancel),
        };
        // Held until the temporary file is gone or in its place.
        let writing = Arc::clone(&self.shared.writing);
        let _one = self
            .step(&bounds, async move {
                Ok::<_, RawError>(writing.lock_owned().await)
            })
            .and_then(|locked| locked.map_err(|e| self.refused(e, &bounds)))
            .map_err(not_sent)?;
        let target = self
            .target(path, replace, if_unchanged, &bounds)
            .map_err(not_sent)?;
        let (folder, name) = split(&target.path).map_err(not_sent)?;
        let temp = temporary(folder, name).map_err(not_sent)?;
        self.shared.state.start_writing(&temp);
        let filled = self.fill(&temp, folder, target.mode, source, &bounds, &mut progress);
        let written = filled.map_err(|Unfilled { error, made }| {
            if made {
                self.remove_temporary(&temp);
            }
            not_sent(error)
        })?;
        self.put_in_place(&temp, &target.path, replace, &bounds)
            .inspect_err(|e| match e.rename {
                SftpRenameState::NotSent | SftpRenameState::Refused => self.remove_temporary(&temp),
                SftpRenameState::Unanswered => {}
            })?;
        Ok(written)
    }

    /// Looks at what is at `path` before anything is written, and refuses what the write may
    /// not go to.
    fn target(
        &self,
        path: &str,
        replace: bool,
        if_unchanged: Option<SftpStamp>,
        bounds: &Bounds,
    ) -> Result<Target, SftpError> {
        split(path)?;
        let mut path = path.to_string();
        let mut found = self.look(&path, bounds)?;
        if !replace && found.is_some() {
            return Err(SftpError::AlreadyExists);
        }
        if found
            .as_ref()
            .is_some_and(|m| m.kind == SftpFileKind::Symlink)
        {
            // The link stays; what it points to is written.
            let session = Arc::clone(&self.session);
            path = self
                .step(bounds, async move { session.canonicalize(path).await })?
                .map_err(|e| self.refused(e, bounds))?;
            found = self.look(&path, bounds)?;
        }
        if found.as_ref().is_some_and(|m| m.kind != SftpFileKind::File) {
            return Err(own_failure(format!("{path:?} is not a regular file")));
        }
        if let Some(expected) = if_unchanged
            && found.as_ref().map(SftpMetadata::stamp) != Some(expected)
        {
            return Err(SftpError::Changed { found });
        }
        if replace {
            self.replaces()?;
        }
        Ok(Target {
            path,
            mode: found
                .and_then(|m| m.permissions)
                .map(|mode| mode & RWX_BITS),
        })
    }

    /// Makes the new file `temp`. The OPEN is a task of its own, which goes on when `bounds`
    /// stop the wait for it: russh-sftp ignores the answer to a dropped OPEN, whose handle would
    /// stay open at the server until the session ends.
    ///
    /// Who gets the OPEN's outcome removes the file. The task hands it to the waiting call; when
    /// the call has given up, the hand-over fails and the task itself closes and removes
    /// ([`discard`]), without the caller waiting for it. So a REMOVE always comes after the
    /// answer to the OPEN or its timeout, and never overtakes the OPEN in the queue.
    fn open_temporary(
        &self,
        temp: &str,
        mode: Option<u32>,
        bounds: &Bounds,
    ) -> Result<Result<File, RawError>, Unfilled> {
        let mut attrs = FileAttributes::empty();
        attrs.permissions = mode;
        let (session, name) = (Arc::clone(&self.session), temp.to_string());
        let flags = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE;
        let (hand_over, opened) = oneshot::channel();
        let opened = Arc::new(Mutex::new(opened));
        let waits = Arc::clone(&opened);
        let waited = self.step(bounds, async move {
            tokio::spawn(async move {
                let outcome = session
                    .open_with_flags_and_attributes(name.clone(), flags, attrs)
                    .await;
                if let Err(outcome) = hand_over.send(outcome) {
                    discard(&session, name, outcome).await;
                }
            });
            std::future::poll_fn(move |cx| {
                let mut opened = waits.lock().unwrap_or_else(PoisonError::into_inner);
                Pin::new(&mut *opened).poll(cx)
            })
            .await
        });
        match waited {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(e)) => Ok(Err(RawError::UnexpectedBehavior(format!(
                "the open of the temporary file stopped: {e}"
            )))),
            Err(error) => {
                let mut opened = opened.lock().unwrap_or_else(PoisonError::into_inner);
                // From here on the hand-over fails. One that came before is taken, and its file
                // is closed here. None came when the OPEN is still under way or was never asked.
                opened.close();
                let made = opened
                    .try_recv()
                    .is_ok_and(|outcome| outcome.as_ref().err().is_none_or(may_have_made));
                Err(Unfilled { error, made })
            }
        }
    }

    /// Writes `source` to the new file `temp` in `folder` and closes it, with the server's
    /// answer for every byte. Its length.
    fn fill(
        &self,
        temp: &str,
        folder: &str,
        mode: Option<u32>,
        source: &mut dyn Read,
        bounds: &Bounds,
        progress: &mut Option<Box<dyn FnMut(u64) + Send>>,
    ) -> Result<u64, Unfilled> {
        let mut file = self
            .open_temporary(temp, mode, bounds)?
            .map_err(|e| Unfilled {
                made: may_have_made(&e),
                error: self.full(self.refused(e, bounds), folder, bounds),
            })?;
        let full = |e| self.full(e, folder, bounds);
        let mut written = u64::MIN;
        loop {
            let piece = next_piece(source, self.shared.write_chunk, bounds)?;
            if piece.is_empty() {
                break;
            }
            let length = piece.len() as u64;
            file = self
                .file_step(bounds, async move {
                    file.write_all(&piece).await?;
                    Ok(file)
                })
                .map_err(full)?;
            written = written.saturating_add(length);
            if let Some(progress) = progress {
                progress(written);
            }
        }
        // The answers of the WRITEs still waiting, and `fsync@openssh.com` where the server has
        // it: the bytes are there before the name is.
        file = self
            .file_step(bounds, async move {
                file.flush().await?;
                Ok(file)
            })
            .map_err(full)?;
        if let Some(mode) = mode {
            file = self
                .step(bounds, keep_mode(file, mode))?
                .map_err(|e| self.refused(e, bounds))?;
        }
        self.file_step(bounds, async move { file.close().await })
            .map_err(full)?;
        Ok(written)
    }

    /// Renames `temp` to `target`, and tells how far that went when it fails.
    fn put_in_place(
        &self,
        temp: &str,
        target: &str,
        replace: bool,
        bounds: &Bounds,
    ) -> Result<(), SftpWriteError> {
        if !replace && self.look(target, bounds).map_err(not_sent)?.is_some() {
            return Err(not_sent(SftpError::AlreadyExists));
        }
        let asked = Arc::new(AtomicBool::new(false));
        let asks = Arc::clone(&asked);
        let (session, from, to) = (
            Arc::clone(&self.session),
            temp.to_string(),
            target.to_string(),
        );
        let renamed = self.step(bounds, async move {
            // The first poll of the call is what hands the request on.
            asks.store(true, Ordering::Release);
            if replace {
                session.posix_rename(from, to).await
            } else {
                session.rename(from, to).await.map(|()| true)
            }
        });
        let (error, rename) = match renamed {
            Ok(Ok(true)) => return Ok(()),
            Ok(Ok(false)) => (SftpError::Unsupported, SftpRenameState::NotSent),
            // Longer than the server takes: russh-sftp did not send it.
            Ok(Err(e @ RawError::Limited(_))) => {
                (self.refused(e, bounds), SftpRenameState::NotSent)
            }
            Ok(Err(e @ RawError::Status(_))) => {
                let error = self.refused(e, bounds);
                let error = if replace {
                    error
                } else {
                    self.taken(error, target, bounds)
                };
                (error, SftpRenameState::Refused)
            }
            Ok(Err(e)) => (self.refused(e, bounds), SftpRenameState::Unanswered),
            Err(e) if asked.load(Ordering::Acquire) => (e, SftpRenameState::Unanswered),
            Err(e) => (e, SftpRenameState::NotSent),
        };
        Err(SftpWriteError { error, rename })
    }

    /// Removes the temporary file of a write that failed, within `sftp.request_timeout` and
    /// whatever the write's own bounds are. The write's failure is what is told, so one here
    /// (the session is gone, the server refuses) leaves the file.
    fn remove_temporary(&self, temp: &str) {
        let (session, name) = (Arc::clone(&self.session), temp.to_string());
        let bounds = Bounds {
            deadline: Instant::now().checked_add(self.shared.request_timeout),
            cancel: None,
        };
        let removed = self
            .step(&bounds, async move { session.remove_file(name).await })
            .and_then(|removed| removed.map_err(|e| self.refused(e, &bounds)));
        match removed {
            // An open that failed without a status may not have made it.
            Ok(()) | Err(SftpError::NotFound) => {}
            Err(e) => tracing::debug!("the temporary file of an SFTP write was left: {e}"),
        }
    }
}

/// An OPEN that failed with `error` may have made its file: neither the server refused it nor
/// was it left unsent as too long.
fn may_have_made(error: &RawError) -> bool {
    !matches!(error, RawError::Status(_) | RawError::Limited(_))
}

/// Closes and removes the temporary file `name` of a write that ended before `outcome`, that of
/// its OPEN, came. It waits for one answer, for `sftp.request_timeout` as every request of the
/// session, and a failure leaves the file.
async fn discard(session: &SftpSession, name: String, outcome: Result<File, RawError>) {
    match outcome {
        // Its CLOSE is queued here, ahead of the REMOVE.
        Ok(file) => drop(file),
        Err(e) if may_have_made(&e) => {}
        Err(_) => return,
    }
    match session.remove_file(name).await {
        Ok(()) => {}
        Err(RawError::Status(e)) if e.status_code == StatusCode::NoSuchFile => {}
        Err(e) => tracing::debug!("the temporary file of a stopped SFTP write was left: {e}"),
    }
}

/// Gives `file` the `rwx` bits `mode` unless it has them (the server's umask cut those of its
/// open).
async fn keep_mode(file: File, mode: u32) -> Result<File, RawError> {
    let is = file.metadata().await?.permissions;
    if is.map(|is| is & RWX_BITS) != Some(mode) {
        let mut attrs = FileAttributes::empty();
        attrs.permissions = Some(mode);
        file.set_metadata(attrs).await?;
    }
    Ok(file)
}

#[cfg(test)]
mod tests;
