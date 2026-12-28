//! The SFTP session over SSH, its reads and its errors (android #4, docs/design/mobile.md
//! "바인딩 API (2단계, SSH)"). Its writes are in `sftp_write`.
//!
//! [`SftpSession::force_close`] ends the session through the core's shared close: calls that
//! start after it fail with `AlreadyClosed` on the session and `SessionLost` on its readers,
//! whatever other references or calls are under way.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, Weak};
use std::time::{Duration, SystemTime};

use tasty_net_ssh::{
    ExitStatus, SftpClient, SftpEntry, SftpError, SftpFile, SftpFileKind, SftpMetadata,
};

use crate::exec::ExitRecord;
use crate::sftp_write::HandOver;
use crate::ssh_error::SshFailure;

/// What kind of file an entry is (`SftpFileKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
#[non_exhaustive]
pub enum SftpFileKindRecord {
    /// A regular file.
    File,
    /// A directory.
    Dir,
    /// A symbolic link.
    Symlink,
    /// Anything else, or a server that sent no mode.
    Other,
}

impl From<SftpFileKind> for SftpFileKindRecord {
    fn from(kind: SftpFileKind) -> Self {
        match kind {
            SftpFileKind::File => Self::File,
            SftpFileKind::Dir => Self::Dir,
            SftpFileKind::Symlink => Self::Symlink,
            SftpFileKind::Other => Self::Other,
        }
    }
}

impl From<SftpFileKindRecord> for SftpFileKind {
    fn from(kind: SftpFileKindRecord) -> Self {
        match kind {
            SftpFileKindRecord::File => Self::File,
            SftpFileKindRecord::Dir => Self::Dir,
            SftpFileKindRecord::Symlink => Self::Symlink,
            SftpFileKindRecord::Other => Self::Other,
        }
    }
}

/// What the server tells of a file (`SftpMetadata`); the optional fields are none when the
/// server did not send them.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SftpMetadataRecord {
    /// The kind.
    pub kind: SftpFileKindRecord,
    /// The size in bytes.
    pub size: Option<u64>,
    /// The modification time (whole seconds).
    pub modified: Option<SystemTime>,
    /// The permission bits of the mode (`mode & 0o7777`).
    pub permissions: Option<u32>,
}

impl From<SftpMetadata> for SftpMetadataRecord {
    fn from(m: SftpMetadata) -> Self {
        Self {
            kind: m.kind.into(),
            size: m.size,
            modified: m.modified,
            permissions: m.permissions,
        }
    }
}

impl From<SftpMetadataRecord> for SftpMetadata {
    fn from(m: SftpMetadataRecord) -> Self {
        Self {
            kind: m.kind.into(),
            size: m.size,
            modified: m.modified,
            permissions: m.permissions,
        }
    }
}

/// One entry of a directory (`SftpEntry`; `.` and `..` are left out).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SftpEntryRecord {
    /// The name in the directory.
    pub name: String,
    /// The kind.
    pub kind: SftpFileKindRecord,
    /// The size in bytes.
    pub size: Option<u64>,
    /// The modification time (whole seconds).
    pub modified: Option<SystemTime>,
    /// The permission bits of the mode.
    pub permissions: Option<u32>,
    /// What a symbolic link points to, when the server says.
    pub link_target: Option<String>,
}

impl From<SftpEntry> for SftpEntryRecord {
    fn from(e: SftpEntry) -> Self {
        Self {
            name: e.name,
            kind: e.kind.into(),
            size: e.size,
            modified: e.modified,
            permissions: e.permissions,
            link_target: e.link_target,
        }
    }
}

/// Why an SFTP call failed (`SftpError`, and the bindings' own cases).
#[uniffi::export(Display)]
#[derive(Debug, uniffi::Error)]
#[non_exhaustive]
pub enum SftpFailure {
    /// `SSH_FX_PERMISSION_DENIED`.
    PermissionDenied,
    /// `SSH_FX_NO_SUCH_FILE`.
    NotFound,
    /// The server refused the `sftp` subsystem.
    SubsystemUnavailable,
    /// The stream ended before the SFTP version exchange.
    EndedBeforeSftp {
        /// The channel's exit, when it gave one.
        ssh_exit: Option<ExitRecord>,
        /// The end of what came on stderr, as the remote side wrote it.
        stderr_tail: String,
    },
    /// The SFTP session ended; open it again.
    SessionLost,
    /// An answer did not come within `sftp.request_timeout`.
    Timeout,
    /// The channel carried nothing for the `ChannelTimeout` of the configuration.
    ChannelTimeout {
        /// The idle time.
        idle: Duration,
    },
    /// The `CancelHandle` stopped the open or the write, or `SftpWriter::abort` the upload.
    Cancelled,
    /// The deadline of the write passed (`Timeout` is the bound of one request).
    TimedOut,
    /// Something is at the name already.
    AlreadyExists,
    /// The directory to remove has entries.
    DirNotEmpty,
    /// The server's file system, or the user's quota when the server tells it, has no room.
    NoSpace,
    /// The server does not do the operation.
    Unsupported,
    /// The file is not the one `SftpWriteOptionsInput.if_unchanged` tells.
    Changed {
        /// What is there now; none when nothing is.
        found: Option<SftpMetadataRecord>,
    },
    /// The resolution refused the target, or the session or the channel did not open.
    Ssh {
        /// The SSH failure.
        failure: SshFailure,
    },
    /// Any other failure: an SFTP status with the server's code, or none for one of this
    /// side (and for a failure this version does not know).
    Other {
        /// The SFTP status code the server sent.
        code: Option<u32>,
        /// The server's message, or this side's text.
        detail: String,
    },
    /// No SSH target is registered under this alias.
    UnknownSshTarget {
        /// The alias.
        alias: String,
    },
    /// The [`TastyNet`](crate::TastyNet) was made without SSH.
    NoSshSetup,
    /// `force_close` ran on this object.
    AlreadyClosed,
}

/// The core status of an FFI exit, for the core's sentence.
fn exit_status(exit: &ExitRecord) -> ExitStatus {
    match exit {
        ExitRecord::Code { code } => ExitStatus::Code(*code),
        ExitRecord::Signal {
            name,
            core_dumped,
            message,
        } => ExitStatus::Signal {
            name: name.clone(),
            core_dumped: *core_dumped,
            message: message.clone(),
        },
        ExitRecord::Ambiguous255 { stderr_tail } => ExitStatus::Ambiguous255 {
            stderr_tail: stderr_tail.clone(),
        },
        ExitRecord::SessionLost => ExitStatus::SessionLost,
        ExitRecord::NoStatus => ExitStatus::NoStatus,
    }
}

impl From<&SftpError> for SftpFailure {
    fn from(e: &SftpError) -> Self {
        match e {
            SftpError::PermissionDenied => Self::PermissionDenied,
            SftpError::NotFound => Self::NotFound,
            SftpError::SubsystemUnavailable => Self::SubsystemUnavailable,
            SftpError::EndedBeforeSftp {
                ssh_exit,
                stderr_tail,
            } => Self::EndedBeforeSftp {
                ssh_exit: ssh_exit.as_ref().map(ExitRecord::from),
                stderr_tail: stderr_tail.clone(),
            },
            SftpError::SessionLost => Self::SessionLost,
            SftpError::Timeout => Self::Timeout,
            SftpError::ChannelTimeout { idle } => Self::ChannelTimeout { idle: *idle },
            SftpError::Cancelled => Self::Cancelled,
            SftpError::TimedOut => Self::TimedOut,
            SftpError::AlreadyExists => Self::AlreadyExists,
            SftpError::DirNotEmpty => Self::DirNotEmpty,
            SftpError::NoSpace => Self::NoSpace,
            SftpError::Unsupported => Self::Unsupported,
            SftpError::Changed { found } => Self::Changed {
                found: found.clone().map(SftpMetadataRecord::from),
            },
            SftpError::Backend(e) => Self::Ssh {
                failure: SshFailure::from(e),
            },
            SftpError::Other { code, message } => Self::Other {
                code: *code,
                detail: message.clone(),
            },
            other => Self::Other {
                code: None,
                detail: other.to_string(),
            },
        }
    }
}

impl fmt::Display for SftpFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let core = match self {
            Self::PermissionDenied => SftpError::PermissionDenied,
            Self::NotFound => SftpError::NotFound,
            Self::SubsystemUnavailable => SftpError::SubsystemUnavailable,
            Self::EndedBeforeSftp {
                ssh_exit,
                stderr_tail,
            } => SftpError::EndedBeforeSftp {
                ssh_exit: ssh_exit.as_ref().map(exit_status),
                stderr_tail: stderr_tail.clone(),
            },
            Self::SessionLost => SftpError::SessionLost,
            Self::Timeout => SftpError::Timeout,
            Self::ChannelTimeout { idle } => SftpError::ChannelTimeout { idle: *idle },
            Self::Cancelled => SftpError::Cancelled,
            Self::TimedOut => SftpError::TimedOut,
            Self::AlreadyExists => SftpError::AlreadyExists,
            Self::DirNotEmpty => SftpError::DirNotEmpty,
            Self::NoSpace => SftpError::NoSpace,
            Self::Unsupported => SftpError::Unsupported,
            Self::Changed { found } => SftpError::Changed {
                found: found.clone().map(SftpMetadata::from),
            },
            Self::Ssh { failure } => return write!(f, "{failure}"),
            Self::Other { code, detail } => SftpError::Other {
                code: *code,
                message: detail.clone(),
            },
            Self::UnknownSshTarget { alias } => {
                return write!(f, "no SSH target is registered as {alias}");
            }
            Self::NoSshSetup => return f.write_str("this TastyNet was made without SSH"),
            Self::AlreadyClosed => return f.write_str("the object was closed"),
        };
        write!(f, "{core}")
    }
}

impl std::error::Error for SftpFailure {}

pub(crate) fn failure(e: SftpError) -> SftpFailure {
    SftpFailure::from(&e)
}

/// The `max_len` of a reader's read on this platform: past `usize`, the most it holds (the
/// core cuts it to one answer anyway).
pub(crate) fn max_len_of(max_len: u64) -> usize {
    usize::try_from(max_len).unwrap_or(usize::MAX)
}

/// An SFTP session to an SSH target ([`TastyNet::sftp`](crate::TastyNet::sftp)). Dropping it
/// and every [`SftpReader`] and
/// [`SftpWriter`](crate::SftpWriter) it opened closes the SFTP channel; [`SftpSession::force_close`]
/// closes it at once. Other handles on the same SSH session stay.
#[derive(uniffi::Object)]
pub struct SftpSession {
    /// Shared with the threads of its uploads.
    client: Arc<SftpClient>,
    closed: AtomicBool,
    /// The uploads that may still wait for the app, which the client's shutdown does not wake.
    uploads: Mutex<Vec<Weak<HandOver>>>,
}

impl fmt::Debug for SftpSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpSession")
            .field("closed", &self.closed.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl SftpSession {
    pub(crate) fn new(client: SftpClient) -> Self {
        Self {
            client: Arc::new(client),
            closed: AtomicBool::new(false),
            uploads: Mutex::default(),
        }
    }

    pub(crate) fn client(&self) -> Result<&Arc<SftpClient>, SftpFailure> {
        if self.closed.load(Ordering::SeqCst) {
            Err(SftpFailure::AlreadyClosed)
        } else {
            Ok(&self.client)
        }
    }

    fn uploads(&self) -> MutexGuard<'_, Vec<Weak<HandOver>>> {
        self.uploads.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes a new upload for [`SftpSession::force_close`] to end. The session is looked at
    /// under the lock: an upload is either refused here or ended there.
    pub(crate) fn admit(&self, upload: &Arc<HandOver>) -> Result<(), SftpFailure> {
        let mut uploads = self.uploads();
        self.client()?;
        uploads.retain(|open| open.upgrade().is_some());
        uploads.push(Arc::downgrade(upload));
        Ok(())
    }
}

#[uniffi::export]
impl SftpSession {
    /// The entries of the directory `path`, links with their targets.
    pub fn list(&self, path: String) -> Result<Vec<SftpEntryRecord>, SftpFailure> {
        let entries = self.client()?.read_dir(&path).map_err(failure)?;
        Ok(entries.into_iter().map(SftpEntryRecord::from).collect())
    }

    /// What the server tells of `path`, a link followed.
    pub fn stat(&self, path: String) -> Result<SftpMetadataRecord, SftpFailure> {
        let m = self.client()?.metadata(&path).map_err(failure)?;
        Ok(m.into())
    }

    /// What the server tells of `path` itself, a link not followed.
    pub fn lstat(&self, path: String) -> Result<SftpMetadataRecord, SftpFailure> {
        let m = self.client()?.symlink_metadata(&path).map_err(failure)?;
        Ok(m.into())
    }

    /// What the link `path` points to.
    pub fn read_link(&self, path: String) -> Result<String, SftpFailure> {
        self.client()?.read_link(&path).map_err(failure)
    }

    /// The absolute form of `path` (`.` is the starting folder).
    pub fn canonicalize(&self, path: String) -> Result<String, SftpFailure> {
        self.client()?.canonicalize(&path).map_err(failure)
    }

    /// The file `path` from its start, `limit` bytes at most: the caller's memory bound.
    pub fn read_all(&self, path: String, limit: u64) -> Result<Vec<u8>, SftpFailure> {
        self.client()?.read(&path, limit).map_err(failure)
    }

    /// `len` bytes of the file `path` from `offset`, short only at its end. `len` is the
    /// caller's memory bound; `offset + len` past `u64` fails before anything is sent.
    pub fn read_at(&self, path: String, offset: u64, len: u64) -> Result<Vec<u8>, SftpFailure> {
        self.client()?.read_at(&path, offset, len).map_err(failure)
    }

    /// Opens the file `path` for reading in pieces.
    pub fn open_read(&self, path: String) -> Result<Arc<SftpReader>, SftpFailure> {
        let file = self.client()?.open(&path).map_err(failure)?;
        Ok(Arc::new(SftpReader {
            file: RwLock::new(Some(file)),
        }))
    }

    /// Ends the SFTP session now, also while other calls run: calls that start after it fail
    /// with `AlreadyClosed`, and reads of its readers with `SessionLost`; a call already under
    /// way can still give its result. Blocks until the backend records the end (a bounded wait).
    ///
    /// Every upload that has not finished ends without a further call, also one that waits for
    /// the app's next piece or for its turn, and a blocked `write` or `finish` of its
    /// [`SftpWriter`](crate::SftpWriter) is let go. That call, or else the first `write` or
    /// `finish` after it, tells how the upload really ended. Usually that is `NotSent` and
    /// `SessionLost`. An upload that had failed before the close gives that failure, such as
    /// `NotSent` and `TimedOut` when its `deadline` had ended it; a `deadline` that passes during
    /// the close can give `TimedOut` too. A `finish` whose rename was already asked for tells how
    /// that went (it can succeed, be `Refused`, or be `Unanswered`). The temporary file may stay
    /// at the server.
    pub fn force_close(&self) -> Result<(), SftpFailure> {
        if self.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let closed = self.client.shutdown().map_err(failure);
        // Only now: an upload takes this for the end of its file, and the closed client is what
        // keeps it from giving a part of the file its name.
        for upload in self.uploads().drain(..) {
            if let Some(upload) = upload.upgrade() {
                upload.end();
            }
        }
        closed
    }
}

/// A file opened by [`SftpSession::open_read`] (`SftpFile`).
#[derive(uniffi::Object)]
pub struct SftpReader {
    file: RwLock<Option<SftpFile>>,
}

impl fmt::Debug for SftpReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SftpReader").finish_non_exhaustive()
    }
}

impl SftpReader {
    fn with<T>(
        &self,
        call: impl FnOnce(&SftpFile) -> Result<T, SftpError>,
    ) -> Result<T, SftpFailure> {
        let file = self.file.read().unwrap_or_else(PoisonError::into_inner);
        let file = file.as_ref().ok_or(SftpFailure::AlreadyClosed)?;
        call(file).map_err(failure)
    }
}

#[uniffi::export]
impl SftpReader {
    /// The next piece of the file, one server answer at most; empty at its end. `max_len` 0
    /// fails, as it cannot be told from the end.
    pub fn read(&self, max_len: u64) -> Result<Vec<u8>, SftpFailure> {
        self.with(|file| file.read(max_len_of(max_len)))
    }

    /// `len` bytes from `offset`, short only at the end; the place [`SftpReader::read`] reads
    /// next stays.
    pub fn read_at(&self, offset: u64, len: u64) -> Result<Vec<u8>, SftpFailure> {
        self.with(|file| file.read_at(offset, len))
    }

    /// What the server tells of the open file.
    pub fn metadata(&self) -> Result<SftpMetadataRecord, SftpFailure> {
        self.with(SftpFile::metadata).map(SftpMetadataRecord::from)
    }

    /// Closes the file; later calls fail with `AlreadyClosed`. Waits for a read under way.
    pub fn force_close(&self) -> Result<(), SftpFailure> {
        let file = self
            .file
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        match file {
            Some(file) => file.close().map_err(failure),
            None => Ok(()),
        }
    }
}
