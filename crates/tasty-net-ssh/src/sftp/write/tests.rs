//! Writing and managing against russh-sftp's own server with a file system in memory. It
//! answers as OpenSSH's sftp-server does: `SSH_FX_FAILURE` for a name that exists, a directory
//! with entries and a full disk alike.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use russh_sftp::protocol::{
    Attrs, Data, ExtendedReply, File as Listed, Handle, Name, Packet, SftpHandle, SftpString,
    Status, Version,
};
use russh_sftp::server::Handler;
use tokio::sync::Notify;

use super::super::LinkEnd;
use super::super::tests::{Pair, ok, pair};
use super::*;
use crate::settings::{SshSettings, Value};

const FILE: u32 = 0o100_000;
const DIR: u32 = 0o040_000;
const LINK: u32 = 0o120_000;
/// What the server takes from the mode of a new file.
const UMASK: u32 = 0o022;

#[derive(Clone, Debug, PartialEq)]
struct Node {
    /// The type and the permission bits.
    mode: u32,
    /// A file's bytes, a link's target.
    bytes: Vec<u8>,
    mtime: u32,
}

#[derive(Default)]
struct Disk {
    nodes: BTreeMap<String, Node>,
    extensions: Vec<(&'static str, &'static str)>,
    /// The requests that came, by name.
    log: Vec<&'static str>,
    /// These requests get this status and do nothing.
    refuse: HashMap<&'static str, StatusCode>,
    /// These requests do nothing and are never answered (nor is any after them).
    silent: HashSet<&'static str>,
    /// These requests are answered this many times; the answers after go to a request nobody
    /// made, so theirs never comes while the requests after them are answered.
    lost: HashMap<&'static str, usize>,
    /// These extended requests do nothing and get an answer of another kind than theirs.
    odd: HashSet<&'static str>,
    /// The next of these requests is done at once and answered once this is notified.
    held: HashMap<&'static str, Arc<Notify>>,
    /// The next open is neither done nor answered until this is notified; it is logged as
    /// `open waits` when it comes.
    stuck_open: Option<Arc<Notify>>,
    longest_write: usize,
    /// `f_bavail`.
    blocks_avail: u64,
    /// The target of a rename appears as it comes, made by someone else.
    appears: bool,
    clock: u32,
}

#[derive(Clone)]
struct Server(Arc<Mutex<Disk>>);

impl Server {
    /// `/d` with the file `f` (`old`, mode 664) and the link `l` to it, and the extensions of
    /// OpenSSH the writes use.
    fn new() -> Self {
        let server = Self(Arc::default());
        {
            let mut disk = server.disk();
            disk.extensions = vec![
                ("posix-rename@openssh.com", "1"),
                ("statvfs@openssh.com", "2"),
            ];
            disk.blocks_avail = 100;
            disk.add("/d", DIR | 0o755, b"");
            disk.add("/d/f", FILE | 0o664, b"old");
            disk.add("/d/l", LINK | 0o777, b"/d/f");
        }
        server
    }

    fn disk(&self) -> MutexGuard<'_, Disk> {
        self.0.lock().unwrap()
    }

    fn bytes(&self, path: &str) -> Option<Vec<u8>> {
        self.disk().nodes.get(path).map(|n| n.bytes.clone())
    }

    /// The temporary files that are there.
    fn temporaries(&self) -> Vec<String> {
        let disk = self.disk();
        let names = disk.nodes.keys().filter(|p| p.contains(".tasty-"));
        names.cloned().collect()
    }

    fn asked(&self, request: &str) -> usize {
        self.disk().log.iter().filter(|r| **r == request).count()
    }

    fn client(&self, settings: &SshSettings) -> SftpClient {
        self.pair(settings).client.unwrap()
    }

    fn pair(&self, settings: &SshSettings) -> Pair {
        pair(settings, self.clone())
    }
}

impl Disk {
    fn add(&mut self, path: &str, mode: u32, bytes: &[u8]) {
        self.clock += 1;
        let node = Node {
            mode,
            bytes: bytes.to_vec(),
            mtime: self.clock,
        };
        self.nodes.insert(path.to_string(), node);
    }

    /// The id the answer to the request `name` with `id` carries ([`Self::lost`]).
    fn answered_id(&mut self, name: &str, id: u32) -> u32 {
        match self.lost.get_mut(name) {
            Some(0) => u32::MAX,
            Some(left) => {
                *left -= 1;
                id
            }
            None => id,
        }
    }

    fn free(&self, path: &str) -> Result<(), StatusCode> {
        match self.nodes.contains_key(path) {
            true => Err(StatusCode::Failure),
            false => Ok(()),
        }
    }

    fn attrs(&self, path: &str, follow: bool) -> Result<FileAttributes, StatusCode> {
        let mut node = self.nodes.get(path).ok_or(StatusCode::NoSuchFile)?;
        if follow && node.mode & LINK == LINK {
            let target = String::from_utf8(node.bytes.clone()).unwrap();
            node = self.nodes.get(&target).ok_or(StatusCode::NoSuchFile)?;
        }
        let mut attrs = FileAttributes::empty();
        attrs.permissions = Some(node.mode);
        attrs.size = Some(node.bytes.len() as u64);
        attrs.mtime = Some(node.mtime);
        Ok(attrs)
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), StatusCode> {
        let node = self.nodes.remove(from).ok_or(StatusCode::NoSuchFile)?;
        self.nodes.insert(to.to_string(), node);
        Ok(())
    }
}

fn path_of(handle: &SftpHandle) -> String {
    String::from_utf8(handle.as_bytes().to_vec()).unwrap()
}

/// Two strings of the wire.
fn two_strings(mut wire: &[u8]) -> (String, String) {
    let mut next = || {
        let (length, rest) = wire.split_first_chunk().unwrap();
        let (text, rest) = rest.split_at(u32::from_be_bytes(*length) as usize);
        wire = rest;
        String::from_utf8(text.to_vec()).unwrap()
    };
    (next(), next())
}

impl Server {
    /// Answers the request `name` with what `does` gives, unless it is refused or silent.
    fn answer<T: Send + 'static>(
        &self,
        name: &'static str,
        does: impl FnOnce(&mut Disk) -> Result<T, StatusCode>,
    ) -> Pin<Box<dyn Future<Output = Answer<T>> + Send>> {
        let mut disk = self.disk();
        disk.log.push(name);
        let answer = if disk.silent.contains(name) {
            None
        } else if let Some(code) = disk.refuse.get(name) {
            Some(Err(*code))
        } else {
            Some(does(&mut disk))
        };
        let held = disk.held.remove(name);
        Box::pin(async move {
            if let Some(held) = held {
                held.notified().await;
            }
            match answer {
                Some(answer) => answer,
                None => std::future::pending().await,
            }
        })
    }
}

type Answer<T> = Result<T, StatusCode>;

impl Handler for Server {
    type Error = StatusCode;

    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }

    async fn init(&mut self, _: u32, _: HashMap<String, String>) -> Answer<Version> {
        let mut version = Version::new();
        for (name, value) in &self.disk().extensions {
            version
                .extensions
                .insert(name.to_string(), value.to_string());
        }
        Ok(version)
    }

    fn open(
        &mut self,
        id: u32,
        path: SftpString,
        flags: OpenFlags,
        attrs: FileAttributes,
    ) -> impl Future<Output = Answer<Handle>> + Send {
        let stuck = self.disk().stuck_open.take();
        let server = self.clone();
        let does = move |disk: &mut Disk| {
            if flags.contains(OpenFlags::CREATE) {
                assert!(flags.contains(OpenFlags::EXCLUDE), "{flags:?}");
                disk.free(&path)?;
                let mode = attrs.permissions.unwrap_or(0o666) & !UMASK;
                disk.add(&path, FILE | mode, b"");
            } else {
                disk.attrs(&path, true)?;
            }
            Ok(Handle {
                id,
                handle: SftpHandle::from(path),
            })
        };
        async move {
            if let Some(stuck) = stuck {
                server.disk().log.push("open waits");
                stuck.notified().await;
            }
            server.answer("open", does).await
        }
    }

    fn close(&mut self, id: u32, _: SftpHandle) -> impl Future<Output = Answer<Status>> + Send {
        self.answer("close", |_| Ok(ok(id)))
    }

    fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> impl Future<Output = Answer<Data>> + Send {
        self.answer("read", |disk| {
            let all = &disk.nodes[&path_of(&handle)].bytes;
            let data: Vec<u8> = all
                .iter()
                .skip(offset as usize)
                .take(len as usize)
                .copied()
                .collect();
            if data.is_empty() {
                return Err(StatusCode::Eof);
            }
            Ok(Data { id, data })
        })
    }

    fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> impl Future<Output = Answer<Status>> + Send {
        self.answer("write", |disk| {
            disk.longest_write = disk.longest_write.max(data.len());
            disk.clock += 1;
            let clock = disk.clock;
            let node = disk.nodes.get_mut(&path_of(&handle)).unwrap();
            assert_eq!(offset, node.bytes.len() as u64);
            node.bytes.extend(data);
            node.mtime = clock;
            Ok(ok(id))
        })
    }

    fn lstat(&mut self, id: u32, path: SftpString) -> impl Future<Output = Answer<Attrs>> + Send {
        self.answer("lstat", |disk| {
            let attrs = disk.attrs(&path, false);
            let id = disk.answered_id("lstat", id);
            // A name that is not there is a status, whose id is always the request's.
            Ok(Attrs { id, attrs: attrs? })
        })
    }

    fn fstat(&mut self, id: u32, handle: SftpHandle) -> impl Future<Output = Answer<Attrs>> + Send {
        self.answer("fstat", |disk| {
            let attrs = disk.attrs(&path_of(&handle), true)?;
            Ok(Attrs { id, attrs })
        })
    }

    fn fsetstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
        attrs: FileAttributes,
    ) -> impl Future<Output = Answer<Status>> + Send {
        self.answer("fsetstat", |disk| {
            let node = disk.nodes.get_mut(&path_of(&handle)).unwrap();
            node.mode = FILE | attrs.permissions.unwrap();
            Ok(ok(id))
        })
    }

    fn opendir(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> impl Future<Output = Answer<Handle>> + Send {
        self.answer("opendir", |disk| {
            disk.attrs(&path, true)?;
            Ok(Handle {
                id,
                handle: SftpHandle::from(path),
            })
        })
    }

    fn readdir(
        &mut self,
        id: u32,
        handle: SftpHandle,
    ) -> impl Future<Output = Answer<Name>> + Send {
        self.answer("readdir", |disk| {
            // The second page of a listing is its end.
            let pages = disk.log.iter().filter(|r| **r == "readdir").count();
            if pages.is_multiple_of(2) {
                return Err(StatusCode::Eof);
            }
            let folder = format!("{}/", path_of(&handle));
            let inside = disk.nodes.keys().filter_map(|p| p.strip_prefix(&folder));
            let names = [".", ".."].into_iter().chain(inside);
            let files = names
                .map(|n| Listed::new(n, FileAttributes::empty()))
                .collect();
            Ok(Name { id, files })
        })
    }

    fn remove(&mut self, id: u32, path: SftpString) -> impl Future<Output = Answer<Status>> + Send {
        self.answer("remove", |disk| {
            let path: &str = &path;
            disk.nodes.remove(path).ok_or(StatusCode::NoSuchFile)?;
            Ok(ok(id))
        })
    }

    fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _: FileAttributes,
    ) -> impl Future<Output = Answer<Status>> + Send {
        self.answer("mkdir", |disk| {
            disk.free(&path)?;
            disk.add(&path, DIR | 0o755, b"");
            Ok(ok(id))
        })
    }

    fn rmdir(&mut self, id: u32, path: SftpString) -> impl Future<Output = Answer<Status>> + Send {
        self.answer("rmdir", |disk| {
            let path: &str = &path;
            let folder = format!("{path}/");
            if disk.nodes.keys().any(|p| p.starts_with(&folder)) {
                return Err(StatusCode::Failure);
            }
            disk.nodes.remove(path).ok_or(StatusCode::NoSuchFile)?;
            Ok(ok(id))
        })
    }

    fn realpath(&mut self, id: u32, path: SftpString) -> impl Future<Output = Answer<Name>> + Send {
        self.answer("realpath", |disk| {
            let path: &str = &path;
            let node = disk.nodes.get(path).ok_or(StatusCode::NoSuchFile)?;
            let real = match node.mode & LINK == LINK {
                true => String::from_utf8(node.bytes.clone()).unwrap(),
                false => path.to_string(),
            };
            Ok(Name {
                id,
                files: vec![Listed::dummy(real)],
            })
        })
    }

    fn rename(
        &mut self,
        id: u32,
        from: SftpString,
        to: SftpString,
    ) -> impl Future<Output = Answer<Status>> + Send {
        self.answer("rename", |disk| {
            if disk.appears {
                disk.add(&to, FILE | 0o644, b"theirs");
            }
            disk.free(&to)?;
            disk.rename(&from, &to)?;
            Ok(ok(id))
        })
    }

    fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> impl Future<Output = Answer<Packet>> + Send {
        let name = match request.as_str() {
            "posix-rename@openssh.com" => "posix-rename",
            "statvfs@openssh.com" => "statvfs",
            "fsync@openssh.com" => "fsync",
            other => panic!("{other}"),
        };
        self.answer(name, |disk| {
            if disk.odd.contains(name) {
                let data = Vec::new();
                return Ok(ExtendedReply { id, data }.into());
            }
            if name == "fsync" {
                return Ok(ok(id).into());
            }
            if name == "posix-rename" {
                let (from, to) = two_strings(&data);
                disk.rename(&from, &to)?;
                return Ok(ok(id).into());
            }
            // The eleven numbers of `statvfs`, `f_bavail` the fifth.
            let mut numbers = [1000u64; 11];
            numbers[4] = disk.blocks_avail;
            let data = numbers.iter().flat_map(|n| n.to_be_bytes()).collect();
            let id = disk.answered_id("statvfs", id);
            Ok(ExtendedReply { id, data }.into())
        })
    }
}

/// A `sftp.request_timeout` of one second, its smallest.
fn short() -> SshSettings {
    let mut settings = SshSettings::new();
    settings
        .set(
            "sftp.request_timeout",
            Value::Duration(Duration::from_secs(1)),
        )
        .unwrap();
    settings
}

fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// A stream of the application's from a closure.
struct Source<F>(F);

impl<F: FnMut(&mut [u8]) -> io::Result<usize>> Read for Source<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (self.0)(buf)
    }
}

fn failure() -> SftpError {
    SftpError::Other {
        code: Some(FAILURE),
        message: "Failure".into(),
    }
}

#[test]
fn a_write_replaces_the_file_whole_and_keeps_its_mode_and_its_link() {
    let server = Server::new();
    let client = server.client(&SshSettings::new());
    let new = content(100_000);
    client
        .write("/d/f", &new, SftpWriteOptions::default())
        .unwrap();
    assert_eq!(server.bytes("/d/f"), Some(new));
    // The umask of the server would have cut 664 to 644.
    assert_eq!(server.disk().nodes["/d/f"].mode, FILE | 0o664);
    assert_eq!(server.temporaries(), [""; 0]);
    // Through the link: the link stays.
    client
        .write("/d/l", b"linked", SftpWriteOptions::default())
        .unwrap();
    assert_eq!(server.bytes("/d/f").unwrap(), b"linked");
    assert_eq!(server.bytes("/d/l").unwrap(), b"/d/f");
    // A new file, and one with nothing in it.
    client
        .write("/d/new", b"n", SftpWriteOptions::default())
        .unwrap();
    client
        .write("/d/empty", b"", SftpWriteOptions::default())
        .unwrap();
    assert_eq!(server.bytes("/d/new").unwrap(), b"n");
    assert_eq!(server.bytes("/d/empty").unwrap(), b"");
    assert_eq!(server.disk().nodes["/d/new"].mode, FILE | 0o644);
    assert_eq!(server.temporaries(), [""; 0]);
    // The set-ID bits do not go to the new file.
    server.disk().nodes.get_mut("/d/f").unwrap().mode = FILE | 0o4755;
    client
        .write("/d/f", b"x", SftpWriteOptions::default())
        .unwrap();
    assert_eq!(server.disk().nodes["/d/f"].mode, FILE | 0o755);
}

#[test]
fn a_write_to_what_is_not_a_file_is_refused_before_anything_is_made() {
    let server = Server::new();
    let client = server.client(&SshSettings::new());
    for path in ["/d", "/d/", ""] {
        let e = client
            .write(path, b"x", SftpWriteOptions::default())
            .unwrap_err();
        assert!(
            matches!(e.error, SftpError::Other { code: None, .. }),
            "{path} {e:?}"
        );
        assert_eq!(e.rename, SftpRenameState::NotSent);
    }
    assert_eq!(server.asked("open"), 0);
}

#[test]
fn a_server_without_posix_rename_is_unsupported_before_anything_is_made() {
    let server = Server::new();
    server.disk().extensions.clear();
    let client = server.client(&SshSettings::new());
    let e = client
        .write("/d/f", b"x", SftpWriteOptions::default())
        .unwrap_err();
    assert_eq!(e, not_sent(SftpError::Unsupported));
    assert_eq!(
        client.rename("/d/f", "/d/g", SftpRename::Replace),
        Err(SftpError::Unsupported)
    );
    assert_eq!(server.asked("open"), 0);
    assert_eq!(server.asked("remove"), 0);
    assert_eq!(server.bytes("/d/f").unwrap(), b"old");
    // An upload needs no replacing rename.
    client
        .upload("/d/up", &mut &b"up"[..], SftpWriteOptions::default())
        .unwrap();
    assert_eq!(server.bytes("/d/up").unwrap(), b"up");
}

#[test]
fn a_write_with_the_stamp_of_a_read_goes_only_to_the_file_that_was_read() {
    let server = Server::new();
    let client = server.client(&SshSettings::new());
    let read = client.read_stamped("/d/f", u64::MAX).unwrap();
    assert_eq!(read.bytes, b"old");
    assert_eq!(read.stamp, client.metadata_stamp("/d/f"));
    assert_eq!(client.read_at_stamped("/d/f", 1, 1).unwrap().bytes, b"l");
    let options = |stamp| SftpWriteOptions {
        if_unchanged: Some(stamp),
        ..SftpWriteOptions::default()
    };
    client.write("/d/f", b"mine", options(read.stamp)).unwrap();
    // The stamp is the old file's now, and what is there is told.
    let e = client
        .write("/d/f", b"again", options(read.stamp))
        .unwrap_err();
    let SftpError::Changed { found: Some(found) } = &e.error else {
        panic!("{e:?}");
    };
    assert_eq!(found.stamp(), client.metadata_stamp("/d/f"));
    assert_eq!(e.rename, SftpRenameState::NotSent);
    client.remove_file("/d/f").unwrap();
    assert_eq!(
        client
            .write("/d/f", b"again", options(read.stamp))
            .unwrap_err(),
        not_sent(SftpError::Changed { found: None })
    );
    assert_eq!(server.bytes("/d/f"), None);
}

impl SftpClient {
    fn metadata_stamp(&self, path: &str) -> SftpStamp {
        self.symlink_metadata(path).unwrap().stamp()
    }
}

#[test]
fn an_upload_goes_in_pieces_tells_its_progress_and_does_not_replace() {
    let server = Server::new();
    let client = server.client(&SshSettings::new());
    let all = content(1_000_003);
    // A stream that gives a little at a time.
    let mut rest = all.as_slice();
    let mut source = Source(|buf: &mut [u8]| {
        let n = buf.len().min(rest.len()).min(1000);
        let (now, later) = rest.split_at(n);
        buf[..n].copy_from_slice(now);
        rest = later;
        Ok(n)
    });
    let told = Arc::new(Mutex::new(Vec::new()));
    let tell = Arc::clone(&told);
    let options = SftpWriteOptions {
        progress: Some(Box::new(move |n| tell.lock().unwrap().push(n))),
        ..SftpWriteOptions::default()
    };
    let sent = client.upload("/d/up", &mut source, options).unwrap();
    assert_eq!(sent, all.len() as u64);
    assert_eq!(server.bytes("/d/up").unwrap(), all);
    let longest = server.disk().longest_write;
    assert!(longest <= 32 * 1024, "{longest}");
    // Each piece is one WRITE, near the largest.
    assert_eq!(server.asked("write"), all.len().div_ceil(longest));
    assert!(longest > 32 * 1024 - 300, "{longest}");
    let told = told.lock().unwrap().clone();
    assert!(told.len() > 10 && told.is_sorted(), "{told:?}");
    assert_eq!(told.last(), Some(&sent));
    assert_eq!(server.temporaries(), [""; 0]);

    // A name that is taken, by a link too: nothing is read, nothing is made.
    let opens = server.asked("open");
    for taken in ["/d/up", "/d/l"] {
        let mut unread = Source(|_: &mut [u8]| -> io::Result<usize> { panic!("read") });
        assert_eq!(
            client
                .upload(taken, &mut unread, SftpWriteOptions::default())
                .unwrap_err(),
            not_sent(SftpError::AlreadyExists)
        );
    }
    assert_eq!(server.asked("open"), opens);
    assert_eq!(server.bytes("/d/up").unwrap(), all);
}

#[test]
fn files_and_directories_are_made_renamed_and_removed() {
    let server = Server::new();
    let client = server.client(&SshSettings::new());
    client.create_file("/d/n").unwrap();
    assert_eq!(server.bytes("/d/n").unwrap(), b"");
    client.create_dir("/d/s").unwrap();
    for taken in ["/d/n", "/d/s", "/d/l"] {
        assert_eq!(client.create_file(taken), Err(SftpError::AlreadyExists));
        assert_eq!(client.create_dir(taken), Err(SftpError::AlreadyExists));
        assert_eq!(
            client.rename("/d/f", taken, SftpRename::default()),
            Err(SftpError::AlreadyExists)
        );
    }
    assert_eq!(server.asked("rename"), 0);
    client
        .rename("/d/f", "/d/s/moved", SftpRename::NoReplace)
        .unwrap();
    assert_eq!(server.bytes("/d/s/moved").unwrap(), b"old");
    assert_eq!(client.remove_dir("/d/s"), Err(SftpError::DirNotEmpty));
    client
        .rename("/d/s/moved", "/d/n", SftpRename::Replace)
        .unwrap();
    assert_eq!(server.bytes("/d/n").unwrap(), b"old");
    client.remove_dir("/d/s").unwrap();
    client.remove_file("/d/n").unwrap();
    assert_eq!(client.remove_file("/d/n"), Err(SftpError::NotFound));
    assert_eq!(client.remove_dir("/d/s"), Err(SftpError::NotFound));
    assert_eq!(
        client.rename("/d/n", "/d/m", SftpRename::NoReplace),
        Err(SftpError::NotFound)
    );
}

/// The status of a refusal is its kind, also with a code past those russh-sftp knows; one that
/// says nothing stays what the server sent when the question after it tells nothing either.
#[test]
fn refusals_are_told_apart() {
    let server = Server::new();
    let Pair { client, state, .. } = server.pair(&SshSettings::new());
    let client = client.unwrap();
    for (code, expected) in [
        (11, SftpError::AlreadyExists),
        (14, SftpError::NoSpace),
        (15, SftpError::NoSpace),
        (18, SftpError::DirNotEmpty),
        (31, of_code(31, "Failure".into())),
    ] {
        // As the stream keeps it for the request.
        state.keep_status_code(7000, code, Duration::from_secs(10));
        let mut status = ok(7000);
        status.status_code = StatusCode::Failure;
        status.error_message = "Failure".into();
        assert_eq!(
            client.refused(RawError::Status(status), &Bounds::default()),
            expected,
            "{code}"
        );
    }
    for (code, expected) in [
        (StatusCode::PermissionDenied, SftpError::PermissionDenied),
        (StatusCode::OpUnsupported, SftpError::Unsupported),
        (StatusCode::Failure, failure()),
    ] {
        for request in ["open", "mkdir", "rename", "posix-rename", "remove", "rmdir"] {
            server.disk().refuse.insert(request, code);
        }
        assert_eq!(client.create_file("/d/n"), Err(expected.clone()));
        assert_eq!(client.create_dir("/d/n"), Err(expected.clone()));
        for how in [SftpRename::NoReplace, SftpRename::Replace] {
            assert_eq!(client.rename("/d/f", "/d/n", how), Err(expected.clone()));
        }
        assert_eq!(client.remove_file("/d/f"), Err(expected.clone()));
        server.disk().add("/e", DIR | 0o755, b"");
        assert_eq!(client.remove_dir("/e"), Err(expected.clone()));
    }
}

#[test]
fn a_refused_write_is_told_by_its_status_and_the_room_that_is_left() {
    let server = Server::new();
    let client = server.client(&SshSettings::new());
    for (request, code, blocks, expected) in [
        ("write", StatusCode::Failure, 0, SftpError::NoSpace),
        ("write", StatusCode::Failure, 5, failure()),
        (
            "write",
            StatusCode::PermissionDenied,
            0,
            SftpError::PermissionDenied,
        ),
        ("open", StatusCode::Failure, 0, SftpError::NoSpace),
        ("close", StatusCode::Failure, 0, SftpError::NoSpace),
        ("close", StatusCode::Failure, 5, failure()),
        (
            "close",
            StatusCode::PermissionDenied,
            0,
            SftpError::PermissionDenied,
        ),
        (
            "close",
            StatusCode::OpUnsupported,
            0,
            SftpError::Unsupported,
        ),
    ] {
        let questions = server.asked("statvfs");
        {
            let mut disk = server.disk();
            disk.refuse = HashMap::from([(request, code)]);
            disk.blocks_avail = blocks;
        }
        let e = client
            .write("/d/f", &content(200_000), SftpWriteOptions::default())
            .unwrap_err();
        assert_eq!(e, not_sent(expected), "{request} {code:?} {blocks}");
        assert_eq!(server.temporaries(), [""; 0], "{request} {code:?}");
        assert_eq!(server.bytes("/d/f").unwrap(), b"old");
        // Only the status that says nothing is followed by the question.
        assert_eq!(
            server.asked("statvfs") - questions,
            usize::from(code == StatusCode::Failure),
            "{request} {code:?}"
        );
    }
    // A file with nothing in it has no WRITE before its CLOSE.
    server.disk().refuse = HashMap::from([("close", StatusCode::PermissionDenied)]);
    assert_eq!(
        client
            .write("/d/f", b"", SftpWriteOptions::default())
            .unwrap_err(),
        not_sent(SftpError::PermissionDenied)
    );
    // The session goes on.
    server.disk().refuse.clear();
    client
        .write("/d/f", b"new", SftpWriteOptions::default())
        .unwrap();
    assert_eq!(server.bytes("/d/f").unwrap(), b"new");
}

/// The refused CLOSE of a file that is read while another is written is the reader's alone.
#[test]
fn the_refused_close_of_a_file_read_meanwhile_is_not_the_writes() {
    let server = Server::new();
    let Pair { client, state, .. } = server.pair(&SshSettings::new());
    let client = Arc::new(client.unwrap());
    let (reader, disk) = (Arc::clone(&client), server.clone());
    let options = SftpWriteOptions {
        progress: Some(Box::new(move |_| {
            let file = reader.open("/d/l").unwrap();
            disk.disk()
                .refuse
                .insert("close", StatusCode::PermissionDenied);
            let closed = file.close();
            disk.disk().refuse.clear();
            assert_eq!(closed, Err(own_failure("Permission denied".into())));
        })),
        ..SftpWriteOptions::default()
    };
    client.write("/d/f", b"new", options).unwrap();
    assert_eq!(server.asked("close"), 2);
    assert_eq!(state.take_close_refusal(), None);
    assert_eq!(server.bytes("/d/f").unwrap(), b"new");
}

/// A cancel (of the options, or of the thread) and the deadline end a write between its pieces,
/// and the temporary file goes. One that is there from the start ends it before anything.
#[test]
fn a_cancel_or_the_deadline_ends_a_write_and_removes_its_temporary_file() {
    let server = Server::new();
    let client = server.client(&SshSettings::new());
    let all = content(500_000);
    let stop = SshCancel::new();
    let stopped = |progress: Box<dyn FnMut(u64) + Send>, cancel, deadline| {
        let options = SftpWriteOptions {
            cancel,
            deadline,
            progress: Some(progress),
            ..SftpWriteOptions::default()
        };
        let e = client.write("/d/f", &all, options).unwrap_err();
        assert_eq!(server.temporaries(), [""; 0], "{e:?}");
        assert_eq!(server.bytes("/d/f").unwrap(), b"old");
        assert_eq!(e.rename, SftpRenameState::NotSent);
        e.error
    };
    let request = stop.clone();
    let cancels = Box::new(move |n: u64| {
        if n > 100_000 {
            request.request_cancel();
        }
    });
    let error = stopped(cancels, Some(stop.clone()), None);
    assert_eq!(error, SftpError::Cancelled);
    assert_eq!(server.asked("remove"), 1);
    let opens = server.asked("open");
    let error = stopped(Box::new(|_| {}), Some(stop.clone()), None);
    assert_eq!(error, SftpError::Cancelled);
    {
        let _scope = stop.scope();
        let error = stopped(Box::new(|_| {}), None, None);
        assert_eq!(error, SftpError::Cancelled);
    }
    assert_eq!(server.asked("open"), opens);
    let deadline = Instant::now() + Duration::from_millis(500);
    let waits = Box::new(move |_: u64| {
        std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
    });
    assert_eq!(stopped(waits, None, Some(deadline)), SftpError::TimedOut);
}

/// A server that stops answering the WRITEs holds a write no longer than its deadline or its
/// cancel and one request timeout (the temporary file's removal is not answered either).
#[test]
fn a_write_without_answers_ends_at_its_deadline_or_cancel() {
    for cancelled in [false, true] {
        let server = Server::new();
        server.disk().silent.insert("write");
        let mut settings = short();
        settings
            .set("sftp.max_concurrent_writes", Value::Count(2))
            .unwrap();
        let client = server.client(&settings);
        let cancel = SshCancel::new();
        let started = Instant::now();
        let options = SftpWriteOptions {
            deadline: (!cancelled).then(|| started + Duration::from_millis(300)),
            cancel: cancelled.then(|| cancel.clone()),
            ..SftpWriteOptions::default()
        };
        let later = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            cancel.request_cancel();
        });
        let e = client
            .write("/d/f", &content(500_000), options)
            .unwrap_err();
        later.join().unwrap();
        let expected = match cancelled {
            true => SftpError::Cancelled,
            false => SftpError::TimedOut,
        };
        assert_eq!(e, not_sent(expected));
        assert!(started.elapsed() < Duration::from_secs(8));
    }
}

/// Waits until `server` got `request` `times` times.
fn wait_for(server: &Server, request: &str, times: usize) {
    let until = Instant::now() + Duration::from_secs(20);
    while server.asked(request) < times {
        assert!(Instant::now() < until, "no {request}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The question after a refusal that says nothing ends at the cancel or the deadline of its
/// write, not at `sftp.request_timeout`, and leaves the refusal as the failure.
#[test]
fn a_question_without_an_answer_ends_at_the_writes_deadline_or_cancel() {
    let request_timeout = Duration::from_secs(60);
    let mut settings = SshSettings::new();
    settings
        .set("sftp.request_timeout", Value::Duration(request_timeout))
        .unwrap();
    for (refused, question, asked, rename) in [
        ("write", "statvfs", 1, SftpRenameState::NotSent),
        // The look at the target, the one before the rename, and the question.
        ("rename", "lstat", 3, SftpRenameState::Refused),
    ] {
        for cancelled in [false, true] {
            let server = Server::new();
            {
                let mut disk = server.disk();
                disk.lost.insert(question, asked - 1);
                // An answer to the question would tell why: the disk is full, or the name was
                // taken as the rename came (which refuses it).
                match refused {
                    "rename" => disk.appears = true,
                    _ => {
                        disk.refuse.insert(refused, StatusCode::Failure);
                        disk.blocks_avail = 0;
                    }
                }
            }
            let client = server.client(&settings);
            let cancel = SshCancel::new();
            let started = Instant::now();
            let options = SftpWriteOptions {
                deadline: (!cancelled).then(|| started + Duration::from_secs(2)),
                cancel: cancelled.then(|| cancel.clone()),
                ..SftpWriteOptions::default()
            };
            let disk = server.clone();
            let cancels = std::thread::spawn(move || {
                wait_for(&disk, question, asked);
                cancel.request_cancel();
            });
            let e = client
                .upload("/d/up", &mut &b"new"[..], options)
                .unwrap_err();
            cancels.join().unwrap();
            let expected = SftpWriteError {
                error: failure(),
                rename,
            };
            assert_eq!(e, expected, "{refused} {cancelled}");
            assert!(started.elapsed() < request_timeout / 2, "{refused}");
            assert_eq!(server.temporaries(), [""; 0], "{refused} {cancelled}");
        }
    }
}

/// A failure that is no status waits for the stream's end, which may tell why, and that wait
/// ends at the cancel or the deadline of its write, not at `discovery.stderr_grace`: before the
/// rename (`fsync@openssh.com`) and once it was asked for. An end that comes meanwhile is told.
#[test]
fn the_wait_for_the_sessions_end_ends_at_the_writes_deadline_or_cancel() {
    let grace = Duration::from_secs(10);
    let mut settings = SshSettings::new();
    settings
        .set("discovery.stderr_grace", Value::Duration(grace))
        .unwrap();
    std::thread::scope(|cases| {
        for (request, rename) in [
            ("fsync", SftpRenameState::NotSent),
            ("posix-rename", SftpRenameState::Unanswered),
        ] {
            for (how, error) in [
                ("cancel", SftpError::Cancelled),
                ("deadline", SftpError::TimedOut),
                ("end", SftpError::SessionLost),
            ] {
                let settings = &settings;
                cases.spawn(move || {
                    let e = waits_for_the_end(settings, request, how, grace / 2);
                    assert_eq!(e, SftpWriteError { error, rename }, "{request} {how}");
                });
            }
        }
    });
    // Without either, the failure is told once the wait is over.
    let e = waits_for_the_end(&SshSettings::new(), "posix-rename", "", grace);
    assert!(
        matches!(e.error, SftpError::Other { code: None, .. }),
        "{e:?}"
    );
    assert_eq!(e.rename, SftpRenameState::Unanswered);
}

/// The failure of a write whose `request` gets an answer of another kind, which `how` ends
/// after that answer came. It returns within `most`.
fn waits_for_the_end(
    settings: &SshSettings,
    request: &'static str,
    how: &str,
    most: Duration,
) -> SftpWriteError {
    let server = Server::new();
    {
        let mut disk = server.disk();
        disk.extensions.push(("fsync@openssh.com", "1"));
        disk.odd.insert(request);
    }
    let Pair {
        client,
        state,
        to_link,
        ..
    } = server.pair(settings);
    let client = client.unwrap();
    let cancel = SshCancel::new();
    let started = Instant::now();
    let options = SftpWriteOptions {
        deadline: (how == "deadline").then(|| started + Duration::from_secs(2)),
        cancel: Some(cancel.clone()),
        ..SftpWriteOptions::default()
    };
    let e = std::thread::scope(|threads| {
        threads.spawn(|| {
            wait_for(&server, request, 1);
            // The answer is there by then, and the write waits for the end.
            std::thread::sleep(Duration::from_millis(300));
            match how {
                "cancel" => cancel.request_cancel(),
                "end" => {
                    state.end(LinkEnd::Lost);
                    to_link.end();
                }
                _ => {}
            }
        });
        client.write("/d/f", b"new", options).unwrap_err()
    });
    assert!(started.elapsed() < most, "{request} {how}");
    assert_eq!(server.bytes("/d/f").unwrap(), b"old");
    e
}

/// Ends a write by its cancel or its deadline while the OPEN of its temporary file waits, `made`
/// or not yet at the server, and lets the OPEN go on once the write returned. No handle and no
/// temporary file stay at the server, and the client writes on.
fn ends_a_write_during_its_open(made: bool, cancelled: bool) {
    let request_timeout = Duration::from_secs(60);
    let mut settings = SshSettings::new();
    settings
        .set("sftp.request_timeout", Value::Duration(request_timeout))
        .unwrap();
    let server = Server::new();
    let goes_on = Arc::new(Notify::new());
    let comes = match made {
        true => {
            let mut disk = server.disk();
            disk.held.insert("open", Arc::clone(&goes_on));
            "open"
        }
        false => {
            server.disk().stuck_open = Some(Arc::clone(&goes_on));
            "open waits"
        }
    };
    let client = server.client(&settings);
    let cancel = SshCancel::new();
    let started = Instant::now();
    let options = SftpWriteOptions {
        deadline: (!cancelled).then(|| started + Duration::from_secs(2)),
        cancel: cancelled.then(|| cancel.clone()),
        ..SftpWriteOptions::default()
    };
    let disk = server.clone();
    let cancels = std::thread::spawn(move || {
        wait_for(&disk, comes, 1);
        cancel.request_cancel();
    });
    let e = client.write("/d/f", b"new", options).unwrap_err();
    // The server has answered nothing: the write did not wait for the removal.
    assert!(started.elapsed() < request_timeout / 2);
    cancels.join().unwrap();
    let expected = match cancelled {
        true => SftpError::Cancelled,
        false => SftpError::TimedOut,
    };
    assert_eq!(e, not_sent(expected));
    assert_eq!(server.temporaries().len(), usize::from(made));
    goes_on.notify_one();
    wait_for(&server, "remove", 1);
    assert_eq!(server.temporaries(), [""; 0]);
    assert_eq!(server.asked("close"), 1);
    assert_eq!(server.bytes("/d/f").unwrap(), b"old");
    client
        .write("/d/f", b"again", SftpWriteOptions::default())
        .unwrap();
    assert_eq!(server.bytes("/d/f").unwrap(), b"again");
    assert_eq!(server.asked("open"), 2);
    assert_eq!(server.asked("close"), 2);
    assert_eq!(server.asked("remove"), 1);
    assert_eq!(server.temporaries(), [""; 0]);
}

/// The server made the file and only its answer is late.
#[test]
fn a_temporary_file_opened_after_its_write_ended_is_closed_and_removed() {
    for cancelled in [false, true] {
        ends_a_write_during_its_open(true, cancelled);
    }
}

/// The server makes the file only after the write ended.
///
/// Not seen here: a write that ends before its OPEN is even queued, which is up to the
/// scheduler. This server takes one request at a time, so it also cannot tell a REMOVE queued
/// behind the waiting OPEN from one sent after its answer, but for the time the write takes.
#[test]
fn a_temporary_file_made_after_its_write_ended_is_closed_and_removed() {
    for cancelled in [false, true] {
        ends_a_write_during_its_open(false, cancelled);
    }
}

/// Once the rename was asked for, whatever ends the wait for its answer leaves the outcome
/// unknown, and the temporary file is left: a server that renames later still needs it.
#[test]
fn a_rename_without_an_answer_is_told_as_unanswered() {
    for replace in [true, false] {
        for (how, expected) in [
            ("cancel", SftpError::Cancelled),
            ("deadline", SftpError::TimedOut),
            ("request timeout", SftpError::Timeout),
            ("end", SftpError::SessionLost),
        ] {
            let server = Server::new();
            let request = if replace { "posix-rename" } else { "rename" };
            server.disk().silent.insert(request);
            let settings = match how {
                "request timeout" => short(),
                _ => SshSettings::new(),
            };
            let Pair {
                client,
                state,
                to_link,
                ..
            } = server.pair(&settings);
            let client = client.unwrap();
            let cancel = SshCancel::new();
            let options = SftpWriteOptions {
                cancel: Some(cancel.clone()),
                deadline: (how == "deadline").then(|| Instant::now() + Duration::from_secs(2)),
                ..SftpWriteOptions::default()
            };
            let disk = server.clone();
            let ends = std::thread::spawn(move || {
                let until = Instant::now() + Duration::from_secs(20);
                while disk.asked(request) == 0 && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(5));
                }
                match how {
                    "cancel" => cancel.request_cancel(),
                    "end" => {
                        state.end(LinkEnd::Lost);
                        to_link.end();
                    }
                    _ => {}
                }
            });
            let got = match replace {
                true => client.write("/d/f", b"new", options),
                false => client
                    .upload("/d/up", &mut &b"new"[..], options)
                    .map(|_| ()),
            };
            ends.join().unwrap();
            let e = got.unwrap_err();
            assert_eq!(e.error, expected, "{how} {replace}");
            assert_eq!(e.rename, SftpRenameState::Unanswered, "{how} {replace}");
            assert_eq!(server.temporaries().len(), 1, "{how} {replace}");
            assert_eq!(server.asked("remove"), 0, "{how} {replace}");
        }
    }
}

#[test]
fn a_refused_rename_leaves_the_target_and_removes_the_temporary_file() {
    let server = Server::new();
    let client = server.client(&SshSettings::new());
    let refused = |error| SftpWriteError {
        error,
        rename: SftpRenameState::Refused,
    };
    server
        .disk()
        .refuse
        .insert("posix-rename", StatusCode::PermissionDenied);
    assert_eq!(
        client
            .write("/d/f", b"new", SftpWriteOptions::default())
            .unwrap_err(),
        refused(SftpError::PermissionDenied)
    );
    assert_eq!(server.bytes("/d/f").unwrap(), b"old");
    assert_eq!(server.temporaries(), [""; 0]);
    // Someone makes the upload's name after the last look at it.
    server.disk().appears = true;
    assert_eq!(
        client
            .upload("/d/up", &mut &b"mine"[..], SftpWriteOptions::default())
            .unwrap_err(),
        refused(SftpError::AlreadyExists)
    );
    assert_eq!(server.bytes("/d/up").unwrap(), b"theirs");
    assert_eq!(server.temporaries(), [""; 0]);
}

#[test]
fn a_session_or_a_source_that_ends_during_a_write_is_before_the_rename() {
    let server = Server::new();
    let Pair {
        client,
        state,
        to_link,
        ..
    } = server.pair(&SshSettings::new());
    let client = client.unwrap();
    // The source fails: the temporary file goes, and the session goes on.
    let mut given = 0;
    let mut fails = Source(|buf: &mut [u8]| {
        given += buf.len();
        match given > 100_000 {
            true => Err(io::Error::other("the picked file is gone")),
            false => Ok(buf.len()),
        }
    });
    let e = client
        .upload("/d/up", &mut fails, SftpWriteOptions::default())
        .unwrap_err();
    assert!(e.to_string().contains("the picked file is gone"), "{e}");
    assert_eq!(e.rename, SftpRenameState::NotSent);
    assert_eq!(server.temporaries(), [""; 0]);
    let mut ends = Source(|buf: &mut [u8]| {
        state.end(LinkEnd::Lost);
        to_link.end();
        Ok(buf.len())
    });
    assert_eq!(
        client
            .upload("/d/up", &mut ends, SftpWriteOptions::default())
            .unwrap_err(),
        not_sent(SftpError::SessionLost)
    );
    assert_eq!(server.bytes("/d/up"), None);
}

#[test]
fn a_temporary_name_is_beside_its_target_and_within_the_longest_name() {
    let of = |path: &str| {
        let (folder, name) = split(path).unwrap();
        temporary(folder, name).unwrap()
    };
    let name = of("/a/b/note.txt");
    assert!(name.starts_with("/a/b/.note.txt.tasty-"), "{name}");
    assert!(name.ends_with(".tmp"), "{name}");
    assert_ne!(name, of("/a/b/note.txt"));
    assert!(of("note").starts_with(".note.tasty-"));
    assert!(of("/note").starts_with("/.note.tasty-"));
    // Three bytes each: the cut is between characters.
    let long = of(&format!("/a/{}", "가".repeat(85)));
    let long = long.strip_prefix("/a/").unwrap();
    assert!((NAME_MAX - 2..=NAME_MAX).contains(&long.len()), "{long}");
    assert!(long.starts_with(".가가"), "{long}");
}
