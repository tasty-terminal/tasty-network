//! The shared SFTP layer against russh-sftp's own server over an in-memory stream: the
//! `sftp.*` settings in the russh-sftp configuration, the mapping of answers and statuses, and
//! how the end of the stream under the session is told.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use russh_sftp::protocol::{
    Attrs, Data, File as Listed, FileAttributes, Handle, Name, OpenFlags, SftpHandle, SftpString,
    Status, StatusCode, Version,
};
use russh_sftp::server::Handler;
use tokio::io::{AsyncReadExt as _, AsyncWrite};

use super::*;
use crate::embedded::Embedded;
use crate::settings::Value;

const MODE_FILE: u32 = 0o100_644;
const MODE_DIR: u32 = 0o040_755;
const MODE_LINK: u32 = 0o120_777;
const MTIME: u32 = 1_700_000_000;

fn attrs(mode: u32, size: u64) -> FileAttributes {
    let mut a = FileAttributes::empty();
    a.permissions = Some(mode);
    a.size = Some(size);
    a.mtime = Some(MTIME);
    a
}

fn content() -> Vec<u8> {
    (0..100_000u32).map(|i| (i % 251) as u8).collect()
}

/// A small tree: `/home/u/f` (the bytes of [`content`]), `/home/u/d` with a file, a directory
/// and a link in it, `/home/u/link` to `f`, `/home/u/noread` that opens but refuses its reads
/// and its close; `/missing`, `/secret` and `/odd` answer their statuses, and `/slow` never
/// answers.
#[derive(Clone, Default)]
struct Fake {
    /// The longest read asked for.
    longest_read: Arc<AtomicU32>,
    /// The opens asked for.
    opens: Arc<AtomicU32>,
    listed: Arc<Mutex<HashSet<Vec<u8>>>>,
    /// The `init` waits forever.
    silent: bool,
    /// Every read answers this many bytes for the length it asked for, wherever it reads.
    read_answer: Option<fn(u32) -> usize>,
    /// A listing gives this many pages of this many `.` and `..` before its entries (`None`
    /// pages: without end).
    dots: Option<(Option<usize>, usize)>,
    /// The pages given so far, by handle.
    pages: Arc<Mutex<HashMap<Vec<u8>, usize>>>,
    /// A listing gives this many symbolic links (`l0`, `l1`, …) in one page, each with a
    /// target of this many bytes.
    links: Option<(usize, usize)>,
}

fn status_of(path: &str) -> Option<StatusCode> {
    match path {
        "/missing" => Some(StatusCode::NoSuchFile),
        "/secret" => Some(StatusCode::PermissionDenied),
        "/odd" => Some(StatusCode::Failure),
        _ => None,
    }
}

fn stat_of(path: &str, follow: bool) -> Result<FileAttributes, StatusCode> {
    if let Some(code) = status_of(path) {
        return Err(code);
    }
    match path {
        "/home/u/f" | "/home/u/noread" => Ok(attrs(MODE_FILE, content().len() as u64)),
        "/home/u/d" => Ok(attrs(MODE_DIR, 4096)),
        "/home/u/link" if follow => Ok(attrs(MODE_FILE, content().len() as u64)),
        "/home/u/link" => Ok(attrs(MODE_LINK, 1)),
        _ => Err(StatusCode::NoSuchFile),
    }
}

pub(super) fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en-US".into(),
    }
}

impl Handler for Fake {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> impl Future<Output = Result<Version, Self::Error>> + Send {
        let silent = self.silent;
        async move {
            if silent {
                std::future::pending::<()>().await;
            }
            Ok(Version::new())
        }
    }

    fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        _pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> impl Future<Output = Result<Handle, Self::Error>> + Send {
        self.opens.fetch_add(1, Ordering::AcqRel);
        let path = filename;
        let answer = stat_of(&path, true).map(|_| Handle {
            id,
            handle: SftpHandle::from(path.clone()),
        });
        async move { answer }
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        if handle.as_bytes() == b"/home/u/noread" {
            return Err(StatusCode::PermissionDenied);
        }
        Ok(ok(id))
    }

    fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> impl Future<Output = Result<Data, Self::Error>> + Send {
        self.longest_read.fetch_max(len, Ordering::AcqRel);
        let all = content();
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let answer = if let Some(answer) = self.read_answer {
            Ok(Data {
                id,
                data: vec![7; answer(len)],
            })
        } else if handle.as_bytes() == b"/home/u/noread" {
            Err(StatusCode::PermissionDenied)
        } else if start >= all.len() {
            Err(StatusCode::Eof)
        } else {
            let end = all.len().min(start + len as usize);
            Ok(Data {
                id,
                data: all[start..end].to_vec(),
            })
        };
        async move { answer }
    }

    fn stat(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> impl Future<Output = Result<Attrs, Self::Error>> + Send {
        let answer = stat_of(&path, true).map(|attrs| Attrs { id, attrs });
        async move {
            if path == "/slow" {
                std::future::pending::<()>().await;
            }
            answer
        }
    }

    fn lstat(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> impl Future<Output = Result<Attrs, Self::Error>> + Send {
        let answer = stat_of(&path, false).map(|attrs| Attrs { id, attrs });
        async move { answer }
    }

    fn fstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
    ) -> impl Future<Output = Result<Attrs, Self::Error>> + Send {
        let path = String::from_utf8_lossy(handle.as_bytes()).into_owned();
        let answer = stat_of(&path, true).map(|attrs| Attrs { id, attrs });
        async move { answer }
    }

    fn opendir(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> impl Future<Output = Result<Handle, Self::Error>> + Send {
        let answer = match stat_of(&path, true) {
            Ok(a) if a.permissions == Some(MODE_DIR) => Ok(Handle {
                id,
                handle: SftpHandle::from(path),
            }),
            Ok(_) => Err(StatusCode::Failure),
            Err(code) => Err(code),
        };
        async move { answer }
    }

    fn readdir(
        &mut self,
        id: u32,
        handle: SftpHandle,
    ) -> impl Future<Output = Result<Name, Self::Error>> + Send {
        if let Some((pages, per_page)) = self.dots {
            let mut given = self.pages.lock().unwrap();
            let given = given.entry(handle.as_bytes().to_vec()).or_default();
            *given += 1;
            if pages.is_none_or(|pages| *given <= pages) {
                let files = (0..per_page)
                    .map(|i| Listed::new(if i % 2 == 0 { "." } else { ".." }, attrs(MODE_DIR, 0)))
                    .collect();
                return std::future::ready(Ok(Name { id, files }));
            }
        }
        let first = self
            .listed
            .lock()
            .unwrap()
            .insert(handle.as_bytes().to_vec());
        if let Some((links, _)) = self.links {
            let answer = if first {
                let files = (0..links)
                    .map(|i| Listed::new(format!("l{i}"), attrs(MODE_LINK, 1)))
                    .collect();
                Ok(Name { id, files })
            } else {
                Err(StatusCode::Eof)
            };
            return std::future::ready(answer);
        }
        let answer = if first {
            Ok(Name {
                id,
                files: vec![
                    Listed::new(".", attrs(MODE_DIR, 4096)),
                    Listed::new("..", attrs(MODE_DIR, 4096)),
                    Listed::new("a.txt", attrs(MODE_FILE, 3)),
                    Listed::new("sub", attrs(MODE_DIR, 4096)),
                    Listed::new("to-a", attrs(MODE_LINK, 5)),
                    Listed::new("suid", attrs(MODE_FILE | 0o4000, 0)),
                ],
            })
        } else {
            Err(StatusCode::Eof)
        };
        std::future::ready(answer)
    }

    fn realpath(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> impl Future<Output = Result<Name, Self::Error>> + Send {
        let absolute = if path == "." {
            "/home/u".to_string()
        } else {
            path
        };
        async move {
            Ok(Name {
                id,
                files: vec![Listed::dummy(absolute)],
            })
        }
    }

    fn readlink(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> impl Future<Output = Result<Name, Self::Error>> + Send {
        let long = self.links.map(|(_, length)| "t".repeat(length));
        let answer = match path.as_str() {
            "/home/u/link" => Ok("f".to_string()),
            "/home/u/d/to-a" => Ok("a.txt".to_string()),
            p if p.starts_with("/home/u/d/l") => long.ok_or(StatusCode::NoSuchFile),
            _ => Err(StatusCode::NoSuchFile),
        }
        .map(|target| Name {
            id,
            files: vec![Listed::dummy(target)],
        });
        async move { answer }
    }
}

/// The stream's feed as a backend makes it, with a cut that ends nothing.
fn test_feed(state: &Arc<LinkState>, settings: &SshSettings) -> (Feed, link::Incoming) {
    feed(Arc::clone(state), LinkLimits::of(settings), Box::new(|| {}))
}

fn runtime(settings: &SshSettings) -> Arc<Runtime> {
    Embedded::default().runtime(settings).unwrap()
}

/// A backend side with nothing to end.
impl Backside for () {
    fn end_now(&self) {}
}

/// A backend side that ends its stream as a backend would, and tells that it was asked to.
struct Ends {
    state: Arc<LinkState>,
    to_link: Feed,
    asked: Arc<AtomicBool>,
    /// The session it holds, as the embedded backend's side holds its `Session`.
    _session: Option<Arc<ListedSession>>,
}

/// A session as the embedded backend's `Session` is to the list: its entry closes as released
/// when the last holder of the session goes.
struct ListedSession(Arc<crate::sessions::Record>);

impl Drop for ListedSession {
    fn drop(&mut self) {
        self.0.close(crate::SshSessionCause::Released);
    }
}

impl Backside for Ends {
    fn end_now(&self) {
        self.asked.store(true, Ordering::Release);
        self.state.end(LinkEnd::Lost);
        self.to_link.end();
    }
}

/// A session over an in-memory stream to `fake`, with the sender that can end the stream as
/// a backend would, and whether the client asked its backend side to end.
pub(super) struct Pair {
    pub(super) client: Result<SftpClient, SftpError>,
    pub(super) state: Arc<LinkState>,
    pub(super) to_link: Feed,
    ended: Arc<AtomicBool>,
}

pub(super) fn pair<H: Handler + Send + 'static>(settings: &SshSettings, fake: H) -> Pair {
    pair_with(settings, fake, None)
}

/// [`pair`] with a backend side that holds `session`.
fn pair_with<H: Handler + Send + 'static>(
    settings: &SshSettings,
    fake: H,
    session: Option<Arc<ListedSession>>,
) -> Pair {
    let rt = runtime(settings);
    let state = Arc::new(LinkState::default());
    let (to_link, incoming) = test_feed(&state, settings);
    let pump = to_link.clone();
    let outgoing = run_blocking(&rt, async move {
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        russh_sftp::server::run(theirs, fake).await;
        let (mut read, write) = tokio::io::split(ours);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1 << 16];
            while let Ok(n) = read.read(&mut buf).await {
                if n == 0 || pump.data(&buf[..n]).is_err() {
                    break;
                }
            }
            pump.end();
        });
        Ok(Box::pin(write) as Pin<Box<dyn AsyncWrite + Send>>)
    })
    .unwrap();
    let ended = Arc::new(AtomicBool::new(false));
    let keep = Ends {
        state: Arc::clone(&state),
        to_link: to_link.clone(),
        asked: Arc::clone(&ended),
        _session: session,
    };
    let client = start(
        Arc::clone(&rt),
        Stream {
            link: Link::new(incoming, outgoing),
            state: Arc::clone(&state),
            keep: Box::new(keep),
        },
        settings,
        selected(),
        None,
        Negotiation::WithinRequestTimeout,
    );
    Pair {
        client,
        state,
        to_link,
        ended,
    }
}

fn selected() -> SelectedBackend {
    SelectedBackend::embedded(crate::BackendReason::Configured)
}

#[test]
fn the_russh_sftp_configuration_takes_every_sftp_setting() {
    let mut settings = SshSettings::new();
    let defaults = sftp_config(&settings);
    assert_eq!(defaults.max_packet_len, 256 * 1024);
    assert_eq!(defaults.max_concurrent_reads, 16);
    assert_eq!(defaults.max_concurrent_writes, 16);
    assert_eq!(defaults.max_write_packet_len, 32 * 1024);
    assert_eq!(defaults.request_timeout_secs, 10);
    settings
        .set("sftp.max_packet", Value::Bytes(64 * 1024))
        .unwrap()
        .set("sftp.max_concurrent_reads", Value::Count(3))
        .unwrap()
        .set("sftp.max_concurrent_writes", Value::Count(5))
        .unwrap()
        .set("sftp.max_write_packet", Value::Bytes(8 * 1024))
        .unwrap()
        .set(
            "sftp.request_timeout",
            Value::Duration(Duration::from_secs(42)),
        )
        .unwrap();
    let set = sftp_config(&settings);
    assert_eq!(set.max_packet_len, 64 * 1024);
    assert_eq!(set.max_concurrent_reads, 3);
    assert_eq!(set.max_concurrent_writes, 5);
    assert_eq!(set.max_write_packet_len, 8 * 1024);
    assert_eq!(set.request_timeout_secs, 42);
}

#[test]
fn a_session_reads_lists_and_stats_what_the_server_answers() {
    let settings = SshSettings::new();
    let Pair { client, .. } = pair(&settings, Fake::default());
    let client = client.unwrap();
    assert_eq!(
        client.backend().backend,
        Some(crate::SshBackendKind::Embedded)
    );
    let all = content();
    assert_eq!(client.read("/home/u/f", u64::MAX).unwrap(), all);
    assert_eq!(client.read("/home/u/f", 10).unwrap(), all[..10]);
    assert_eq!(
        client.read_at("/home/u/f", 70_000, 100).unwrap(),
        all[70_000..70_100]
    );
    assert_eq!(
        client.read_at("/home/u/f", 99_990, 100).unwrap(),
        all[99_990..]
    );
    assert!(client.read_at("/home/u/f", 200_000, 10).unwrap().is_empty());

    let file = client.open("/home/u/f").unwrap();
    let first = file.read(7).unwrap();
    assert_eq!(first, all[..first.len()]);
    assert!(!first.is_empty());
    assert_eq!(file.read_at(50, 5).unwrap(), all[50..55]);
    // `read_at` leaves the place of `read` where it was.
    let next = file.read(3).unwrap();
    assert_eq!(next, all[first.len()..first.len() + next.len()]);
    assert_eq!(file.metadata().unwrap().size, Some(all.len() as u64));
    file.close().unwrap();

    let f = client.metadata("/home/u/f").unwrap();
    assert_eq!(
        f,
        SftpMetadata {
            kind: SftpFileKind::File,
            size: Some(all.len() as u64),
            modified: Some(UNIX_EPOCH + Duration::from_secs(MTIME.into())),
            permissions: Some(0o644),
        }
    );
    assert_eq!(
        client.metadata("/home/u/link").unwrap().kind,
        SftpFileKind::File
    );
    let link = client.symlink_metadata("/home/u/link").unwrap();
    assert_eq!(link.kind, SftpFileKind::Symlink);
    assert_eq!(link.permissions, Some(0o777));
    assert_eq!(
        client.metadata("/home/u/d").unwrap().kind,
        SftpFileKind::Dir
    );
    assert_eq!(client.read_link("/home/u/link").unwrap(), "f");
    assert_eq!(client.canonicalize(".").unwrap(), "/home/u");

    let mut entries = client.read_dir("/home/u/d").unwrap();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["a.txt", "sub", "suid", "to-a"]);
    assert_eq!(entries[0].kind, SftpFileKind::File);
    assert_eq!(entries[0].size, Some(3));
    assert_eq!(entries[0].link_target, None);
    assert_eq!(entries[0].permissions, Some(0o644));
    assert_eq!(entries[1].kind, SftpFileKind::Dir);
    assert_eq!(entries[1].link_target, None);
    // The set-user-ID bit stays with the permission bits; the file type bits do not.
    assert_eq!(entries[2].permissions, Some(0o4644));
    assert_eq!(entries[3].kind, SftpFileKind::Symlink);
    assert_eq!(entries[3].link_target.as_deref(), Some("a.txt"));
    client.close().unwrap();
}

#[test]
fn reads_ask_for_no_more_than_the_max_packet_setting() {
    let mut settings = SshSettings::new();
    settings
        .set("sftp.max_packet", Value::Bytes(32 * 1024))
        .unwrap();
    let fake = Fake::default();
    let longest = Arc::clone(&fake.longest_read);
    let Pair { client, .. } = pair(&settings, fake);
    let client = client.unwrap();
    assert_eq!(client.read("/home/u/f", u64::MAX).unwrap(), content());
    let asked = longest.load(Ordering::Acquire);
    assert!(asked > 0, "{asked}");
    assert!(asked <= 32 * 1024, "{asked}");
}

#[test]
fn statuses_map_to_their_kinds() {
    let settings = SshSettings::new();
    let client = pair(&settings, Fake::default()).client.unwrap();
    assert_eq!(client.metadata("/missing"), Err(SftpError::NotFound));
    assert_eq!(client.open("/missing").unwrap_err(), SftpError::NotFound);
    assert_eq!(client.read_dir("/missing"), Err(SftpError::NotFound));
    assert_eq!(client.metadata("/secret"), Err(SftpError::PermissionDenied));
    assert_eq!(client.read("/secret", 1), Err(SftpError::PermissionDenied));
    match client.metadata("/odd") {
        Err(SftpError::Other {
            code: Some(code), ..
        }) => assert_eq!(code, StatusCode::Failure as u32),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_answer_that_does_not_come_in_the_request_timeout_is_a_timeout() {
    let mut settings = SshSettings::new();
    settings
        .set(
            "sftp.request_timeout",
            Value::Duration(Duration::from_secs(1)),
        )
        .unwrap();
    let client = pair(&settings, Fake::default()).client.unwrap();
    let started = Instant::now();
    assert_eq!(client.metadata("/slow"), Err(SftpError::Timeout));
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(900), "{took:?}");
    assert!(took < Duration::from_secs(9), "{took:?}");
}

#[test]
fn a_version_exchange_without_an_answer_ends_in_the_request_timeout() {
    let mut settings = SshSettings::new();
    settings
        .set(
            "sftp.request_timeout",
            Value::Duration(Duration::from_secs(1)),
        )
        .unwrap();
    let fake = Fake {
        silent: true,
        ..Fake::default()
    };
    let started = Instant::now();
    assert_eq!(
        pair(&settings, fake).client.unwrap_err(),
        SftpError::Timeout
    );
    assert!(started.elapsed() < Duration::from_secs(9));
}

/// A link that ends before anything comes, after its backend recorded `end` (`None`: no
/// record).
fn ended_link(end: Option<LinkEnd>) -> (Link, Arc<LinkState>) {
    let state = Arc::new(LinkState::default());
    if let Some(end) = end {
        state.end(end);
    }
    let (to_link, incoming) = test_feed(&state, &SshSettings::new());
    to_link.end();
    (Link::new(incoming, Box::pin(tokio::io::sink())), state)
}

#[test]
fn a_stream_that_ends_before_the_version_exchange_tells_why() {
    let settings = SshSettings::new();
    let rt = runtime(&settings);
    for (end, expected) in [
        (
            Some(LinkEnd::Ended {
                exit: Some(ExitStatus::Code(255)),
                stderr_tail: "Permission denied (publickey).".into(),
            }),
            SftpError::EndedBeforeSftp {
                ssh_exit: Some(ExitStatus::Code(255)),
                stderr_tail: "Permission denied (publickey).".into(),
            },
        ),
        (
            Some(LinkEnd::Ended {
                exit: None,
                stderr_tail: String::new(),
            }),
            SftpError::EndedBeforeSftp {
                ssh_exit: None,
                stderr_tail: String::new(),
            },
        ),
        (
            Some(LinkEnd::SubsystemRefused),
            SftpError::SubsystemUnavailable,
        ),
        (Some(LinkEnd::Lost), SftpError::SessionLost),
        (
            Some(LinkEnd::Idle(Duration::from_secs(3))),
            SftpError::ChannelTimeout {
                idle: Duration::from_secs(3),
            },
        ),
    ] {
        let (link, state) = ended_link(end.clone());
        let got = start(
            Arc::clone(&rt),
            Stream {
                link,
                state,
                keep: Box::new(()),
            },
            &settings,
            selected(),
            None,
            Negotiation::WithinRequestTimeout,
        );
        assert_eq!(got.unwrap_err(), expected, "{end:?}");
    }
    // Without a record the failure is russh-sftp's own.
    let (link, state) = ended_link(None);
    let got = start(
        rt,
        Stream {
            link,
            state,
            keep: Box::new(()),
        },
        &settings,
        selected(),
        None,
        Negotiation::WithinRequestTimeout,
    );
    assert!(
        matches!(got, Err(SftpError::Other { code: None, .. })),
        "{got:?}"
    );
}

#[test]
fn a_stream_that_ends_after_the_version_exchange_is_the_session_lost() {
    let settings = SshSettings::new();
    for (end, expected) in [
        (LinkEnd::Lost, SftpError::SessionLost),
        (
            LinkEnd::Ended {
                exit: Some(ExitStatus::Code(0)),
                stderr_tail: String::new(),
            },
            SftpError::SessionLost,
        ),
        (
            LinkEnd::Idle(Duration::from_secs(2)),
            SftpError::ChannelTimeout {
                idle: Duration::from_secs(2),
            },
        ),
        // The embedded channel's `EOF`: the calls end now, not at the request timeout.
        (
            LinkEnd::OutputEnded {
                stderr_tail: String::new(),
            },
            SftpError::SessionLost,
        ),
        // A write that did not move: the calls from then on find the session gone (the
        // request the write held is the timeout).
        (
            LinkEnd::Stalled {
                waited: Duration::from_secs(10),
            },
            SftpError::SessionLost,
        ),
    ] {
        let Pair {
            client,
            state,
            to_link,
            ..
        } = pair(&settings, Fake::default());
        let client = client.unwrap();
        let file = client.open("/home/u/f").unwrap();
        state.end(end.clone());
        to_link.end();
        let asked = Instant::now();
        assert_eq!(
            client.metadata("/home/u/f"),
            Err(expected.clone()),
            "{end:?}"
        );
        assert_eq!(file.read(10), Err(expected.clone()), "{end:?}");
        // Well within the request timeout (10 s).
        assert!(asked.elapsed() < Duration::from_secs(5), "{end:?}");
    }
}

#[test]
fn a_cancel_stops_the_version_exchange() {
    let settings = SshSettings::new();
    let rt = runtime(&settings);
    let state = Arc::new(LinkState::default());
    let (_to_link, incoming) = test_feed(&state, &settings);
    let cancel = SshCancel::new();
    let later = cancel.clone();
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        later.request_cancel();
    });
    let started = Instant::now();
    let got = start(
        rt,
        Stream {
            link: Link::new(incoming, Box::pin(tokio::io::sink())),
            state,
            keep: Box::new(()),
        },
        &settings,
        selected(),
        Some(cancel),
        Negotiation::WithinRequestTimeout,
    );
    canceller.join().unwrap();
    assert_eq!(got.unwrap_err(), SftpError::Cancelled);
    assert!(started.elapsed() < Duration::from_secs(9));
}

#[test]
fn the_first_end_of_a_stream_is_the_one_kept() {
    let state = LinkState::default();
    state.end(LinkEnd::SubsystemRefused);
    state.end(LinkEnd::Lost);
    assert_eq!(state.ended(), Some(LinkEnd::SubsystemRefused));
    // An `EOF` gives way to the end that follows it.
    let state = LinkState::default();
    state.end(LinkEnd::OutputEnded {
        stderr_tail: "e".into(),
    });
    state.end(LinkEnd::Lost);
    state.end(LinkEnd::SubsystemRefused);
    assert_eq!(state.ended(), Some(LinkEnd::Lost));
}

/// Starts a session on `link` and `state` (no fake server behind it).
fn start_on(settings: &SshSettings, link: Link, state: Arc<LinkState>) -> SftpError {
    start(
        runtime(settings),
        Stream {
            link,
            state,
            keep: Box::new(()),
        },
        settings,
        selected(),
        None,
        Negotiation::WithinRequestTimeout,
    )
    .unwrap_err()
}

#[test]
fn an_eof_before_the_version_exchange_waits_for_the_close_and_its_exit() {
    let settings = SshSettings::new();
    // The close comes after the `EOF`: its exit is the answer.
    let (link, state) = ended_link(Some(LinkEnd::OutputEnded {
        stderr_tail: "err".into(),
    }));
    let later = Arc::clone(&state);
    let closer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        later.end(LinkEnd::Ended {
            exit: Some(ExitStatus::Code(3)),
            stderr_tail: "err".into(),
        });
    });
    assert_eq!(
        start_on(&settings, link, state),
        SftpError::EndedBeforeSftp {
            ssh_exit: Some(ExitStatus::Code(3)),
            stderr_tail: "err".into(),
        }
    );
    closer.join().unwrap();
    // No close within the bound: the `EOF` alone, without an exit.
    let (link, state) = ended_link(Some(LinkEnd::OutputEnded {
        stderr_tail: "err".into(),
    }));
    assert_eq!(
        start_on(&settings, link, state),
        SftpError::EndedBeforeSftp {
            ssh_exit: None,
            stderr_tail: "err".into(),
        }
    );
}

#[test]
fn output_that_is_not_sftp_then_the_end_is_ended_before_sftp() {
    let settings = SshSettings::new();
    let state = Arc::new(LinkState::default());
    let (to_link, incoming) = test_feed(&state, &settings);
    // A remote program's words, read as an SFTP length far past `sftp.max_packet`.
    to_link.data(b"hello from the login script\n").unwrap();
    to_link.end();
    // The backend records the end a little after the bytes (the child's exit).
    let later = Arc::clone(&state);
    let recorder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        later.end(LinkEnd::Ended {
            exit: Some(ExitStatus::Code(1)),
            stderr_tail: "bye\n".into(),
        });
    });
    let link = Link::new(incoming, Box::pin(tokio::io::sink()));
    assert_eq!(
        start_on(&settings, link, state),
        SftpError::EndedBeforeSftp {
            ssh_exit: Some(ExitStatus::Code(1)),
            stderr_tail: "bye\n".into(),
        }
    );
    recorder.join().unwrap();
}

/// Output that is not SFTP and longer than the bound of what may wait before the version
/// (a login script that prints a lot, another program at the subsystem's place), then the
/// end: the end tells why, as for a short one. The stream drops what is past the bound and
/// does not end out of bounds.
#[test]
fn output_that_is_not_sftp_past_the_bound_then_the_end_is_ended_before_sftp() {
    let settings = SshSettings::new();
    let state = Arc::new(LinkState::default());
    let (to_link, incoming) = test_feed(&state, &settings);
    let piece = vec![b'w'; 64 * 1024];
    let mut dropped = 0;
    for _ in 0..32 {
        match to_link.data(&piece) {
            Ok(()) => {}
            Err(Refused::NotSftp) => dropped += 1,
            Err(other) => panic!("{other:?}"),
        }
    }
    // Two MiB against a bound of two answers (about 512 KiB): most of it was dropped.
    assert!(dropped > 16, "{dropped}");
    assert_eq!(state.ended(), None);
    let later = Arc::clone(&state);
    let backend = to_link.clone();
    let recorder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        later.end(LinkEnd::Ended {
            exit: Some(ExitStatus::Code(4)),
            stderr_tail: String::new(),
        });
        backend.end();
    });
    let link = Link::new(incoming, Box::pin(tokio::io::sink()));
    assert_eq!(
        start_on(&settings, link, state),
        SftpError::EndedBeforeSftp {
            ssh_exit: Some(ExitStatus::Code(4)),
            stderr_tail: String::new(),
        }
    );
    recorder.join().unwrap();
}

/// An `SSH_FXP_VERSION` of version 3, with `extension` at version "1".
fn version(extension: Option<&str>) -> Vec<u8> {
    let mut body = 3u32.to_be_bytes().to_vec();
    if let Some(name) = extension {
        for text in [name, "1"] {
            body.extend_from_slice(&u32::try_from(text.len()).unwrap().to_be_bytes());
            body.extend_from_slice(text.as_bytes());
        }
    }
    let mut packet = u32::try_from(body.len() + 1)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    packet.push(2);
    packet.extend_from_slice(&body);
    packet
}

/// A stream that ends after the version, while the open asks for `limits@openssh.com`, ended
/// after the version exchange: `SessionLost`, as for any call then. Against: the same end
/// before the version tells why the session ended before SFTP.
#[test]
fn an_end_while_the_open_asks_for_the_limits_is_after_the_version_exchange() {
    let settings = SshSettings::new();
    let open = |answer: Option<Vec<u8>>, end_after: Duration| {
        let state = Arc::new(LinkState::default());
        let (to_link, incoming) = test_feed(&state, &settings);
        let later = Arc::clone(&state);
        let server = std::thread::spawn(move || {
            if let Some(answer) = answer {
                to_link.data(&answer).unwrap();
            }
            std::thread::sleep(end_after);
            later.end(LinkEnd::Ended {
                exit: Some(ExitStatus::Code(0)),
                stderr_tail: String::new(),
            });
            to_link.end();
        });
        let link = Link::new(incoming, Box::pin(tokio::io::sink()));
        let got = start_on(&settings, link, state);
        server.join().unwrap();
        got
    };
    let later = Duration::from_millis(200);
    assert_eq!(
        open(Some(version(Some("limits@openssh.com"))), later),
        SftpError::SessionLost
    );
    assert_eq!(
        open(None, later),
        SftpError::EndedBeforeSftp {
            ssh_exit: Some(ExitStatus::Code(0)),
            stderr_tail: String::new(),
        }
    );
}

/// The version and the stream's end both there before the open looks (sent at once, with no
/// wait between them): the version came, so the end is one after it, however the open's two
/// tasks ran and whichever of the version's notice and the open's failure is seen first. A
/// waiter on the notice that came before the open takes the notice (`notify_one` wakes the
/// first waiter): the open's failure comes and its notice never does, each time. A version
/// without `limits@openssh.com` lets the open succeed (it needs nothing more), in both orders:
/// its first call is `SessionLost`. Against: the end alone, before any version.
#[test]
fn a_version_and_the_end_at_once_are_after_the_version_exchange() {
    let settings = SshSettings::new();
    // How long the waiter before the open waits for the version's notice: past the open's own
    // limit (the version exchange is within the request timeout), and the open takes
    // milliseconds.
    let taker_wait = settings.sftp_request_timeout() * 2;
    let open = |answer: Option<Vec<u8>>, notice_taken: bool| {
        let state = Arc::new(LinkState::default());
        let (to_link, incoming) = test_feed(&state, &settings);
        if let Some(answer) = answer {
            to_link.data(&answer).unwrap();
        }
        // The stream reads the version's head as russh-sftp reads it, within the open: the
        // waiter is there before. It waits at most `taker_wait`, so a notice that never comes
        // fails the test (below) instead of holding the join.
        let taker = notice_taken.then(|| {
            let (registered, wait) = std::sync::mpsc::channel();
            let state = Arc::clone(&state);
            let taker = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let mut notice = std::pin::pin!(state.version.notified());
                    notice.as_mut().enable();
                    registered.send(()).unwrap();
                    tokio::time::timeout(taker_wait, notice).await.is_ok()
                })
            });
            wait.recv().unwrap();
            taker
        });
        state.end(LinkEnd::Ended {
            exit: Some(ExitStatus::Code(0)),
            stderr_tail: String::new(),
        });
        to_link.end();
        let link = Link::new(incoming, Box::pin(tokio::io::sink()));
        let got = start(
            runtime(&settings),
            Stream {
                link,
                state,
                keep: Box::new(()),
            },
            &settings,
            selected(),
            None,
            Negotiation::WithinRequestTimeout,
        );
        if let Some(taker) = taker {
            assert!(
                taker.join().unwrap(),
                "the waiter before the open took no notice within {taker_wait:?}"
            );
        }
        got
    };
    let limits = || Some(version(Some("limits@openssh.com")));
    for run in 0..50 {
        assert_eq!(
            open(limits(), false).err(),
            Some(SftpError::SessionLost),
            "run {run}"
        );
    }
    assert_eq!(open(limits(), true).err(), Some(SftpError::SessionLost));
    for notice_taken in [false, true] {
        let client = open(Some(version(None)), notice_taken)
            .unwrap_or_else(|e| panic!("{notice_taken}: {e:?}"));
        assert_eq!(
            client.metadata("/x").unwrap_err(),
            SftpError::SessionLost,
            "{notice_taken}"
        );
    }
    assert_eq!(
        open(None, false).err().unwrap(),
        SftpError::EndedBeforeSftp {
            ssh_exit: Some(ExitStatus::Code(0)),
            stderr_tail: String::new(),
        }
    );
}

/// A listing whose pages hold tens of thousands of `.` and `..` in a row ends as any listing
/// (russh-sftp leaves each out by calling itself). One past the bound of a listing ends the
/// session out of bounds, empty pages without end too, and its calls fail from then on.
#[test]
fn a_listing_of_many_dot_entries_ends_and_one_past_its_bound_ends_the_session() {
    let settings = SshSettings::new();
    let fake = Fake {
        dots: Some((Some(40), 1000)),
        ..Fake::default()
    };
    let Pair { client, .. } = pair(&settings, fake);
    let client = client.unwrap();
    let names: Vec<String> = client
        .read_dir("/home/u/d")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["a.txt", "sub", "to-a", "suid"]);
    // The session goes on.
    assert!(client.metadata("/home/u/f").is_ok());
    // At the smallest `sftp.max_packet` a listing holds 8,192 entries: ten thousand is past
    // it, and so are empty pages without end.
    let mut small = SshSettings::new();
    small
        .set("sftp.max_packet", Value::Bytes(32 * 1024))
        .unwrap();
    for dots in [(Some(100), 100), (None, 0)] {
        let fake = Fake {
            dots: Some(dots),
            ..Fake::default()
        };
        let Pair { client, .. } = pair(&small, fake);
        let client = client.unwrap();
        let got = client.read_dir("/home/u/d");
        assert!(
            matches!(&got, Err(SftpError::Other { code: None, message }) if message.contains("listed")),
            "{dots:?} {got:?}"
        );
        assert_eq!(client.metadata("/home/u/f").unwrap_err(), got.unwrap_err());
    }
}

/// The targets of a listing's links count with its pages: a listing whose links have long
/// targets ends the session past the bytes of one listing, although its pages are small.
/// Against: half as many links list, with their targets.
#[test]
fn the_targets_of_a_listing_s_links_count_within_its_bytes() {
    // At the smallest `sftp.max_packet` a listing holds 8 MiB.
    let mut small = SshSettings::new();
    small
        .set("sftp.max_packet", Value::Bytes(32 * 1024))
        .unwrap();
    let target = 28_000;
    let fake = Fake {
        links: Some((200, target)),
        ..Fake::default()
    };
    let Pair { client, .. } = pair(&small, fake);
    let client = client.unwrap();
    let listed = client.read_dir("/home/u/d").unwrap();
    assert_eq!(listed.len(), 200);
    assert!(
        listed
            .iter()
            .all(|e| e.link_target.as_ref().map(String::len) == Some(target))
    );
    // The session goes on.
    assert!(client.metadata("/home/u/f").is_ok());
    let fake = Fake {
        links: Some((400, target)),
        ..Fake::default()
    };
    let Pair { client, .. } = pair(&small, fake);
    let client = client.unwrap();
    let got = client.read_dir("/home/u/d");
    assert!(
        matches!(&got, Err(SftpError::Other { code: None, message }) if message.contains("listed")),
        "{got:?}"
    );
    assert_eq!(client.metadata("/home/u/f").unwrap_err(), got.unwrap_err());
}

/// The version exchange of the system backend has no bound but the stream's end (`ssh`
/// connects and authenticates then); what the open asks after the version
/// (`limits@openssh.com`) waits `sftp.request_timeout` at most, as any request.
#[cfg(feature = "system-ssh")]
#[test]
fn the_limits_request_after_the_version_has_the_request_timeout() {
    let mut settings = SshSettings::new();
    settings
        .set(
            "sftp.request_timeout",
            Value::Duration(Duration::from_secs(1)),
        )
        .unwrap();
    // The version comes later than the request timeout, as from a slow connection.
    let late = Duration::from_millis(1500);
    let open = |answer: Vec<u8>| {
        let state = Arc::new(LinkState::default());
        let (to_link, incoming) = test_feed(&state, &settings);
        let server = std::thread::spawn(move || {
            std::thread::sleep(late);
            to_link.data(&answer).unwrap();
            // The limits request is never answered; the stream stays open.
            std::thread::sleep(Duration::from_secs(5));
            drop(to_link);
        });
        let started = Instant::now();
        let got = start(
            runtime(&settings),
            Stream {
                link: Link::new(incoming, Box::pin(tokio::io::sink())),
                state,
                keep: Box::new(()),
            },
            &settings,
            selected(),
            None,
            Negotiation::UntilTheStreamEnds,
        );
        (got, started.elapsed(), server)
    };
    let (got, took, server) = open(version(Some("limits@openssh.com")));
    assert_eq!(got.unwrap_err(), SftpError::Timeout);
    // The version itself waited past the request timeout; the limits request did not.
    assert!(took >= late + Duration::from_secs(1), "{took:?}");
    assert!(took < late + Duration::from_secs(4), "{took:?}");
    server.join().unwrap();
    // Against: a version with no extension ends the open at once.
    let (got, took, server) = open(version(None));
    assert!(got.is_ok(), "{got:?}");
    assert!(
        took >= late && took < late + Duration::from_secs(1),
        "{took:?}"
    );
    server.join().unwrap();
}

/// A status code russh-sftp does not know (it reads it as `SSH_FX_FAILURE`) comes as the
/// server sent it when the stream kept it for the request; the others as russh-sftp read them.
#[test]
fn a_status_code_past_those_russh_sftp_knows_comes_as_the_server_sent_it() {
    let state = LinkState::default();
    let status = |id: u32, code: StatusCode| Status {
        id,
        status_code: code,
        error_message: "odd".into(),
        language_tag: "en".into(),
    };
    state.keep_status_code(7, 31, Duration::from_secs(10));
    let odd = SftpError::Other {
        code: Some(31),
        message: "odd".into(),
    };
    assert_eq!(from_status(&status(7, StatusCode::Failure), &state), odd);
    // Taken once; another request's failure is the code russh-sftp read.
    let failure = SftpError::Other {
        code: Some(4),
        message: "odd".into(),
    };
    assert_eq!(
        from_status(&status(7, StatusCode::Failure), &state),
        failure
    );
    assert_eq!(
        from_status(&status(8, StatusCode::Failure), &state),
        failure
    );
    // A kept code goes after its span.
    state.keep_status_code(9, 40, Duration::ZERO);
    state.keep_status_code(10, 41, Duration::from_secs(10));
    assert_eq!(state.status_code(9), None);
    assert_eq!(state.status_code(10), Some(41));
}

#[test]
fn a_range_past_the_largest_offset_fails_before_anything_is_sent() {
    let settings = SshSettings::new();
    let fake = Fake::default();
    let (opens, longest) = (Arc::clone(&fake.opens), Arc::clone(&fake.longest_read));
    let client = pair(&settings, fake).client.unwrap();
    let past = |got: Result<Vec<u8>, SftpError>| {
        assert!(
            matches!(&got, Err(SftpError::Other { code: None, message }) if message.contains("largest offset")),
            "{got:?}"
        );
    };
    past(client.read_at("/home/u/f", u64::MAX, 1));
    past(client.read_at("/home/u/f", u64::MAX - 5, 10));
    assert_eq!(opens.load(Ordering::Acquire), 0);
    let file = client.open("/home/u/f").unwrap();
    past(file.read_at(u64::MAX, 1));
    past(file.read_at(1, u64::MAX));
    assert_eq!(longest.load(Ordering::Acquire), 0, "no read was sent");
    // The largest range that fits is read as any other (empty past the end).
    assert!(file.read_at(u64::MAX - 5, 5).unwrap().is_empty());
    assert_eq!(file.read_at(0, 3).unwrap(), content()[..3]);
}

#[test]
fn a_read_takes_no_more_memory_than_one_answer_and_refuses_zero() {
    let mut settings = SshSettings::new();
    settings
        .set("sftp.max_packet", Value::Bytes(32 * 1024))
        .unwrap();
    let client = pair(&settings, Fake::default()).client.unwrap();
    let file = client.open("/home/u/f").unwrap();
    // `usize::MAX` would not fit in memory: the buffer is one answer's size.
    let first = file.read(usize::MAX).unwrap();
    assert!(!first.is_empty());
    assert!(first.len() <= 32 * 1024, "{}", first.len());
    assert_eq!(first, content()[..first.len()]);
    let next = file.read(1 << 30).unwrap();
    assert!(next.len() <= 32 * 1024, "{}", next.len());
    assert_eq!(next, content()[first.len()..first.len() + next.len()]);
    match file.read(0) {
        Err(SftpError::Other { code: None, .. }) => {}
        other => panic!("{other:?}"),
    }
    // A refused read did not move the place.
    let after = file.read(10).unwrap();
    let at = first.len() + next.len();
    assert_eq!(after, content()[at..at + after.len()]);
}

#[test]
fn a_refused_read_or_close_of_an_open_file_keeps_the_message_only() {
    // russh-sftp 4.0.0 gives the status of a file's READ and CLOSE as an `io::Error` with the
    // server's message: the code does not come back (docs/design/ssh-backends.md "SFTP의 값").
    let settings = SshSettings::new();
    let client = pair(&settings, Fake::default()).client.unwrap();
    let refused = SftpError::Other {
        code: None,
        message: "Permission denied".into(),
    };
    let file = client.open("/home/u/noread").unwrap();
    assert_eq!(file.read(10), Err(refused.clone()));
    assert_eq!(file.read_at(0, 10), Err(refused.clone()));
    assert_eq!(file.close(), Err(refused.clone()));
    assert_eq!(client.read("/home/u/noread", 10), Err(refused));
    // The session goes on.
    assert_eq!(client.read("/home/u/f", 3).unwrap(), content()[..3]);
}

#[test]
fn a_close_ends_the_backend_side_although_files_are_open() {
    let settings = SshSettings::new();
    let Pair { client, ended, .. } = pair(&settings, Fake::default());
    let client = client.unwrap();
    let file = client.open("/home/u/f").unwrap();
    client.close().unwrap();
    assert!(ended.load(Ordering::Acquire));
    assert_eq!(file.read(10), Err(SftpError::SessionLost));
    assert_eq!(file.metadata(), Err(SftpError::SessionLost));
}

/// An answer to a read that carries more than the read asked for, or whose end is past the
/// largest offset (russh-sftp adds a short answer's length to its offset with no check), is
/// refused before russh-sftp reads it: no panic, and the session ends with what came.
#[test]
fn an_answer_past_its_read_is_refused_before_russh_sftp_reads_it() {
    let settings = SshSettings::new();
    let past = |client: &SftpClient, offset: u64, len: u64| match client
        .read_at("/home/u/f", offset, len)
        .unwrap_err()
    {
        SftpError::Other {
            code: None,
            message,
        } => message,
        other => panic!("{other:?}"),
    };
    let longer = Fake {
        read_answer: Some(|asked| asked as usize + 1),
        ..Fake::default()
    };
    let client = pair(&settings, longer).client.unwrap();
    let message = past(&client, 0, 10);
    assert!(message.contains("carries"), "{message}");
    // The session ended with it.
    assert_eq!(
        client.metadata("/home/u/f"),
        Err(SftpError::Other {
            code: None,
            message: message.clone(),
        })
    );
    // A short answer that would end past the largest offset.
    let short = Fake {
        read_answer: Some(|_| 20),
        ..Fake::default()
    };
    let client = pair(&settings, short).client.unwrap();
    let message = past(&client, u64::MAX - 10, 5);
    assert!(
        message.contains(&format!("at {} carries 20 bytes", u64::MAX - 10)),
        "{message}"
    );
}

/// What russh-sftp read ahead for a file (the rest of an answer, the end of the file) is not
/// handed out after the client's close: every call of an open file is the session lost.
#[test]
fn a_close_ends_the_files_although_russh_sftp_holds_their_bytes_or_their_end() {
    let settings = SshSettings::new();
    let client = pair(&settings, Fake::default()).client.unwrap();
    let all = content();
    // One byte of an answer that carried the whole file: the rest waits in russh-sftp.
    let ahead = client.open("/home/u/f").unwrap();
    assert_eq!(ahead.read(1).unwrap(), all[..1]);
    // A file read to its end: the end waits in russh-sftp.
    let ended = client.open("/home/u/f").unwrap();
    let mut got = Vec::new();
    loop {
        let piece = ended.read(1 << 16).unwrap();
        if piece.is_empty() {
            break;
        }
        got.extend_from_slice(&piece);
    }
    assert_eq!(got, all);
    assert_eq!(ended.read(10).unwrap(), b"");
    client.close().unwrap();
    for file in [&ahead, &ended] {
        assert_eq!(file.read(1), Err(SftpError::SessionLost));
        assert_eq!(file.read(10), Err(SftpError::SessionLost));
        assert_eq!(file.read_at(0, 1), Err(SftpError::SessionLost));
        assert_eq!(file.metadata(), Err(SftpError::SessionLost));
    }
    assert_eq!(ahead.close(), Err(SftpError::SessionLost));
    assert_eq!(ended.close(), Err(SftpError::SessionLost));
}

/// A close through a shared reference ends the session for every reference: a read that starts
/// after it, on a file opened before it, is the session lost, as is a call through another
/// reference; a second close gives `Ok`.
#[test]
fn a_shutdown_through_a_shared_reference_ends_the_session_for_every_reference() {
    let settings = SshSettings::new();
    let client = Arc::new(pair(&settings, Fake::default()).client.unwrap());
    let other = Arc::clone(&client);
    let file = client.open("/home/u/f").unwrap();
    assert_eq!(file.read(1).unwrap(), content()[..1]);
    client.shutdown().unwrap();
    assert_eq!(file.read(1), Err(SftpError::SessionLost));
    assert!(matches!(
        other.metadata("/home/u/f"),
        Err(SftpError::SessionLost)
    ));
    assert_eq!(other.shutdown(), Ok(()));
    assert_eq!(file.close(), Err(SftpError::SessionLost));
}

/// Once the backend recorded the stream's end (the embedded channel's `ChannelTimeout`, a
/// lost session, …), the calls of an open file fail as that end, although russh-sftp still
/// holds bytes of an answer or the end of the file for it.
#[test]
fn an_end_of_the_stream_ends_the_files_although_russh_sftp_holds_their_bytes_or_their_end() {
    let settings = SshSettings::new();
    let idle = Duration::from_secs(3);
    for (end, expected) in [
        (LinkEnd::Idle(idle), SftpError::ChannelTimeout { idle }),
        (LinkEnd::Lost, SftpError::SessionLost),
        (
            LinkEnd::OutOfBounds {
                detail: "past".into(),
            },
            SftpError::Other {
                code: None,
                message: "past".into(),
            },
        ),
    ] {
        let Pair { client, state, .. } = pair(&settings, Fake::default());
        let client = client.unwrap();
        let all = content();
        let ahead = client.open("/home/u/f").unwrap();
        assert_eq!(ahead.read(1).unwrap(), all[..1]);
        let ended = client.open("/home/u/f").unwrap();
        while !ended.read(1 << 16).unwrap().is_empty() {}
        assert_eq!(ended.read(10).unwrap(), b"", "{end:?}");
        // As the backend records it, before the stream gives its end to russh-sftp.
        state.end(end.clone());
        for file in [&ahead, &ended] {
            assert_eq!(file.read(1), Err(expected.clone()), "{end:?}");
            assert_eq!(file.read_at(0, 1), Err(expected.clone()), "{end:?}");
            assert_eq!(file.metadata(), Err(expected.clone()), "{end:?}");
        }
        assert_eq!(ahead.close(), Err(expected.clone()), "{end:?}");
        assert_eq!(ended.close(), Err(expected.clone()), "{end:?}");
    }
}

#[test]
fn the_stderr_tail_keeps_the_last_bytes() {
    let mut tail = Tail::new(5);
    tail.push(b"abc");
    tail.push(b"defg");
    assert_eq!(tail.text(), "cdefg");
    tail.push(b"0123456789");
    assert_eq!(tail.text(), "56789");
}

/// The last file of a dropped client gives its place in the session list back before the
/// backend side it shares goes, also when that side holds the session's last hold: the
/// channel task's hold went while the file lived (as when the embedded channel ended).
#[test]
fn the_last_file_gives_its_place_back_before_the_session_its_backend_side_holds_closes() {
    let settings = SshSettings::new();
    let owner = crate::sessions::ListOwner(crate::sessions::SessionList::new(&settings));
    let events = owner.0.events();
    let record = owner.0.open(crate::sessions::NewSession {
        id: 1,
        backend: crate::SshBackendKind::Embedded,
        host: "h.example".into(),
        port: Some(22),
        user: Some("u".into()),
    });
    // The channel task's hold and the backend side's.
    let task = Arc::new(ListedSession(Arc::clone(&record)));
    let Pair { client, .. } = pair_with(&settings, Fake::default(), Some(Arc::clone(&task)));
    let client = client.unwrap().listed(crate::sessions::Listed::on(
        &record,
        crate::sessions::HandleKind::Sftp,
    ));
    let file = client.open("/home/u/f").unwrap();
    drop(client);
    assert_eq!(file.read_at(0, 3).unwrap(), content()[..3]);
    let session = Arc::downgrade(&task);
    drop(task);
    assert_eq!(
        session.strong_count(),
        1,
        "the backend side's hold is the last"
    );
    let entry = |state| {
        let [info] = owner.0.sessions().try_into().expect("one entry");
        assert_eq!(info.state, state);
        info.handles
    };
    assert_eq!(entry(crate::SshSessionState::Open).sftp, 1);
    drop(file);
    assert_eq!(session.strong_count(), 0);
    let all: Vec<_> = std::iter::from_fn(|| events.next(Some(Duration::ZERO))).collect();
    let closed = all
        .iter()
        .position(|e| matches!(e, crate::SshSessionEvent::Closed { .. }))
        .unwrap_or_else(|| panic!("no close: {all:?}"));
    assert!(
        matches!(
            all[..closed].last(),
            Some(crate::SshSessionEvent::HandlesChanged { handles, .. })
                if *handles == crate::SshSessionHandles::default()
        ),
        "{all:?}"
    );
    assert!(
        matches!(
            &all[closed],
            crate::SshSessionEvent::Closed {
                cause: crate::SshSessionCause::Released,
                ..
            }
        ),
        "{all:?}"
    );
    assert_eq!(
        entry(crate::SshSessionState::Closed),
        crate::SshSessionHandles::default()
    );
}
