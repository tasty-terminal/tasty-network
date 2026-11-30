//! `SshConnector::sftp` over both SSH backends on the test OpenSSH sshd
//! (docs/design/ssh-backends.md "시험의 자리" SFTP 읽기, testing.md "SSH 통합 시험의 sshd").
//! The sshd serves `Subsystem sftp internal-sftp` unless a test says otherwise, and the files
//! it serves are this test's own, in a folder of this machine. Both backends get the same
//! target options. The tests are of these kinds:
//! - Both backends read, list and stat the same tree and give the same answers, which are
//!   also the local file system's (`read_dir`, `metadata`, `symlink_metadata`, `read_link`,
//!   `canonicalize`, `read`, `read_at`, an open file's reads), also with the smallest
//!   `sftp.max_packet`. Symbolic links and permission bits are Unix only (a Windows symbolic
//!   link needs a privilege the test user may not have, and Windows has no mode bits).
//! - A path that is not there is `NotFound` on both, and a file the user may not read is
//!   `PermissionDenied` on both (Unix, as a user other than root).
//! - The embedded backend runs a tunnel and SFTP on one session.
//! - An sshd without the `Subsystem` line is `SubsystemUnavailable` on both backends (the
//!   system one tells it from the log of `ssh -E`, on Windows too), also when the target asks
//!   for debug logs (the system `ssh` logs at its forced `LogLevel=INFO` and `LogVerbose=none`).
//! - A target that forwards a port and runs a `LocalCommand` opens and reads on the system
//!   backend with no forward listening and no command run (its forced
//!   `ClearAllForwardings=yes` and `PermitLocalCommand=no`), and is `SubsystemUnavailable` on
//!   an sshd without the subsystem. Against: the same `LocalCommand` on a plain `ssh` login
//!   to the same sshd makes its marker (a path with a space, quoted for the local shell).
//! - A subsystem program that writes OpenSSH's refusal line on its stderr and exits 3 is
//!   `EndedBeforeSftp` with that exit on both, not `SubsystemUnavailable`. sshd does not pass
//!   the program's stderr on, so the line is in neither `stderr_tail` (Unix: the program is a
//!   shell script).
//! - A subsystem program that writes words that are not SFTP on its stdout and exits 4 is
//!   `EndedBeforeSftp` with that exit on both (the end is waited for after the protocol
//!   error; Unix), also when the words are more than may wait before the version (2 MiB).
//! - A subsystem program whose answer to a read carries more than the read asked for: the
//!   read fails before russh-sftp takes it, and the backend's side ends while the client is
//!   held (the embedded channel closes, the system `ssh` ends), so the program's input ends
//!   (Unix).
//! - A subsystem program that answers the version exchange, then closes its outputs while it
//!   still runs: the embedded backend's next call ends at the channel's `EOF` with
//!   `SessionLost`, not at the request timeout (Unix).
//! - An open file reads at most one answer for a huge `max_len`, refuses a read of 0 bytes,
//!   and fails with `SessionLost` once its session was closed, on both backends; once the
//!   embedded channel's `ChannelTimeout` closed it, with `ChannelTimeout`, although bytes of
//!   the file were read ahead.
//! - A refused login ends before SFTP: `EndedBeforeSftp` with `ssh`'s 255 and its message on
//!   the system backend, `Backend(AuthFailed)` on the embedded one.
//! - A configured `RemoteCommand` refuses SFTP on both backends before connecting.
//! - A `ChannelTimeout` for `session:subsystem:sftp` ends an idle embedded session
//!   (`ChannelTimeout`), and one for `session` an idle system one (`SessionLost`, Linux only,
//!   as for exec).
#![cfg(feature = "embedded-ssh")]

mod support;

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use support::sshd::{Sftp, SshServer};
use support::{TempDir, ssh_path};
use tasty_net_ssh::settings::Value;
use tasty_net_ssh::{
    ExitStatus, SessionControl, SessionHook, SftpClient, SftpEntry, SftpError, SftpFileKind,
    SshBackendError, SshBackendKind, SshConnector, SshSessionCause, SshSessionEvent,
    SshSessionEvents, SshSessionHandles, SshSessionState, SshSettings, SshTarget,
};

/// How long the PIDs of the sshd may take to go after it stopped.
const GONE: Duration = Duration::from_secs(10);
/// How many times an OpenSSH sshd is started before the test gives up (as the exec tests).
const STARTS: usize = 3;

const BACKENDS: [SshBackendKind; 2] = [SshBackendKind::System, SshBackendKind::Embedded];

/// The message OpenSSH ends with for a command and a `RemoteCommand` together.
const BOTH_COMMANDS: &str = "Cannot execute command-line and remote command.";
/// The line OpenSSH's `ssh` logs when the server refused the subsystem.
#[cfg(unix)]
const REFUSED: &str = "subsystem request failed on channel 0";

/// The test sshd, a connector of each backend to it, and the served tree.
struct Remote {
    server: Option<SshServer>,
    system: Option<SshConnector>,
    embedded: Option<SshConnector>,
    sessions: Arc<Mutex<Vec<SessionControl>>>,
    target: SshTarget,
    tree: Tree,
    _dir: TempDir,
}

/// The files the sshd serves: `f.bin` (the bytes of [`content`]), `d/` with `a.txt`, `sub/`
/// and (Unix) `to-a` → `a.txt`, (Unix) `link` → `f.bin`, and (Unix) `secret`, which nobody may
/// read.
struct Tree {
    root: TempDir,
}

fn content() -> Vec<u8> {
    (0..300_000u32).map(|i| (i % 251) as u8).collect()
}

impl Tree {
    fn new() -> Self {
        let root = TempDir::new("sftp-tree");
        let r = root.path();
        std::fs::write(r.join("f.bin"), content()).expect("f.bin");
        std::fs::create_dir(r.join("d")).expect("d");
        std::fs::write(r.join("d").join("a.txt"), b"abc").expect("a.txt");
        std::fs::create_dir(r.join("d").join("sub")).expect("sub");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::os::unix::fs::symlink("a.txt", r.join("d").join("to-a")).expect("to-a");
            std::os::unix::fs::symlink("f.bin", r.join("link")).expect("link");
            std::fs::write(r.join("secret"), b"no").expect("secret");
            std::fs::set_permissions(r.join("secret"), std::fs::Permissions::from_mode(0o000))
                .expect("secret's mode");
        }
        Self { root }
    }

    fn local(&self, rel: &str) -> PathBuf {
        rel.split('/')
            .filter(|p| !p.is_empty())
            .fold(self.root.path().to_path_buf(), |p, part| p.join(part))
    }

    /// The SFTP path of `rel` under the root: the local path with `/`, and a leading `/` before
    /// a Windows drive (`/C:/…`, as OpenSSH for Windows names it).
    fn remote(&self, rel: &str) -> String {
        let root = ssh_path(self.root.path());
        let root = if cfg!(windows) {
            format!("/{root}")
        } else {
            root
        };
        if rel.is_empty() {
            root
        } else {
            format!("{root}/{rel}")
        }
    }
}

impl Remote {
    fn start(sftp: Sftp, settings: &[(&str, Value)], options: &[&str]) -> Self {
        let server = openssh(sftp);
        let dir = TempDir::new("sftp-sshd");
        let config = dir.path().join("config");
        std::fs::write(&config, "").expect("the embedded configuration");
        let mut target = SshTarget::parse(&server.destination());
        target.ssh_port = Some(server.port);
        target.identity_file = Some(ssh_path(&server.identity));
        target.extra_options = server.client_options();
        target.extra_options.extend([
            "BatchMode=yes".to_string(),
            "IdentityAgent=none".to_string(),
        ]);
        target
            .extra_options
            .extend(options.iter().map(|o| o.to_string()));
        let with = |backend: &str, more: &[(&str, &str)]| {
            let mut s = SshSettings::new();
            s.set_text("ssh.backend", backend).expect("backend");
            for (name, value) in more {
                s.set_text(name, value).expect(name);
            }
            for (name, value) in settings {
                s.set(name, *value).expect(name);
            }
            s
        };
        let home = dir.path().to_string_lossy().into_owned();
        let file = config.to_string_lossy().into_owned();
        let embedded = with(
            "embedded",
            &[
                ("embedded.config_file", file.as_str()),
                ("embedded.system_config_file", "none"),
                ("embedded.home", home.as_str()),
            ],
        );
        let sessions = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&sessions);
        let embedded = SshConnector::new(embedded).with_session_hook(SessionHook::new(move |c| {
            seen.lock().unwrap().push(c);
        }));
        Self {
            server: Some(server),
            system: Some(SshConnector::new(with("system", &[]))),
            embedded: Some(embedded),
            sessions,
            target,
            tree: Tree::new(),
            _dir: dir,
        }
    }

    fn connector(&self, backend: SshBackendKind) -> &SshConnector {
        match backend {
            SshBackendKind::System => self.system.as_ref(),
            SshBackendKind::Embedded => self.embedded.as_ref(),
        }
        .expect("the connector")
    }

    fn sftp(&self, backend: SshBackendKind) -> Result<SftpClient, SftpError> {
        self.connector(backend)
            .sftp(&self.target)
            .inspect(|client| assert_eq!(client.backend().backend, Some(backend)))
    }

    fn open(&self, backend: SshBackendKind) -> SftpClient {
        self.sftp(backend)
            .unwrap_or_else(|e| panic!("{backend:?}: the SFTP session: {e} ({e:?})"))
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        drop(self.embedded.take());
        drop(self.system.take());
        self.sessions.lock().unwrap().clear();
        let Some(server) = self.server.take() else {
            return;
        };
        if std::thread::panicking() {
            drop(server);
            return;
        }
        let pids = server.stop();
        let left = support::process::wait_all_gone(&pids, GONE).expect("the sshd processes");
        assert!(left.is_empty(), "left after sshd stopped: {left:?}");
    }
}

/// An OpenSSH sshd: the SFTP tests run on it only (docs/design/testing.md); a start that
/// fell back to the test-only Rust server is tried again, as in the exec tests.
fn openssh(sftp: Sftp) -> SshServer {
    for start in 1..=STARTS {
        let server = SshServer::start_with(sftp.clone());
        if server.kind() == "openssh" {
            return server;
        }
        support::process::log(&format!(
            "start {start}: not OpenSSH sshd ({})",
            server.kind()
        ));
        drop(server.stop());
    }
    panic!("the SFTP tests run on OpenSSH sshd only, and it did not start {STARTS} times");
}

/// The modification time of a local file in whole seconds, as SFTP carries it.
fn mtime(path: &Path) -> std::time::SystemTime {
    let modified = std::fs::metadata(path)
        .expect("metadata")
        .modified()
        .expect("mtime");
    let secs = modified
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn sorted(mut entries: Vec<SftpEntry>) -> Vec<SftpEntry> {
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    entries
}

/// What one backend answers for the tree, for comparing the two.
#[derive(Debug, PartialEq)]
struct Answers {
    listed: Vec<SftpEntry>,
    file: tasty_net_ssh::SftpMetadata,
    dir: tasty_net_ssh::SftpMetadata,
    canonical: String,
    whole: Vec<u8>,
    part: Vec<u8>,
    tail: Vec<u8>,
    #[cfg(unix)]
    links: (
        tasty_net_ssh::SftpMetadata,
        tasty_net_ssh::SftpMetadata,
        String,
    ),
}

fn answers(remote: &Remote, backend: SshBackendKind) -> Answers {
    let tree = &remote.tree;
    let client = remote.open(backend);
    let all = content();
    let whole = client.read(&tree.remote("f.bin"), u64::MAX).expect("read");
    assert_eq!(whole.len(), all.len(), "{backend:?}");
    assert_eq!(
        client.read(&tree.remote("f.bin"), 10).expect("read 10"),
        all[..10],
        "{backend:?}"
    );
    let part = client
        .read_at(&tree.remote("f.bin"), 123_456, 70_000)
        .expect("read_at");
    let tail = client
        .read_at(&tree.remote("f.bin"), 299_990, 100)
        .expect("read_at the end");

    // An open file: reads go on from where they ended, `read_at` leaves that place.
    let file = client.open(&tree.remote("f.bin")).expect("open");
    let mut got = Vec::new();
    let mut picked = false;
    loop {
        let piece = file.read(50_000).expect("a read");
        if piece.is_empty() {
            break;
        }
        got.extend(piece);
        if !picked {
            assert_eq!(file.read_at(7, 3).expect("read_at"), all[7..10]);
            picked = true;
        }
    }
    assert_eq!(got, all, "{backend:?}");
    assert_eq!(file.metadata().expect("fstat").size, Some(all.len() as u64));
    file.close().expect("close");

    let file = client.metadata(&tree.remote("f.bin")).expect("stat");
    let dir = client.metadata(&tree.remote("d")).expect("stat d");
    let listed = sorted(client.read_dir(&tree.remote("d")).expect("read_dir"));
    let canonical = client
        .canonicalize(&tree.remote("d/sub/../../f.bin"))
        .expect("canonicalize");
    #[cfg(unix)]
    let links = (
        client.metadata(&tree.remote("link")).expect("stat link"),
        client
            .symlink_metadata(&tree.remote("link"))
            .expect("lstat link"),
        client.read_link(&tree.remote("link")).expect("readlink"),
    );
    client.close().expect("the close");
    Answers {
        listed,
        file,
        dir,
        canonical,
        whole,
        part,
        tail,
        #[cfg(unix)]
        links,
    }
}

fn read_the_tree_on_both_backends(settings: &[(&str, Value)]) {
    let remote = Remote::start(Sftp::Internal, settings, &[]);
    let tree = &remote.tree;
    let system = answers(&remote, SshBackendKind::System);
    let embedded = answers(&remote, SshBackendKind::Embedded);
    assert_eq!(system, embedded);

    let all = content();
    assert_eq!(embedded.whole, all);
    assert_eq!(embedded.part, all[123_456..193_456]);
    assert_eq!(embedded.tail, all[299_990..]);
    assert_eq!(embedded.file.kind, SftpFileKind::File);
    assert_eq!(embedded.file.size, Some(all.len() as u64));
    assert_eq!(embedded.file.modified, Some(mtime(&tree.local("f.bin"))));
    assert_eq!(embedded.dir.kind, SftpFileKind::Dir);
    let names: Vec<&str> = embedded.listed.iter().map(|e| e.name.as_str()).collect();
    let a = &embedded.listed[0];
    assert_eq!(a.name, "a.txt");
    assert_eq!(
        (a.kind, a.size, a.link_target.as_deref()),
        (SftpFileKind::File, Some(3), None)
    );
    assert_eq!(a.modified, Some(mtime(&tree.local("d/a.txt"))));
    assert_eq!(embedded.listed[1].kind, SftpFileKind::Dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(names, ["a.txt", "sub", "to-a"]);
        let link = &embedded.listed[2];
        assert_eq!(
            (link.kind, link.link_target.as_deref()),
            (SftpFileKind::Symlink, Some("a.txt"))
        );
        let mode = std::fs::metadata(tree.local("f.bin"))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(embedded.file.permissions, Some(mode & 0o7777));
        let (followed, own, target) = &embedded.links;
        assert_eq!(followed.kind, SftpFileKind::File);
        assert_eq!(own.kind, SftpFileKind::Symlink);
        assert_eq!(target, "f.bin");
        // The server's real path of the root (macOS puts the temp folder under a link).
        let real = std::fs::canonicalize(tree.local("f.bin")).expect("the real path");
        assert_eq!(embedded.canonical, real.to_string_lossy());
    }
    #[cfg(windows)]
    {
        assert_eq!(names, ["a.txt", "sub"]);
        // The server may spell the folders of the temp path otherwise (short names, case).
        assert!(
            embedded.canonical.ends_with("/f.bin"),
            "{}",
            embedded.canonical
        );
    }
}

#[test]
fn both_backends_read_list_and_stat_the_same_tree() {
    read_the_tree_on_both_backends(&[]);
}

/// The smallest packet and one read at a time still read the same bytes on both backends,
/// which build their russh-sftp configuration from these settings.
#[test]
fn both_backends_read_the_same_tree_with_the_smallest_packets() {
    read_the_tree_on_both_backends(&[
        ("sftp.max_packet", Value::Bytes(32 * 1024)),
        ("sftp.max_concurrent_reads", Value::Count(1)),
    ]);
}

#[test]
fn missing_and_forbidden_paths_are_their_kinds_on_both_backends() {
    let remote = Remote::start(Sftp::Internal, &[], &[]);
    let tree = &remote.tree;
    for backend in BACKENDS {
        let client = remote.open(backend);
        assert_eq!(
            client.metadata(&tree.remote("nothing")),
            Err(SftpError::NotFound),
            "{backend:?}"
        );
        assert_eq!(
            client.read(&tree.remote("nothing"), 1),
            Err(SftpError::NotFound),
            "{backend:?}"
        );
        assert_eq!(
            client.read_dir(&tree.remote("nothing")),
            Err(SftpError::NotFound),
            "{backend:?}"
        );
        #[cfg(unix)]
        {
            // root reads a file of mode 000; the case needs another user.
            if std::fs::File::open(tree.local("secret")).is_ok() {
                support::process::log("the test user reads a file of mode 000: no denial");
            } else {
                assert_eq!(
                    client.read(&tree.remote("secret"), 1),
                    Err(SftpError::PermissionDenied),
                    "{backend:?}"
                );
            }
        }
    }
}

/// A loopback listener that echoes every connection back, for the rest of the test process.
fn echo_listener() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("the echo listener");
    let port = listener.local_addr().expect("its address").port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let Ok(mut from) = stream.try_clone() else {
                    return;
                };
                let _echoed = std::io::copy(&mut from, &mut stream).is_ok();
            });
        }
    });
    port
}

#[test]
fn the_embedded_backend_runs_a_tunnel_and_sftp_on_one_session() {
    let remote = Remote::start(Sftp::Internal, &[], &[]);
    let connector = remote.connector(SshBackendKind::Embedded);
    let selected = connector.select(&remote.target).expect("the backend");
    let tunnel = connector
        .tunnel(&selected, &remote.target, echo_listener(), None)
        .expect("the tunnel");
    let client = remote.open(SshBackendKind::Embedded);
    assert_eq!(
        client
            .read(&remote.tree.remote("d/a.txt"), u64::MAX)
            .expect("read"),
        b"abc"
    );
    let mut local =
        std::net::TcpStream::connect(("127.0.0.1", tunnel.local_port())).expect("the tunnel");
    local
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("read timeout");
    let mut byte = [0u8; 1];
    local.write_all(b"x").expect("to the tunnel");
    local.read_exact(&mut byte).expect("the echo");
    assert_eq!(&byte, b"x");
    assert_eq!(remote.sessions.lock().unwrap().len(), 1);
    // The list shows that one session with both handles, under the tunnel's session ID.
    let [entry] = connector.sessions().try_into().expect("one session");
    assert_eq!(Some(entry.id), tunnel.session_id());
    assert_eq!(
        (
            entry.handles.tunnels,
            entry.handles.sftp,
            entry.handles.execs
        ),
        (1, 1, 0)
    );
    drop(local);
    client.close().expect("the close");
    tunnel.terminate_and_reap().expect("the tunnel's end");
}

/// Waits for the `Closed` event of session `id`.
fn closed(events: &SshSessionEvents, id: u64) -> SshSessionCause {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match events.next(Some(left)) {
            Some(SshSessionEvent::Closed { id: got, cause }) if got == id => return cause,
            Some(_) => {}
            None => panic!("no close of session {id}"),
        }
    }
}

#[test]
fn an_sftp_only_session_is_listed_and_released_with_its_client_on_both_backends() {
    let remote = Remote::start(Sftp::Internal, &[], &[]);
    for backend in BACKENDS {
        let connector = remote.connector(backend);
        let events = connector.session_events();
        let client = remote.open(backend);
        let open: Vec<_> = connector
            .sessions()
            .into_iter()
            .filter(|s| s.state == SshSessionState::Open)
            .collect();
        let [entry] = open.try_into().expect("one open session");
        assert_eq!(entry.backend, backend);
        assert_eq!(
            (
                entry.handles.sftp,
                entry.handles.tunnels,
                entry.handles.execs
            ),
            (1, 0, 0),
            "{backend:?}"
        );
        assert_eq!(
            entry.port,
            remote.server.as_ref().map(|s| s.port),
            "{backend:?}"
        );
        client.close().expect("the close");
        assert_eq!(
            closed(&events, entry.id),
            SshSessionCause::Released,
            "{backend:?}"
        );
    }
}

#[test]
fn an_sftp_session_stays_listed_while_a_file_of_its_dropped_client_reads_on_both_backends() {
    let remote = Remote::start(Sftp::Internal, &[], &[]);
    for backend in BACKENDS {
        let connector = remote.connector(backend);
        let events = connector.session_events();
        let client = remote.open(backend);
        let file = client
            .open(&remote.tree.remote("d/a.txt"))
            .expect("the file");
        let open: Vec<_> = connector
            .sessions()
            .into_iter()
            .filter(|s| s.state == SshSessionState::Open)
            .collect();
        let [entry] = open.try_into().expect("one open session");
        drop(client);
        // The file still reads over the session, and the entry stays open with the client's
        // one SFTP handle.
        assert_eq!(file.read_at(0, 3).expect("the read"), b"abc", "{backend:?}");
        let now = connector
            .sessions()
            .into_iter()
            .find(|s| s.id == entry.id)
            .expect("the entry");
        assert_eq!(
            (now.state, now.handles.sftp),
            (SshSessionState::Open, 1),
            "{backend:?}"
        );
        let so_far: Vec<_> = std::iter::from_fn(|| events.next(Some(Duration::ZERO))).collect();
        assert!(
            !so_far
                .iter()
                .any(|e| matches!(e, SshSessionEvent::Closed { id, .. } if *id == entry.id)),
            "{backend:?}: {so_far:?}"
        );
        // The last holder goes: the handle count falls to 0, then the entry closes, and its
        // closed snapshot keeps 0 handles.
        drop(file);
        let mut zero = false;
        let deadline = Instant::now() + Duration::from_secs(20);
        let cause = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match events.next(Some(left)) {
                Some(SshSessionEvent::HandlesChanged { id, handles }) if id == entry.id => {
                    zero = handles == SshSessionHandles::default();
                }
                Some(SshSessionEvent::Closed { id, cause }) if id == entry.id => break cause,
                Some(_) => {}
                None => panic!("{backend:?}: no close of session {}", entry.id),
            }
        };
        assert_eq!(cause, SshSessionCause::Released, "{backend:?}");
        assert!(
            zero,
            "{backend:?}: no change of the handles to 0 before the close"
        );
        let last = connector
            .sessions()
            .into_iter()
            .find(|s| s.id == entry.id)
            .expect("the closed entry");
        assert_eq!(
            (last.state, last.handles),
            (SshSessionState::Closed, SshSessionHandles::default()),
            "{backend:?}"
        );
    }
}

#[test]
fn an_sshd_without_the_subsystem_is_subsystem_unavailable_on_both_backends() {
    let remote = Remote::start(Sftp::None, &[], &[]);
    for backend in BACKENDS {
        assert_eq!(
            remote.sftp(backend).map(|_| ()),
            Err(SftpError::SubsystemUnavailable),
            "{backend:?}"
        );
    }
}

/// A target that asks for debug logs (`LogLevel=DEBUG3`: after the public key login the
/// server's debug messages would come in the log before the refusal; `LogVerbose=*`: every
/// message, the refusal too, after its source place) is still `SubsystemUnavailable` on the
/// system backend, whose `ssh` logs at the forced `LogLevel=INFO` with `LogVerbose=none`,
/// before the target's options.
#[test]
fn a_subsystem_refusal_is_told_although_the_target_asks_for_debug_logs() {
    let remote = Remote::start(Sftp::None, &[], &["LogLevel=DEBUG3", "LogVerbose=*"]);
    assert_eq!(
        remote.sftp(SshBackendKind::System).map(|_| ()),
        Err(SftpError::SubsystemUnavailable)
    );
}

/// A `LocalCommand` that makes the file `marker`, as the local shell that `ssh` runs it with
/// reads it: on Unix `$SHELL -c` (OpenSSH's `ssh_local_cmd`), which gets `touch` and the path
/// in single quotes; on Windows `cmd.exe`, which gets `type nul >` and the path in double
/// quotes. `%` is OpenSSH's token sign in `LocalCommand` and goes doubled. Both keep a path
/// with spaces one word.
fn marker_command(marker: &Path) -> String {
    let path = marker.display().to_string();
    assert!(
        !path.contains('%') && !path.contains('$') && !path.contains('"'),
        "the marker path {path:?} needs no OpenSSH token or shell quoting beyond the quotes"
    );
    if cfg!(windows) {
        format!("type nul > \"{path}\"")
    } else {
        format!("touch '{}'", path.replace('\'', "'\\''"))
    }
}

/// A target whose options forward a port (to a place where nothing listens) and run a local
/// command: the system SFTP child forces `ClearAllForwardings=yes` and `PermitLocalCommand=no`
/// before the target's options, so the session opens and reads, no forward listens and no
/// command runs while it is open, and an sshd without the subsystem is still
/// `SubsystemUnavailable` for that target. Against: the same `PermitLocalCommand=yes` and
/// `LocalCommand` given to a plain `ssh` login on the same sshd make the marker (in a folder
/// whose name has a space), so the command runs where it is not forced off; when it does not,
/// the test fails.
#[test]
fn a_target_s_forwards_and_local_command_are_left_out_of_the_system_sftp_child() {
    let free = || {
        std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("a free port")
            .port()
    };
    let (port, nowhere) = (free(), free());
    let ran = TempDir::new("sftp-local-command");
    let spaced = ran.path().join("with space");
    std::fs::create_dir(&spaced).expect("the marker folder");
    let command = |name: &str| format!("LocalCommand={}", marker_command(&spaced.join(name)));
    let forward = format!("LocalForward={port} 127.0.0.1:{nowhere}");
    let sftp_command = command("sftp");
    let options = [
        forward.as_str(),
        "PermitLocalCommand=yes",
        sftp_command.as_str(),
    ];
    let remote = Remote::start(Sftp::Internal, &[], &options);
    let against = command("plain");
    let server = remote.server.as_ref().expect("the sshd");
    let (status, out, err) = server
        .run_ssh(
            &["PermitLocalCommand=yes", against.as_str()],
            ran.path(),
            "plain-ssh",
        )
        .expect("the plain ssh login");
    assert!(
        status.success() && out.contains("tasty-net-login-ok"),
        "the plain ssh login ({status}): {out:?} {err:?}"
    );
    let plain = spaced.join("plain");
    assert!(
        plain.exists(),
        "the plain ssh login did not run {against:?}: {err:?}"
    );
    support::process::log(&format!(
        "against: the plain ssh login ran {against:?}: {} is there",
        plain.display()
    ));
    let client = remote.open(SshBackendKind::System);
    let read = client
        .read(&remote.tree.remote("f.bin"), u64::MAX)
        .expect("the read");
    assert_eq!(read, content());
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", port)).is_err(),
        "the forward listens"
    );
    let marker = spaced.join("sftp");
    assert!(!marker.exists(), "the local command ran");
    client.close().expect("the close");
    assert!(!marker.exists(), "the local command ran");
    support::process::log(&format!(
        "the system SFTP child with {sftp_command:?}: {} is not there",
        marker.display()
    ));
    let refusing = Remote::start(Sftp::None, &[], &options);
    assert_eq!(
        refusing.sftp(SshBackendKind::System).map(|_| ()),
        Err(SftpError::SubsystemUnavailable)
    );
}

/// A shell script in `dir` for sshd to run as the subsystem.
#[cfg(unix)]
fn subsystem_program(dir: &TempDir, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let program = dir.path().join("subsystem");
    std::fs::write(&program, format!("#!/bin/sh\n{body}\n")).expect("the program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("its mode");
    program
}

/// The program sshd runs for the subsystem writes OpenSSH's refusal line on its stderr and
/// exits 3: the server accepted the subsystem, so it is not the server's refusal.
#[cfg(unix)]
#[test]
fn a_subsystem_that_ends_before_sftp_is_ended_before_sftp_on_both_backends() {
    let dir = TempDir::new("sftp-program");
    let program = subsystem_program(&dir, &format!("echo '{REFUSED}' >&2\nexit 3"));
    let remote = Remote::start(Sftp::Program(program), &[], &[]);
    for backend in BACKENDS {
        match remote.sftp(backend).map(|_| ()) {
            Err(SftpError::EndedBeforeSftp {
                ssh_exit,
                stderr_tail,
            }) => {
                assert_eq!(ssh_exit, Some(ExitStatus::Code(3)), "{backend:?}");
                // sshd does not pass a subsystem's stderr on (seen with OpenSSH 9.6p1 and
                // 10.5p1): the line reaches neither backend, and the end is told by the exit.
                assert!(
                    !stderr_tail.contains(REFUSED),
                    "{backend:?}: {stderr_tail:?}"
                );
            }
            other => panic!("{backend:?}: {other:?}"),
        }
    }
}

/// The program writes a login script's words on its stdout, where the SFTP version should
/// come, and exits 4: the protocol error comes first, and the end it waits for tells why.
#[cfg(unix)]
#[test]
fn words_that_are_not_sftp_then_the_end_are_ended_before_sftp_on_both_backends() {
    let dir = TempDir::new("sftp-noise");
    let program = subsystem_program(&dir, "echo 'Welcome to the build box'\nexit 4");
    let remote = Remote::start(Sftp::Program(program), &[], &[]);
    for backend in BACKENDS {
        match remote.sftp(backend).map(|_| ()) {
            Err(SftpError::EndedBeforeSftp { ssh_exit, .. }) => {
                assert_eq!(ssh_exit, Some(ExitStatus::Code(4)), "{backend:?}");
            }
            other => panic!("{backend:?}: {other:?}"),
        }
    }
}

/// As above with 2 MiB of words, more than may wait before the version: the words are
/// dropped past that bound, and the end still tells why (not an end out of bounds).
#[cfg(unix)]
#[test]
fn many_words_that_are_not_sftp_then_the_end_are_ended_before_sftp_on_both_backends() {
    let dir = TempDir::new("sftp-chatty");
    let program = subsystem_program(
        &dir,
        "yes 'Welcome to the build box' | head -c 2097152\nexit 4",
    );
    let remote = Remote::start(Sftp::Program(program), &[], &[]);
    for backend in BACKENDS {
        match remote.sftp(backend).map(|_| ()) {
            Err(SftpError::EndedBeforeSftp { ssh_exit, .. }) => {
                assert_eq!(ssh_exit, Some(ExitStatus::Code(4)), "{backend:?}");
            }
            other => panic!("{backend:?}: {other:?}"),
        }
    }
}

/// The program answers the version, a handle for the open (id 1), then the head of a DATA
/// for the read (id 2) that carries more than the read asked for (a packet within
/// `sftp.max_packet`, so the DATA's own length is what fails), and waits for its input
/// to end. The read fails before russh-sftp takes the answer, and the backend's side ends
/// while the client and the file are held: the embedded backend closes its channel, the
/// system one ends its `ssh`. Either way sshd ends the program's input, which it marks.
#[cfg(unix)]
#[test]
fn a_data_past_its_read_ends_the_backend_side_on_both_backends() {
    let dir = TempDir::new("sftp-long-data");
    let marker = dir.path().join("input-ended");
    let program = subsystem_program(
        &dir,
        &format!(
            "trap 'echo gone > \"{marker}\"; exit 0' HUP TERM\n\
             next() {{ dd bs=65536 count=1 >/dev/null 2>&1; }}\n\
             next; printf '\\000\\000\\000\\005\\002\\000\\000\\000\\003'\n\
             next; printf '\\000\\000\\000\\012\\146\\000\\000\\000\\001\\000\\000\\000\\001h'\n\
             next; printf '\\000\\000\\000\\015\\147\\000\\000\\000\\002\\177\\377\\377\\377'\n\
             cat >/dev/null\necho gone > \"{marker}\"",
            marker = marker.display()
        ),
    );
    let remote = Remote::start(Sftp::Program(program), &[], &[]);
    for backend in BACKENDS {
        let _gone = std::fs::remove_file(&marker);
        let client = remote.open(backend);
        let file = client.open("/f").expect("the open");
        match file.read(10) {
            Err(SftpError::Other {
                code: None,
                message,
            }) => assert!(
                message.contains("carries 2147483647 bytes"),
                "{backend:?}: {message}"
            ),
            other => panic!("{backend:?}: {other:?}"),
        }
        let until = Instant::now() + Duration::from_secs(10);
        while !marker.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            marker.exists(),
            "{backend:?}: the program's input did not end"
        );
        drop(file);
        drop(client);
    }
}

/// The program answers the version exchange (`SSH_FXP_VERSION` 3), then closes its stdin,
/// stdout and stderr and still runs for a while: sshd sends the channel's `EOF` and keeps the
/// channel open. The embedded backend's next call ends with `SessionLost` at once, not at
/// the request timeout (30 s here).
#[cfg(unix)]
#[test]
fn an_eof_of_the_sftp_channel_ends_the_next_call_at_once_on_the_embedded_backend() {
    let dir = TempDir::new("sftp-eof");
    let program = subsystem_program(
        &dir,
        "printf '\\000\\000\\000\\005\\002\\000\\000\\000\\003'\nexec <&- >&- 2>&-\nsleep 5",
    );
    let remote = Remote::start(
        Sftp::Program(program),
        &[(
            "sftp.request_timeout",
            Value::Duration(Duration::from_secs(30)),
        )],
        &[],
    );
    let client = remote.open(SshBackendKind::Embedded);
    let asked = Instant::now();
    assert_eq!(client.metadata("/"), Err(SftpError::SessionLost));
    assert!(
        asked.elapsed() < Duration::from_secs(4),
        "{:?}",
        asked.elapsed()
    );
}

/// An open file: a huge `max_len` reads one answer (no more than `sftp.max_packet`, the
/// default 256 KiB, of the 300 000-byte file), 0 is refused, and once the session is closed
/// the file's calls are `SessionLost`.
#[test]
fn an_open_file_reads_one_answer_at_most_and_ends_with_its_closed_session_on_both_backends() {
    let remote = Remote::start(Sftp::Internal, &[], &[]);
    let all = content();
    for backend in BACKENDS {
        let client = remote.open(backend);
        let file = client.open(&remote.tree.remote("f.bin")).expect("open");
        let first = file.read(usize::MAX).expect("a huge read");
        assert!(!first.is_empty(), "{backend:?}");
        assert!(first.len() <= 256 * 1024, "{backend:?}: {}", first.len());
        assert_eq!(first, all[..first.len()], "{backend:?}");
        assert!(
            matches!(file.read(0), Err(SftpError::Other { code: None, .. })),
            "{backend:?}"
        );
        client.close().expect("close");
        assert_eq!(file.read(10), Err(SftpError::SessionLost), "{backend:?}");
        assert_eq!(file.metadata(), Err(SftpError::SessionLost), "{backend:?}");
    }
}

#[test]
fn a_refused_login_ends_before_sftp_on_both_backends() {
    let none = TempDir::new("sftp-no-key");
    let missing = ssh_path(&none.path().join("no-such-key"));
    let mut remote = Remote::start(Sftp::Internal, &[], &["IdentitiesOnly=yes"]);
    remote.target.identity_file = Some(missing);
    match remote.sftp(SshBackendKind::System).map(|_| ()) {
        Err(SftpError::EndedBeforeSftp {
            ssh_exit,
            stderr_tail,
        }) => {
            assert_eq!(ssh_exit, Some(ExitStatus::Code(255)));
            assert!(stderr_tail.contains("Permission denied"), "{stderr_tail:?}");
        }
        other => panic!("system: {other:?}"),
    }
    match remote.sftp(SshBackendKind::Embedded).map(|_| ()) {
        Err(SftpError::Backend(SshBackendError::AuthFailed { .. })) => {}
        other => panic!("embedded: {other:?}"),
    }
}

/// A `RemoteCommand` applied to the target refuses SFTP before connecting
/// (docs/design/ssh-backends.md "지시어 처리" `RemoteCommand`): `ssh` ends with 255 and its
/// message in the log; the embedded backend refuses it in its resolution.
#[test]
fn a_remote_command_refuses_sftp_on_both_backends() {
    let remote = Remote::start(Sftp::Internal, &[], &["RemoteCommand=echo configured"]);
    match remote.sftp(SshBackendKind::System).map(|_| ()) {
        Err(SftpError::EndedBeforeSftp {
            ssh_exit,
            stderr_tail,
        }) => {
            assert_eq!(ssh_exit, Some(ExitStatus::Code(255)));
            assert!(stderr_tail.contains(BOTH_COMMANDS), "{stderr_tail:?}");
        }
        other => panic!("system: {other:?}"),
    }
    match remote.sftp(SshBackendKind::Embedded).map(|_| ()) {
        Err(SftpError::Backend(e)) => assert!(e.to_string().contains(BOTH_COMMANDS), "{e}"),
        other => panic!("embedded: {other:?}"),
    }
    assert!(remote.sessions.lock().unwrap().is_empty());
}

/// How an SFTP session that carries nothing ends under the target option `timeout`: the
/// first failure of a call made after twice `limit` of quiet (each call moves bytes, so none
/// comes before that).
fn idle_end(timeout: &str, backend: SshBackendKind, limit: Duration) -> SftpError {
    let remote = Remote::start(Sftp::Internal, &[], &[timeout]);
    let client = remote.open(backend);
    let path = remote.tree.remote("d/a.txt");
    assert_eq!(client.read(&path, u64::MAX).expect("read"), b"abc");
    let idle = Instant::now();
    std::thread::sleep(limit * 2);
    loop {
        if let Err(e) = client.metadata(&path) {
            return e;
        }
        assert!(
            idle.elapsed() < limit * 10,
            "{backend:?} {timeout}: still open after {:?}",
            idle.elapsed()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// A file whose bytes russh-sftp read ahead (one byte taken of an answer that carried the
/// whole file) fails with `ChannelTimeout` once the idle limit closed the embedded channel,
/// rather than handing out those bytes.
#[test]
fn an_idle_limit_ends_an_open_file_although_its_bytes_were_read_ahead() {
    let limit = Duration::from_secs(2);
    let remote = Remote::start(
        Sftp::Internal,
        &[],
        &["ChannelTimeout=session:subsystem:sftp=2"],
    );
    let client = remote.open(SshBackendKind::Embedded);
    let file = client.open(&remote.tree.remote("f.bin")).expect("the open");
    assert_eq!(file.read(1).expect("one byte"), content()[..1]);
    std::thread::sleep(limit * 2);
    assert_eq!(file.read(1), Err(SftpError::ChannelTimeout { idle: limit }));
    assert_eq!(
        file.read_at(1, 1),
        Err(SftpError::ChannelTimeout { idle: limit })
    );
}

/// The embedded backend relabels the SFTP channel `session:subsystem:sftp`, as OpenSSH 10.6p2
/// does. The system `ssh` 9.6p1 of the Linux runners did not close an idle SFTP session for
/// that type, so its case uses the `session` limit (Linux only, as for exec).
#[test]
fn a_channel_timeout_ends_an_idle_sftp_session() {
    let limit = Duration::from_secs(2);
    match idle_end(
        "ChannelTimeout=session:subsystem:sftp=2",
        SshBackendKind::Embedded,
        limit,
    ) {
        SftpError::ChannelTimeout { idle } => assert_eq!(idle, limit),
        other => panic!("embedded: {other:?}"),
    }
    if cfg!(target_os = "linux") {
        assert_eq!(
            idle_end("ChannelTimeout=session=2", SshBackendKind::System, limit),
            SftpError::SessionLost
        );
    }
}
