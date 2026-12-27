//! The remote side of the SFTP tests: an OpenSSH sshd with a connector of each SSH backend to
//! it, and the tree of files it serves.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use tasty_net_ssh::settings::Value;
use tasty_net_ssh::{
    SessionControl, SessionHook, SftpClient, SftpError, SshBackendKind, SshConnector, SshSettings,
    SshTarget,
};

use super::sshd::{Sftp, SshServer};
use super::{TempDir, process, ssh_path};

/// How long the PIDs of the sshd may take to go after it stopped.
pub const GONE: Duration = Duration::from_secs(10);
/// How many times an OpenSSH sshd is started before the test gives up (as the exec tests).
pub const STARTS: usize = 3;

pub const BACKENDS: [SshBackendKind; 2] = [SshBackendKind::System, SshBackendKind::Embedded];

/// The test sshd, a connector of each backend to it, and the served tree.
pub struct Remote {
    pub server: Option<SshServer>,
    pub system: Option<SshConnector>,
    pub embedded: Option<SshConnector>,
    pub sessions: Arc<Mutex<Vec<SessionControl>>>,
    pub target: SshTarget,
    pub tree: Tree,
    _dir: TempDir,
}

/// The files the sshd serves: `f.bin` (the bytes of [`content`]), `d/` with `a.txt`, `sub/`
/// and (Unix) `to-a` → `a.txt`, (Unix) `link` → `f.bin`, and (Unix) `secret`, which nobody may
/// read.
pub struct Tree {
    pub root: TempDir,
}

pub fn content() -> Vec<u8> {
    (0..300_000u32).map(|i| (i % 251) as u8).collect()
}

impl Tree {
    pub fn new() -> Self {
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

    pub fn local(&self, rel: &str) -> PathBuf {
        rel.split('/')
            .filter(|p| !p.is_empty())
            .fold(self.root.path().to_path_buf(), |p, part| p.join(part))
    }

    /// The SFTP path of `rel` under the root: the local path with `/`, and a leading `/` before
    /// a Windows drive (`/C:/…`, as OpenSSH for Windows names it).
    pub fn remote(&self, rel: &str) -> String {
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
    pub fn start(sftp: Sftp, settings: &[(&str, Value)], options: &[&str]) -> Self {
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

    pub fn connector(&self, backend: SshBackendKind) -> &SshConnector {
        match backend {
            SshBackendKind::System => self.system.as_ref(),
            SshBackendKind::Embedded => self.embedded.as_ref(),
        }
        .expect("the connector")
    }

    pub fn sftp(&self, backend: SshBackendKind) -> Result<SftpClient, SftpError> {
        self.connector(backend)
            .sftp(&self.target)
            .inspect(|client| assert_eq!(client.backend().backend, Some(backend)))
    }

    pub fn open(&self, backend: SshBackendKind) -> SftpClient {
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
        let left = process::wait_all_gone(&pids, GONE).expect("the sshd processes");
        assert!(left.is_empty(), "left after sshd stopped: {left:?}");
    }
}

/// An OpenSSH sshd: the SFTP tests run on it only (docs/design/testing.md); a start that
/// fell back to the test-only Rust server is tried again, as in the exec tests.
pub fn openssh(sftp: Sftp) -> SshServer {
    for start in 1..=STARTS {
        let server = SshServer::start_with(sftp.clone());
        if server.kind() == "openssh" {
            return server;
        }
        process::log(&format!(
            "start {start}: not OpenSSH sshd ({})",
            server.kind()
        ));
        drop(server.stop());
    }
    panic!("the SFTP tests run on OpenSSH sshd only, and it did not start {STARTS} times");
}

/// The modification time of a local file in whole seconds, as SFTP carries it.
pub fn mtime(path: &Path) -> std::time::SystemTime {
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
