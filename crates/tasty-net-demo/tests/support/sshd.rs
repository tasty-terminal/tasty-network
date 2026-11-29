//! The SSH server a test logs in to with the system `ssh` (docs/design/testing.md "SSH 통합
//! 시험의 sshd").
//!
//! [`SshServer::start`] first runs an unprivileged OpenSSH `sshd -D -e -f <config>` on a free
//! loopback port with keys and a config in a temporary directory. When there is no `sshd`, or
//! its config check, start, login or `-L` forward check fails, it falls back to the
//! test-only Rust server (`russh`, [`super::russh_server`]), which takes the same login and the
//! two requests the tests need (`exec` and `direct-tcpip`). When neither comes up the test
//! fails: the log says `sshd=none` and the test is not counted as passed or as not run.
//!
//! `TASTY_NET_TEST_SSHD` picks the server: `auto` (the default, as above), `openssh` (no
//! fallback), or `russh`. `TASTY_NET_TEST_SSHD_PATH` names the `sshd` binary to try.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::process::{
    Children, Tracked, alive_all, children_of, children_of_unheld, describe, log, terminate,
    wait_all_gone,
};
use super::russh_server::RusshServer;
use super::{TempDir, ssh_option_path, ssh_path};

/// How long sshd may take to listen.
const LISTEN_TIMEOUT: Duration = Duration::from_secs(15);
/// Bound of one check command (`ssh ... echo`, `ssh-keygen`, `sshd -t`).
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

enum Running {
    OpenSsh { child: Reaped, path: PathBuf },
    Russh(RusshServer),
}

/// The sshd listener child. [`Reaped::end`] ends its session processes and the listener;
/// dropping it does the same, so a test that panics, or a check that falls back to the other
/// server, leaves no sshd process behind.
struct Reaped {
    child: Child,
    /// The listener as a tracked process, read while the child handle keeps its PID.
    tracked: Tracked,
    ended: bool,
}

/// How long ended session processes may take to go.
const SESSION_END_LIMIT: Duration = Duration::from_secs(10);
/// How long the sessions may take to end on their own after the clients ended.
const STOP_SETTLE: Duration = Duration::from_secs(15);

impl Reaped {
    fn new(child: Child) -> Self {
        let tracked = Tracked::learn("sshd", child.id());
        Self {
            child,
            tracked,
            ended: false,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Every process below the listener (session processes and their children) that the
    /// listing found, with the error of a query that failed on the way. The sessions found
    /// before the error stay in it. The listener's own sessions count with its noted creation
    /// time, also after it ended: the child handle keeps its PID ([`children_of`]). A session's
    /// children count only while that session runs as itself ([`children_of_unheld`]), as the
    /// test keeps no handle of it. `earlier` (sessions an earlier listing found) that still run
    /// are kept; those whose creation time is known and matches (Windows) are listed again, so
    /// the children of a session whose own parent session ended in between are still found.
    fn sessions(&self, earlier: &[Tracked]) -> Sessions {
        let mut found: Vec<Tracked> = Vec::new();
        let mut error = None;
        let mut skipped = Vec::new();
        let mut walk = |parents: &mut Vec<(Tracked, bool)>,
                        found: &mut Vec<Tracked>,
                        error: &mut Option<String>| {
            while let Some((parent, held)) = parents.pop() {
                let Children {
                    found: children,
                    error: failed,
                    skipped: not_children,
                } = if held {
                    children_of(&parent)
                } else {
                    children_of_unheld(&parent)
                };
                skipped.extend(not_children);
                for child in children {
                    if !found.iter().any(|f| f.same_as(&child)) {
                        let child = child.named("sshd session");
                        found.push(child.clone());
                        parents.push((child, false));
                    }
                }
                if let Some(e) = failed {
                    error.get_or_insert(e);
                }
            }
        };
        walk(
            &mut vec![(self.tracked.clone(), true)],
            &mut found,
            &mut error,
        );
        let missed: Vec<Tracked> = earlier
            .iter()
            .filter(|s| !found.iter().any(|f| f.same_as(s)))
            .cloned()
            .collect();
        let mut again = Vec::new();
        for (t, alive) in missed.iter().zip(alive_all(&missed)) {
            match alive {
                Ok(false) => {}
                Ok(true) => {
                    found.push(t.clone());
                    // Listed again only as the same process (its creation time matched). Without
                    // a time (Unix) the PID may name another process by now: it is ended and
                    // checked as before, but its children are not listed.
                    if t.created.is_some() {
                        again.push((t.clone(), false));
                    }
                }
                Err(e) => {
                    // It may run: it is ended with the rest; its children are not listed.
                    found.push(t.clone());
                    error.get_or_insert(e);
                }
            }
        }
        walk(&mut again, &mut found, &mut error);
        Sessions {
            found,
            error,
            skipped,
        }
    }

    /// Ends every session process the listing found (with `seen`, sessions an earlier listing
    /// found, that still run, and their children), then kills and reaps the listener, then
    /// waits until those sessions are gone. Returns the sessions it had to end; a listing
    /// error comes out after all of that. Calling it again does nothing.
    fn end(&mut self, seen: &[Tracked]) -> Result<Vec<Tracked>, String> {
        if self.ended {
            return Ok(Vec::new());
        }
        self.ended = true;
        let Sessions {
            found,
            error,
            skipped: _,
        } = self.sessions(seen);
        for t in &found {
            terminate(t);
        }
        let _killed = self.child.kill().is_ok();
        let status = self.child.wait();
        log(&format!("sshd pid={} ended ({status:?})", self.pid()));
        let left = wait_all_gone(&found, SESSION_END_LIMIT);
        if let Some(e) = error {
            return Err(format!(
                "listing the sessions of sshd {} (ended the {} found): {e}",
                self.pid(),
                found.len()
            ));
        }
        let left = left?;
        if !left.is_empty() {
            return Err(format!("sshd session processes still run: {left:?}"));
        }
        Ok(found)
    }

    /// Ends the listener after its clients left: waits up to `settle` until it has no session
    /// left (polling every 200 ms), then ends what is left either way ([`Reaped::end`]).
    /// Returns sshd and every session a listing saw, and an error when a session was left
    /// (found by the last listing or by the end's own) or a listing failed: a session that
    /// outlives its client is a failure.
    fn stop(mut self, settle: Duration) -> (Vec<Tracked>, Result<(), String>) {
        let pid = self.pid();
        let mut pids = vec![self.tracked.clone()];
        // Every listing's sessions are kept first (the first and the last, and those a
        // listing returned with its error); only then is it judged whether to go on.
        let deadline = Instant::now() + settle;
        let mut sessions;
        loop {
            let seen = session_entries(&pids);
            sessions = self.sessions(&seen);
            for p in &sessions.found {
                if !pids.iter().any(|q| q.same_as(p)) {
                    pids.push(p.clone());
                }
            }
            if sessions.error.is_some() || sessions.found.is_empty() || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        // Ends what is left either way, before a failure below is reported, with every
        // session a listing saw.
        let ended = self.end(&session_entries(&pids));
        let verdict = if let Some(e) = sessions.error {
            Err(format!(
                "listing the sessions of sshd {pid}: {e} (ending sshd: {ended:?})"
            ))
        } else if !sessions.found.is_empty() {
            Err(format!(
                "sshd still had session processes {:?} {} s after its clients ended (ending \
                 them: {ended:?}; not counted as sessions: {:?})",
                sessions.found,
                settle.as_secs(),
                sessions.skipped
            ))
        } else {
            match ended {
                Err(e) => Err(format!("ending sshd {pid}: {e}")),
                // Found by the listing of the end itself: they were left all the same.
                Ok(s) if !s.is_empty() => Err(format!(
                    "sshd still had session processes {s:?} when it ended; they were ended"
                )),
                Ok(_) => Ok(()),
            }
        };
        (pids, verdict)
    }
}

/// The session entries among `pids` (what [`Reaped::stop`] collected).
fn session_entries(pids: &[Tracked]) -> Vec<Tracked> {
    pids.iter()
        .filter(|t| t.what == "sshd session")
        .cloned()
        .collect()
}

/// What [`Reaped::sessions`] found, the error of a query that failed on the way, and the
/// processes the listing did not count as sessions ([`Children::skipped`]).
struct Sessions {
    found: Vec<Tracked>,
    error: Option<String>,
    skipped: Vec<String>,
}

impl Drop for Reaped {
    fn drop(&mut self) {
        if let Err(error) = self.end(&[]) {
            log(&format!("ending sshd {}: {error}", self.pid()));
        }
    }
}

/// A running test SSH server and what a client needs to log in.
pub struct SshServer {
    running: Running,
    pub port: u16,
    pub user: String,
    pub identity: PathBuf,
    known_hosts: PathBuf,
    global_known_hosts: PathBuf,
    dir: TempDir,
}

impl SshServer {
    /// Starts OpenSSH, or the Rust server when OpenSSH cannot serve (see the module text).
    /// Panics with `sshd=none` when neither comes up. OpenSSH serves SFTP with
    /// `Subsystem sftp internal-sftp`.
    pub fn start() -> Self {
        Self::start_with(Sftp::Internal)
    }

    /// [`Self::start`] with the `sftp` subsystem `sftp` for OpenSSH (the Rust server has
    /// none).
    pub fn start_with(sftp: Sftp) -> Self {
        let choice = std::env::var("TASTY_NET_TEST_SSHD").unwrap_or_else(|_| "auto".into());
        let mut reasons = Vec::new();
        if choice == "auto" || choice == "openssh" {
            match start_openssh(&sftp) {
                Ok(server) => {
                    if let Running::OpenSsh { child, path } = &server.running {
                        log(&format!(
                            "sshd=openssh path={} pid={} port={}",
                            path.display(),
                            child.pid(),
                            server.port
                        ));
                    }
                    return server;
                }
                Err(reason) => {
                    log(&format!("OpenSSH sshd is not usable: {reason}"));
                    reasons.push(format!("openssh: {reason}"));
                }
            }
        }
        if choice == "auto" || choice == "russh" {
            match start_russh() {
                Ok(server) => {
                    log(&format!(
                        "sshd=russh port={} (test-only Rust SSH server in the test process{})",
                        server.port,
                        if reasons.is_empty() {
                            String::new()
                        } else {
                            format!("; {}", reasons.join("; "))
                        }
                    ));
                    return server;
                }
                Err(reason) => reasons.push(format!("russh: {reason}")),
            }
        }
        if reasons.is_empty() {
            reasons.push(format!("TASTY_NET_TEST_SSHD={choice:?} names no server"));
        }
        log(&format!("sshd=none ({})", reasons.join("; ")));
        panic!(
            "sshd=none: no SSH server for the SSH integration tests ({})",
            reasons.join("; ")
        );
    }

    /// One `ssh` login of the test key that runs `echo` on the server, with `options` as `-o`
    /// after the server's own, bounded as the server's checks: its exit status, stdout and
    /// stderr (files `name.out` and `name.err` under `dir`).
    pub fn run_ssh(
        &self,
        options: &[&str],
        dir: &Path,
        name: &str,
    ) -> Result<(ExitStatus, String, String), String> {
        let mut command = ssh_command(self);
        for option in options {
            command.arg("-o").arg(option);
        }
        command
            .arg(self.destination())
            .arg("echo tasty-net-login-ok");
        run_bounded(command, dir, name, COMMAND_TIMEOUT)
    }

    /// The OpenSSH listener's PID; the Rust server runs in the test process.
    pub fn pid(&self) -> Option<u32> {
        match &self.running {
            Running::OpenSsh { child, .. } => Some(child.pid()),
            Running::Russh(_) => None,
        }
    }

    /// The OpenSSH listener as a tracked process; the Rust server runs in the test process.
    pub fn tracked(&self) -> Option<Tracked> {
        match &self.running {
            Running::OpenSsh { child, .. } => Some(child.tracked.clone()),
            Running::Russh(_) => None,
        }
    }

    /// The OpenSSH listener's session processes as a log line (PID, parent PID, state and
    /// command line each); the Rust server has none of its own.
    pub fn session_listing(&self) -> String {
        match &self.running {
            Running::OpenSsh { child, .. } => {
                let Sessions { found, error, .. } = child.sessions(&[]);
                let mut text = if found.is_empty() {
                    "none".to_string()
                } else {
                    found
                        .iter()
                        .map(|t| describe(t.pid))
                        .collect::<Vec<_>>()
                        .join("; ")
                };
                if let Some(e) = error {
                    text.push_str(&format!(" (listing failed: {e})"));
                }
                text
            }
            Running::Russh(_) => "none (the Rust server runs in the test process)".into(),
        }
    }

    /// `openssh` or `russh`.
    pub fn kind(&self) -> &'static str {
        match self.running {
            Running::OpenSsh { .. } => "openssh",
            Running::Russh(_) => "russh",
        }
    }

    /// `user@127.0.0.1`.
    pub fn destination(&self) -> String {
        format!("{}@127.0.0.1", self.user)
    }

    /// The `-o` options of every client login: this server's known hosts file, the test key
    /// only, no password or keyboard prompt.
    pub fn client_options(&self) -> Vec<String> {
        client_options(&self.known_hosts, &self.global_known_hosts)
    }

    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// Ends the server after its clients left. For OpenSSH it first waits until sshd has no
    /// session child left, so a session that outlives its client is a failure here. Returns
    /// the PIDs to check afterwards (sshd and the session children seen). Removes the
    /// temporary directory.
    pub fn stop(self) -> Vec<Tracked> {
        let pids = match self.running {
            Running::OpenSsh { child, .. } => {
                let (pids, verdict) = child.stop(STOP_SETTLE);
                if let Err(e) = verdict {
                    panic!("{e}");
                }
                pids
            }
            Running::Russh(server) => {
                server.stop();
                Vec::new()
            }
        };
        self.dir.remove();
        pids
    }
}

fn client_options(known_hosts: &Path, global_known_hosts: &Path) -> Vec<String> {
    vec![
        format!("UserKnownHostsFile={}", ssh_option_path(known_hosts)),
        format!(
            "GlobalKnownHostsFile={}",
            ssh_option_path(global_known_hosts)
        ),
        "StrictHostKeyChecking=accept-new".into(),
        "IdentitiesOnly=yes".into(),
        "PreferredAuthentications=publickey".into(),
        "PasswordAuthentication=no".into(),
        "KbdInteractiveAuthentication=no".into(),
    ]
}

/// The user the server lets in: the user running the test.
fn current_user() -> Result<String, String> {
    for var in ["USER", "LOGNAME", "USERNAME"] {
        if let Ok(user) = std::env::var(var)
            && !user.is_empty()
        {
            return Ok(user);
        }
    }
    let out = Command::new("whoami")
        .output()
        .map_err(|e| format!("whoami: {e}"))?;
    let user = String::from_utf8_lossy(&out.stdout).trim().to_string();
    // `whoami` on Windows prints `domain\user`.
    let user = user.rsplit('\\').next().unwrap_or("").to_string();
    if user.is_empty() {
        return Err("the user name is unknown".into());
    }
    Ok(user)
}

/// A free loopback port. It is released before the server binds it; the tests run one at a
/// time, so nothing else of this test binary takes it meanwhile.
fn free_port() -> Result<u16, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| format!("bind: {e}"))?;
    Ok(listener.local_addr().map_err(|e| e.to_string())?.port())
}

/// Runs `command` with stdout and stderr in files under `dir`, killing it after `timeout`.
fn run_bounded(
    mut command: Command,
    dir: &Path,
    name: &str,
    timeout: Duration,
) -> Result<(ExitStatus, String, String), String> {
    let out_path = dir.join(format!("{name}.out"));
    let err_path = dir.join(format!("{name}.err"));
    let out = File::create(&out_path).map_err(|e| e.to_string())?;
    let err = File::create(&err_path).map_err(|e| e.to_string())?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err));
    let mut child = command
        .spawn()
        .map_err(|e| format!("starting {name}: {e}"))?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if Instant::now() >= deadline {
            let _killed = child.kill().is_ok();
            let _reaped = child.wait().is_ok();
            return Err(format!("{name} did not end within {timeout:?}"));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let read = |p: &Path| std::fs::read_to_string(p).unwrap_or_default();
    Ok((status, read(&out_path), read(&err_path)))
}

/// A command of an OpenSSH program (`sshd`, `ssh-keygen`, `ssh`) without the variable
/// `c28fc6f98a2c44abbbd89d6a3037d0d9_POSIX_FD_STATE`, which a program started inside a
/// Win32-OpenSSH sshd session has in its environment. Run inside an ssh login on Windows
/// (OpenSSH_for_Windows 9.5p2), a test sshd started with it kept its session processes after
/// their clients left. The crate's own `ssh` children leave it out the same way
/// (docs/design/ssh-backends.md "시스템 ssh 백엔드: 기능마다 자식 하나").
fn openssh_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    if cfg!(windows) {
        command.env_remove("c28fc6f98a2c44abbbd89d6a3037d0d9_POSIX_FD_STATE");
    }
    command
}

fn ssh_keygen_program() -> PathBuf {
    if cfg!(windows)
        && let Ok(windir) = std::env::var("WINDIR")
    {
        let path = PathBuf::from(windir).join(r"System32\OpenSSH\ssh-keygen.exe");
        if path.exists() {
            return path;
        }
    }
    PathBuf::from("ssh-keygen")
}

/// An ed25519 key without passphrase at `path` (and `path.pub`).
fn keygen(dir: &Path, path: &Path) -> Result<(), String> {
    let mut command = openssh_command(ssh_keygen_program());
    command
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "tasty-net-test",
            "-f",
        ])
        .arg(path);
    let (status, _, err) = run_bounded(command, dir, "ssh-keygen", COMMAND_TIMEOUT)?;
    if !status.success() {
        return Err(format!("ssh-keygen failed ({status}): {}", err.trim()));
    }
    Ok(())
}

fn find_sshd() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("TASTY_NET_TEST_SSHD_PATH") {
        return Some(PathBuf::from(path));
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if cfg!(windows) {
        if let Ok(windir) = std::env::var("WINDIR") {
            candidates.push(PathBuf::from(windir).join(r"System32\OpenSSH\sshd.exe"));
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            candidates.push(PathBuf::from(pf).join(r"OpenSSH\sshd.exe"));
        }
    } else {
        for p in [
            "/usr/sbin/sshd",
            "/usr/local/sbin/sshd",
            "/opt/homebrew/sbin/sshd",
        ] {
            candidates.push(PathBuf::from(p));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// What OpenSSH sshd serves as the `sftp` subsystem.
#[derive(Clone)]
pub enum Sftp {
    /// `Subsystem sftp internal-sftp`: sshd's own SFTP server.
    Internal,
    /// No `Subsystem` line: sshd refuses the subsystem request.
    None,
    /// `Subsystem sftp <program>` (quoted).
    Program(PathBuf),
}

/// The sshd config. `penalties` adds `PerSourcePenalties no` (OpenSSH 9.8 and later), which
/// keeps sshd from refusing the test's quick reconnects from one address.
fn sshd_config(dir: &Path, port: u16, penalties: bool, sftp: &Sftp) -> String {
    let q = |name: &str| format!("\"{}\"", ssh_path(&dir.join(name)));
    let mut lines = vec![
        format!("Port {port}"),
        "ListenAddress 127.0.0.1".into(),
        format!("HostKey {}", q("host_key")),
        format!("AuthorizedKeysFile {}", q("authorized_keys")),
        "StrictModes no".into(),
        "AllowTcpForwarding yes".into(),
        "PubkeyAuthentication yes".into(),
        "PasswordAuthentication no".into(),
        "KbdInteractiveAuthentication no".into(),
        // The `env` names of the exec tests, as the test-only Rust server takes them.
        format!("AcceptEnv {}*", super::russh_server::ACCEPT_ENV),
    ];
    match sftp {
        Sftp::Internal => lines.push("Subsystem sftp internal-sftp".into()),
        Sftp::None => {}
        Sftp::Program(program) => {
            lines.push(format!("Subsystem sftp \"{}\"", ssh_path(program)));
        }
    }
    if cfg!(unix) {
        lines.push(format!("PidFile {}", q("sshd.pid")));
        lines.push("UsePAM no".into());
    }
    if penalties {
        lines.push("PerSourcePenalties no".into());
    }
    lines.join("\n") + "\n"
}

fn start_openssh(sftp: &Sftp) -> Result<SshServer, String> {
    let sshd = find_sshd().ok_or("no sshd binary found")?;
    let user = current_user()?;
    let dir = TempDir::try_new("sshd")?;
    let d = dir.path();
    keygen(d, &d.join("host_key"))?;
    keygen(d, &d.join("client_key"))?;
    std::fs::copy(d.join("client_key.pub"), d.join("authorized_keys"))
        .map_err(|e| format!("authorized_keys: {e}"))?;
    let config = d.join("sshd_config");

    // A taken port shows as sshd exiting before it listens; try another one then.
    let mut last = String::new();
    for _ in 0..3 {
        let port = free_port()?;
        let penalties = write_checked_config(&sshd, d, &config, port, sftp)?;
        let log_path = d.join("sshd.log");
        let log_file = File::create(&log_path).map_err(|e| e.to_string())?;
        let mut child = openssh_command(&sshd)
            .args(["-D", "-e", "-f"])
            .arg(&config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(log_file))
            .spawn()
            .map_err(|e| format!("starting {}: {e}", sshd.display()))?;
        match wait_listening(&mut child, &log_path) {
            Ok(()) => {
                let server = SshServer {
                    running: Running::OpenSsh {
                        child: Reaped::new(child),
                        path: sshd.clone(),
                    },
                    port,
                    user,
                    identity: d.join("client_key"),
                    known_hosts: d.join("known_hosts"),
                    global_known_hosts: d.join("global_known_hosts"),
                    dir,
                };
                if let Err(reason) = verify(&server) {
                    let log_text = std::fs::read_to_string(&log_path).unwrap_or_default();
                    // Ends sshd and its sessions as `stop` does, and removes the directory.
                    let ended = stop_quietly(server);
                    return Err(format!(
                        "{reason} (penalties option {}; sshd log: {}){ended}",
                        if penalties { "set" } else { "unsupported" },
                        log_text.trim()
                    ));
                }
                return Ok(server);
            }
            Err(reason) => {
                let _killed = child.kill().is_ok();
                let _reaped = child.wait().is_ok();
                last = reason;
            }
        }
    }
    Err(last)
}

/// Writes the config and checks it with `sshd -t`. Drops `PerSourcePenalties` when this sshd
/// does not know it. Returns whether the option stayed.
fn write_checked_config(
    sshd: &Path,
    dir: &Path,
    config: &Path,
    port: u16,
    sftp: &Sftp,
) -> Result<bool, String> {
    let mut last = String::new();
    for penalties in [true, false] {
        std::fs::write(config, sshd_config(dir, port, penalties, sftp))
            .map_err(|e| format!("writing the sshd config: {e}"))?;
        let mut command = openssh_command(sshd);
        command.arg("-t").arg("-f").arg(config);
        let (status, out, err) = run_bounded(command, dir, "sshd-t", COMMAND_TIMEOUT)?;
        if status.success() {
            return Ok(penalties);
        }
        last = format!("sshd -t failed ({status}): {} {}", out.trim(), err.trim());
    }
    Err(last)
}

/// Waits until sshd logs that it listens (no connection is made, so nothing counts as a
/// failed login).
fn wait_listening(child: &mut Child, log_path: &Path) -> Result<(), String> {
    let deadline = Instant::now() + LISTEN_TIMEOUT;
    loop {
        let text = std::fs::read_to_string(log_path).unwrap_or_default();
        if text.contains("Server listening on") {
            return Ok(());
        }
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!(
                "sshd exited before listening ({status}): {}",
                text.trim()
            ));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "sshd did not listen within {LISTEN_TIMEOUT:?}: {}",
                text.trim()
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn start_russh() -> Result<SshServer, String> {
    let user = current_user()?;
    let dir = TempDir::try_new("russh")?;
    let d = dir.path();
    let server = RusshServer::start(&d.join("client_key"))?;
    let port = server.port();
    let server = SshServer {
        running: Running::Russh(server),
        port,
        user,
        identity: d.join("client_key"),
        known_hosts: d.join("known_hosts"),
        global_known_hosts: d.join("global_known_hosts"),
        dir,
    };
    if let Err(reason) = verify(&server) {
        let ended = stop_quietly(server);
        return Err(format!("{reason}{ended}"));
    }
    Ok(server)
}

/// Ends a server that failed its checks; its PIDs are not tracked by a test. For OpenSSH it
/// takes the same way as [`SshServer::stop`]'s end: every session found is ended, then the
/// listener. Returns what went wrong on the way (sessions found or left, a failed listing) as
/// text for the failure reason, or nothing.
fn stop_quietly(server: SshServer) -> String {
    match server.running {
        Running::OpenSsh { mut child, .. } => match child.end(&[]) {
            Ok(found) if found.is_empty() => String::new(),
            Ok(found) => {
                log(&format!(
                    "ended sshd session processes {found:?} after a failed check"
                ));
                format!("; ended sshd session processes {found:?}")
            }
            Err(e) => {
                log(&format!("ending sshd after a failed check: {e}"));
                format!("; ending sshd: {e}")
            }
        },
        Running::Russh(s) => {
            s.stop();
            String::new()
        }
    }
}

/// The base `ssh` command of a check: the test key, this server's port and options, no
/// prompts.
fn ssh_command(server: &SshServer) -> Command {
    let mut command = openssh_command(tasty_net_ssh::resolve_ssh_path());
    command.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]);
    for option in server.client_options() {
        command.arg("-o").arg(option);
    }
    command
        .arg("-i")
        .arg(&server.identity)
        .arg("-p")
        .arg(server.port.to_string());
    command
}

/// The checks of docs/design/testing.md: one `ssh -o BatchMode=yes` login that runs a command,
/// and one `-L` forward that carries bytes both ways.
fn verify(server: &SshServer) -> Result<(), String> {
    let mut login = ssh_command(server);
    login
        .arg(server.destination())
        .arg("echo tasty-net-login-ok");
    let (status, out, err) = run_bounded(login, server.dir(), "check-login", COMMAND_TIMEOUT)?;
    if !status.success() || !out.contains("tasty-net-login-ok") {
        return Err(format!(
            "the login check failed ({status}): stdout {:?}, stderr {:?}",
            out.trim(),
            err.trim()
        ));
    }
    check_forward(server)
}

/// The far end of the `-L` check: a loopback listener whose thread echoes the first
/// connection it accepts. The listener is nonblocking and the thread polls it, so it stops at
/// a stop flag or a deadline without a new socket to wake it. Dropping it, on every way out of
/// the check, sets the flag and joins the thread; the echo's reads are bounded too, so no
/// listener or thread outlives the check.
struct EchoEnd {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// How long the echo thread waits for the next bytes of the forwarded connection.
const ECHO_READ_LIMIT: Duration = Duration::from_secs(10);
/// How long the echo thread waits for the forwarded connection (the check gives the tunnel 20
/// seconds to open).
const ECHO_ACCEPT_LIMIT: Duration = Duration::from_secs(30);
/// How often the echo thread looks at the listener and the stop flag.
const ECHO_POLL: Duration = Duration::from_millis(20);

impl EchoEnd {
    fn start() -> Result<Self, String> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("nonblocking echo listener: {e}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let deadline = Instant::now() + ECHO_ACCEPT_LIMIT;
                let mut stream = loop {
                    if stop.load(Ordering::SeqCst) || Instant::now() >= deadline {
                        return;
                    }
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(ECHO_POLL);
                        }
                        Err(_) => return,
                    }
                };
                // Some platforms give the accepted socket the listener's nonblocking mode.
                if stop.load(Ordering::SeqCst)
                    || stream.set_nonblocking(false).is_err()
                    || stream.set_read_timeout(Some(ECHO_READ_LIMIT)).is_err()
                {
                    return;
                }
                let mut buf = [0u8; 64];
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 || stop.load(Ordering::SeqCst) || stream.write_all(&buf[..n]).is_err()
                    {
                        break;
                    }
                }
            })
        };
        Ok(Self {
            port,
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for EchoEnd {
    fn drop(&mut self) {
        // A thread that still polls the listener sees the flag within one poll; a thread
        // already echoing ends at EOF, at the flag after its next read, or at the read limit.
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            log("the -L check's echo thread panicked");
        }
    }
}

/// An ssh child that is killed and reaped on every way out of the check.
struct CheckChild(Child);

impl Drop for CheckChild {
    fn drop(&mut self) {
        let _killed = self.0.kill().is_ok();
        let _reaped = self.0.wait().is_ok();
    }
}

fn check_forward(server: &SshServer) -> Result<(), String> {
    // Declared first, dropped last: the ssh child below goes before the echo end.
    let echo = EchoEnd::start()?;
    let local = free_port()?;
    let err_path = server.dir().join("check-forward.err");
    let err_file = File::create(&err_path).map_err(|e| e.to_string())?;
    let mut command = ssh_command(server);
    command
        .args(["-o", "ExitOnForwardFailure=yes", "-N", "-L"])
        .arg(format!("127.0.0.1:{local}:127.0.0.1:{}", echo.port))
        .arg(server.destination())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(err_file));
    let mut child = CheckChild(
        command
            .spawn()
            .map_err(|e| format!("starting the forward check: {e}"))?,
    );
    let result = carry_through(&mut child.0, local);
    drop(child);
    drop(echo);
    result.map_err(|reason| {
        format!(
            "the -L forward check failed: {reason}; ssh stderr {:?}",
            std::fs::read_to_string(&err_path)
                .unwrap_or_default()
                .trim()
        )
    })
}

fn carry_through(child: &mut Child, local: u16) -> Result<(), String> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, local));
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut stream = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("ssh exited ({status})"));
        }
        if let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
            break stream;
        }
        if Instant::now() >= deadline {
            return Err("the local end did not open".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let probe = b"tasty-net-forward-ok";
    stream.write_all(probe).map_err(|e| format!("write: {e}"))?;
    let mut got = vec![0u8; probe.len()];
    stream
        .read_exact(&mut got)
        .map_err(|e| format!("read back: {e}"))?;
    drop(stream.shutdown(Shutdown::Both));
    if got != probe {
        return Err(format!("read back {got:?}"));
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::super::process::is_alive;
    use super::super::process::tests::{EndOnDrop, orphan_of_an_ended_cmd};
    use super::*;

    /// A session process that a listener left when it ended first still names the listener's
    /// old PID as its parent. The walk finds it through the listener's noted creation time,
    /// and ending the listener ends it and reports it, so a left session is not missed.
    #[test]
    fn a_session_left_by_an_ended_listener_is_found_and_ended() {
        let (launcher, listener, session) = orphan_of_an_ended_cmd(63);
        let _end = EndOnDrop(session.clone());
        assert_eq!(is_alive(&session), Ok(true), "the left session runs");
        let mut reaped = Reaped {
            child: launcher,
            tracked: listener,
            ended: false,
        };

        let listed = reaped.sessions(&[]);
        assert_eq!(listed.error, None);
        assert!(
            listed.found.iter().any(|s| s.same_as(&session)),
            "{:?} (skipped: {:?})",
            listed.found,
            listed.skipped
        );

        let ended = reaped.end(&[]).expect("ending the listener");
        assert!(ended.iter().any(|s| s.same_as(&session)), "{ended:?}");
        assert_eq!(is_alive(&session), Ok(false), "the left session was ended");
    }

    /// The stop after the clients left fails when a session is left after the listener ended
    /// first, and still ends that session.
    #[test]
    fn a_session_left_by_an_ended_listener_fails_the_stop() {
        let (launcher, listener, session) = orphan_of_an_ended_cmd(64);
        let _end = EndOnDrop(session.clone());
        let reaped = Reaped {
            child: launcher,
            tracked: listener,
            ended: false,
        };
        let (pids, verdict) = reaped.stop(Duration::ZERO);
        let error = verdict.expect_err("a left session fails the stop");
        assert!(
            error.starts_with("sshd still had session processes"),
            "{error}"
        );
        assert!(pids.iter().any(|p| p.same_as(&session)), "{pids:?}");
        assert_eq!(is_alive(&session), Ok(false), "the left session was ended");
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::*;

    /// A process this test started, killed and reaped through its own handle when dropped
    /// (also when an assertion fails), so no other process is signalled.
    struct Started(Child);

    impl Drop for Started {
        fn drop(&mut self) {
            let _killed = self.0.kill().is_ok();
            let _reaped = self.0.wait().is_ok();
        }
    }

    fn sleeper(seconds: &str) -> Child {
        Command::new("sleep")
            .arg(seconds)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("starting sleep")
    }

    /// On Unix a session has no creation time, so a session an earlier listing saw is not known
    /// to be the same process when its PID runs later: it is kept (ended and checked by PID, as
    /// before), but the processes under that PID are not listed as sessions. The earlier
    /// session stands for this test process, whose children here are the listener and a
    /// `sleep`, both started by the test and ended through their handles; the listing is only
    /// read, nothing in it is ended.
    #[test]
    fn an_earlier_session_without_a_time_is_kept_but_not_listed_again() {
        let below = Started(sleeper("30"));
        let reaped = Reaped::new(sleeper("30"));
        let earlier = Tracked::learn("sshd session", std::process::id());
        assert_eq!(earlier.created, None, "no creation time on Unix");
        let listed_below = children_of(&earlier);
        assert_eq!(listed_below.error, None);
        assert!(
            listed_below.found.iter().any(|c| c.pid == below.0.id()),
            "the stand-in session has a child: {:?}",
            listed_below.found
        );

        let listed = reaped.sessions(std::slice::from_ref(&earlier));
        assert_eq!(listed.error, None);
        assert!(
            listed.found.iter().any(|s| s.same_as(&earlier)),
            "the earlier session is kept: {:?}",
            listed.found
        );
        assert_eq!(
            listed.found.len(),
            1,
            "the processes under its PID are not listed: {:?}",
            listed.found
        );
    }
}
