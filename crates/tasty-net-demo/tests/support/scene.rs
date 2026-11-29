//! One test's processes for the two-process SSH tests: the test SSH server, `demo-server`,
//! `demo-dialer` and the dialer's ssh children, with the checks that none of them is left
//! (docs/design/done-criteria.md D2, D3).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::process::{
    ChildList, Children, Proc, Tracked, Transcript, alive_all, children_of, describe, is_alive,
    log, terminate, try_terminate, wait_all_gone,
};
use super::sshd::SshServer;
use super::{TempDir, ssh_path};
use tasty_net_demo::field;
use tasty_net_demo::table::decode_value;

/// Link read timeout of both binaries; a Ping goes every sixth of it.
pub const READ_TIMEOUT_MS: &str = "3000";
/// Bound of one expected event that needs SSH (discovery, tunnel, handshake).
pub const SSH_STEP: Duration = Duration::from_secs(60);
/// Bound of one expected event without SSH.
pub const LOCAL_STEP: Duration = Duration::from_secs(20);
/// How long a dialer's ssh children may outlive the dialer after `quit`. The dialer ends them
/// before it exits, so this only absorbs the time a reaped process takes to vanish.
pub const SSH_END_AFTER_QUIT: Duration = Duration::from_secs(5);

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

pub fn one_at_a_time() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a `server ready` line announced.
pub struct Ready {
    pub pid: u32,
    pub port: u16,
    pub instance: String,
}

pub fn number<T: std::str::FromStr>(line: &str, key: &str) -> T {
    field(line, key)
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("no {key}= in {line:?}"))
}

/// One test's processes. Every PID it learns is checked at the end. When a test fails
/// before [`Scene::finish`], dropping it ends what still runs: the dialers, then every ssh
/// child of a dialer (they outlive a killed dialer), then the other tracked processes, and
/// last the SSH server with its sessions (its field drops after this).
pub struct Scene {
    sshd: Option<SshServer>,
    pub dir: Option<TempDir>,
    pub record: PathBuf,
    /// Each process with its own identity ([`Tracked`]): a PID that another process got later
    /// is a new entry, so an entry is never checked or ended as another process.
    tracked: Vec<Tracked>,
    /// What each dialer left to find its ssh children by, read again on drop: a test that
    /// fails while waiting for a line has not tracked the ssh children of the dialer yet.
    dialers: Vec<DialerTrace>,
    /// Filled on drop, before the SSH server ends, for a test of the failure path.
    pub drop_report: Option<Arc<Mutex<Option<DropReport>>>>,
    /// Processes a listing of a dialer's children did not count as children
    /// ([`Children::skipped`]), for the failure logs.
    skipped: Vec<String>,
    /// Entries a test made itself from a dialer's `ssh-spawned` line before the scene read
    /// that line ([`Scene::adopt_reported`]).
    adopted: Vec<Tracked>,
    finished: bool,
}

/// A dialer's transcript (its `ssh-spawned` lines, of which the first `read` were tracked
/// already) and the children it had when it was killed ([`Proc::track_children`]).
struct DialerTrace {
    transcript: Transcript,
    read: usize,
    /// The transcript lines read so far (the first `read`), as the scene saw them.
    read_lines: Vec<String>,
    /// One entry per `ssh-spawned` line read, in the order of the lines.
    reported: Vec<ReportedLine>,
    children: ChildList,
}

/// The scene's entry for one `ssh-spawned` line. `ended`: the process is known to have ended
/// (a later line reported its PID for a new process), so it is neither checked nor ended; this
/// differs from an entry without a creation time, whose state is not known and which is
/// checked by PID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedLine {
    pub entry: Tracked,
    pub ended: bool,
}

/// What [`Scene`]'s drop tracked and what still ran after it ended them, before the SSH
/// server ended.
pub struct DropReport {
    pub tracked: Vec<Tracked>,
    /// One entry per `ssh-spawned` line the scene read, dialer by dialer, in line order.
    pub reported: Vec<ReportedLine>,
    /// The transcript lines the scene had read when it reported, dialer by dialer: the lines
    /// `reported` was made from.
    pub lines: Vec<String>,
    pub left: Result<Vec<Tracked>, String>,
}

/// The entries for new `ssh-spawned` lines (name, PID), one per line, and the lines whose
/// entry still needs the time its PID has now (left `None`). A line takes the first entry of
/// `adopted` with its PID and name (removed from it). Of two lines with the same PID the
/// earlier one is known to have ended: no two running processes have one PID, so it ended
/// before the later one was created. Its entry is marked `ended`, so it is neither checked by
/// PID nor ended, while the line keeps an entry of its own.
///
/// The exception: a line that takes an adopted entry is not marked `ended`, even with a later
/// line of its PID; it is checked as the identity handed over. With a creation time that
/// check sees only that process. Without one (the test could not read it) it is checked by PID
/// alone; on Windows the expiry assertion of the test that adopts it fails first then, and the
/// entry ends no process ([`try_terminate`] refuses an unknown time). That failure path is the
/// only place an adopted entry is checked by PID alone (Unix checks every PID so).
fn entries_for_lines(
    lines: &[(String, u32)],
    adopted: &mut Vec<Tracked>,
) -> (Vec<Option<ReportedLine>>, Vec<usize>) {
    let mut entries: Vec<Option<ReportedLine>> = vec![None; lines.len()];
    let mut to_learn = Vec::new();
    for (n, (what, pid)) in lines.iter().enumerate() {
        if let Some(at) = adopted
            .iter()
            .position(|t| t.pid == *pid && &t.what == what)
        {
            entries[n] = Some(ReportedLine {
                entry: adopted.remove(at),
                ended: false,
            });
        } else if lines[n + 1..].iter().any(|(_, later)| later == pid) {
            entries[n] = Some(ReportedLine {
                entry: Tracked::pid_only(what, *pid),
                ended: true,
            });
        } else {
            to_learn.push(n);
        }
    }
    (entries, to_learn)
}

/// The entries of `lines` to check and end: all but those known to have ended.
fn entries_to_check(lines: &[ReportedLine]) -> Vec<Tracked> {
    lines
        .iter()
        .filter(|l| !l.ended)
        .map(|l| l.entry.clone())
        .collect()
}

/// Ends the tracked processes that run, dialers first, then ssh children, then the rest, and
/// waits until they are gone. Returns what still runs, or the error of a failed query. A
/// process that cannot be ended ([`try_terminate`]: on Windows one whose creation time is
/// unknown) is logged with the reason and stays in what runs.
pub fn end_in_order(procs: &[Tracked]) -> Result<Vec<Tracked>, String> {
    let rank = |what: &str| match what {
        "demo-dialer" => 0,
        w if w.starts_with("ssh ") => 1,
        _ => 2,
    };
    let mut order = procs.to_vec();
    order.sort_by_key(|t| rank(&t.what));
    for (t, alive) in order.iter().zip(alive_all(&order)) {
        // A failed query counts as running: ending a process that is gone is harmless.
        if alive.unwrap_or(true) {
            log(&format!("ending {t} left by a failed test"));
            terminate(t);
        }
    }
    wait_all_gone(&order, Duration::from_secs(10))
}

impl Drop for Scene {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // A dialer that still runs: its children, before it is ended.
        let dialers: Vec<Tracked> = self
            .tracked
            .iter()
            .filter(|t| t.what == "demo-dialer")
            .cloned()
            .collect();
        for dialer in dialers {
            if is_alive(&dialer).unwrap_or(false) {
                self.track_dialer_children(&dialer);
            }
        }
        self.track_ssh_children();
        let mut left = end_in_order(&self.tracked);
        // With the ssh children gone, the killed dialers' stdout ends; an `ssh-spawned` line
        // still in the pipe shows now.
        let before = self.tracked.len();
        self.track_ssh_children();
        if self.tracked.len() > before {
            left = end_in_order(&self.tracked);
        }
        match &left {
            Ok(left) if left.is_empty() => {}
            other => {
                log(&format!("still running after a failed test: {other:?}"));
                self.log_skipped();
            }
        }
        if let Some(report) = &self.drop_report {
            *report.lock().unwrap_or_else(PoisonError::into_inner) = Some(DropReport {
                tracked: self.tracked.clone(),
                reported: self
                    .dialers
                    .iter()
                    .flat_map(|d| d.reported.iter().cloned())
                    .collect(),
                lines: self
                    .dialers
                    .iter()
                    .flat_map(|d| d.read_lines.iter().cloned())
                    .collect(),
                left,
            });
        }
    }
}

impl Scene {
    pub fn new() -> Self {
        let sshd = SshServer::start();
        let dir = TempDir::new("scene");
        let record = dir.path().join("record.json");
        Self {
            sshd: Some(sshd),
            dir: Some(dir),
            record,
            tracked: Vec::new(),
            dialers: Vec::new(),
            drop_report: None,
            skipped: Vec::new(),
            adopted: Vec::new(),
            finished: false,
        }
    }

    pub fn sshd(&self) -> &SshServer {
        self.sshd.as_ref().expect("the SSH server runs")
    }

    /// Tracks `t` unless the same process (same PID and creation time) is tracked already.
    pub fn track(&mut self, t: Tracked) {
        if !self.tracked.iter().any(|known| known.same_as(&t)) {
            self.tracked.push(t);
        }
    }

    /// Makes `t`, an entry a test made itself from a dialer's `ssh-spawned` line (with the
    /// creation time it read then), the scene's entry for that line, so the scene does not read
    /// the PID's time again when it reads the line later: the test and the scene's cleanup use
    /// the same entry. It goes to the first line read later with its PID and name.
    pub fn adopt_reported(&mut self, t: Tracked) {
        self.adopted.push(t);
    }

    /// The tunnel ssh with `pid` as the scene tracked it from the dialer's `ssh-spawned` line
    /// (with the creation time read then, on Windows). The latest such entry, as a PID that was
    /// reported again names a new process. A test ends a tunnel through this entry, not through
    /// a time read when it ends it, so a process that got the PID in between is left alone.
    pub fn tracked_tunnel(&self, pid: u32) -> Tracked {
        self.tracked
            .iter()
            .rev()
            .find(|t| t.pid == pid && t.what == "ssh tunnel")
            .cloned()
            .unwrap_or_else(|| panic!("the scene tracked no tunnel ssh {pid}: {:?}", self.tracked))
    }

    pub fn start_server(&mut self) -> (Proc, Ready) {
        self.start_server_with(&[])
    }

    /// [`Scene::start_server`] with extra arguments for the server.
    pub fn start_server_with(&mut self, args: &[&str]) -> (Proc, Ready) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_demo-server"));
        command
            .arg("--record")
            .arg(&self.record)
            .args(["--read-timeout-ms", READ_TIMEOUT_MS])
            .args(args);
        let mut server = Proc::spawn("demo-server", command);
        self.track(server.tracked().clone());
        let line = server.expect_prefix("server ready ", LOCAL_STEP);
        let ready = Ready {
            pid: number(&line, "pid"),
            port: number(&line, "port"),
            instance: decoded(&line, "instance"),
        };
        assert_eq!(ready.pid, server.pid(), "the ready line names the process");
        (server, ready)
    }

    pub fn start_dialer(&mut self, record: &Path) -> Proc {
        self.start_dialer_with(record, &[], &[])
    }

    /// [`Scene::start_dialer`] with extra arguments and environment variables for the dialer.
    pub fn start_dialer_with(
        &mut self,
        record: &Path,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Proc {
        let sshd = self.sshd();
        let mut command = Command::new(env!("CARGO_BIN_EXE_demo-dialer"));
        command
            .arg("--destination")
            .arg(sshd.destination())
            .arg("--ssh-port")
            .arg(sshd.port.to_string())
            .arg("--identity")
            .arg(ssh_path(&sshd.identity))
            // The path goes into the remote shell command (`cat`, then `type`), so it keeps
            // the OS's own form; cmd's `type` needs backslashes.
            .arg("--record")
            .arg(record)
            .args(["--read-timeout-ms", READ_TIMEOUT_MS]);
        for option in sshd.client_options() {
            command.arg("--option").arg(option);
        }
        command.args(args).envs(env.iter().copied());
        let mut dialer = Proc::spawn("demo-dialer", command);
        self.track(dialer.tracked().clone());
        let children = dialer.track_children();
        self.dialers.push(DialerTrace {
            transcript: dialer.transcript.clone(),
            read: 0,
            read_lines: Vec::new(),
            reported: Vec::new(),
            children,
        });
        let line = dialer.expect_prefix("dialer pid=", LOCAL_STEP);
        assert_eq!(number::<u32>(&line, "pid"), dialer.pid());
        dialer
    }

    /// The `--ssh-setting` arguments that give a dialer's embedded backend this scene's
    /// configuration files instead of the host's (docs/design/ssh-backends.md "시험 목록"
    /// 내장 백엔드 attach): an SSH folder without a user file, and a system file of its own
    /// (not `embedded.config_file`, which leaves the system file unread like `ssh -F`). The
    /// system file has what Fedora's crypto-policies file has and the upstream tables lack
    /// (the keyword `GSSAPIKexAlgorithms` and the key exchange name `mlkem1024nistp384-sha384`)
    /// in a `Match final all` block like Fedora's, so the attach also shows that they do not
    /// refuse the connection (docs/design/ssh-backends.md "배포판이 더한 지시어").
    pub fn embedded_config_args(&self) -> Vec<String> {
        let dir = self.dir.as_ref().expect("the scene folder").path();
        let ssh_dir = dir.join("embedded-ssh");
        std::fs::create_dir_all(&ssh_dir).expect("the embedded backend's SSH folder");
        let system = dir.join("embedded-ssh_config");
        std::fs::write(
            &system,
            "Match final all\n\tGSSAPIKexAlgorithms gss-curve25519-sha256-,gss-nistp256-sha256-\n\
             \tKexAlgorithms mlkem768x25519-sha256,mlkem1024nistp384-sha384,curve25519-sha256\n\
             \tGSSAPIAuthentication yes\n",
        )
        .expect("the embedded backend's system file");
        vec![
            "--ssh-setting".into(),
            format!("embedded.ssh_dir={}", ssh_dir.display()),
            "--ssh-setting".into(),
            format!("embedded.system_config_file={}", system.display()),
        ]
    }

    /// Waits for the dialer's next `connected` line and returns it. Tracks every ssh child the
    /// dialer reported up to it.
    pub fn connected(&mut self, dialer: &mut Proc) -> String {
        let line = dialer.expect_prefix("dialer connected ", SSH_STEP);
        self.track_ssh_children();
        line
    }

    /// Keeps `lines` (processes a listing did not count as children) for the failure logs.
    fn keep_skipped(&mut self, lines: Vec<String>) {
        for line in lines {
            if !self.skipped.contains(&line) {
                self.skipped.push(line);
            }
        }
    }

    /// Logs what the listings of the dialers' children did not count as children.
    fn log_skipped(&self) {
        for line in &self.skipped {
            log(&format!("not counted as a child of a dialer: {line}"));
        }
    }

    /// Tracks the running children of `dialer` (its ssh children).
    pub fn track_dialer_children(&mut self, dialer: &Tracked) {
        let Children {
            found,
            error,
            skipped,
        } = children_of(dialer);
        self.keep_skipped(skipped);
        for child in found {
            self.track(child.named("ssh child"));
        }
        if let Some(e) = error {
            log(&format!("listing the children of {dialer}: {e}"));
        }
    }

    /// Tracks every ssh child the dialers reported so far, and the children a killed dialer
    /// had.
    pub fn track_ssh_children(&mut self) {
        // Each `ssh-spawned` line is read once, when it is new, and gets an entry of its own
        // (kept per line in `DialerTrace::reported`): the entry a test adopted for it, or the
        // creation time its PID has now (Windows). Of two new lines with the same PID only the
        // later one can be the process under the PID now; the earlier one had ended by then,
        // so it is kept for its line but marked ended: neither checked nor ended.
        let mut new: Vec<(usize, String, u32)> = Vec::new();
        for (index, dialer) in self.dialers.iter_mut().enumerate() {
            let lines = dialer.transcript.lines();
            for line in lines.iter().skip(dialer.read) {
                if line.starts_with("dialer ssh-spawned ") {
                    let role = field(line, "role").unwrap_or("?").to_string();
                    if let Some(pid) = field(line, "pid").and_then(|p| p.parse::<u32>().ok()) {
                        new.push((index, format!("ssh {role}"), pid));
                    }
                }
            }
            dialer.read = lines.len();
            dialer.read_lines = lines;
        }
        let lines: Vec<(String, u32)> = new.iter().map(|(_, w, p)| (w.clone(), *p)).collect();
        let (mut entries, to_learn) = entries_for_lines(&lines, &mut self.adopted);
        let asked: Vec<(String, u32)> = to_learn
            .iter()
            .map(|&n| (new[n].1.clone(), new[n].2))
            .collect();
        for (&n, t) in to_learn.iter().zip(Tracked::learn_all(&asked)) {
            entries[n] = Some(ReportedLine {
                entry: t,
                ended: false,
            });
        }
        let entries: Vec<ReportedLine> = entries
            .into_iter()
            .map(|e| e.expect("every new line got an entry"))
            .collect();
        for t in entries_to_check(&entries) {
            self.track(t);
        }
        for ((index, _, _), line) in new.iter().zip(entries) {
            self.dialers[*index].reported.push(line);
        }
        // After the reported ones, so those keep their role in the name.
        let killed: Vec<Tracked> = self
            .dialers
            .iter()
            .flat_map(|d| d.children.found())
            .collect();
        for child in killed {
            self.track(child.named("ssh child"));
        }
        let skipped: Vec<String> = self
            .dialers
            .iter()
            .flat_map(|d| d.children.skipped())
            .collect();
        self.keep_skipped(skipped);
    }

    /// Ends the dialer with `quit` and checks a clean exit.
    pub fn quit_dialer(&mut self, mut dialer: Proc) {
        self.before_quit(&dialer);
        dialer.send_line("quit");
        let status = dialer.wait_exit(LOCAL_STEP);
        self.after_quit(&dialer, status);
    }

    /// Before the dialer's `quit`: tracks its ssh children (reported and listed).
    pub fn before_quit(&mut self, dialer: &Proc) {
        self.track_ssh_children();
        let Children {
            found,
            error,
            skipped,
        } = children_of(dialer.tracked());
        self.keep_skipped(skipped);
        for child in found {
            self.track(child.named("ssh child"));
        }
        // After tracking what was found, so the drop ends it.
        if let Some(e) = error {
            panic!("listing the children of the dialer: {e}");
        }
    }

    /// After the dialer exited on `quit` with `status`: checks a clean exit and that its ssh
    /// children are gone.
    pub fn after_quit(&mut self, dialer: &Proc, status: std::process::ExitStatus) {
        self.track_ssh_children();
        assert!(
            status.success(),
            "the dialer did not end cleanly: {status}\n{}",
            dialer.transcript.render()
        );
        self.check_ssh_ended_with(dialer);
    }

    /// After the dialer's `quit`, and before the SSH server ends: every ssh child it had is
    /// gone. A dialer that exits while one still runs would leave that ssh, and its sshd
    /// session, behind. Logs what is left (with its parent PID) and the sshd sessions, then
    /// fails.
    pub fn check_ssh_ended_with(&self, dialer: &Proc) {
        let ssh: Vec<Tracked> = self
            .tracked
            .iter()
            .filter(|t| t.what.starts_with("ssh "))
            .cloned()
            .collect();
        let left = wait_all_gone(&ssh, SSH_END_AFTER_QUIT)
            .unwrap_or_else(|e| panic!("checking the dialer's ssh children after quit: {e}"));
        if left.is_empty() {
            return;
        }
        for t in &left {
            log(&format!("left after quit: {}: {}", t.what, describe(t.pid)));
        }
        self.log_skipped();
        log(&format!("sshd sessions: {}", self.sshd().session_listing()));
        let pids: Vec<String> = left.iter().map(|t| t.pid.to_string()).collect();
        panic!(
            "the dialer left ssh {} after quit\n--- demo-dialer transcript ---\n{}",
            pids.join(", "),
            dialer.transcript.render()
        );
    }

    /// Ends the server by closing its stdin (it retires its record) and checks a clean exit.
    pub fn stop_server(mut server: Proc) {
        server.close_stdin();
        let status = server.wait_exit(LOCAL_STEP);
        assert!(
            status.success(),
            "the server did not end cleanly: {status}\n{}",
            server.transcript.render()
        );
    }

    /// Stops the SSH server and checks that no process of the test is left. A failed query
    /// does not cut the check short: every tracked PID is still checked, and what may still
    /// run is ended and checked again, before the test fails. The scene counts as finished
    /// only when that check found all of them gone, so a panic before it (in the SSH server's
    /// stop), or a process still running or not checkable after it, leaves the cleanup to the
    /// drop.
    pub fn finish(mut self) {
        let sshd_pids = self.sshd.take().expect("sshd").stop();
        self.tracked.extend(sshd_pids);
        let GoneCheck { left, errors } = check_all_gone(&self.tracked, Duration::from_secs(15));
        log(&format!(
            "processes left after the test: {} of {} tracked ({}){}",
            left.len(),
            self.tracked.len(),
            self.tracked
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            if errors.is_empty() {
                String::new()
            } else {
                format!("; failed checks: {errors:?}")
            }
        ));
        // What still ran, or could not be checked, is asked to end and checked again.
        let mut to_end = left.clone();
        to_end.extend(errors.iter().map(|(t, _)| t.clone()));
        let mut end_errors = Vec::new();
        for t in &to_end {
            // A process that went between the check and the end command is not a failure.
            if let Err(e) = try_terminate(t)
                && is_alive(t).unwrap_or(true)
            {
                end_errors.push(e);
            }
        }
        let after_end = if to_end.is_empty() {
            GoneCheck {
                left: Vec::new(),
                errors: Vec::new(),
            }
        } else {
            check_all_gone(&to_end, Duration::from_secs(10))
        };
        if !to_end.is_empty() {
            log(&format!(
                "after ending {} of them: {} still run, {} checks failed, {} end commands failed",
                to_end.len(),
                after_end.left.len(),
                after_end.errors.len(),
                end_errors.len()
            ));
        }
        // Finished only when every one of them is known to be gone. Otherwise the failure below
        // leaves the scene unfinished, and its drop ends the tracked processes again in order.
        self.finished = after_end.left.is_empty() && after_end.errors.is_empty();
        assert!(
            errors.is_empty(),
            "checking the processes of the test failed: {errors:?} (ending them: \
             {end_errors:?}; still running after that: {:?}; checks failed after that: {:?})",
            after_end.left,
            after_end.errors
        );
        assert!(
            left.is_empty(),
            "processes left after the test: {left:?} (ending them: {end_errors:?}; \
             still running after that: {:?}; checks failed after that: {:?})",
            after_end.left,
            after_end.errors
        );
        if let Some(dir) = self.dir.take() {
            dir.remove();
        }
    }
}

/// What [`check_all_gone`] found: the PIDs that still ran, and the PIDs whose last query
/// failed with its error (they may run).
pub struct GoneCheck {
    pub left: Vec<Tracked>,
    pub errors: Vec<(Tracked, String)>,
}

/// Waits up to `timeout` until none of `procs` runs, checking each one every round even when
/// the query of another fails.
pub fn check_all_gone(procs: &[Tracked], timeout: Duration) -> GoneCheck {
    let deadline = Instant::now() + timeout;
    loop {
        let mut left = Vec::new();
        let mut errors = Vec::new();
        for (t, alive) in procs.iter().zip(alive_all(procs)) {
            match alive {
                Ok(true) => left.push(t.clone()),
                Ok(false) => {}
                Err(e) => errors.push((t.clone(), e)),
            }
        }
        if (left.is_empty() && errors.is_empty()) || Instant::now() >= deadline {
            return GoneCheck { left, errors };
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Sends `text` and waits for its echo.
pub fn echo(dialer: &mut Proc, text: &str) {
    dialer.send_line(&format!("send {text}"));
    let want = format!("dialer echo {text}");
    dialer.expect(&format!("{want:?}"), LOCAL_STEP, |l| l == want);
}

/// Connects, checks the two PIDs and the snapshot, and echoes once. Returns the tunnel PID.
pub fn connect_and_check(
    scene: &mut Scene,
    server: &mut Proc,
    ready: &Ready,
    dialer: &mut Proc,
) -> u32 {
    let line = scene.connected(dialer);
    assert_eq!(decoded(&line, "instance"), ready.instance, "{line}");
    let tunnel: u32 = number(&line, "tunnel_pid");
    log(&format!(
        "pids server={} dialer={} tunnel_ssh={tunnel} (sshd={})",
        server.pid(),
        dialer.pid(),
        scene.sshd().kind()
    ));
    assert_ne!(server.pid(), dialer.pid(), "two separate processes");
    assert_ne!(tunnel, 0, "the dialer reported its tunnel ssh");
    // The dialer reads the link after it opened what `--channels` asks for, which discovers
    // the record over SSH again, so the snapshot may take as long as an SSH step.
    let control = dialer.expect_prefix("dialer control ", SSH_STEP);
    assert!(
        control.contains(&ready.instance),
        "the snapshot names the server instance: {control}"
    );
    server.expect_prefix("server attached ", LOCAL_STEP);
    echo(dialer, "hello-1");
    tunnel
}

/// The first line of `proc` that starts with `prefix`, waiting for it up to [`SSH_STEP`].
pub fn transcript_line(proc: &Proc, prefix: &str) -> String {
    let deadline = std::time::Instant::now() + SSH_STEP;
    loop {
        if let Some(line) = proc
            .transcript
            .lines()
            .into_iter()
            .find(|l| l.starts_with(prefix))
        {
            return line;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no line {prefix:?} within {SSH_STEP:?}\n{}",
            proc.transcript.render()
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The value of `key=` in `line`, decoded as in `tasty_net_demo::table`.
pub fn decoded(line: &str, key: &str) -> String {
    field(line, key)
        .and_then(decode_value)
        .unwrap_or_else(|| panic!("no {key}= value in {line:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(what: &str, pid: u32) -> (String, u32) {
        (what.to_string(), pid)
    }

    /// One entry per line: of two lines with one PID the earlier is marked ended and only the
    /// later one is read; an adopted entry goes to the first line with its PID and name. An
    /// ended entry is not checked: here its PID is this test's own, which runs, and still it
    /// is not among the entries to check.
    #[test]
    fn each_reported_line_keeps_its_own_entry() {
        let fixed = Tracked {
            what: "ssh tunnel".into(),
            pid: 9,
            created: Some(5000),
        };
        let mut adopted = vec![fixed.clone()];
        let running = std::process::id();
        let lines = [
            line("ssh discovery", running),
            line("ssh tunnel", 9),
            line("ssh tunnel", running),
            line("ssh tunnel", 9),
        ];
        let (entries, to_learn) = entries_for_lines(&lines, &mut adopted);
        assert_eq!(entries.len(), 4);
        let ended = ReportedLine {
            entry: Tracked::pid_only("ssh discovery", running),
            ended: true,
        };
        assert_eq!(entries[0], Some(ended.clone()));
        assert_eq!(
            entries[1],
            Some(ReportedLine {
                entry: fixed,
                ended: false
            })
        );
        assert_eq!(entries[2], None);
        assert_eq!(entries[3], None);
        assert_eq!(to_learn, vec![2, 3]);
        assert!(adopted.is_empty());

        // Checked by PID, the ended entry would count as running (its PID runs).
        assert_eq!(is_alive(&ended.entry), Ok(true));
        let unknown = ReportedLine {
            entry: Tracked::pid_only("ssh tunnel", running),
            ended: false,
        };
        let check = entries_to_check(&[ended, unknown.clone()]);
        assert_eq!(
            check,
            vec![unknown.entry],
            "only the entry of unknown state"
        );
    }
}
