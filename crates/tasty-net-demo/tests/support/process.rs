//! Child processes whose stdout lines a test waits for, and OS-level process checks that work
//! on PIDs the test did not create itself (the dialer's `ssh` children, sshd's session
//! children).

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Writes `line` to stderr directly. The test harness captures `print!`/`eprint!` of passing
/// tests, but the evidence lines (`sshd=`, PIDs) must reach the CI log of a passing test too.
pub fn log(line: &str) {
    let mut err = std::io::stderr().lock();
    let _written = writeln!(err, "[{}] {line}", env!("CARGO_CRATE_NAME")).is_ok();
}

/// The lines a process printed so far, its stderr included, for failure messages.
#[derive(Clone, Default)]
pub struct Transcript(Arc<Mutex<Vec<String>>>);

impl Transcript {
    fn push(&self, line: String) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(line);
    }

    pub fn lines(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn render(&self) -> String {
        self.lines().join("\n")
    }
}

/// The child PIDs a [`Proc`] saw right before it was killed (see [`Proc::track_children`]),
/// and the processes that listing did not count as children ([`Children::skipped`]).
#[derive(Clone, Default)]
pub struct ChildList(Arc<Mutex<ChildRecord>>);

#[derive(Default)]
struct ChildRecord {
    pids: Vec<u32>,
    skipped: Vec<String>,
}

impl ChildList {
    fn add(&self, pids: Vec<u32>, skipped: Vec<String>) {
        let mut list = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for pid in pids {
            if !list.pids.contains(&pid) {
                list.pids.push(pid);
            }
        }
        for line in skipped {
            if !list.skipped.contains(&line) {
                list.skipped.push(line);
            }
        }
    }

    pub fn pids(&self) -> Vec<u32> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pids
            .clone()
    }

    pub fn skipped(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .skipped
            .clone()
    }
}

/// How long a killed process's stdout reader may take to pass the last lines on. A child that
/// shares the killed process's stdout (the tunnel ssh shares the dialer's) keeps the pipe
/// open, so the reader may not end within it.
const OUTPUT_END_LIMIT: Duration = Duration::from_secs(2);

/// A child process with piped stdio. Its stdout lines come through [`Proc::expect`]; stdout
/// and stderr both go to its [`Transcript`]. Dropping it kills and reaps the child.
pub struct Proc {
    pub name: String,
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    pub transcript: Transcript,
    status: Option<ExitStatus>,
    stdout_reader: Option<JoinHandle<()>>,
    children: Option<ChildList>,
}

fn relay(
    name: String,
    from: impl Read + Send + 'static,
    transcript: Transcript,
    tx: Option<mpsc::Sender<String>>,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        for line in BufReader::new(from).lines() {
            let Ok(line) = line else { break };
            match &tx {
                Some(tx) => {
                    transcript.push(line.clone());
                    let _sent = tx.send(line).is_ok();
                }
                None => transcript.push(format!("[{name} stderr] {line}")),
            }
        }
    })
}

impl Proc {
    pub fn spawn(name: &str, mut command: Command) -> Self {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .unwrap_or_else(|e| panic!("starting {name} ({command:?}) failed: {e}"));
        let transcript = Transcript::default();
        let (tx, lines) = mpsc::channel();
        let stdout_reader = relay(
            name.into(),
            child.stdout.take().expect("stdout"),
            transcript.clone(),
            Some(tx),
        );
        // The stderr reader is not joined; the transcript is read for stdout lines.
        drop(relay(
            name.into(),
            child.stderr.take().expect("stderr"),
            transcript.clone(),
            None,
        ));
        let stdin = child.stdin.take();
        Self {
            name: name.into(),
            child,
            stdin,
            lines,
            transcript,
            status: None,
            stdout_reader: Some(stdout_reader),
            children: None,
        }
    }

    /// From now on, [`Proc::kill`] lists the process's children right before it kills it and
    /// keeps their PIDs in the returned list, so children that outlive it can be ended too.
    pub fn track_children(&mut self) -> ChildList {
        self.children.get_or_insert_with(ChildList::default).clone()
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Waits up to `timeout` for the next stdout line that `matches` and returns it. Lines
    /// before it are skipped (they stay in the transcript). Panics with the transcript when
    /// none comes.
    pub fn expect(
        &mut self,
        what: &str,
        timeout: Duration,
        matches: impl Fn(&str) -> bool,
    ) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) if matches(&line) => return line,
                Ok(_) => {}
                Err(RecvTimeoutError::Timeout) => panic!(
                    "{}: no line {what} within {timeout:?}\n--- {} transcript ---\n{}",
                    self.name,
                    self.name,
                    self.transcript.render()
                ),
                Err(RecvTimeoutError::Disconnected) => panic!(
                    "{}: stdout ended before a line {what}\n--- {} transcript ---\n{}",
                    self.name,
                    self.name,
                    self.transcript.render()
                ),
            }
        }
    }

    /// [`Proc::expect`] for a line that starts with `prefix`.
    pub fn expect_prefix(&mut self, prefix: &str, timeout: Duration) -> String {
        self.expect(&format!("starting with {prefix:?}"), timeout, |l| {
            l.starts_with(prefix)
        })
    }

    pub fn send_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("stdin is open");
        writeln!(stdin, "{line}")
            .and_then(|()| stdin.flush())
            .unwrap_or_else(|e| panic!("{}: writing {line:?} to stdin failed: {e}", self.name));
    }

    pub fn close_stdin(&mut self) {
        self.stdin.take();
    }

    /// Waits up to `timeout` for the process to exit. Panics with the transcript otherwise.
    pub fn wait_exit(&mut self, timeout: Duration) -> ExitStatus {
        if let Some(status) = self.status {
            return status;
        }
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().expect("try_wait") {
                self.status = Some(status);
                return status;
            }
            if Instant::now() >= deadline {
                panic!(
                    "{} did not exit within {timeout:?}\n--- {} transcript ---\n{}",
                    self.name,
                    self.name,
                    self.transcript.render()
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Waits up to `timeout` for the end of the process's stdout (the process and every other
    /// holder of the pipe closed it) and for its reader to pass the last line on, so the
    /// transcript holds every stdout line. Panics with the transcript otherwise.
    pub fn wait_stdout_end(&mut self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while self
            .stdout_reader
            .as_ref()
            .is_some_and(|reader| !reader.is_finished())
        {
            if Instant::now() >= deadline {
                panic!(
                    "{}: stdout did not end within {timeout:?}\n--- {} transcript ---\n{}",
                    self.name,
                    self.name,
                    self.transcript.render()
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if let Some(reader) = self.stdout_reader.take() {
            assert!(
                reader.join().is_ok(),
                "the stdout reader of {} panicked",
                self.name
            );
        }
    }

    /// Whether the process has exited, without waiting; reaps it when it has.
    pub fn has_exited(&mut self) -> bool {
        if self.status.is_none() {
            self.status = self.child.try_wait().expect("try_wait");
        }
        self.status.is_some()
    }

    /// Kills the process and reaps it. With [`Proc::track_children`], first lists its
    /// children. Afterwards waits up to [`OUTPUT_END_LIMIT`] for the stdout reader to pass the
    /// last lines to the transcript.
    pub fn kill(&mut self) {
        if self.status.is_none() {
            if let Some(list) = &self.children {
                let Children {
                    pids,
                    error,
                    skipped,
                } = children_of(self.pid());
                list.add(pids, skipped);
                if let Some(e) = error {
                    log(&format!("listing the children of {}: {e}", self.name));
                }
            }
            let _killed = self.child.kill().is_ok();
            self.status = self.child.wait().ok();
            self.join_stdout_reader();
        }
    }

    fn join_stdout_reader(&mut self) {
        let deadline = Instant::now() + OUTPUT_END_LIMIT;
        while self
            .stdout_reader
            .as_ref()
            .is_some_and(|reader| !reader.is_finished())
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        if let Some(reader) = self.stdout_reader.take_if(|reader| reader.is_finished())
            && reader.join().is_err()
        {
            log(&format!("the stdout reader of {} panicked", self.name));
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Ends a process the test did not create: SIGTERM on Unix, `taskkill /F` on Windows.
pub fn terminate(pid: u32) {
    if let Err(e) = try_terminate(pid) {
        log(&e);
    }
}

/// [`terminate`], returning a failed end command (one that did not start, or exited with an
/// error, as for a process that is already gone) as an error.
pub fn try_terminate(pid: u32) -> Result<(), String> {
    #[cfg(unix)]
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    #[cfg(windows)]
    let status = Command::new("taskkill")
        .args(["/F", "/PID", &pid.to_string()])
        .stdout(Stdio::null())
        .status();
    match status {
        Ok(s) if s.success() => Ok(()),
        other => Err(format!("ending pid {pid} failed: {other:?}")),
    }
}

/// Runs a process query command. Returns its exit code and stdout when it ran, its exit code
/// is one of `ok_codes` and `quiet_enough` accepts its stderr; anything else (no start,
/// another code, other stderr output) is an error, so a failed query is never read as "no such
/// process".
fn query(
    mut command: Command,
    ok_codes: &[i32],
    quiet_enough: impl Fn(&str) -> bool,
) -> Result<(i32, String), String> {
    let what = format!("{command:?}");
    let out = command
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{what} did not start: {e}"))?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    match out.status.code() {
        Some(code) if ok_codes.contains(&code) && quiet_enough(&stderr) => {
            Ok((code, String::from_utf8_lossy(&out.stdout).into_owned()))
        }
        _ => Err(format!("{what} failed ({}): {}", out.status, stderr.trim())),
    }
}

/// The stderr of `ps` and `pgrep`: nothing.
#[cfg(unix)]
fn no_stderr(stderr: &str) -> bool {
    stderr.trim().is_empty()
}

/// `tasklist`'s "no match" notice (`INFO: No tasks ...`), which some Windows versions may
/// write to stderr, is not an error; other stderr is.
#[cfg(windows)]
fn only_tasklist_info(stderr: &str) -> bool {
    stderr
        .lines()
        .map(str::trim)
        .all(|l| l.is_empty() || l.starts_with("INFO:"))
}

/// Whether a process with `pid` runs. A Unix zombie does not count: it has ended and only
/// waits for its parent (or init) to reap it. A query that fails is an error.
pub fn is_running(pid: u32) -> Result<bool, String> {
    #[cfg(unix)]
    {
        let mut ps = Command::new("ps");
        ps.args(["-o", "stat=", "-p", &pid.to_string()]);
        // ps exits 1 with no output when no process has the PID.
        let (code, stdout) = query(ps, &[0, 1], no_stderr)?;
        let stat = stdout.trim();
        if code == 1 && !stat.is_empty() {
            return Err(format!("ps -p {pid} exited 1 with output {stat:?}"));
        }
        Ok(!stat.is_empty() && !stat.starts_with('Z'))
    }
    #[cfg(windows)]
    {
        let mut tasklist = Command::new("tasklist");
        tasklist.args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"]);
        // With no match, stdout holds only the INFO notice (or nothing when the notice went
        // to stderr), so it has no quoted PID.
        let (_, stdout) = query(tasklist, &[0], only_tasklist_info)?;
        Ok(stdout.contains(&format!("\"{pid}\"")))
    }
}

/// What [`children_of`] found: the children it saw, and the error of a query that failed on
/// the way. The PIDs found before (or apart from) the error stay in it. `skipped` holds the
/// processes that only named `pid` as their parent, with the reason, for a failure log.
pub struct Children {
    pub pids: Vec<u32>,
    pub error: Option<String>,
    pub skipped: Vec<String>,
}

/// The child PIDs a query listed for one parent, and the listed processes that are not its
/// children (with the reason).
struct Listed {
    pids: Vec<u32>,
    skipped: Vec<String>,
    /// A part of the output that could not be read; the PIDs read apart from it stay.
    error: Option<String>,
}

/// `pgrep -P`: its "no match" (exit 1) is an empty list, its exit 2 or more an error. A Unix
/// parent PID is never stale: an orphan gets a new parent (init or a subreaper).
#[cfg(unix)]
fn list_children(pid: u32) -> Result<Listed, String> {
    let mut pgrep = Command::new("pgrep");
    pgrep.args(["-P", &pid.to_string()]);
    let (_, stdout) = query(pgrep, &[0, 1], no_stderr)?;
    let mut pids = Vec::new();
    let mut error = None;
    for word in stdout.split_whitespace() {
        match word.parse::<u32>() {
            Ok(child) => pids.push(child),
            Err(_) => {
                error.get_or_insert_with(|| format!("unexpected child PID {word:?} of {pid}"));
            }
        }
    }
    Ok(Listed {
        pids,
        skipped: Vec::new(),
        error,
    })
}

/// The processes whose `ParentProcessId` is `pid`, and the process that has `pid` now, with
/// their creation times. Windows keeps a process's `ParentProcessId` after the parent ended,
/// and gives the PID to a new process later, so a process that names `pid` is a child of the
/// process that has `pid` now only when that one runs and was created no later than it
/// (docs/design/testing.md "SSH 통합 시험의 sshd" 알려진 한계).
#[cfg(windows)]
fn list_children(pid: u32) -> Result<Listed, String> {
    // `$ErrorActionPreference = 'Stop'` turns a failed query into exit 1, so the exit code
    // alone tells success. stderr is not read: Windows PowerShell can write progress records
    // there (a module's first load) on a query that worked, and `$ProgressPreference` keeps
    // most of them away. One line `P <creation>` (or `P -` with no such process), then one
    // line `C <pid> <creation> <name>` per process that names `pid` as its parent; a creation
    // time is a UTC file time.
    let mut ps = Command::new("powershell");
    ps.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        &format!(
            "$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'Stop'; \
             $p = Get-CimInstance Win32_Process -Filter 'ProcessId={pid}'; \
             if ($p) {{ 'P ' + $p.CreationDate.ToFileTimeUtc() }} else {{ 'P -' }}; \
             Get-CimInstance Win32_Process -Filter 'ParentProcessId={pid}' | \
             ForEach-Object {{ 'C ' + $_.ProcessId + ' ' + $_.CreationDate.ToFileTimeUtc() + ' ' + $_.Name }}"
        ),
    ]);
    let (_, stdout) = query(ps, &[0], |_| true)?;
    parse_windows_listing(pid, &stdout)
}

/// Reads the output of the Windows query of [`list_children`]. Built on every OS so that its
/// tests run everywhere.
fn parse_windows_listing(pid: u32, stdout: &str) -> Result<Listed, String> {
    let bad = |line: &str| format!("unexpected line {line:?} listing the children of {pid}");
    let mut lines = stdout.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next().ok_or_else(|| bad(""))?;
    let parent: Option<u64> = match first.strip_prefix("P ") {
        Some("-") => None,
        Some(time) => Some(time.parse().map_err(|_| bad(first))?),
        None => return Err(bad(first)),
    };
    let mut listed = Listed {
        pids: Vec::new(),
        skipped: Vec::new(),
        error: None,
    };
    for line in lines {
        let mut words = line.splitn(4, ' ');
        let (Some("C"), Some(child), Some(created)) = (words.next(), words.next(), words.next())
        else {
            return Err(bad(line));
        };
        let child: u32 = child.parse().map_err(|_| bad(line))?;
        let created: u64 = created.parse().map_err(|_| bad(line))?;
        let name = words.next().unwrap_or("?");
        match parent {
            Some(parent) if created >= parent => listed.pids.push(child),
            Some(_) => listed.skipped.push(format!(
                "{child} {name}: created before process {pid}, so its parent was an earlier \
                 process with that PID"
            )),
            None => listed.skipped.push(format!(
                "{child} {name}: no process has PID {pid} now, so its parent has ended"
            )),
        }
    }
    Ok(listed)
}

/// The running children of `pid`. A query that fails is an error. When the state of one
/// child cannot be read, the child stays in the list (it may run) with the error, and the
/// others are still checked. On Windows, a process that names `pid` as its parent but was
/// created before the process that has `pid` now (or names a `pid` no process has) is not a
/// child; it goes to [`Children::skipped`].
pub fn children_of(pid: u32) -> Children {
    let mut found = Children {
        pids: Vec::new(),
        error: None,
        skipped: Vec::new(),
    };
    let listed = match list_children(pid) {
        Ok(listed) => listed,
        Err(e) => {
            found.error = Some(e);
            return found;
        }
    };
    found.error = listed.error;
    found.skipped = listed.skipped;
    for child in listed.pids {
        match is_running(child) {
            Ok(true) => found.pids.push(child),
            Ok(false) => {}
            Err(e) => {
                found.pids.push(child);
                found.error.get_or_insert(e);
            }
        }
    }
    found
}

/// One line about `pid` for a failure log: its PID, parent PID, state and command line (on
/// Windows: PID, parent PID, name, creation time and command line), or what the query said
/// when there is no such process or the query failed.
pub fn describe(pid: u32) -> String {
    #[cfg(unix)]
    let mut command = {
        let mut ps = Command::new("ps");
        ps.args(["-o", "pid=,ppid=,stat=,args=", "-p", &pid.to_string()]);
        ps
    };
    #[cfg(windows)]
    let mut command = {
        let mut ps = Command::new("powershell");
        ps.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "$ProgressPreference = 'SilentlyContinue'; \
                 Get-CimInstance Win32_Process -Filter 'ProcessId={pid}' | \
                 ForEach-Object {{ \"$($_.ProcessId) $($_.ParentProcessId) $($_.Name) \
                 created=$($_.CreationDate.ToUniversalTime().ToString('o')) $($_.CommandLine)\" }}"
            ),
        ]);
        ps
    };
    match command.stdin(Stdio::null()).output() {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if text.is_empty() {
                format!("pid {pid}: no such process ({})", out.status)
            } else {
                text
            }
        }
        Err(e) => format!("pid {pid}: the query did not start: {e}"),
    }
}

/// Waits up to `timeout` until none of `pids` runs. Returns the ones still running, or the
/// error of a query that failed.
pub fn wait_all_gone(
    pids: &[(String, u32)],
    timeout: Duration,
) -> Result<Vec<(String, u32)>, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let mut left = Vec::new();
        for (what, pid) in pids {
            if is_running(*pid)? {
                left.push((what.clone(), *pid));
            }
        }
        if left.is_empty() || Instant::now() >= deadline {
            return Ok(left);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A process that names a PID no process has is the child of an ended process, not of a
    /// later process that gets that PID.
    #[test]
    fn a_listing_without_the_parent_counts_no_child() {
        let listed = parse_windows_listing(
            704,
            "P -\r\nC 716 1000 csrss.exe\r\nC 840 1001 wininit.exe\r\n",
        )
        .expect("parsed");
        assert!(listed.pids.is_empty(), "{:?}", listed.pids);
        assert_eq!(listed.skipped.len(), 2, "{:?}", listed.skipped);
        assert!(listed.skipped[0].starts_with("716 csrss.exe: no process has PID 704"));
    }

    /// Only a process created no earlier than the process that has the PID now is its child.
    #[test]
    fn a_process_older_than_the_parent_is_not_its_child() {
        let listed = parse_windows_listing(
            7052,
            "P 5000\nC 6776 4999 csrss.exe\nC 7524 5000 ssh.exe\nC 2572 6000 ssh.exe\n",
        )
        .expect("parsed");
        assert_eq!(listed.pids, vec![7524, 2572]);
        assert_eq!(listed.skipped.len(), 1, "{:?}", listed.skipped);
        assert!(
            listed.skipped[0].starts_with("6776 csrss.exe: created before process 7052"),
            "{:?}",
            listed.skipped
        );
    }

    /// A parent without children is an empty list; output of another form is an error, not an
    /// empty list.
    #[test]
    fn a_listing_of_another_form_is_an_error() {
        let listed = parse_windows_listing(1, "P 5\n").expect("parsed");
        assert!(listed.pids.is_empty() && listed.skipped.is_empty());
        for bad in [
            "",
            "1234\n",
            "P x\n",
            "P 5\nC 12\n",
            "P 5\nC x 6 a.exe\n",
            "P 5\nD 1 6 a\n",
        ] {
            assert!(parse_windows_listing(1, bad).is_err(), "{bad:?}");
        }
    }

    /// Ends a process by PID when dropped, so a failed assertion leaves no ping behind.
    #[cfg(windows)]
    struct EndOnDrop(u32);

    #[cfg(windows)]
    impl Drop for EndOnDrop {
        fn drop(&mut self) {
            let _ended = try_terminate(self.0).is_ok();
        }
    }

    /// The PIDs of the processes that name `parent` as their parent and are called `name`,
    /// read straight from `ParentProcessId` (what `children_of` read before it compared
    /// creation times).
    #[cfg(windows)]
    fn named_with_parent(parent: u32, name: &str) -> Vec<u32> {
        let mut ps = Command::new("powershell");
        ps.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'Stop'; \
                 (Get-CimInstance Win32_Process -Filter 'ParentProcessId={parent}' | \
                 Where-Object {{ $_.Name -eq '{name}' }}).ProcessId"
            ),
        ]);
        let (_, stdout) = query(ps, &[0], |_| true).expect("the process query");
        stdout
            .split_whitespace()
            .map(|w| w.parse().expect("a PID"))
            .collect()
    }

    /// An orphan keeps the PID of its ended parent as `ParentProcessId`; `children_of` of
    /// that PID does not count it (it is in `skipped`), while a running child of a running
    /// parent is counted.
    #[cfg(windows)]
    #[test]
    fn an_orphan_is_not_a_child_of_its_parents_pid() {
        // cmd starts a ping without waiting for it and exits.
        let mut cmd = Command::new("cmd");
        cmd.args(["/c", "start", "", "/b", "ping", "-n", "60", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut launcher = cmd.spawn().expect("starting cmd");
        let parent = launcher.id();
        assert!(launcher.wait().expect("waiting for cmd").success());
        let orphans = named_with_parent(parent, "PING.EXE");
        let _end: Vec<EndOnDrop> = orphans.iter().map(|p| EndOnDrop(*p)).collect();
        assert_eq!(orphans.len(), 1, "the ping cmd started: {orphans:?}");
        let orphan = orphans[0];
        assert_eq!(is_running(orphan), Ok(true), "the orphan ping runs");

        let found = children_of(parent);
        assert_eq!(found.error, None);
        assert!(!found.pids.contains(&orphan), "{:?}", found.pids);
        assert!(
            found
                .skipped
                .iter()
                .any(|l| l.starts_with(&format!("{orphan} PING.EXE: "))),
            "{:?}",
            found.skipped
        );

        // A child of this test process, which runs, is its child.
        let mut child = Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("starting ping");
        let found = children_of(std::process::id());
        let _killed = child.kill().is_ok();
        let _reaped = child.wait().is_ok();
        assert_eq!(found.error, None);
        assert!(found.pids.contains(&child.id()), "{:?}", found.pids);
    }
}
