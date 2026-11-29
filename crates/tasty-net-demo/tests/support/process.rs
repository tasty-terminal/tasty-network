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
    found: Vec<Tracked>,
    skipped: Vec<String>,
}

impl ChildList {
    fn add(&self, found: Vec<Tracked>, skipped: Vec<String>) {
        let mut list = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for child in found {
            if !list.found.iter().any(|c| c.same_as(&child)) {
                list.found.push(child);
            }
        }
        for line in skipped {
            if !list.skipped.contains(&line) {
                list.skipped.push(line);
            }
        }
    }

    pub fn found(&self) -> Vec<Tracked> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .found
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

/// A process the test tracks: what it is, its PID, and on Windows its creation time (a UTC
/// file time cut to whole microseconds, as `Win32_Process.CreationDate` gives it) when the
/// test could read it. Every check and end command is about this one process: on Windows a
/// later process under the same PID is not taken for it, and a process whose creation time is
/// unknown is checked by PID but never ended (docs/design/testing.md "SSH 통합 시험의 sshd"
/// 알려진 한계). Unix keeps no creation time and checks and ends by PID, as before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tracked {
    pub what: String,
    pub pid: u32,
    pub created: Option<u64>,
}

impl Tracked {
    /// `pid` without a creation time.
    pub fn pid_only(what: &str, pid: u32) -> Self {
        Self {
            what: what.into(),
            pid,
            created: None,
        }
    }

    /// `pid` with the creation time read now (Windows; see [`Tracked::learn_all`]).
    pub fn learn(what: &str, pid: u32) -> Self {
        Self::learn_all(&[(what.to_string(), pid)])
            .pop()
            .unwrap_or_else(|| Self::pid_only(what, pid))
    }

    /// Each of `items` with the creation time its PID has now, read in one query (Windows). A
    /// PID with no process (it ended before the test read it) or a failed query (logged) gets
    /// none. On Unix none gets one.
    pub fn learn_all(items: &[(String, u32)]) -> Vec<Self> {
        let found = items
            .iter()
            .map(|(what, pid)| Self::pid_only(what, *pid))
            .collect::<Vec<_>>();
        #[cfg(windows)]
        let found = with_creation_times(found);
        found
    }

    /// The same process under another name.
    pub fn named(&self, what: &str) -> Self {
        Self {
            what: what.into(),
            ..self.clone()
        }
    }

    /// Whether `other` is the same process (same PID and creation time; on Unix, same PID).
    pub fn same_as(&self, other: &Self) -> bool {
        self.pid == other.pid && self.created == other.created
    }
}

impl std::fmt::Display for Tracked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.what, self.pid)
    }
}

/// `procs` with the creation time each PID has now, in one query; a failed query is logged
/// and leaves them without one.
#[cfg(windows)]
fn with_creation_times(mut procs: Vec<Tracked>) -> Vec<Tracked> {
    if procs.is_empty() {
        return procs;
    }
    let pids: Vec<u32> = procs.iter().map(|t| t.pid).collect();
    match creation_times(&pids) {
        Ok(times) => {
            for t in &mut procs {
                t.created = times.iter().find(|(p, _)| *p == t.pid).map(|(_, c)| *c);
            }
        }
        Err(e) => log(&format!("reading the creation times of {pids:?}: {e}")),
    }
    procs
}

/// The creation times of the running processes of `pids`, in one query.
#[cfg(windows)]
fn creation_times(pids: &[u32]) -> Result<Vec<(u32, u64)>, String> {
    let filter = pids
        .iter()
        .map(|p| format!("ProcessId={p}"))
        .collect::<Vec<_>>()
        .join(" OR ");
    let mut ps = Command::new("powershell");
    ps.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        &format!(
            "$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'Stop'; \
             Get-CimInstance Win32_Process -Filter '{filter}' | \
             ForEach-Object {{ '' + $_.ProcessId + ' ' + $_.CreationDate.ToFileTimeUtc() }}"
        ),
    ]);
    let (_, stdout) = query(ps, &[0], |_| true)?;
    parse_creation_times(&stdout)
}

/// Reads `<pid> <creation>` lines. Built on every OS so that its test runs everywhere.
fn parse_creation_times(stdout: &str) -> Result<Vec<(u32, u64)>, String> {
    let mut found = Vec::new();
    for line in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut words = line.split(' ');
        match (
            words.next().and_then(|w| w.parse().ok()),
            words.next().and_then(|w| w.parse().ok()),
            words.next(),
        ) {
            (Some(pid), Some(created), None) => found.push((pid, created)),
            _ => return Err(format!("unexpected line {line:?} of a creation time query")),
        }
    }
    Ok(found)
}

/// Whether each of `procs` runs, with one query for those whose creation time is known
/// (Windows) and [`is_running`] for the rest.
pub fn alive_all(procs: &[Tracked]) -> Vec<Result<bool, String>> {
    #[cfg(windows)]
    let known: Result<Vec<(u32, u64)>, String> = {
        let pids: Vec<u32> = procs
            .iter()
            .filter(|t| t.created.is_some())
            .map(|t| t.pid)
            .collect();
        if pids.is_empty() {
            Ok(Vec::new())
        } else {
            creation_times(&pids)
        }
    };
    procs
        .iter()
        .map(|t| {
            #[cfg(windows)]
            if let Some(created) = t.created {
                return match &known {
                    Ok(times) => Ok(times.iter().any(|&(p, c)| p == t.pid && c == created)),
                    Err(e) => Err(e.clone()),
                };
            }
            is_running(t.pid)
        })
        .collect()
}

/// Whether the process `t` runs: on Windows with a known creation time, only while a process
/// with that time has the PID.
pub fn is_alive(t: &Tracked) -> Result<bool, String> {
    alive_all(std::slice::from_ref(t))
        .pop()
        .unwrap_or_else(|| Err("no answer".into()))
}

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
    tracked: Tracked,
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
        // The child handle keeps the PID from being reused while it is open, so the creation
        // time read now is this child's.
        let tracked = Tracked::learn(name, child.id());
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
            tracked,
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

    /// This process as a tracked process (named after it).
    pub fn tracked(&self) -> &Tracked {
        &self.tracked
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
                    found,
                    error,
                    skipped,
                } = children_of(&self.tracked);
                list.add(found, skipped);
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

/// Ends a process the test did not create: SIGTERM on Unix, a kill through a handle on
/// Windows ([`try_terminate`]). A failure is logged.
pub fn terminate(t: &Tracked) {
    if let Err(e) = try_terminate(t) {
        log(&e);
    }
}

/// [`terminate`], returning a failed end command as an error. Unix: `kill -TERM <pid>`; an
/// error also when the process is already gone. Windows: only a process whose creation time
/// the test knows is ended, and only when the process that has the PID now has that time; the
/// check and the kill go through one handle to the process, so a process that gets the PID in
/// between is not ended. A process that is gone, or whose PID another process has now, is not
/// ended and the call returns `Ok`. A process whose creation time is unknown is not ended and
/// the call returns an error that says so. Neither waits for the process to go: the callers
/// check that within their own limit (such as [`wait_all_gone`]).
pub fn try_terminate(t: &Tracked) -> Result<(), String> {
    let pid = t.pid;
    #[cfg(unix)]
    {
        let status = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
        match status {
            Ok(s) if s.success() => Ok(()),
            other => Err(format!("ending {t} failed: {other:?}")),
        }
    }
    #[cfg(windows)]
    {
        let Some(created) = t.created else {
            return Err(format!(
                "not ending {t}: its creation time is unknown, so the process that has the PID \
                 now may be another one"
            ));
        };
        // `Handle` opens the process and keeps the handle; `StartTime` and `Kill` then go
        // through it. `StartTime` cut to whole microseconds is `CreationDate`'s value.
        let mut ps = Command::new("powershell");
        ps.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'Stop'; \
                 $p = Get-Process -Id {pid} -ErrorAction SilentlyContinue; \
                 if (-not $p) {{ 'gone' }} else {{ \
                 $null = $p.Handle; $s = $p.StartTime.ToFileTimeUtc(); $s = $s - ($s % 10); \
                 if ($s -ne {created}) {{ 'other' }} else {{ $p.Kill(); 'ended' }} }}"
            ),
        ]);
        let (_, stdout) = query(ps, &[0], |_| true).map_err(|e| format!("ending {t}: {e}"))?;
        match stdout.trim() {
            "ended" | "gone" | "other" => Ok(()),
            other => Err(format!("ending {t}: {other:?}")),
        }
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
/// waits for its parent (or init) to reap it. This looks at the PID only; [`is_alive`] also
/// checks the creation time of an entry that has one. A query that fails is an error.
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
/// the way. The children found before (or apart from) the error stay in it. `skipped` holds
/// the processes that only named the parent's PID as their parent, with the reason, for a
/// failure log.
pub struct Children {
    pub found: Vec<Tracked>,
    pub error: Option<String>,
    pub skipped: Vec<String>,
}

/// The children a query listed for one parent (with their creation times on Windows), the
/// listed processes that are not its children (with the reason), and a part of the output
/// that could not be read (the children read apart from it stay).
struct Listed {
    found: Vec<(u32, Option<u64>)>,
    skipped: Vec<String>,
    error: Option<String>,
}

/// `pgrep -P`: its "no match" (exit 1) is an empty list, its exit 2 or more an error. A Unix
/// parent PID is never stale: an orphan gets a new parent (init or a subreaper).
#[cfg(unix)]
fn list_children(parent: &Tracked, _held: bool) -> Result<Listed, String> {
    let pid = parent.pid;
    let mut pgrep = Command::new("pgrep");
    pgrep.args(["-P", &pid.to_string()]);
    let (_, stdout) = query(pgrep, &[0, 1], no_stderr)?;
    let mut found = Vec::new();
    let mut error = None;
    for word in stdout.split_whitespace() {
        match word.parse::<u32>() {
            Ok(child) => found.push((child, None)),
            Err(_) => {
                error.get_or_insert_with(|| format!("unexpected child PID {word:?} of {pid}"));
            }
        }
    }
    Ok(Listed {
        found,
        skipped: Vec::new(),
        error,
    })
}

/// The processes whose `ParentProcessId` is the parent's PID, and the process that has that
/// PID now, with their creation times; [`sort_children`] decides which are its children.
#[cfg(windows)]
fn list_children(parent: &Tracked, held: bool) -> Result<Listed, String> {
    let pid = parent.pid;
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
    parse_windows_listing(held, parent, &stdout)
}

/// Reads the output of the Windows query of [`list_children`] and sorts it with
/// [`sort_children`]. Built on every OS so that its tests run everywhere.
fn parse_windows_listing(held: bool, parent: &Tracked, stdout: &str) -> Result<Listed, String> {
    let pid = parent.pid;
    let bad = |line: &str| format!("unexpected line {line:?} listing the children of {pid}");
    let mut lines = stdout.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next().ok_or_else(|| bad(""))?;
    let holder: Option<u64> = match first.strip_prefix("P ") {
        Some("-") => None,
        Some(time) => Some(time.parse().map_err(|_| bad(first))?),
        None => return Err(bad(first)),
    };
    let mut listed = Listed {
        found: Vec::new(),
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
        match sort_children(parent, held, holder, created) {
            Ok(()) => listed.found.push((child, Some(created))),
            Err(why) => listed.skipped.push(format!("{child} {name}: {why}")),
        }
    }
    Ok(listed)
}

/// Whether a process created at `created` that names `parent`'s PID as its parent (Windows)
/// is `parent`'s child, given the creation time `holder` of the process that has the PID now
/// (`None`: no process has it). Windows keeps `ParentProcessId` after the parent ended and
/// gives the PID to a new process later, so the creation times decide:
/// - With the parent's creation time known and its PID `held` (the test keeps the parent's
///   process handle, so Windows gives the PID to no other process while it lives, even after
///   the parent ended): a child is created after the parent, and, when another process has the
///   PID now, before that one (later ones are that one's). So the parent's real children count
///   even when the parent ended first.
/// - With the time known and the PID not held: only while the parent itself (the process with
///   its creation time) has the PID now, and a child is created after it. After that parent
///   ended, a later process may have had the PID and ended too, leaving children of its own
///   that name the same PID, so nothing is counted then.
/// - Without the time: only the process that has the PID now can be the parent, and a child
///   is created after it.
///
/// The process creation takes far longer than a microsecond, so a child's time is always
/// later than its parent's; an equal time is not counted.
fn sort_children(
    parent: &Tracked,
    held: bool,
    holder: Option<u64>,
    created: u64,
) -> Result<(), String> {
    let pid = parent.pid;
    match (parent.created, holder) {
        (Some(own), _) if created <= own => Err(format!(
            "created before process {pid} started, so its parent was an earlier process with \
             that PID"
        )),
        (Some(own), now) if !held && now != Some(own) => Err(format!(
            "process {pid} has ended and its PID was not kept, so a later process with that \
             PID may be its parent"
        )),
        (Some(own), Some(now)) if now != own && created >= now => Err(format!(
            "created after a later process got PID {pid}, so it is that process's child"
        )),
        (Some(_), _) => Ok(()),
        (None, Some(now)) if created > now => Ok(()),
        (None, Some(_)) => Err(format!(
            "created before the process that has PID {pid} now, so its parent was an earlier \
             process with that PID"
        )),
        (None, None) => Err(format!(
            "no process has PID {pid} now and its creation time is unknown, so its parent \
             cannot be told"
        )),
    }
}

/// The running children of `parent`, whose process handle the test keeps (a child it started,
/// [`Proc`], or the sshd listener), so its PID goes to no other process while the handle lives:
/// its children count with its creation time even after it ended. A query that fails is an
/// error. When the state of one child cannot be read, the child stays in the list (it may
/// run) with the error, and the others are still checked. On Windows a process that only names
/// the parent's PID goes to [`Children::skipped`] ([`sort_children`]). Each child is named
/// `child`.
pub fn children_of(parent: &Tracked) -> Children {
    list_running_children(parent, true)
}

/// [`children_of`] for a parent whose handle the test does not keep (an sshd session): its
/// children count only while it runs as the same process (same creation time on Windows).
pub fn children_of_unheld(parent: &Tracked) -> Children {
    list_running_children(parent, false)
}

fn list_running_children(parent: &Tracked, held: bool) -> Children {
    let mut found = Children {
        found: Vec::new(),
        error: None,
        skipped: Vec::new(),
    };
    let listed = match list_children(parent, held) {
        Ok(listed) => listed,
        Err(e) => {
            found.error = Some(e);
            return found;
        }
    };
    found.error = listed.error;
    found.skipped = listed.skipped;
    let children: Vec<Tracked> = listed
        .found
        .into_iter()
        .map(|(pid, created)| Tracked {
            what: "child".into(),
            pid,
            created,
        })
        .collect();
    for (child, alive) in children.iter().zip(alive_all(&children)) {
        match alive {
            Ok(true) => found.found.push(child.clone()),
            Ok(false) => {}
            Err(e) => {
                found.found.push(child.clone());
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

/// Waits up to `timeout` until none of `procs` runs ([`alive_all`]). Returns the ones still
/// running, or the error of a query that failed.
pub fn wait_all_gone(procs: &[Tracked], timeout: Duration) -> Result<Vec<Tracked>, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let mut left = Vec::new();
        for (t, alive) in procs.iter().zip(alive_all(procs)) {
            if alive? {
                left.push(t.clone());
            }
        }
        if left.is_empty() || Instant::now() >= deadline {
            return Ok(left);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn with_time(pid: u32, created: u64) -> Tracked {
        Tracked {
            what: "parent".into(),
            pid,
            created: Some(created),
        }
    }

    fn found_pids(listed: &Listed) -> Vec<u32> {
        listed.found.iter().map(|(pid, _)| *pid).collect()
    }

    /// Without the parent's creation time, a process that names a PID no process has is not
    /// counted: it may be the child of any earlier process with that PID.
    #[test]
    fn a_listing_without_the_parent_counts_no_child() {
        let listed = parse_windows_listing(
            true,
            &Tracked::pid_only("dialer", 704),
            "P -\r\nC 716 1000 csrss.exe\r\nC 840 1001 wininit.exe\r\n",
        )
        .expect("parsed");
        assert!(listed.found.is_empty(), "{:?}", listed.found);
        assert_eq!(listed.skipped.len(), 2, "{:?}", listed.skipped);
        assert!(listed.skipped[0].starts_with("716 csrss.exe: no process has PID 704"));
    }

    /// Without the parent's creation time, only a process created after the process that has
    /// the PID now is its child; one created at the same time or before is not.
    #[test]
    fn a_process_older_than_the_parent_is_not_its_child() {
        let listed = parse_windows_listing(
            true,
            &Tracked::pid_only("dialer", 7052),
            "P 5000\nC 6776 4990 csrss.exe\nC 6777 5000 a.exe\nC 7524 5010 ssh.exe\nC 2572 6000 ssh.exe\n",
        )
        .expect("parsed");
        assert_eq!(found_pids(&listed), vec![7524, 2572]);
        assert_eq!(listed.found[0], (7524, Some(5010)));
        assert_eq!(listed.skipped.len(), 2, "{:?}", listed.skipped);
        assert!(
            listed.skipped[0].starts_with("6776 csrss.exe: created before the process that has"),
            "{:?}",
            listed.skipped
        );
    }

    /// With the parent's creation time, its children count after it ended (no process has
    /// the PID): a listener's sessions are still found when the listener went first.
    #[test]
    fn the_children_of_a_parent_that_ended_still_count() {
        let listed = parse_windows_listing(
            true,
            &with_time(3304, 5000),
            "P -\nC 5116 4990 Taskmgr.exe\nC 5120 5100 sshd.exe\n",
        )
        .expect("parsed");
        assert_eq!(found_pids(&listed), vec![5120]);
        assert!(
            listed.skipped[0].starts_with("5116 Taskmgr.exe: created before process 3304"),
            "{:?}",
            listed.skipped
        );
    }

    /// With the parent's creation time and another process under its PID now, the parent's
    /// children are those created after it and before that process; later ones are that
    /// process's.
    #[test]
    fn a_later_process_under_the_pid_keeps_its_own_children() {
        let listed = parse_windows_listing(
            true,
            &with_time(3304, 5000),
            "P 7000\nC 1 4000 old.exe\nC 2 6000 ours.exe\nC 3 7100 theirs.exe\n",
        )
        .expect("parsed");
        assert_eq!(found_pids(&listed), vec![2]);
        assert_eq!(listed.skipped.len(), 2, "{:?}", listed.skipped);
        assert!(
            listed.skipped[1].starts_with("3 theirs.exe: created after a later process"),
            "{:?}",
            listed.skipped
        );
        // The parent itself under its PID: every later child is its own.
        let listed =
            parse_windows_listing(true, &with_time(3304, 5000), "P 5000\nC 3 7100 a.exe\n")
                .expect("parsed");
        assert_eq!(found_pids(&listed), vec![3]);
    }

    /// A parent whose PID the test does not keep (an sshd session) has children only while it
    /// runs as itself. After it ended, a later process may have had its PID and left children
    /// that name it; those are not counted, whatever their creation time.
    #[test]
    fn the_children_of_an_unheld_parent_count_only_while_it_runs() {
        let session = with_time(3304, 5000);
        let ended =
            parse_windows_listing(false, &session, "P -\nC 5120 5100 sshd.exe\n").expect("parsed");
        assert!(ended.found.is_empty(), "{:?}", ended.found);
        assert!(
            ended.skipped[0].starts_with("5120 sshd.exe: process 3304 has ended"),
            "{:?}",
            ended.skipped
        );
        // A later process under the PID now: an earlier child of another process that had the
        // PID between the two is not counted either.
        let reused =
            parse_windows_listing(false, &session, "P 7000\nC 2 6000 other.exe\n").expect("parsed");
        assert!(reused.found.is_empty(), "{:?}", reused.found);
        assert_eq!(reused.skipped.len(), 1, "{:?}", reused.skipped);
        // The session itself under its PID: its later children count, earlier ones do not.
        let running = parse_windows_listing(
            false,
            &session,
            "P 5000\nC 6 4000 old.exe\nC 3 7100 ssh.exe\n",
        )
        .expect("parsed");
        assert_eq!(found_pids(&running), vec![3]);
        assert_eq!(running.skipped.len(), 1, "{:?}", running.skipped);
    }

    /// A parent without children is an empty list; output of another form is an error, not an
    /// empty list.
    #[test]
    fn a_listing_of_another_form_is_an_error() {
        let parent = Tracked::pid_only("parent", 1);
        let listed = parse_windows_listing(true, &parent, "P 5\n").expect("parsed");
        assert!(listed.found.is_empty() && listed.skipped.is_empty());
        for bad in [
            "",
            "1234\n",
            "P x\n",
            "P 5\nC 12\n",
            "P 5\nC x 6 a.exe\n",
            "P 5\nD 1 6 a\n",
        ] {
            assert!(
                parse_windows_listing(true, &parent, bad).is_err(),
                "{bad:?}"
            );
        }
    }

    /// Creation time lines are `<pid> <time>`; anything else is an error.
    #[test]
    fn creation_times_are_read_or_refused() {
        assert_eq!(
            parse_creation_times("12 345\r\n\r\n7 8\n"),
            Ok(vec![(12, 345), (7, 8)])
        );
        assert_eq!(parse_creation_times(""), Ok(Vec::new()));
        for bad in ["12", "12 x", "12 3 4", "x 3"] {
            assert!(parse_creation_times(bad).is_err(), "{bad:?}");
        }
    }

    /// Two entries are the same process only with the same PID and creation time.
    #[test]
    fn a_pid_with_another_creation_time_is_another_process() {
        let a = with_time(716, 5000);
        assert!(a.same_as(&a.named("ssh child")));
        assert!(!a.same_as(&with_time(716, 6000)));
        assert!(!a.same_as(&Tracked::pid_only("x", 716)));
        assert!(Tracked::pid_only("x", 716).same_as(&Tracked::pid_only("y", 716)));
    }

    /// Ends a process when dropped, through its identity, so a failed assertion leaves no
    /// ping behind.
    #[cfg(windows)]
    pub(crate) struct EndOnDrop(pub(crate) Tracked);

    #[cfg(windows)]
    impl Drop for EndOnDrop {
        fn drop(&mut self) {
            let _ended = try_terminate(&self.0).is_ok();
        }
    }

    /// The PIDs of the processes that name `parent` as their parent and whose command line
    /// has `mark`, read straight from `ParentProcessId`.
    #[cfg(windows)]
    fn marked_with_parent(parent: u32, mark: &str) -> Vec<u32> {
        let mut ps = Command::new("powershell");
        ps.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "$ProgressPreference = 'SilentlyContinue'; $ErrorActionPreference = 'Stop'; \
                 (Get-CimInstance Win32_Process -Filter 'ParentProcessId={parent}' | \
                 Where-Object {{ $_.CommandLine -like '*{mark}*' }}).ProcessId"
            ),
        ]);
        let (_, stdout) = query(ps, &[0], |_| true).expect("the process query");
        stdout
            .split_whitespace()
            .map(|w| w.parse().expect("a PID"))
            .collect()
    }

    /// A cmd that starts a ping without waiting for it (`-n <count>` marks it), then waits for
    /// a line on its stdin (`set /p`), which the test closes once it read the cmd's creation
    /// time and found the ping, so the cmd exits only then. Returns the cmd as a tracked process
    /// (read while it ran) after it exited, and the ping it left.
    #[cfg(windows)]
    pub(crate) fn orphan_of_an_ended_cmd(count: u32) -> (Child, Tracked, Tracked) {
        let mut cmd = Command::new("cmd");
        cmd.args([
            "/c",
            "start",
            "",
            "/b",
            "ping",
            "-n",
            &count.to_string(),
            "127.0.0.1",
            "&",
            "set",
            "/p",
            "_=",
            "&",
            "exit",
            "0",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        let mut launcher = cmd.spawn().expect("starting cmd");
        let parent = Tracked::learn("cmd", launcher.id());
        assert!(parent.created.is_some(), "the cmd's creation time was read");
        let mark = format!("-n {count} ");
        // `start /b` returns before the ping may be listed: wait for it, bounded.
        let deadline = Instant::now() + Duration::from_secs(10);
        let orphans = loop {
            let found = marked_with_parent(parent.pid, &mark);
            if !found.is_empty() || Instant::now() >= deadline {
                break found;
            }
            std::thread::sleep(Duration::from_millis(200));
        };
        assert_eq!(orphans.len(), 1, "the ping cmd started: {orphans:?}");
        let orphan = Tracked::learn("ping", orphans[0]);
        // End of input: `set /p` returns and the cmd exits.
        drop(launcher.stdin.take());
        assert!(launcher.wait().expect("waiting for cmd").success());
        (launcher, parent, orphan)
    }

    /// An orphan keeps the PID of its ended parent as `ParentProcessId`. Without the parent's
    /// creation time it is not counted (it is in `skipped`); with it, it is the parent's child.
    #[cfg(windows)]
    #[test]
    fn an_orphan_counts_only_with_its_parents_creation_time() {
        let (_launcher, parent, orphan) = orphan_of_an_ended_cmd(61);
        let _end = EndOnDrop(orphan.clone());
        assert_eq!(is_alive(&orphan), Ok(true), "the orphan ping runs");

        let unknown = children_of(&Tracked::pid_only("cmd", parent.pid));
        assert_eq!(unknown.error, None);
        assert!(
            !unknown.found.iter().any(|c| c.pid == orphan.pid),
            "{:?}",
            unknown.found
        );
        assert!(
            unknown
                .skipped
                .iter()
                .any(|l| l.starts_with(&format!("{} PING.EXE: ", orphan.pid))),
            "{:?}",
            unknown.skipped
        );

        let known = children_of(&parent);
        assert_eq!(known.error, None);
        assert!(
            known.found.iter().any(|c| c.same_as(&orphan)),
            "{:?} (skipped: {:?})",
            known.found,
            known.skipped
        );
    }

    /// A PID that another process (another creation time) has is gone for the checks, and the
    /// end command leaves that process alone; a process whose creation time is unknown is not
    /// ended; the process itself is ended.
    #[cfg(windows)]
    #[test]
    fn only_the_tracked_process_itself_is_ended() {
        let mut child = Command::new("ping")
            .args(["-n", "62", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("starting ping");
        let own = Tracked::learn("ping", child.id());
        let _end = EndOnDrop(own.clone());
        let created = own.created.expect("the ping's creation time was read");
        assert_eq!(is_alive(&own), Ok(true));

        // As if a tracked process had ended and this ping had got its PID later.
        let earlier = with_time(own.pid, created - 10);
        assert_eq!(is_alive(&earlier), Ok(false));
        assert_eq!(try_terminate(&earlier), Ok(()));
        assert!(child.try_wait().expect("try_wait").is_none(), "not ended");

        let unknown = Tracked::pid_only("ping", own.pid);
        assert!(try_terminate(&unknown).is_err());
        assert!(child.try_wait().expect("try_wait").is_none(), "not ended");

        assert_eq!(try_terminate(&own), Ok(()));
        let status = child.wait().expect("wait");
        assert!(!status.success(), "ended by the kill: {status}");
        assert_eq!(is_alive(&own), Ok(false));
    }
}
