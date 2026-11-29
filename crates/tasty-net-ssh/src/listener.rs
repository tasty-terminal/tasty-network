//! Whether nothing listens on the remote port behind a tunnel.
//!
//! `ssh -L` opens the local listener first, so the tunnel comes up even if the remote port is
//! empty. That shows only at the first connection: ssh cannot open the channel, writes
//! `channel N: open failed: connect failed: <remote reason>` to stderr, and closes the local
//! connection. Locally that looks like EOF (Linux, macOS) or a reset (Windows os error 10054).
//!
//! Both signals are needed. The `open failed: connect failed` part of the stderr line is the
//! fixed text the ssh client writes for the channel refusal code (SSH2_OPEN_CONNECT_FAILED),
//! independent of OS and locale. The reason after it (`Connection refused` and so on) comes
//! from the remote OS and is not read. The forward target is the remote loopback, so a failed
//! connect means no process accepts on that port. A listener that answers oddly writes no such
//! line and is not judged absent.

use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::io;
#[cfg(feature = "system-ssh")]
use std::io::{Read, Write};
use std::net::SocketAddr;
#[cfg(feature = "system-ssh")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::settings::SshSettings;

/// How long to wait after a failure for the stderr line (`tunnel.verdict_grace`), and how often
/// to look meanwhile (`tunnel.verdict_poll`). ssh writes the refusal line and then closes the
/// local connection, but the caller can see the failure before the relay thread has handled the
/// line.
#[derive(Clone, Copy, Debug)]
pub(crate) struct VerdictTiming {
    grace: Duration,
    poll: Duration,
}

impl VerdictTiming {
    pub(crate) fn new(settings: &SshSettings) -> Self {
        Self {
            grace: settings.verdict_grace(),
            poll: settings.verdict_poll(),
        }
    }
}

/// Whether an ssh stderr line reports a channel that could not open because the connect to the
/// remote port failed.
#[cfg(feature = "system-ssh")]
pub(crate) fn is_channel_connect_failure(line: &str) -> bool {
    line.trim_start().starts_with("channel ") && line.contains("open failed: connect failed")
}

/// Whether an ssh stderr line says this ssh does not know the `ForkAfterAuthentication` option
/// (OpenSSH before 8.7: `command-line: line 0: Bad configuration option: forkafterauthentication`).
/// The option name must end there: a newer ssh refusing a longer name that starts the same
/// (`forkafterauthenticationextra`) is a different error.
#[cfg(feature = "system-ssh")]
pub(crate) fn is_fork_option_refusal(line: &str) -> bool {
    const REFUSAL: &str = "bad configuration option: forkafterauthentication";
    let line = line.to_ascii_lowercase();
    line.find(REFUSAL).is_some_and(|at| {
        line[at + REFUSAL.len()..]
            .chars()
            .next()
            .is_none_or(char::is_whitespace)
    })
}

/// The line ssh at `-v` writes once it set up its forwards and runs its session loop
/// (`ssh_session2` calls `ssh_init_forwarding` and then `client_loop`, which writes it). The
/// same text in OpenSSH 7.6p1, 8.2p1, 9.6p1, 10.5p1 and OpenSSH for Windows 9.5p2.
///
/// The line alone does not say which ssh wrote it: the ssh of a `ProxyJump` hop gets the
/// tunnel's `-v` and its stderr, and writes the line from its own session loop before the
/// tunnel's ssh authenticated to the target. The tunnel counts it only after
/// [`forwarding_listening_line`] of its own local port ([`LineScanner`]).
#[cfg(feature = "system-ssh")]
pub(crate) const FORWARDING_READY_LINE: &str = "debug1: Entering interactive session.";

/// The line ssh at `-v` writes for a `-L` forward on `127.0.0.1:<local_port>` right before it
/// binds that port (`channel_setup_fwd_listener_tcpip`), in the same OpenSSH versions as
/// [`FORWARDING_READY_LINE`]. A hop ssh has no `-L` and writes none. The bind comes after the
/// line, so the line alone is no readiness either; the tunnel forces
/// `ExitOnForwardFailure=yes`, so an ssh that wrote it and could not bind ends before its
/// [`FORWARDING_READY_LINE`].
#[cfg(feature = "system-ssh")]
pub(crate) fn forwarding_listening_line(local_port: u16) -> String {
    format!("debug1: Local forwarding listening on 127.0.0.1 port {local_port}.")
}

/// How ssh at `-v` starts its debug lines. The tunnel child runs with `-v` for
/// [`FORWARDING_READY_LINE`]. The relay reads its debug lines only to judge them and passes
/// them on nowhere, neither to the stderr it writes to nor to tracing: many of them carry text
/// the server chose (its version banner, its SSH debug messages, the type of a global request
/// it sent), which could be the connection token, and the token is never logged
/// (docs/design/threat-model.md T1).
#[cfg(feature = "system-ssh")]
const DEBUG_LINE_PREFIX: &[u8] = b"debug1: ";

/// What the stderr relay of one tunnel marked.
#[derive(Debug, Default)]
pub(crate) struct StderrMarks {
    /// How many channel connect failure lines came ([`is_channel_connect_failure`]). A count,
    /// so the marks of a tunnel keep the same size however long it lives.
    connect_failures: AtomicU64,
    /// The verdicts of an embedded tunnel waiting for their local connection ([`Claims`]).
    claims: Mutex<Claims>,
    /// ssh refused `ForkAfterAuthentication` ([`is_fork_option_refusal`]).
    #[cfg(feature = "system-ssh")]
    pub(crate) fork_option_refused: AtomicBool,
    /// ssh wrote [`FORWARDING_READY_LINE`] after [`forwarding_listening_line`] of the tunnel's
    /// local port: its forward listens there.
    #[cfg(feature = "system-ssh")]
    pub(crate) forwarding_ready: AtomicBool,
}

impl StderrMarks {
    /// Records a channel connect failure line.
    pub(crate) fn record_connect_failure(&self) {
        self.connect_failures.fetch_add(1, Ordering::AcqRel);
    }

    /// How many channel connect failure lines came so far.
    pub(crate) fn connect_failures(&self) -> u64 {
        self.connect_failures.load(Ordering::Acquire)
    }

    fn claims(&self) -> std::sync::MutexGuard<'_, Claims> {
        self.claims
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The marks of an embedded tunnel, which knows each local connection's channel: a verdict
    /// that names its connection is judged by that connection's channel alone.
    #[cfg(any(test, feature = "embedded-ssh"))]
    pub(crate) fn per_connection() -> Self {
        let marks = Self::default();
        marks.claims().per_connection = true;
        marks
    }

    /// The local connection from `peer` the tunnel accepted: its slot. A verdict that named
    /// `peer` before the connection was made ([`ListenerVerdict::for_local`]) shares it; a
    /// connection no verdict named gets a slot no verdict sees. The tunnel calls
    /// [`Self::release`] when the connection has ended.
    #[cfg(any(test, feature = "embedded-ssh"))]
    pub(crate) fn accept(&self, peer: SocketAddr) -> Arc<ChannelSlot> {
        let mut c = self.claims();
        c.forget_dropped();
        c.waiting
            .remove(&peer)
            .and_then(|slot| slot.upgrade())
            .unwrap_or_default()
    }

    /// The local connection from `peer` has ended (both sides closed). A verdict still waiting
    /// for `peer` named it while that connection was open, which is not before its own
    /// connection: it is dropped, so that verdict knows nothing (no code, no absent listener)
    /// and does not meet the next connection from the address.
    #[cfg(any(test, feature = "embedded-ssh"))]
    pub(crate) fn release(&self, peer: SocketAddr) {
        self.claims().waiting.remove(&peer);
    }

    /// The live verdicts waiting for their connection.
    #[cfg(test)]
    pub(crate) fn kept(&self) -> usize {
        let mut c = self.claims();
        c.forget_dropped();
        c.waiting.len()
    }

    /// The slot of the next connection from `local` the tunnel accepts.
    fn claim(&self, local: SocketAddr) -> Option<Arc<ChannelSlot>> {
        let mut c = self.claims();
        if !c.per_connection {
            return None;
        }
        c.forget_dropped();
        let slot = Arc::new(ChannelSlot::default());
        c.waiting.insert(local, Arc::downgrade(&slot));
        Some(slot)
    }
}

impl Claims {
    /// Drops the claims whose verdicts are gone.
    fn forget_dropped(&mut self) {
        self.waiting.retain(|_, slot| slot.upgrade().is_some());
    }
}

/// The verdicts of an embedded tunnel that named the local address of their connection
/// before connecting, so a verdict meets only the connection made after it named the address
/// (docs/design/ssh-backends.md "리스너 판정"). An earlier connection from the same address,
/// still open in the tunnel or not, is another one.
///
/// What is kept is bounded by the live verdicts, not by the connections a tunnel has
/// forwarded: the accept of its connection takes a claim, the end of a connection from the
/// same address drops it, a claim is dropped when its verdict is, and one is kept per address.
/// A connection no verdict named leaves nothing.
#[derive(Debug, Default)]
struct Claims {
    /// The marks know each connection's channel (an embedded tunnel).
    per_connection: bool,
    /// Verdicts whose connection the tunnel has not accepted yet, by its local address: the
    /// slot the verdict holds.
    waiting: HashMap<SocketAddr, std::sync::Weak<ChannelSlot>>,
}

/// How the server answered the channel open of one local connection, if it refused it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChannelRefusal {
    /// `SSH_OPEN_CONNECT_FAILED` (reason 2): nothing listens on the remote port.
    ConnectFailed,
    /// Another reason code. Only the embedded tunnel refuses with one.
    #[cfg_attr(not(any(test, feature = "embedded-ssh")), allow(dead_code))]
    Other(u32),
}

/// What became of the tunnel channel of one local connection. The tunnel writes the refusal
/// before it closes the local connection.
#[derive(Debug, Default)]
pub(crate) struct ChannelSlot {
    refusal: Mutex<Option<ChannelRefusal>>,
}

impl ChannelSlot {
    #[cfg(any(test, feature = "embedded-ssh"))]
    pub(crate) fn refuse(&self, refusal: ChannelRefusal) {
        *self
            .refusal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(refusal);
    }

    fn refusal(&self) -> Option<ChannelRefusal> {
        *self
            .refusal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Whether an I/O error kind means the connection ended without an answer.
fn is_dropped_kind(kind: io::ErrorKind) -> bool {
    use io::ErrorKind as K;
    matches!(
        kind,
        K::UnexpectedEof | K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe
    )
}

/// Whether `error` or one of its `source()` causes is an [`io::Error`] for a dropped connection
/// (EOF, reset, abort, broken pipe). An `anyhow::Error` can be passed as `&*error`.
pub fn is_dropped_connection(error: &(dyn Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(e) = cause {
        if let Some(io) = e.downcast_ref::<io::Error>()
            && is_dropped_kind(io.kind())
        {
            return true;
        }
        cause = e.source();
    }
    false
}

/// Two signals decide that the listener is absent: the connection dropped, and ssh reported a
/// channel connect failure.
pub(crate) fn listener_absent(channel_connect_failed: bool, connection_dropped: bool) -> bool {
    channel_connect_failed && connection_dropped
}

/// The error for a connection that closed without an answer. [`is_dropped_connection`]
/// recognizes it.
pub fn connection_closed_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, message.into())
}

/// Collects stderr bytes into lines and looks for the channel connect failure line.
#[cfg(feature = "system-ssh")]
struct LineScanner {
    line: Vec<u8>,
    /// A line longer than this loses its tail (`tunnel.stderr_max_line`). The lines to judge
    /// are short.
    max_line: usize,
    /// The current line lost bytes past `max_line`.
    truncated: bool,
    /// A `\r` was read and not yet kept: it ends the line if `\n` follows (CRLF), so it does
    /// not count toward the line's length.
    pending_cr: bool,
    /// [`forwarding_listening_line`] of the tunnel's local port.
    listening_line: String,
    /// That line came, so a [`FORWARDING_READY_LINE`] after it is this ssh's.
    listening_seen: bool,
}

#[cfg(feature = "system-ssh")]
impl LineScanner {
    fn new(max_line: usize, local_port: u16) -> Self {
        Self {
            line: Vec::new(),
            max_line,
            truncated: false,
            pending_cr: false,
            listening_line: forwarding_listening_line(local_port),
            listening_seen: false,
        }
    }

    fn feed(&mut self, bytes: &[u8], seen: &StderrMarks) {
        for &b in bytes {
            if b == b'\n' {
                self.finish_line(seen);
                continue;
            }
            if std::mem::take(&mut self.pending_cr) {
                self.keep(b'\r');
            }
            if b == b'\r' {
                self.pending_cr = true;
            } else {
                self.keep(b);
            }
        }
    }

    fn keep(&mut self, b: u8) {
        if self.line.len() < self.max_line {
            self.line.push(b);
        } else {
            self.truncated = true;
        }
    }

    fn finish_line(&mut self, seen: &StderrMarks) {
        let line = String::from_utf8_lossy(&self.line);
        if is_channel_connect_failure(&line) {
            seen.record_connect_failure();
        }
        // A cut line could end right after `forkafterauthentication` while ssh wrote a longer
        // name; the exact-name check needs the whole line.
        if !self.truncated && is_fork_option_refusal(&line) {
            seen.fork_option_refused.store(true, Ordering::Release);
        }
        // Exact lines: the scanner already dropped the CR of a CRLF end. A ready line counts
        // only after this tunnel's listening line; one before it is another ssh's (a hop's)
        // or not ssh's at all.
        if !self.truncated {
            if line == self.listening_line.as_str() {
                self.listening_seen = true;
            } else if self.listening_seen && line == FORWARDING_READY_LINE {
                seen.forwarding_ready.store(true, Ordering::Release);
            }
        }
        self.line.clear();
        self.truncated = false;
        self.pending_cr = false;
    }
}

/// Decides for each stderr line whether the relay passes it on: a line that starts with
/// [`DEBUG_LINE_PREFIX`] does not pass (it goes nowhere, not to tracing either), every other
/// line passes unchanged. A line's bytes
/// wait only until its first bytes decide it (or it ends), so a line of any length passes
/// without being held whole.
#[cfg(feature = "system-ssh")]
#[derive(Default)]
struct DebugLineFilter {
    /// The current line's first bytes while they do not decide it yet.
    head: Vec<u8>,
    /// Whether the current line passes, once its first bytes decided it.
    passes: Option<bool>,
}

#[cfg(feature = "system-ssh")]
impl DebugLineFilter {
    /// Appends to `out` the bytes of `bytes` that pass, in order.
    fn filter(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        for &b in bytes {
            match self.passes {
                Some(passes) => {
                    if passes {
                        out.push(b);
                    }
                }
                None => {
                    self.head.push(b);
                    if b != b'\n' && self.head.len() < DEBUG_LINE_PREFIX.len() {
                        continue;
                    }
                    let passes = !self.head.starts_with(DEBUG_LINE_PREFIX);
                    if passes {
                        out.append(&mut self.head);
                    }
                    self.head.clear();
                    self.passes = Some(passes);
                }
            }
            if b == b'\n' {
                self.passes = None;
            }
        }
    }

    /// Appends to `out` what is left when stderr closes: a last line too short to be decided
    /// is not a debug line.
    fn finish(&mut self, out: &mut Vec<u8>) {
        out.append(&mut self.head);
    }
}

/// The sizes the stderr relay of a tunnel works with, from its launcher's settings.
#[cfg(feature = "system-ssh")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct RelayLimits {
    /// Lines are judged up to this many bytes (`tunnel.stderr_max_line`).
    pub(crate) max_line: usize,
    /// At most this many bytes wait to be passed on (`tunnel.stderr_relay_buffer`).
    pub(crate) buffer: usize,
}

#[cfg(feature = "system-ssh")]
impl RelayLimits {
    pub(crate) fn new(settings: &SshSettings) -> Self {
        Self {
            max_line: settings.stderr_max_line(),
            buffer: settings.stderr_relay_buffer(),
        }
    }
}

/// Passes the tunnel ssh's stderr on and marks its lines. ssh's debug lines (the tunnel runs
/// ssh with `-v`) are only judged and go nowhere, not to tracing either
/// ([`DEBUG_LINE_PREFIX`]); every other line passes unchanged. It
/// reads until stderr closes (ssh exits), and judges lines up to `limits.max_line` bytes; the
/// ready line counts after the listening line of `local_port`.
///
/// Reading never waits for the stderr it passes on to (the app's, which may be a full pipe
/// nobody reads): a writer thread writes what `sink` makes, and the bytes wait in a queue of at
/// most `limits.buffer` bytes. Bytes past that are dropped, the first time with a debug event.
/// Reading goes on if the writer fails, and the bytes are dropped from then on; if reading
/// stopped, ssh would block on the pipe. Once stderr closes this waits for the writer to pass
/// on what is queued, so an early exit's last lines come before its error
/// (`tunnel.stderr_drain_limit` bounds that wait for the caller, not this thread).
#[cfg(feature = "system-ssh")]
pub(crate) fn relay_stderr<W: Write + 'static>(
    mut from: impl Read,
    sink: impl FnOnce() -> W + Send + 'static,
    seen: &StderrMarks,
    limits: RelayLimits,
    local_port: u16,
) {
    let queue = Arc::new(RelayQueue::default());
    let writer = {
        let queue = Arc::clone(&queue);
        std::thread::Builder::new()
            .name("ssh-tunnel-stderr-out".into())
            .spawn(move || queue.write_all_to(sink()))
            .map_err(|e| tracing::warn!(%e, "ssh tunnel stderr writer thread could not start"))
            .ok()
    };
    let mut relaying = writer.is_some();
    let mut drop_reported = false;
    let mut buf = [0u8; 4096];
    let mut scanner = LineScanner::new(limits.max_line, local_port);
    let mut filter = DebugLineFilter::default();
    let mut passing = Vec::new();
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                tracing::debug!(%e, "ssh tunnel stderr read ended");
                break;
            }
        };
        filter.filter(&buf[..n], &mut passing);
        if relaying {
            relaying = queue.push(&mut passing, limits.buffer, &mut drop_reported);
        }
        passing.clear();
        scanner.feed(&buf[..n], seen);
    }
    drop(from);
    filter.finish(&mut passing);
    if relaying {
        queue.push(&mut passing, limits.buffer, &mut drop_reported);
    }
    scanner.finish_line(seen);
    queue.close();
    if let Some(writer) = writer
        && writer.join().is_err()
    {
        tracing::warn!("ssh tunnel stderr writer thread panicked");
    }
}

/// The bytes the stderr relay read and its writer thread has not written yet.
#[cfg(feature = "system-ssh")]
#[derive(Default)]
struct RelayQueue {
    state: Mutex<RelayQueueState>,
    changed: std::sync::Condvar,
}

#[cfg(feature = "system-ssh")]
#[derive(Default)]
struct RelayQueueState {
    chunks: std::collections::VecDeque<Vec<u8>>,
    /// The bytes in `chunks`.
    bytes: usize,
    /// Reading ended: the writer writes what is queued and ends.
    closed: bool,
    /// The writer ended (a write failed, or it wrote everything after `closed`).
    finished: bool,
}

#[cfg(feature = "system-ssh")]
impl RelayQueue {
    fn lock(&self) -> std::sync::MutexGuard<'_, RelayQueueState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Queues what fits of `passing` under `limit` queued bytes and drops the rest, the first
    /// time with a debug event (`reported`). Returns whether the writer still writes.
    fn push(&self, passing: &mut Vec<u8>, limit: usize, reported: &mut bool) -> bool {
        if passing.is_empty() {
            return !self.lock().finished;
        }
        let mut state = self.lock();
        if state.finished {
            return false;
        }
        let read = passing.len();
        let keep = read.min(limit.saturating_sub(state.bytes));
        passing.truncate(keep);
        if !passing.is_empty() {
            state.bytes += keep;
            state.chunks.push_back(std::mem::take(passing));
            self.changed.notify_one();
        }
        drop(state);
        if keep < read && !std::mem::replace(reported, true) {
            tracing::debug!(
                dropped = read - keep,
                limit,
                "ssh tunnel stderr waits for its writer; dropping bytes past the relay buffer",
            );
        }
        true
    }

    /// Reading ended.
    fn close(&self) {
        self.lock().closed = true;
        self.changed.notify_all();
    }

    /// The writer thread: writes and flushes each queued chunk in order until the queue is
    /// closed and empty, or until a write fails.
    fn write_all_to(&self, mut to: impl Write) {
        loop {
            let chunk = {
                let mut state = self.lock();
                loop {
                    if let Some(chunk) = state.chunks.pop_front() {
                        state.bytes -= chunk.len();
                        break chunk;
                    }
                    if state.closed {
                        state.finished = true;
                        return;
                    }
                    state = self
                        .changed
                        .wait(state)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            };
            if let Err(e) = to.write_all(&chunk).and_then(|()| to.flush()) {
                tracing::debug!(%e, "ssh tunnel stderr relay stopped");
                let mut state = self.lock();
                state.finished = true;
                state.chunks.clear();
                std::mem::take(&mut state.bytes);
                return;
            }
        }
    }
}

/// If the failure is a dropped connection, waits up to the grace for a failure line after
/// `baseline` and decides.
fn judge_after_failure(
    marks: &StderrMarks,
    baseline: u64,
    failure: &(dyn Error + 'static),
    timing: VerdictTiming,
) -> bool {
    let dropped = is_dropped_connection(failure);
    if !dropped {
        return false;
    }
    let refused = refused_until(marks, baseline, Instant::now() + timing.grace, timing.poll);
    listener_absent(refused, dropped)
}

/// Whether a failure line after `baseline` was seen by `deadline`, looking every `poll` (cut to
/// the time left). Only a count seen at a moment not after `deadline` counts: a line that comes
/// right after the deadline, even before the last look, does not.
fn refused_until(marks: &StderrMarks, baseline: u64, deadline: Instant, poll: Duration) -> bool {
    loop {
        // The count first, then the time: a count read before a time not after the deadline was
        // there by the deadline.
        let seen = marks.connect_failures();
        let now = Instant::now();
        if now <= deadline && seen > baseline {
            return true;
        }
        let left = deadline.saturating_duration_since(now);
        if left.is_zero() {
            return false;
        }
        std::thread::sleep(poll.min(left));
    }
}

/// Judges the failure of one channel through a tunnel.
///
/// Take it with `SshTunnel::listener_verdict` right before opening the channel. It counts only
/// the channel connect failure lines ssh writes after that moment, so an earlier refusal on the
/// same tunnel (the ready probe, another channel, or a time when the remote listener was down)
/// does not make a later channel's drop look like an absent listener. ssh's stderr does not say
/// which local connection a line belongs to, so a refusal of another channel opened at the same
/// time still counts. The embedded backend knows each local connection's channel: once
/// [`ListenerVerdict::for_local`] names the connection, both the absent listener (reason 2) and
/// another refusal code are judged by that connection's channel alone.
#[derive(Clone, Debug)]
pub struct ListenerVerdict {
    remote_port: u16,
    marks: Arc<StderrMarks>,
    /// Failure lines seen before this verdict was taken.
    baseline: u64,
    /// The channel of the local connection the verdict judges ([`Self::for_local`], embedded
    /// tunnels only).
    slot: Option<Arc<ChannelSlot>>,
    timing: VerdictTiming,
}

impl ListenerVerdict {
    pub(crate) fn new(remote_port: u16, marks: Arc<StderrMarks>, timing: VerdictTiming) -> Self {
        let baseline = marks.connect_failures();
        Self {
            remote_port,
            marks,
            baseline,
            slot: None,
            timing,
        }
    }

    /// The entries the tunnel's marks keep ([`StderrMarks::kept`]).
    #[cfg(all(test, feature = "embedded-ssh"))]
    pub(crate) fn kept(&self) -> usize {
        self.marks.kept()
    }

    /// The verdict for the local connection from `local`, named before the connection is made:
    /// bind the socket to a loopback address first, name that address here, then connect it to
    /// the tunnel's forwarding end. The verdict judges the next connection from `local` the
    /// tunnel accepts. On an embedded tunnel only that connection's channel gives a code
    /// ([`Self::channel_open_refused`]) or an absent listener; an earlier or later connection
    /// from the same address is another one. A verdict named while another connection from
    /// `local` is still open in the tunnel knows nothing once that connection ends (no code,
    /// no absent listener). Name one connection per verdict.
    #[must_use]
    pub fn for_local(mut self, local: SocketAddr) -> Self {
        self.slot = self.marks.claim(local);
        self
    }

    /// A handle with a fixed observation: whether ssh reported a channel connect failure after
    /// the verdict was taken. For testing code that uses the verdict without a tunnel. It waits
    /// with the default `tunnel.verdict_grace`.
    pub fn with_observation(remote_port: u16, channel_connect_failed: bool) -> Self {
        let marks = Arc::new(StderrMarks::default());
        let timing = VerdictTiming::new(&SshSettings::default());
        let mut verdict = Self::new(remote_port, Arc::clone(&marks), timing);
        if channel_connect_failed {
            marks.record_connect_failure();
            verdict.baseline = 0;
        }
        verdict
    }

    /// Whether a request through the tunnel failed with `failure` because nothing listens on the
    /// remote port. The connection must have dropped without an answer and ssh must have
    /// reported a channel connect failure since this verdict was taken. It waits up to
    /// `tunnel.verdict_grace` of the tunnel's launcher (0.5 s by default) for that line.
    ///
    /// On an embedded tunnel a verdict that names its connection ([`Self::for_local`]) is judged
    /// by that connection's channel alone, without waiting: the server refused it with reason 2
    /// (`SSH_OPEN_CONNECT_FAILED`).
    pub fn remote_listener_absent(&self, failure: &(dyn Error + 'static)) -> bool {
        if let Some(slot) = &self.slot {
            return is_dropped_connection(failure)
                && slot.refusal() == Some(ChannelRefusal::ConnectFailed);
        }
        judge_after_failure(&self.marks, self.baseline, failure, self.timing)
    }

    /// Whether a request through the tunnel failed with `failure` because the server refused to
    /// open its channel for another reason than a failed connect (docs/design/ssh-backends.md
    /// "내장 백엔드: 세션 하나에 채널 여럿"): the connection must have dropped, and the server
    /// must have refused the channel of the local connection the verdict names
    /// ([`Self::for_local`]). A refusal of another connection on the same tunnel, or a drop
    /// after the channel opened, gives none. The embedded backend records the refusal before
    /// it closes the local connection, so this does not wait. The system backend's `ssh`
    /// reports no such code, so its verdicts never give one.
    pub fn channel_open_refused(
        &self,
        failure: &(dyn Error + 'static),
    ) -> Option<ChannelOpenRefused> {
        if !is_dropped_connection(failure) {
            return None;
        }
        match self.slot.as_ref()?.refusal()? {
            ChannelRefusal::Other(code) => Some(ChannelOpenRefused { code }),
            ChannelRefusal::ConnectFailed => None,
        }
    }

    /// [`RemoteListenerAbsent`] if the listener is absent ([`Self::remote_listener_absent`]).
    /// The caller attaches it to its own error.
    pub fn explain_failure(&self, failure: &(dyn Error + 'static)) -> Option<RemoteListenerAbsent> {
        self.remote_listener_absent(failure)
            .then_some(RemoteListenerAbsent {
                remote_port: self.remote_port,
            })
    }
}

/// The SSH server refused to open the tunnel channel (`SSH_MSG_CHANNEL_OPEN_FAILURE`) with a
/// reason other than a failed connect: 1 `ADMINISTRATIVELY_PROHIBITED`, 3
/// `UNKNOWN_CHANNEL_TYPE`, 4 `RESOURCE_SHORTAGE` (such as sshd `MaxSessions`), or another code.
/// The session stays up; only that channel failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelOpenRefused {
    /// The reason code of the refusal (RFC 4254 5.1).
    pub code: u32,
}

/// Reason code 1 of RFC 4254 5.1, `SSH_OPEN_ADMINISTRATIVELY_PROHIBITED`.
const ADMINISTRATIVELY_PROHIBITED: u32 = 1;
/// Reason code 3 of RFC 4254 5.1, `SSH_OPEN_UNKNOWN_CHANNEL_TYPE`.
const UNKNOWN_CHANNEL_TYPE: u32 = 3;

impl ChannelOpenRefused {
    /// Whether opening the channel again can give another result. 1
    /// `ADMINISTRATIVELY_PROHIBITED` and 3 `UNKNOWN_CHANNEL_TYPE` come from the server's
    /// configuration (sshd `AllowTcpForwarding`, `PermitOpen`), so the same request gets the
    /// same answer: false. 4 `RESOURCE_SHORTAGE` passes (such as sshd `MaxSessions`), and a
    /// code outside RFC 4254 is retried as any refusal was before: true.
    pub fn is_retryable(&self) -> bool {
        !matches!(
            self.code,
            ADMINISTRATIVELY_PROHIBITED | UNKNOWN_CHANNEL_TYPE
        )
    }
}

impl fmt::Display for ChannelOpenRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "The SSH server refused to open the tunnel channel (reason code {}).",
            self.code
        )
    }
}

impl Error for ChannelOpenRefused {}

/// Nothing listens on the remote port. The message names the likely causes (the remote
/// instance is not running, or its record is stale).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteListenerAbsent {
    pub remote_port: u16,
}

impl fmt::Display for RemoteListenerAbsent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Nothing is listening on remote port {}; the remote instance is not running, or its port file is stale.",
            self.remote_port
        )
    }
}

impl Error for RemoteListenerAbsent {}

// These tests drive the system backend's helpers; the default build runs them.
#[cfg(all(test, feature = "system-ssh"))]
mod tests {
    use super::*;

    /// The default `tunnel.stderr_max_line`.
    const MAX_LINE: usize = 1024;

    fn defaults() -> SshSettings {
        SshSettings::default()
    }

    // The functions below run with the default settings.

    /// The local port of the tunnel the relays below run for.
    const PORT: u16 = 4000;

    /// A writer the test reads back: what the relay passed on.
    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Shared {
        fn bytes(&self) -> Vec<u8> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        }
    }

    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Relays `from` for [`PORT`] with the default limits and returns what passed on.
    fn relay_stderr(from: impl Read, seen: &StderrMarks) -> Vec<u8> {
        let out = Shared::default();
        let to = out.clone();
        super::relay_stderr(from, move || to, seen, RelayLimits::new(&defaults()), PORT);
        out.bytes()
    }

    fn judge_after_failure(
        marks: &StderrMarks,
        baseline: u64,
        failure: &(dyn Error + 'static),
    ) -> bool {
        super::judge_after_failure(marks, baseline, failure, VerdictTiming::new(&defaults()))
    }

    /// Marks with `n` failure lines.
    fn marks_with(n: u64) -> StderrMarks {
        let marks = StderrMarks::default();
        for _ in 0..n {
            marks.record_connect_failure();
        }
        marks
    }

    fn verdict(remote_port: u16, marks: Arc<StderrMarks>) -> ListenerVerdict {
        ListenerVerdict::new(remote_port, marks, VerdictTiming::new(&defaults()))
    }

    #[test]
    fn the_test_line_limit_is_the_default() {
        assert_eq!(defaults().stderr_max_line(), MAX_LINE);
    }

    /// An error with a cause, like a context layer of `anyhow`.
    #[derive(Debug)]
    struct Context(&'static str, Box<dyn Error + 'static>);

    impl fmt::Display for Context {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }

    impl Error for Context {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            Some(self.1.as_ref())
        }
    }

    #[derive(Debug)]
    struct Plain;

    impl fmt::Display for Plain {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("IPC error response (code=-32601)")
        }
    }

    impl Error for Plain {}

    #[test]
    fn the_client_side_part_of_the_open_failure_line_is_matched() {
        for line in [
            "channel 1: open failed: connect failed: Connection refused",
            "channel 2: open failed: connect failed: Connection refused\r",
            "channel 3: open failed: connect failed: No connection could be made",
            "channel 4: open failed: connect failed: ",
        ] {
            assert!(is_channel_connect_failure(line), "{line}");
        }
        for line in [
            "channel 1: open failed: administratively prohibited: open failed",
            "Warning: Permanently added 'host' to the list of known hosts.",
            "connect failed: Connection refused",
            "",
        ] {
            assert!(!is_channel_connect_failure(line), "{line}");
        }
    }

    #[test]
    fn dropped_connections_include_eof_reset_abort_and_broken_pipe() {
        use io::ErrorKind as K;
        for kind in [
            K::UnexpectedEof,
            K::ConnectionReset,
            K::ConnectionAborted,
            K::BrokenPipe,
        ] {
            let e = Context("read failed", Box::new(io::Error::from(kind)));
            assert!(is_dropped_connection(&e), "{kind:?}");
            assert!(is_dropped_connection(&io::Error::from(kind)), "{kind:?}");
        }
        for kind in [K::TimedOut, K::WouldBlock, K::ConnectionRefused] {
            let e = Context("read failed", Box::new(io::Error::from(kind)));
            assert!(!is_dropped_connection(&e), "{kind:?}");
        }
        assert!(is_dropped_connection(&connection_closed_error("eof")));
        assert!(!is_dropped_connection(&Plain));
    }

    #[test]
    fn a_listener_is_absent_only_with_both_signals() {
        assert!(listener_absent(true, true));
        assert!(!listener_absent(true, false));
        assert!(!listener_absent(false, true));
        assert!(!listener_absent(false, false));
    }

    /// The bytes pass unchanged, and a line split over reads is still recognized.
    #[test]
    fn the_relay_forwards_everything_and_marks_a_split_failure_line() {
        let input: Vec<&'static [u8]> = vec![
            b"Warning: added host\nchannel 1: open fa",
            b"iled: connect failed: Connection refused\n",
        ];
        let expected: Vec<u8> = input.concat();
        let seen = StderrMarks::default();
        let out = relay_stderr(Chunks(input), &seen);
        assert_eq!(out, expected);
        assert_eq!(seen.connect_failures(), 1);
        assert!(!seen.fork_option_refused.load(Ordering::Acquire));

        let seen = StderrMarks::default();
        relay_stderr(Chunks(vec![b"Warning: added host\n" as &[u8]]), &seen);
        assert_eq!(seen.connect_failures(), 0);

        let seen = StderrMarks::default();
        relay_stderr(
            Chunks(vec![
                b"command-line: line 0: Bad configuration option: forkafterauthentication\n"
                    as &[u8],
            ]),
            &seen,
        );
        assert!(seen.fork_option_refused.load(Ordering::Acquire));
        assert_eq!(seen.connect_failures(), 0);
        assert!(!is_fork_option_refusal("Bad configuration option: foo"));
        assert!(is_fork_option_refusal(
            "command-line: line 0: Bad configuration option: forkafterauthentication\r"
        ));
        assert!(!is_fork_option_refusal(
            "command-line: line 0: Bad configuration option: forkafterauthenticationextra"
        ));
        assert!(!is_fork_option_refusal(
            "Bad configuration option: forkafterauthentication_x"
        ));
    }

    /// Reads the chunks in turn, one per read.
    struct Chunks(Vec<&'static [u8]>);

    impl Read for Chunks {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Ok(0);
            }
            let chunk = self.0.remove(0);
            buf[..chunk.len()].copy_from_slice(chunk);
            Ok(chunk.len())
        }
    }

    /// Relays `input` for [`PORT`] and returns what passed and whether the tunnel is ready.
    fn relay_ready(input: Vec<&'static [u8]>) -> (String, bool) {
        let seen = StderrMarks::default();
        let out = relay_stderr(Chunks(input), &seen);
        (
            String::from_utf8(out).expect("utf-8"),
            seen.forwarding_ready.load(Ordering::Acquire),
        )
    }

    /// ssh's `debug1:` lines do not pass, even split over reads (the prefix too); every other
    /// line passes unchanged, a short one and an unfinished last one too. The ready line after
    /// the listening line is marked, with or without the CR of a CRLF end, and a longer line
    /// that starts the same is not.
    #[test]
    fn the_relay_holds_back_debug_lines_and_marks_the_ready_line() {
        let (out, ready) = relay_ready(vec![
            b"debug1: Local connections to 127.0.0.1:4000 forwarded\nAuthenticated to h",
            b"ost.\ndebug1: Local forwarding listening on 127.0.0.1 port 4000.\ndeb",
            b"ug1: Entering interactive session.\nx\n",
            b"debug1: chan",
            b"nel 0: free\r\nchannel 1: open failed: connect failed: refused\r\ndebug",
        ]);
        assert_eq!(
            out,
            "Authenticated to host.\nx\nchannel 1: open failed: connect failed: refused\r\ndebug"
        );
        assert!(ready);
        let (out, ready) = relay_ready(vec![
            b"debug1: Local forwarding listening on 127.0.0.1 port 4000.\r\n",
            b"debug1: Entering interactive session.\r\n",
        ]);
        assert_eq!(out, "");
        assert!(ready);
        let (out, ready) = relay_ready(vec![
            b"debug1: Local forwarding listening on 127.0.0.1 port 4000.\n",
            b"debug1: Entering interactive session. not\n",
        ]);
        assert_eq!(out, "");
        assert!(!ready);
        let (out, ready) = relay_ready(vec![
            b"debug1: Local forwarding listening on 127.0.0.1 port 4000.\n",
            b"Entering interactive session.\ndebug2: x\n",
        ]);
        assert_eq!(out, "Entering interactive session.\ndebug2: x\n");
        assert!(!ready);
    }

    /// The ready line counts only after the listening line of the tunnel's own port: a hop's
    /// ready line before it (a `ProxyJump` shape, the tunnel's ssh then fails its bind), a ready
    /// line after another port's listening line, and lines with one more CR than a CRLF end are
    /// not ready.
    #[test]
    fn the_ready_line_counts_only_after_the_listening_line_of_the_port() {
        let (out, ready) = relay_ready(vec![
            b"debug1: Entering interactive session.\n",
            b"Authenticated to 127.0.0.1 (via proxy) using \"publickey\".\n",
            b"debug1: Local forwarding listening on 127.0.0.1 port 4000.\n",
            b"bind [127.0.0.1]:4000: Address already in use\n",
            b"channel_setup_fwd_listener_tcpip: cannot listen to port: 4000\n",
            b"Could not request local forwarding.\n",
        ]);
        assert!(!ready, "a hop's ready line came before the listening line");
        assert!(out.starts_with("Authenticated to 127.0.0.1"), "{out}");
        let (_, ready) = relay_ready(vec![
            b"debug1: Local forwarding listening on 127.0.0.1 port 4001.\n",
            b"debug1: Entering interactive session.\n",
        ]);
        assert!(!ready, "another port's listening line");
        let (_, ready) = relay_ready(vec![
            b"debug1: Local forwarding listening on 127.0.0.1 port 40000.\n",
            b"debug1: Entering interactive session.\n",
        ]);
        assert!(!ready, "a longer port that starts the same");
        let (_, ready) = relay_ready(vec![
            b"debug1: Local forwarding listening on 127.0.0.1 port 4000.\n",
            b"debug1: Entering interactive session.\r\r\n",
        ]);
        assert!(!ready, "a ready line with a CR left after the CRLF end");
        let (_, ready) = relay_ready(vec![
            b"debug1: Local forwarding listening on 127.0.0.1 port 4000.\r\r\n",
            b"debug1: Entering interactive session.\n",
        ]);
        assert!(!ready, "a listening line with a CR left after the CRLF end");
        let (_, ready) = relay_ready(vec![
            b"debug1: Local forwarding listening on 127.0.0.1 port 4001.\n",
            b"debug1: Local forwarding listening on 127.0.0.1 port 4000.\n",
            b"debug1: Entering interactive session.\n",
        ]);
        assert!(ready, "the own listening line after another forward's");
    }

    /// A gate that opens once and stays open.
    #[derive(Default)]
    struct Gate {
        open: Mutex<bool>,
        opened: std::sync::Condvar,
    }

    impl Gate {
        fn open(&self) {
            *self
                .open
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
            self.opened.notify_all();
        }

        fn wait(&self) {
            let mut open = self
                .open
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !*open {
                open = self
                    .opened
                    .wait(open)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
    }

    /// Opens `entered` at its first write and waits there until `release` opens.
    struct HeldWriter {
        entered: Arc<Gate>,
        release: Arc<Gate>,
        out: Shared,
    }

    impl Write for HeldWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.entered.open();
            self.release.wait();
            self.out.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Gives its first chunk, then the others once `after_first` opens, one per read.
    struct AfterFirst {
        chunks: std::collections::VecDeque<Vec<u8>>,
        after_first: Arc<Gate>,
        first_given: bool,
    }

    impl Read for AfterFirst {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if std::mem::replace(&mut self.first_given, true) {
                self.after_first.wait();
            }
            let Some(chunk) = self.chunks.pop_front() else {
                return Ok(0);
            };
            buf[..chunk.len()].copy_from_slice(&chunk);
            Ok(chunk.len())
        }
    }

    /// While the stderr the relay passes on to blocks in a write, the relay goes on reading
    /// and marks the ready line, and at most the relay buffer of bytes waits: the writer holds
    /// the first line, the next 200 bytes fit the 256 B buffer, and of the 200 after them only
    /// the 56 that fit are kept. Once the write returns, what was kept passes on in order.
    #[test]
    fn a_blocked_stderr_writer_holds_neither_reading_nor_the_ready_line() {
        let entered = Arc::new(Gate::default());
        let release = Arc::new(Gate::default());
        let second = format!("{}\n", "x".repeat(199)).into_bytes();
        let third = format!("{}\n", "y".repeat(199)).into_bytes();
        let reader = AfterFirst {
            chunks: [
                b"first\n".to_vec(),
                second.clone(),
                third.clone(),
                b"debug1: Local forwarding listening on 127.0.0.1 port 4000.\n\
                  debug1: Entering interactive session.\n"
                    .to_vec(),
            ]
            .into(),
            after_first: Arc::clone(&entered),
            first_given: false,
        };
        let out = Shared::default();
        let writer = HeldWriter {
            entered,
            release: Arc::clone(&release),
            out: out.clone(),
        };
        let seen = Arc::new(StderrMarks::default());
        let relay = {
            let seen = Arc::clone(&seen);
            let limits = RelayLimits {
                buffer: 256,
                ..RelayLimits::new(&defaults())
            };
            std::thread::spawn(move || {
                super::relay_stderr(reader, move || writer, &seen, limits, PORT);
            })
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !seen.forwarding_ready.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            seen.forwarding_ready.load(Ordering::Acquire),
            "the ready line waited for the blocked writer"
        );
        assert!(out.bytes().is_empty(), "the writer is still held");
        release.open();
        relay.join().expect("the relay thread");
        let mut expected = b"first\n".to_vec();
        expected.extend_from_slice(&second);
        expected.extend_from_slice(&third[..56]);
        assert_eq!(out.bytes(), expected);
    }

    /// Records the messages of every event sent to it, whatever their target.
    struct Messages(Arc<Mutex<Vec<String>>>);

    impl tracing::Subscriber for Messages {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Message(String);
            impl tracing::field::Visit for Message {
                fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
                    if field.name() == "message" {
                        self.0 = format!("{value:?}");
                    }
                }
            }
            let mut message = Message(String::new());
            event.record(&mut message);
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(message.0);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// No debug line of the tunnel ssh goes to tracing or to the app's stderr. Many carry text
    /// the server chose and could carry the connection token: the shapes below are lines of
    /// the server's version banner, its SSH debug messages and its global requests, next to
    /// ssh's own debug lines. Only the other line passes.
    #[test]
    fn a_debug_line_goes_neither_to_tracing_nor_to_stderr() {
        let messages = Arc::default();
        let recorder = tracing::Dispatch::new(Messages(Arc::clone(&messages)));
        // With one dispatcher registered, tracing computes a callsite's interest from the
        // default dispatcher of the thread that hits it first: a tunnel test's relay thread
        // with no recorder would cache it as never, and this test would pass without seeing
        // a debug line that went to tracing. A second live dispatcher makes tracing compute
        // it from every registered one, this recorder included, whichever thread hits first.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let out = tracing::dispatcher::with_default(&recorder, || {
            relay_stderr(
                Chunks(vec![
                    b"debug1: kex_exchange_identification: banner line 0: tok-secret-1\n",
                    b"debug1: Remote protocol version 2.0, remote software version tok-secret-2\n",
                    b"debug1: compat_banner: no match: tok-secret-3\n",
                    b"debug1: client_input_global_request: rtype tok-secret-4 want_reply 0\n",
                    b"debug1: Remote: token tok-secret-5\n",
                    b"debug1: Remo",
                    b"te: Agent forwarding disabled tok-secret-6\r\n",
                    b"debug1: Local connections to 127.0.0.1:4000 forwarded\n",
                    b"debug1: Entering interactive session.\n",
                    b"Authenticated to host.\n",
                ]),
                &StderrMarks::default(),
            )
        });
        assert_eq!(out, b"Authenticated to host.\n");
        let messages = messages
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert!(
            !messages
                .iter()
                .any(|m| m.contains("debug1:") || m.contains("tok-secret")),
            "{messages:?}"
        );
    }

    /// A refusal that ends exactly at the line limit is judged; one whose option name goes on
    /// past the limit is not, since the cut would hide the rest of the name.
    #[test]
    fn a_fork_refusal_cut_at_the_line_limit_is_not_judged() {
        const DIAG: &str =
            "command-line: line 0: Bad configuration option: forkafterauthentication";
        let full_line = format!("{}{DIAG}", "x".repeat(MAX_LINE - DIAG.len()));
        assert_eq!(full_line.len(), MAX_LINE);
        let judge = |stderr: String| {
            let seen = StderrMarks::default();
            relay_stderr(io::Cursor::new(stderr.into_bytes()), &seen);
            seen.fork_option_refused.load(Ordering::Acquire)
        };
        assert!(judge(format!("{full_line}\n")), "ends at the limit");
        assert!(judge(full_line.clone()), "ends at the limit and at EOF");
        assert!(
            judge(format!("{full_line}\r\n")),
            "ends at the limit before CRLF"
        );
        assert!(
            judge(format!("{full_line}\r")),
            "ends at the limit before CR and EOF"
        );
        // A CR inside a line is data: past the limit it cuts the line.
        assert!(
            !judge(format!("{full_line}\rx\n")),
            "a CR in the line past the limit"
        );
        assert!(
            !judge(format!("{full_line}extra\n")),
            "name goes on past the limit"
        );
        // The next line is judged on its own again.
        assert!(judge(format!("{full_line}extra\n{DIAG}\n")));
    }

    #[test]
    fn the_verdict_needs_a_dropped_connection_and_the_marked_line() {
        let marked = marks_with(1);
        let unmarked = marks_with(0);
        let dropped = connection_closed_error("eof");
        assert!(judge_after_failure(&marked, 0, &dropped));
        assert!(!judge_after_failure(&marked, 0, &Plain));
        assert!(!judge_after_failure(&unmarked, 0, &dropped));
        // A line from before the verdict does not count.
        assert!(!judge_after_failure(&marked, 1, &dropped));
    }

    #[test]
    fn a_verdict_counts_only_refusals_after_it_was_taken() {
        let marks = Arc::new(marks_with(3));
        let dropped = connection_closed_error("eof");
        let later = verdict(80, Arc::clone(&marks));
        assert!(!later.remote_listener_absent(&dropped), "old refusals only");
        marks.record_connect_failure();
        assert!(later.remote_listener_absent(&dropped));
        let after = verdict(80, marks);
        assert!(!after.remote_listener_absent(&dropped));
    }

    #[test]
    fn a_verdict_handle_explains_only_an_absent_listener() {
        let dropped = Context("request failed", Box::new(connection_closed_error("eof")));
        let absent = ListenerVerdict::with_observation(4321, true).explain_failure(&dropped);
        assert_eq!(absent, Some(RemoteListenerAbsent { remote_port: 4321 }));
        let text = absent.map(|a| a.to_string()).unwrap_or_default();
        assert!(text.contains("4321") && text.is_ascii(), "{text}");
        assert_eq!(
            ListenerVerdict::with_observation(4321, false).explain_failure(&dropped),
            None
        );
    }

    /// With a poll of 1 s and a grace of 100 ms the verdict waits about the grace, not the poll.
    #[test]
    fn the_verdict_waits_the_grace_even_with_a_longer_poll() {
        let timing = VerdictTiming {
            grace: Duration::from_millis(100),
            poll: Duration::from_secs(1),
        };
        let marks = marks_with(0);
        let dropped = connection_closed_error("eof");
        let started = Instant::now();
        assert!(!super::judge_after_failure(&marks, 0, &dropped, timing));
        let took = started.elapsed();
        assert!(took >= timing.grace, "{took:?}");
        assert!(took < Duration::from_millis(600), "{took:?}");
    }

    /// A line recorded after the deadline does not count, even when it is there at the first
    /// look. The deadline is well in the past when the line comes, so this does not depend on
    /// how fine the clock is.
    #[test]
    fn a_line_after_the_deadline_does_not_count() {
        let poll = Duration::from_millis(20);
        let marks = marks_with(0);
        let deadline = Instant::now();
        std::thread::sleep(Duration::from_millis(20));
        marks.record_connect_failure();
        assert!(!refused_until(&marks, 0, deadline, poll));
        // The same line counts for a deadline still ahead, and for none that it was there before.
        assert!(refused_until(
            &marks,
            0,
            Instant::now() + Duration::from_millis(100),
            poll
        ));
        assert!(!refused_until(
            &marks,
            1,
            Instant::now() + Duration::from_millis(30),
            poll
        ));
    }

    /// A line that comes while the verdict waits counts.
    #[test]
    fn a_line_during_the_grace_counts() {
        let marks = Arc::new(marks_with(0));
        let relay = {
            let marks = Arc::clone(&marks);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(30));
                marks.record_connect_failure();
            })
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(refused_until(&marks, 0, deadline, Duration::from_millis(5)));
        relay.join().expect("relay thread");
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::*;

    fn verdict(marks: &Arc<StderrMarks>) -> ListenerVerdict {
        ListenerVerdict::new(
            4100,
            Arc::clone(marks),
            VerdictTiming::new(&SshSettings::default()),
        )
    }

    #[test]
    fn a_refused_channel_gives_its_code_only_to_the_verdict_of_its_connection() {
        let marks = Arc::new(StderrMarks::per_connection());
        let local = SocketAddr::from(([127, 0, 0, 1], 50_001));
        let other_local = SocketAddr::from(([127, 0, 0, 1], 50_002));
        // Each verdict names its address before its connection is made.
        let mine = verdict(&marks).for_local(local);
        let _other = verdict(&marks).for_local(other_local);
        let other_slot = marks.accept(other_local);
        let my_slot = marks.accept(local);
        let dropped = connection_closed_error("closed");
        assert_eq!(mine.channel_open_refused(&dropped), None);
        other_slot.refuse(ChannelRefusal::Other(1));
        // Another connection's refusal is not this one's.
        assert_eq!(mine.channel_open_refused(&dropped), None);
        my_slot.refuse(ChannelRefusal::Other(4));
        assert_eq!(
            mine.channel_open_refused(&dropped),
            Some(ChannelOpenRefused { code: 4 })
        );
        // A failure that is not a dropped connection is not explained by the refusal.
        let failure = io::Error::other("another failure");
        assert_eq!(mine.channel_open_refused(&failure), None);
        // A refusal is not an absent listener.
        assert!(!mine.remote_listener_absent(&dropped));
        // A verdict that names no connection gives no code.
        assert_eq!(verdict(&marks).channel_open_refused(&dropped), None);
    }

    #[test]
    fn only_a_refusal_of_the_server_configuration_is_not_retried() {
        for (code, retried) in [(1, false), (3, false), (4, true), (7, true)] {
            assert_eq!(
                ChannelOpenRefused { code }.is_retryable(),
                retried,
                "code {code}"
            );
        }
    }

    /// Two connections from the same address, one after the other: each verdict keeps its
    /// own connection's result.
    #[test]
    fn two_connections_from_one_address_keep_their_own_results() {
        let marks = Arc::new(StderrMarks::per_connection());
        let local = SocketAddr::from(([127, 0, 0, 1], 50_003));
        let dropped = connection_closed_error("closed");
        let first = verdict(&marks).for_local(local);
        let first_slot = marks.accept(local);
        first_slot.refuse(ChannelRefusal::Other(1));
        marks.release(local);
        // The second, from the same address once the first closed.
        let second = verdict(&marks).for_local(local);
        let second_slot = marks.accept(local);
        second_slot.refuse(ChannelRefusal::Other(4));
        assert_eq!(
            first.channel_open_refused(&dropped),
            Some(ChannelOpenRefused { code: 1 })
        );
        assert_eq!(
            second.channel_open_refused(&dropped),
            Some(ChannelOpenRefused { code: 4 })
        );
        // A third that opens: neither old result is its.
        let third = verdict(&marks).for_local(local);
        let _third_slot = marks.accept(local);
        assert_eq!(third.channel_open_refused(&dropped), None);
        assert!(!third.remote_listener_absent(&dropped));
    }

    /// H3 (AM): a connection from the address that the tunnel accepted before the verdict
    /// named it is not the verdict's, even while it is still open in the tunnel (its client
    /// closed and the address went to the verdict's socket). The verdict gets the connection
    /// accepted after the naming.
    #[test]
    fn a_connection_accepted_before_the_naming_is_not_the_verdicts() {
        let marks = Arc::new(StderrMarks::per_connection());
        let local = SocketAddr::from(([127, 0, 0, 1], 50_010));
        let dropped = connection_closed_error("closed");
        let taken = verdict(&marks);
        // Another connection from the address: accepted and refused, not yet released.
        let earlier = marks.accept(local);
        earlier.refuse(ChannelRefusal::Other(1));
        // The verdict's socket got the address; it names it, then connects.
        let mine = taken.for_local(local);
        assert_eq!(mine.channel_open_refused(&dropped), None);
        let my_slot = marks.accept(local);
        assert_eq!(mine.channel_open_refused(&dropped), None);
        my_slot.refuse(ChannelRefusal::Other(4));
        assert_eq!(
            mine.channel_open_refused(&dropped),
            Some(ChannelOpenRefused { code: 4 })
        );
        // The earlier connection's end leaves the verdict's result.
        marks.release(local);
        assert_eq!(
            mine.channel_open_refused(&dropped),
            Some(ChannelOpenRefused { code: 4 })
        );
        assert_eq!(marks.kept(), 0);
    }

    /// H4 (AT): a verdict named while a connection from its address is open in the tunnel,
    /// which is not before its own connection, knows nothing once that connection ends, and
    /// does not meet the next connection from the address.
    #[test]
    fn a_verdict_named_while_another_connection_is_open_knows_nothing_after_it_ends() {
        let marks = Arc::new(StderrMarks::per_connection());
        let local = SocketAddr::from(([127, 0, 0, 1], 50_011));
        let dropped = connection_closed_error("closed");
        let open = marks.accept(local);
        let late = verdict(&marks).for_local(local);
        open.refuse(ChannelRefusal::Other(1));
        marks.release(local);
        assert_eq!(marks.kept(), 0);
        // The next connection from the address is refused, both with a code and as an absent
        // listener: neither is the late verdict's.
        let next = marks.accept(local);
        next.refuse(ChannelRefusal::Other(3));
        assert_eq!(late.channel_open_refused(&dropped), None);
        let refused = marks.accept(local);
        refused.refuse(ChannelRefusal::ConnectFailed);
        marks.record_connect_failure();
        assert!(!late.remote_listener_absent(&dropped));
        assert_eq!(late.channel_open_refused(&dropped), None);
    }

    /// Reason 2 of another connection on the same embedded tunnel is no absent listener for a
    /// connection whose channel opened.
    #[test]
    fn a_connect_failure_of_another_connection_is_not_this_ones() {
        let marks = Arc::new(StderrMarks::per_connection());
        let opened = SocketAddr::from(([127, 0, 0, 1], 50_004));
        let refused = SocketAddr::from(([127, 0, 0, 1], 50_005));
        let dropped = connection_closed_error("closed");
        let a = verdict(&marks).for_local(opened);
        let b = verdict(&marks).for_local(refused);
        let _a_slot = marks.accept(opened);
        let b_slot = marks.accept(refused);
        b_slot.refuse(ChannelRefusal::ConnectFailed);
        marks.record_connect_failure();
        assert!(!a.remote_listener_absent(&dropped));
        assert!(b.remote_listener_absent(&dropped));
        // Reason 2 is the absent listener, not a refused channel.
        assert_eq!(b.channel_open_refused(&dropped), None);
        // A verdict that names no connection still counts the failure since it was taken.
        let unnamed = verdict(&marks);
        assert!(!unnamed.remote_listener_absent(&dropped));
    }

    /// Nothing is kept for a connection: one no verdict named leaves nothing, the accept takes
    /// the claim of the verdict that named it, which keeps its result after the connection
    /// ended, and a claim whose verdict is gone is dropped.
    #[test]
    fn an_ended_connection_leaves_no_slot() {
        let marks = Arc::new(StderrMarks::per_connection());
        let dropped = connection_closed_error("closed");
        for port in 50_100..50_150 {
            let local = SocketAddr::from(([127, 0, 0, 1], port));
            let slot = marks.accept(local);
            slot.refuse(ChannelRefusal::Other(1));
            marks.release(local);
        }
        assert_eq!(marks.kept(), 0);
        // A slot a verdict took is not dropped by the release.
        let local = SocketAddr::from(([127, 0, 0, 1], 50_201));
        let mine = verdict(&marks).for_local(local);
        assert_eq!(marks.kept(), 1);
        let slot = marks.accept(local);
        assert_eq!(marks.kept(), 0);
        slot.refuse(ChannelRefusal::Other(3));
        marks.release(local);
        assert_eq!(
            mine.channel_open_refused(&dropped),
            Some(ChannelOpenRefused { code: 3 })
        );
        // A verdict dropped before its connection came: its claim goes.
        let gone = verdict(&marks).for_local(SocketAddr::from(([127, 0, 0, 1], 50_202)));
        assert_eq!(marks.kept(), 1);
        drop(gone);
        let other = SocketAddr::from(([127, 0, 0, 1], 50_203));
        let _slot = marks.accept(other);
        marks.release(other);
        assert_eq!(marks.kept(), 0);
    }
}
