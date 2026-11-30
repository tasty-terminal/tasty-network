//! Starting and reaping `ssh -L` tunnels.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::cancel::recover_mutex;
use crate::listener::{ListenerVerdict, RelayLimits, StderrMarks, VerdictTiming, relay_stderr};
use crate::settings::SshSettings;
use crate::system::cancel::kill_and_reap;
use crate::tunnel::TunnelError;
use crate::{SshLauncher, SshTarget};
// The tests of this module also cover the reconnect wait, which moved to `crate::backoff`, and
// the tunnel error, which moved to `crate::tunnel`.
#[cfg(test)]
use crate::Backoff;
#[cfg(test)]
use std::error::Error;

/// The tracing target of this module's events: its module path before it moved into
/// `system`, so log filters on the old path keep selecting them.
const LOG_TARGET: &str = "tasty_net_ssh::tunnel";

/// Returns a free local port and the listener holding it. Between dropping the listener and
/// ssh binding the port (after it authenticated), another process can take it. Then ssh cannot
/// bind and exits ([`TUNNEL_FORCED_OPTIONS`]), and the tunnel is not ready: readiness waits for
/// ssh's own word that it listens (its listening line for this port, then
/// [`crate::listener::FORWARDING_READY_LINE`]), so a connection the other process accepts does
/// not count.
fn reserve_local_port() -> io::Result<(TcpListener, u16)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    Ok((listener, port))
}

/// Owns an `ssh -L` child. Dropping it kills and reaps the child.
///
/// The remote process the tunnel forwards to runs on its own. All methods take `&self`, so
/// several channels can share one tunnel through an `Arc`; the last reference reaps it.
pub struct SshTunnel {
    child: Mutex<Child>,
    local_port: u16,
    remote_port: u16,
    /// What the stderr relay marked ([`crate::ListenerVerdict`]).
    marks: Arc<StderrMarks>,
    /// The waits of the verdicts of this tunnel, from its launcher's settings.
    verdict_timing: VerdictTiming,
}

/// Options every tunnel forces. They go before the target's extra options, and ssh keeps the
/// first value of an option, so the target's options and the ssh config cannot undo them.
/// - `ExitOnForwardFailure=yes`: exit at once if the forward fails (another process holds the
///   local port, for one), so the child dies before it writes
///   [`crate::listener::FORWARDING_READY_LINE`] after its listening line, which the ready wait
///   needs.
/// - `ControlMaster=no`, `ControlPath=none`: no connection sharing. A multiplexed forward would
///   belong to the master process, not to this child.
/// - `ClearAllForwardings=no`: a `ClearAllForwardings=yes` in the target's options or the ssh
///   config would drop the `-L` forward too (OpenSSH 9.6 `ssh -G` then shows no `localforward`).
const TUNNEL_FORCED_OPTIONS: [&str; 4] = [
    "ExitOnForwardFailure=yes",
    "ControlMaster=no",
    "ControlPath=none",
    "ClearAllForwardings=no",
];

/// Keeps ssh in the foreground, so the forward lives in the child this tunnel owns and reaps.
/// OpenSSH before 8.7 does not know the option (and cannot fork without `-f`); when it refuses
/// the option, the tunnel starts again without it.
const NO_FORK_OPTION: &str = "ForkAfterAuthentication=no";

/// Runs ssh at debug level 1, so it writes [`crate::listener::forwarding_listening_line`] and,
/// once its forward listens, [`crate::listener::FORWARDING_READY_LINE`]. The stderr relay only
/// judges ssh's debug lines and passes them on nowhere. On the command line it wins over a
/// `LogLevel` of the target's options and the ssh config (ssh keeps the first value). The
/// `ssh -G` of the tunnel does without it: it changes only what ssh logs.
const VERBOSE_FLAG: &str = "-v";

/// The ssh command of a tunnel from `local_port` to `remote_port`.
fn tunnel_command(
    launcher: &SshLauncher,
    target: &SshTarget,
    local_port: u16,
    remote_port: u16,
    no_fork_option: bool,
) -> std::process::Command {
    let mut forced: Vec<&str> = TUNNEL_FORCED_OPTIONS.to_vec();
    if no_fork_option {
        forced.push(NO_FORK_OPTION);
    }
    // Bind only to loopback. That does not keep other users of the same host out.
    let forward = format!("127.0.0.1:{local_port}:127.0.0.1:{remote_port}");
    // No remote command, only the tunnel.
    let flags = [
        "-N".to_string(),
        VERBOSE_FLAG.to_string(),
        "-L".to_string(),
        forward,
    ];
    launcher.command(target, &forced, &flags, &[])
}

/// The `ssh -G` of a tunnel child for `target`: the tunnel's forced options and `-N` (the
/// session type), without the `-L` forward, which does not change the target.
pub(crate) fn tunnel_resolve_command(
    launcher: &SshLauncher,
    target: &SshTarget,
) -> std::process::Command {
    launcher.resolve_command(target, &TUNNEL_FORCED_OPTIONS, &["-N".to_string()], &[])
}

/// Why one start attempt failed.
enum AttemptError {
    Failed(TunnelError),
    /// ssh refused [`NO_FORK_OPTION`] and exited; start again without it.
    ForkOptionRefused(TunnelError),
}

impl From<TunnelError> for AttemptError {
    fn from(e: TunnelError) -> Self {
        Self::Failed(e)
    }
}

/// The tunnel child holds no invariant a panic could break; recover it so it is still reaped.
const TUNNEL_CHILD_WHAT: &str = "the ssh tunnel child";
static TUNNEL_CHILD_POISON_REPORTED: AtomicBool = AtomicBool::new(false);

impl SshTunnel {
    /// Starts `ssh -N -v -L 127.0.0.1:<local>:127.0.0.1:<remote_port>` for `target` in the
    /// background, then waits until ssh says its forward listens (the ready line after the
    /// listening line of this local port, [`crate::listener::FORWARDING_READY_LINE`]) and the
    /// local end accepts a connection.
    /// The forced options ([`TUNNEL_FORCED_OPTIONS`], `ForkAfterAuthentication=no` where ssh
    /// knows it) and `-v` win over the target's options and the ssh config.
    ///
    /// ssh's stderr goes on to this process's stderr without ssh's debug lines, which go
    /// nowhere, not to tracing either (authentication messages stay visible; a first
    /// connection's host key and passphrase prompts go to the terminal directly). The
    /// child is created through the launcher's [`crate::SpawnHook`]. It blocks for up to
    /// `tunnel.ready_timeout` of the launcher's settings (5 s by default).
    pub fn establish(
        launcher: &SshLauncher,
        target: &SshTarget,
        remote_port: u16,
    ) -> Result<Self, TunnelError> {
        Self::establish_relaying_to(launcher, target, remote_port, io::stderr)
    }

    /// [`Self::establish`], passing ssh's stderr to what `sink` makes (a sink per attempt).
    fn establish_relaying_to<W: io::Write + Send + 'static>(
        launcher: &SshLauncher,
        target: &SshTarget,
        remote_port: u16,
        sink: impl Fn() -> W + Send + Sync + 'static,
    ) -> Result<Self, TunnelError> {
        crate::backend::system_refusal(target).map_err(TunnelError::Backend)?;
        let sink = Arc::new(sink);
        let first = {
            let sink = Arc::clone(&sink);
            let no_fork_option = launcher.fork_option_supported();
            Self::attempt(launcher, target, remote_port, no_fork_option, move || {
                sink()
            })
        };
        match first {
            Ok(tunnel) => Ok(tunnel),
            Err(AttemptError::Failed(e)) => Err(e),
            Err(AttemptError::ForkOptionRefused(_)) => {
                let tunnel = Self::attempt(launcher, target, remote_port, false, move || sink())
                    .map_err(|e| match e {
                        AttemptError::Failed(e) | AttemptError::ForkOptionRefused(e) => e,
                    })?;
                // Remembered only once the start without it worked: a retry that fails for
                // another reason says nothing about the option.
                launcher.mark_fork_option_refused();
                Ok(tunnel)
            }
        }
    }

    /// Starts one ssh and waits until it is ready.
    fn attempt<W: io::Write + Send + 'static>(
        launcher: &SshLauncher,
        target: &SshTarget,
        remote_port: u16,
        no_fork_option: bool,
        sink: impl FnOnce() -> W + Send + 'static,
    ) -> Result<Self, AttemptError> {
        // Release the reservation so ssh can bind it. Another process can take it meanwhile;
        // the ready wait then does not take its connection for the tunnel.
        let (reservation, local_port) = reserve_local_port().map_err(TunnelError::LocalPort)?;
        drop(reservation);
        let settings = launcher.settings();
        let limits = RelayLimits::new(settings);
        let mut cmd = tunnel_command(launcher, target, local_port, remote_port, no_fork_option);
        cmd.stdin(Stdio::null()).stderr(Stdio::piped());
        let mut child = launcher
            .spawn_hook()
            .spawn(cmd)
            .map_err(TunnelError::Spawn)?;
        let marks = Arc::new(StderrMarks::default());
        let mut stderr_relay = child.stderr.take().and_then(|stderr| {
            let seen = Arc::clone(&marks);
            // The thread ends when ssh exits, stderr closes and its writer passed on what was
            // queued (a write that never returns keeps both threads; nothing waits for them
            // past `tunnel.stderr_drain_limit`). Nobody waits for it after the tunnel is ready.
            // Without it nobody reads the ready line, so the wait ends in `ReadyTimeout` and the
            // child is reaped.
            std::thread::Builder::new()
                .name("ssh-tunnel-stderr".into())
                .spawn(move || relay_stderr(stderr, sink, &seen, limits, local_port))
                .map_err(|e| {
                    tracing::warn!(
                        target: LOG_TARGET,
                        %e,
                        "ssh tunnel stderr relay thread could not start",
                    )
                })
                .ok()
        });

        let tunnel = SshTunnel {
            child: Mutex::new(child),
            local_port,
            remote_port,
            marks,
            verdict_timing: VerdictTiming::new(settings),
        };
        // On an error the tunnel drops here and the child is killed and reaped.
        match tunnel.wait_ready(&mut stderr_relay, settings) {
            Ok(()) => Ok(tunnel),
            Err(e @ TunnelError::ExitedBeforeReady { .. })
                if no_fork_option && tunnel.marks.fork_option_refused.load(Ordering::Acquire) =>
            {
                tracing::debug!(
                    target: LOG_TARGET,
                    "ssh does not know ForkAfterAuthentication; starting without it",
                );
                Err(AttemptError::ForkOptionRefused(e))
            }
            Err(e) => Err(AttemptError::Failed(e)),
        }
    }

    fn lock_child(&self) -> MutexGuard<'_, Child> {
        recover_mutex(
            self.child.lock(),
            TUNNEL_CHILD_WHAT,
            &TUNNEL_CHILD_POISON_REPORTED,
        )
    }

    /// Polls every `tunnel.ready_poll` (cut to the time left) until `tunnel.ready_timeout`
    /// ([`poll_until_ready`]). Once the stderr relay read ssh's ready line after its listening
    /// line for this port, each attempt connects to the local end with the time left as its
    /// timeout. Before that no attempt connects: whatever accepts on the port then is not ssh.
    /// A ready line before the listening line (a `ProxyJump` hop's) does not count.
    fn wait_ready(
        &self,
        stderr_relay: &mut Option<JoinHandle<()>>,
        settings: &SshSettings,
    ) -> Result<(), TunnelError> {
        let ready_timeout = settings.ready_timeout();
        let deadline = Instant::now() + ready_timeout;
        let local = SocketAddr::from((Ipv4Addr::LOCALHOST, self.local_port));
        let readiness = poll_until_ready(
            deadline,
            settings.ready_poll(),
            || self.lock_child().try_wait().map_err(TunnelError::Wait),
            || self.marks.forwarding_ready.load(Ordering::Acquire),
            |left| TcpStream::connect_timeout(&local, left).is_ok(),
        )?;
        match readiness {
            Readiness::Ready => Ok(()),
            Readiness::Exited(status) => {
                drain_stderr_relay(
                    stderr_relay.take(),
                    settings.stderr_drain_limit(),
                    settings.stderr_drain_poll(),
                );
                Err(TunnelError::ExitedBeforeReady { status })
            }
            Readiness::TimedOut => Err(TunnelError::ReadyTimeout {
                local_port: self.local_port,
                waited: ready_timeout,
            }),
        }
    }

    /// Local end: connect to `127.0.0.1:local_port`.
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// The remote port the tunnel forwards to.
    pub fn remote_port(&self) -> u16 {
        self.remote_port
    }

    /// Kills this tunnel and returns its child's wait result. A host calls it on its own
    /// retirement worker; dropping the tunnel does the same synchronously.
    pub fn terminate_and_reap(&self) -> io::Result<ExitStatus> {
        let mut child = self.lock_child();
        if let Err(error) = child.kill() {
            tracing::debug!(target: LOG_TARGET, %error, "SSH tunnel kill returned before wait");
        }
        child.wait()
    }

    /// Whether the ssh child still runs (process-level drop detection).
    pub fn is_alive(&self) -> bool {
        matches!(self.lock_child().try_wait(), Ok(None))
    }

    /// The absent-listener verdict for the next channel through this tunnel. Take it right
    /// before opening that channel; it counts only ssh refusals after this call
    /// ([`ListenerVerdict`]). It stays usable after the tunnel moved elsewhere or dropped.
    pub fn listener_verdict(&self) -> ListenerVerdict {
        ListenerVerdict::new(
            self.remote_port,
            Arc::clone(&self.marks),
            self.verdict_timing,
        )
    }
}

/// Waits up to `limit` (`tunnel.stderr_drain_limit`), looking every `poll` (cut to the time
/// left), for the relay of an
/// ssh that exited before ready, so its last stderr (an authentication refusal and so on)
/// reaches the user before the error. The pipe closes when ssh exits, so the relay thread ends
/// soon. Another process that inherited the pipe (a ProxyCommand and so on) keeps it open, hence
/// the bound.
fn drain_stderr_relay(relay: Option<JoinHandle<()>>, limit: Duration, poll: Duration) {
    let Some(relay) = relay else {
        return;
    };
    let deadline = Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if relay.is_finished() || left.is_zero() {
            break;
        }
        std::thread::sleep(poll.min(left));
    }
    if !relay.is_finished() {
        tracing::debug!(
            target: LOG_TARGET,
            "ssh tunnel stderr relay still open after the tunnel exited",
        );
        return;
    }
    if relay.join().is_err() {
        tracing::warn!(target: LOG_TARGET, "ssh tunnel stderr relay thread panicked");
    }
}

/// Total time spent in `SshTunnel::drop` (ns). See [`tunnel_drop_totals`].
static TUNNEL_DROP_NANOS: AtomicU64 = AtomicU64::new(0);
/// Number of `SshTunnel::drop` calls. See [`tunnel_drop_totals`].
static TUNNEL_DROP_COUNT: AtomicU64 = AtomicU64::new(0);

/// Total time spent in `SshTunnel::drop` and how often it ran, since the process started.
/// Ordinary tunnel releases count too; measure a shutdown phase by the difference before and
/// after it.
pub fn tunnel_drop_totals() -> (Duration, u64) {
    (
        Duration::from_nanos(TUNNEL_DROP_NANOS.load(Ordering::Relaxed)),
        TUNNEL_DROP_COUNT.load(Ordering::Relaxed),
    )
}

impl Drop for SshTunnel {
    fn drop(&mut self) {
        let t_drop = Instant::now();
        let child = self
            .child
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        kill_and_reap(child);
        TUNNEL_DROP_NANOS.fetch_add(
            u64::try_from(t_drop.elapsed().as_nanos()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        TUNNEL_DROP_COUNT.fetch_add(1, Ordering::Relaxed);
    }
}

/// How the wait for the local end ended ([`poll_until_ready`]).
#[derive(Debug, PartialEq, Eq)]
enum Readiness {
    Ready,
    Exited(ExitStatus),
    TimedOut,
}

/// Until `deadline`: checks the child's exit, then, once `forwarding` says ssh listens, attempts
/// `connect` with the time left as its timeout, then sleeps `poll` (cut to the time left). No
/// attempt starts before `forwarding` or after the deadline, and a connection counts only when
/// it is made by the deadline, so a late success is a timeout.
fn poll_until_ready(
    deadline: Instant,
    poll: Duration,
    mut exited: impl FnMut() -> Result<Option<ExitStatus>, TunnelError>,
    mut forwarding: impl FnMut() -> bool,
    mut connect: impl FnMut(Duration) -> bool,
) -> Result<Readiness, TunnelError> {
    loop {
        if let Some(status) = exited()? {
            return Ok(Readiness::Exited(status));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(Readiness::TimedOut);
        }
        if forwarding() && connect(left) && Instant::now() <= deadline {
            return Ok(Readiness::Ready);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(poll.min(left));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SpawnHook;
    use std::sync::PoisonError;
    use std::sync::atomic::AtomicUsize;

    /// `establish` lets go of its reserved local port before ssh starts, and a test may free a
    /// port it reserved and bind it again later. Meanwhile a listener that another test of this
    /// binary opens on a port the kernel picks can land on that port: the fake ssh's bind fails,
    /// or the later bind fails. Every test of this module that opens a listener on a
    /// kernel-picked port (an `establish` or `reserve_local_port` call, an echo server, a
    /// forwarding fake ssh) holds this lock for its whole run. It does not cover the children
    /// that tests elsewhere in this binary start (see [`fake::bind_when_free`]), nor, in a
    /// binary built with the `embedded-ssh` feature too, the loopback listeners of the
    /// embedded backend's tests (`connector/embedded_tests.rs`, `embedded/test_server.rs`, and
    /// `embedded/tunnel.rs` through them).
    static PORTS: Mutex<()> = Mutex::new(());

    /// Held while a test reserves, frees or listens on ports the kernel picks.
    fn ports_to_myself() -> MutexGuard<'static, ()> {
        PORTS.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A first wait above the cap starts, and resets, at the cap.
    #[test]
    fn backoff_caps_its_first_and_reset_wait() {
        use crate::settings::Value;
        let mut settings = SshSettings::new();
        settings
            .set("backoff.initial", Value::Duration(Duration::from_secs(60)))
            .unwrap()
            .set(
                "backoff.max_delay",
                Value::Duration(Duration::from_millis(1)),
            )
            .unwrap();
        let mut b = Backoff::from_settings(&settings);
        assert_eq!(b.current(), Duration::from_millis(1));
        b.advance();
        assert_eq!(b.current(), Duration::from_millis(1));
        b.reset();
        assert_eq!(b.current(), Duration::from_millis(1));
    }

    /// A drain limit of 100 ms with a poll of 1 s waits about 100 ms for a relay that stays open.
    #[test]
    fn the_stderr_drain_waits_the_limit_even_with_a_longer_poll() {
        let (keep_open, closed) = std::sync::mpsc::channel::<()>();
        let relay = std::thread::spawn(move || {
            let _ended = closed.recv_timeout(Duration::from_secs(10));
        });
        let limit = Duration::from_millis(100);
        let started = Instant::now();
        drain_stderr_relay(Some(relay), limit, Duration::from_secs(1));
        let took = started.elapsed();
        drop(keep_open);
        assert!(took >= limit, "{took:?}");
        assert!(took < Duration::from_millis(600), "{took:?}");
    }

    /// `backoff.*` give the first wait, the factor and the cap.
    #[test]
    fn backoff_takes_its_settings() {
        use crate::settings::Value;
        let mut settings = SshSettings::new();
        settings
            .set(
                "backoff.initial",
                Value::Duration(Duration::from_millis(100)),
            )
            .unwrap()
            .set("backoff.multiplier", Value::Count(3))
            .unwrap()
            .set(
                "backoff.max_delay",
                Value::Duration(Duration::from_millis(500)),
            )
            .unwrap();
        let mut b = Backoff::from_settings(&settings);
        let mut seen = Vec::new();
        for _ in 0..4 {
            seen.push(b.current());
            b.advance();
        }
        let ms = Duration::from_millis;
        assert_eq!(seen, [ms(100), ms(300), ms(500), ms(500)]);
        b.reset();
        assert_eq!(b.current(), ms(100));
        assert_eq!(
            Backoff::from_settings(&SshSettings::default()),
            Backoff::new()
        );
    }

    #[test]
    fn backoff_grows_and_resets() {
        let mut b = Backoff::new();
        assert_eq!(b.current(), Duration::from_millis(500));
        b.advance();
        assert_eq!(b.current(), Duration::from_secs(1));
        for _ in 0..10 {
            b.advance();
        }
        assert_eq!(
            b.current(),
            Duration::from_secs(30),
            "capped at the maximum"
        );
        b.reset();
        assert_eq!(b.current(), Duration::from_millis(500));
        assert_eq!(Backoff::default(), Backoff::new());
    }

    #[test]
    fn reserve_local_port_holds_a_usable_port() {
        let _ports = ports_to_myself();
        let (listener, p) = reserve_local_port().unwrap();
        assert!(p > 0);
        assert!(
            TcpListener::bind(("127.0.0.1", p)).is_err(),
            "reserved port {p} must be held while the listener is alive"
        );
        drop(listener);
    }

    #[test]
    fn tunnel_errors_are_english_sentences_with_io_sources() {
        let spawn = TunnelError::Spawn(io::Error::from(io::ErrorKind::NotFound));
        assert!(spawn.source().is_some());
        let timeout = TunnelError::ReadyTimeout {
            local_port: 4000,
            waited: Duration::from_secs(5),
        };
        assert!(timeout.source().is_none());
        for e in [spawn, timeout] {
            let text = e.to_string();
            assert!(text.is_ascii() && text.ends_with('.'), "{text}");
        }
    }

    /// Counts hook calls and records the pid of each child the hook made.
    fn counting_hook() -> (SpawnHook, Arc<AtomicUsize>, Arc<Mutex<Vec<u32>>>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let pids = Arc::new(Mutex::new(Vec::new()));
        let (c, p) = (Arc::clone(&calls), Arc::clone(&pids));
        let hook = SpawnHook::new(move |mut cmd| {
            c.fetch_add(1, Ordering::SeqCst);
            let child = cmd.spawn()?;
            p.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(child.id());
            Ok(child)
        });
        (hook, calls, pids)
    }

    fn args_of(cmd: &std::process::Command) -> Vec<String> {
        cmd.get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    /// The forced options come before the target's options, so ssh keeps them, and the tunnel
    /// stays in the foreground without connection sharing.
    #[test]
    fn forced_tunnel_options_come_before_the_target_options() {
        let mut target = SshTarget::parse("me@box");
        target.extra_options = vec![
            "ExitOnForwardFailure=no".into(),
            "ControlMaster=auto".into(),
            "ControlPath=~/.ssh/cm-%C".into(),
            "ForkAfterAuthentication=yes".into(),
            "ClearAllForwardings=yes".into(),
        ];
        let launcher = SshLauncher::new("ssh");
        let args = args_of(&tunnel_command(&launcher, &target, 4001, 4002, true));
        let at = |v: &str| {
            args.iter()
                .position(|a| a == v)
                .unwrap_or_else(|| panic!("{v} missing from {args:?}"))
        };
        for (forced, user) in [
            ("ExitOnForwardFailure=yes", "ExitOnForwardFailure=no"),
            ("ControlMaster=no", "ControlMaster=auto"),
            ("ControlPath=none", "ControlPath=~/.ssh/cm-%C"),
            (NO_FORK_OPTION, "ForkAfterAuthentication=yes"),
            ("ClearAllForwardings=no", "ClearAllForwardings=yes"),
        ] {
            assert!(
                at(forced) < at(user),
                "{forced} must win over {user}: {args:?}"
            );
            assert_eq!(args[at(forced) - 1], "-o");
        }
        assert_eq!(args[at("-L") + 1], "127.0.0.1:4001:127.0.0.1:4002");
        assert!(at("-N") < at("me@box"));
        assert!(at(VERBOSE_FLAG) < at("me@box"), "{args:?}");
        assert_eq!(args.last().map(String::as_str), Some("me@box"));

        let without = args_of(&tunnel_command(&launcher, &target, 4001, 4002, false));
        assert!(!without.iter().any(|a| a == NO_FORK_OPTION), "{without:?}");
        assert!(without.iter().any(|a| a == "ExitOnForwardFailure=yes"));
    }

    /// `establish` creates its child through the hook, once.
    #[test]
    fn establish_spawns_through_the_hook_once() {
        let _ports = ports_to_myself();
        let (hook, calls, _) = counting_hook();
        let launcher = SshLauncher::new("/tasty-net-ssh-test/no-such-ssh").with_spawn_hook(hook);
        let result = SshTunnel::establish(&launcher, &SshTarget::parse("fake-host"), 45123);
        assert!(
            matches!(result, Err(TunnelError::Spawn(_))),
            "{:?}",
            result.err()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// A connection that is made only after the deadline (one that runs over the time it was
    /// given) is a timeout, and every attempt gets no more than the time left.
    #[test]
    fn a_ready_connection_made_after_the_deadline_is_a_timeout() {
        let ready = Duration::from_millis(100);
        let deadline = Instant::now() + ready;
        let mut given = Vec::new();
        let readiness = poll_until_ready(
            deadline,
            Duration::from_millis(10),
            || Ok(None),
            || true,
            |left| {
                given.push((Instant::now(), left));
                std::thread::sleep(left + Duration::from_millis(20));
                true
            },
        )
        .expect("no wait error");
        assert_eq!(readiness, Readiness::TimedOut);
        assert!(!given.is_empty());
        for (at, left) in &given {
            assert!(
                !left.is_zero() && *left <= ready && *at <= deadline,
                "{left:?}"
            );
        }
    }

    /// No ready attempt starts after the deadline: an attempt there would be the only one that
    /// connects, and none is seen.
    #[test]
    fn no_ready_attempt_starts_after_the_deadline() {
        let deadline = Instant::now() + Duration::from_millis(100);
        let mut attempts = Vec::new();
        let readiness = poll_until_ready(
            deadline,
            Duration::from_secs(1),
            || Ok(None),
            || true,
            |_| {
                let at = Instant::now();
                attempts.push(at);
                at > deadline
            },
        )
        .expect("no wait error");
        assert_eq!(readiness, Readiness::TimedOut);
        assert!(!attempts.is_empty());
        let late: Vec<_> = attempts.iter().filter(|at| **at > deadline).collect();
        assert!(
            late.is_empty(),
            "{} attempts after the deadline",
            late.len()
        );
    }

    /// No attempt connects before ssh said its forward listens: until then the wait sees only
    /// the child, and the first attempt follows the line.
    #[test]
    fn no_ready_attempt_connects_before_the_forwarding_line() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut looks = 0;
        let mut attempts = 0;
        let readiness = poll_until_ready(
            deadline,
            Duration::from_millis(1),
            || Ok(None),
            || {
                looks += 1;
                looks > 3
            },
            |_| {
                attempts += 1;
                true
            },
        )
        .expect("no wait error");
        assert_eq!(readiness, Readiness::Ready);
        assert_eq!((looks, attempts), (4, 1));

        let readiness = poll_until_ready(
            Instant::now() + Duration::from_millis(50),
            Duration::from_millis(5),
            || Ok(None),
            || false,
            |_| panic!("an attempt before the forwarding line"),
        )
        .expect("no wait error");
        assert_eq!(readiness, Readiness::TimedOut);
    }

    /// Every ready attempt gets the time left at that moment: after a first attempt used part of
    /// the time, the second gets less than the first, and no more than was left when the first
    /// ended.
    #[test]
    fn each_ready_attempt_gets_the_time_left_then() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut given: Vec<(Duration, Instant)> = Vec::new();
        let readiness = poll_until_ready(
            deadline,
            Duration::from_millis(10),
            || Ok(None),
            || true,
            |left| {
                let first = given.is_empty();
                if first {
                    std::thread::sleep(Duration::from_millis(50));
                }
                given.push((left, Instant::now()));
                !first
            },
        )
        .expect("no wait error");
        assert_eq!(readiness, Readiness::Ready);
        let [(first, first_ended), (second, _)] = given[..] else {
            panic!("two attempts, not {}", given.len());
        };
        assert!(second < first, "{second:?} after {first:?}");
        assert!(
            second <= deadline.saturating_duration_since(first_ended),
            "{second:?}"
        );
    }

    /// Fake `ssh` tests. The early-exit fake is a shell script. The forwarding fake is this
    /// test binary run as `fake_ssh_forwarder_entry`: it listens on the `-L` local port of real
    /// TCP and forwards to the remote port, or writes ssh's channel failure line if nothing
    /// listens there.
    #[cfg(unix)]
    mod fake {
        use super::*;
        use crate::listener::RemoteListenerAbsent;
        use std::io::{Read, Write};
        use std::path::{Path, PathBuf};

        const FAKE_ARGS_ENV: &str = "TASTY_NET_SSH_FAKE_FORWARDER_ARGS";
        /// How the forwarding fake binds its local port ([`fake_bind`]).
        const FAKE_BIND_ENV: &str = "TASTY_NET_SSH_FAKE_FORWARDER_BIND";
        /// The file the forwarding fake writes right before any bind attempt of its local port,
        /// when this names one ([`fake_bind`]).
        const FAKE_BIND_MARK_ENV: &str = "TASTY_NET_SSH_FAKE_FORWARDER_BIND_MARK";
        /// The file the gated fake waits for before it runs on
        /// ([`a_port_someone_else_keeps_fails_the_fake_ssh_after_it_is_let_go`]).
        const FAKE_GATE_ENV: &str = "TASTY_NET_SSH_FAKE_FORWARDER_GATE";
        /// A file naming the port the forwarding fake connects each new channel to instead of
        /// its `-L` remote port, while the file is there ([`forward`]).
        const FAKE_REMOTE_FILE_ENV: &str = "TASTY_NET_SSH_FAKE_FORWARDER_REMOTE_FILE";
        /// How long [`bind_when_free`] waits for a port to be free again. What was seen is only
        /// that a bind right after the release failed with AddrInUse and that a retry a moment
        /// later bound the port; how long the port stays in use was not measured. The bound is set by what it has to fit in: the forwarding fake waits after the
        /// product's ready wait started, so 2 s leaves the rest of the default 5 s
        /// `tunnel.ready_timeout` for the fake's start; in the port taking hook a holder still
        /// there after it is taken for someone else's, and that round is judged and run again
        /// ([`establish_on_taken_ports`]).
        const FREE_PORT_WAIT: Duration = Duration::from_secs(2);
        /// How often [`bind_when_free`] tries again.
        const FREE_PORT_POLL: Duration = Duration::from_millis(5);
        const FORWARDER_TEST: &str = "system::tunnel::tests::fake::fake_ssh_forwarder_entry";

        struct Script(PathBuf);

        impl Script {
            fn new(name: &str, body: &str) -> Self {
                static SEQ: AtomicUsize = AtomicUsize::new(0);
                let seq = SEQ.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "tasty-net-ssh-tunnel-{}-{seq}-{name}",
                    std::process::id()
                ));
                crate::write_test_script(&path, body);
                Self(path)
            }

            fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for Script {
            fn drop(&mut self) {
                if let Err(e) = std::fs::remove_file(&self.0) {
                    tracing::warn!(
                        target: "tasty_net_ssh::tunnel::tests::fake",
                        "fake ssh cleanup failed: {e}",
                    );
                }
            }
        }

        /// The forwarding fake ssh: a script that runs this test binary in forwarder mode.
        fn forwarder() -> Script {
            forwarder_after("forwarder", "")
        }

        /// The forwarding fake, running `prelude` (shell lines) first.
        fn forwarder_after(name: &str, prelude: &str) -> Script {
            let exe = std::env::current_exe().expect("test binary path");
            Script::new(
                name,
                &format!(
                    "#!/bin/sh\n{prelude}{FAKE_ARGS_ENV}=\"$*\"\nexport {FAKE_ARGS_ENV}\n\
                     exec '{}' {FORWARDER_TEST} --exact --nocapture --test-threads=1 >/dev/null\n",
                    exe.display()
                ),
            )
        }

        /// An ssh before OpenSSH 8.7 refuses `ForkAfterAuthentication`. The tunnel starts again
        /// without it, and the launcher (and its clones) leave it out from then on.
        #[test]
        fn an_ssh_without_the_fork_option_gets_a_tunnel_without_it() {
            let _ports = ports_to_myself();
            let old_ssh = forwarder_after(
                "old-ssh",
                "case \" $* \" in *\" ForkAfterAuthentication=no \"*)\n\
                 echo 'command-line: line 0: Bad configuration option: forkafterauthentication' >&2\n\
                 exit 255;;\nesac\n",
            );
            let argvs = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
            let seen = Arc::clone(&argvs);
            let hook = SpawnHook::new(move |mut cmd| {
                seen.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(
                        cmd.get_args()
                            .map(|a| a.to_string_lossy().into_owned())
                            .collect(),
                    );
                cmd.spawn()
            });
            let launcher = SshLauncher::new(old_ssh.path())
                .with_spawn_hook(hook)
                .with_settings(busy_host_settings());
            let remote = echo_server();
            let first = SshTunnel::establish(&launcher, &SshTarget::parse("fake-host"), remote)
                .expect("the second start works");
            let again =
                SshTunnel::establish(&launcher.clone(), &SshTarget::parse("fake-host"), remote)
                    .expect("starts without the option at once");
            let argvs = argvs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let has_option = |argv: &Vec<String>| argv.iter().any(|a| a == NO_FORK_OPTION);
            assert_eq!(argvs.len(), 3, "{argvs:?}");
            assert!(has_option(&argvs[0]));
            assert!(
                !has_option(&argvs[1]) && !has_option(&argvs[2]),
                "{argvs:?}"
            );
            drop((first, again));
        }

        /// Settings for a test whose verdict needs an ssh stderr line read in time: the
        /// `tunnel.stderr_drain_limit` an early exit waits for the fork option refusal, and the
        /// `tunnel.verdict_grace` a listener verdict waits for a channel refusal, both 5 s
        /// instead of 500 ms. Repeated runs with every CPU busy took up to 9 s for the tunnel
        /// tests that take 0.9 s when idle, and the stderr relay fell behind the 500 ms defaults
        /// there. Both waits end as soon as the line is read. A verdict that expects no refusal
        /// waits the whole grace, so `an_empty_remote_port_is_judged_absent_for_that_channel_only`
        /// takes about 5 s longer.
        fn busy_host_settings() -> crate::SshSettings {
            let mut settings = busy_host_drain_settings();
            settings
                .set(
                    "tunnel.verdict_grace",
                    crate::settings::Value::Duration(Duration::from_secs(5)),
                )
                .unwrap();
            settings
        }

        /// Settings that give only `tunnel.stderr_drain_limit` 5 s, for the early exit tests
        /// that read the stderr lines of ssh after it exits (see
        /// [`busy_host_settings`]). The wait ends when the stderr of ssh closes.
        fn busy_host_drain_settings() -> crate::SshSettings {
            let mut settings = crate::SshSettings::new();
            settings
                .set(
                    "tunnel.stderr_drain_limit",
                    crate::settings::Value::Duration(Duration::from_secs(5)),
                )
                .unwrap();
            settings
        }

        /// Runs `establish` once on `ssh` with `settings` and returns the argvs it started and
        /// whether the launcher still uses the option.
        fn establish_recording(
            ssh: &Script,
            settings: crate::SshSettings,
        ) -> (Vec<Vec<String>>, bool) {
            let _ports = ports_to_myself();
            let argvs = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
            let seen = Arc::clone(&argvs);
            let hook = SpawnHook::new(move |mut cmd| {
                seen.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(
                        cmd.get_args()
                            .map(|a| a.to_string_lossy().into_owned())
                            .collect(),
                    );
                cmd.spawn()
            });
            let launcher = SshLauncher::new(ssh.path())
                .with_spawn_hook(hook)
                .with_settings(settings);
            let (held, remote) = reserve_local_port().expect("port");
            drop(held);
            let established =
                SshTunnel::establish(&launcher, &SshTarget::parse("fake-host"), remote);
            assert!(established.is_err(), "this ssh never forwards");
            let argvs = argvs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            (argvs, launcher.fork_option_supported())
        }

        /// A newer ssh refusing another option whose name starts the same is not taken for an
        /// old ssh: no retry, nothing remembered.
        #[test]
        fn a_longer_option_name_refusal_is_not_the_fork_option() {
            let ssh = forwarder_after(
                "other-option",
                "echo 'command-line: line 0: Bad configuration option: \
                 forkafterauthenticationextra' >&2\nexit 255\n",
            );
            let (argvs, supported) = establish_recording(&ssh, crate::SshSettings::default());
            assert_eq!(argvs.len(), 1, "{argvs:?}");
            assert!(supported);
        }

        /// The option is not remembered as unsupported when the start without it fails too.
        #[test]
        fn a_failed_retry_does_not_remember_the_refusal() {
            let ssh = forwarder_after(
                "old-and-down",
                "case \" $* \" in *\" ForkAfterAuthentication=no \"*)\n\
                 echo 'command-line: line 0: Bad configuration option: forkafterauthentication' >&2\n\
                 exit 255;;\nesac\nexit 255\n",
            );
            let (argvs, supported) = establish_recording(&ssh, busy_host_settings());
            assert_eq!(argvs.len(), 2, "{argvs:?}");
            assert!(supported);
        }

        /// Whether no process (not even a zombie) has this pid.
        fn pid_is_gone(pid: u32) -> bool {
            let alive = std::process::Command::new("sh")
                .args(["-c", "kill -0 \"$1\" 2>/dev/null", "sh"])
                .arg(pid.to_string())
                .status()
                .expect("sh");
            !alive.success()
        }

        fn only_pid(pids: &Mutex<Vec<u32>>) -> u32 {
            let pids = pids
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            assert_eq!(pids.len(), 1, "{pids:?}");
            pids[0]
        }

        /// In forwarder mode (the env var is set) this acts as `ssh -N -L` and never returns. In
        /// a normal test run it returns at once.
        #[test]
        fn fake_ssh_forwarder_entry() {
            let Ok(args) = std::env::var(FAKE_ARGS_ENV) else {
                return;
            };
            wait_for_the_gate();
            let words: Vec<&str> = args.split_whitespace().collect();
            let spec = words
                .iter()
                .position(|w| *w == "-L")
                .and_then(|i| words.get(i + 1))
                .expect("-L spec");
            let parts: Vec<&str> = spec.split(':').collect();
            let local: u16 = parts[1].parse().expect("local port");
            let remote: u16 = parts[3].parse().expect("remote port");
            // What ssh at -v writes right before it binds the forward's port, then on a bind
            // failure, then once its forwards listen.
            eprintln!("debug1: Local forwarding listening on 127.0.0.1 port {local}.");
            let listener = match fake_bind(local) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("bind [127.0.0.1]:{local}: {e}");
                    eprintln!("channel_setup_fwd_listener_tcpip: cannot listen to port: {local}");
                    eprintln!("Could not request local forwarding.");
                    std::process::exit(255);
                }
            };
            eprintln!("debug1: Entering interactive session.");
            for (n, conn) in listener.incoming().enumerate() {
                let Ok(conn) = conn else { continue };
                std::thread::spawn(move || forward(n, conn, remote));
            }
        }

        /// When [`FAKE_GATE_ENV`] names a file, the forwarding fake waits up to 20 s for it
        /// before it does anything else, and exits 1 if it does not come. The wait is in this
        /// process, which the test kills and reaps, so no other process is left on any way out.
        fn wait_for_the_gate() {
            let Some(gate) = std::env::var_os(FAKE_GATE_ENV) else {
                return;
            };
            let deadline = Instant::now() + Duration::from_secs(20);
            while !Path::new(&gate).exists() {
                if Instant::now() >= deadline {
                    std::process::exit(1);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        /// The forwarding fake's bind of its local port, as [`FAKE_BIND_ENV`] says: unset, it
        /// waits out a holder that lets go soon ([`bind_when_free`]); `once`, one attempt (the
        /// hook holds the port); `taken`, no attempt, it fails as on a port someone else holds,
        /// so a holder that lets go later does not change the outcome. Every attempt goes
        /// through [`fake_try_bind`], which marks it first.
        fn fake_bind(local: u16) -> io::Result<TcpListener> {
            match std::env::var(FAKE_BIND_ENV).as_deref() {
                Ok("taken") => Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "Address already in use",
                )),
                Ok("once") => fake_try_bind(local, Duration::ZERO),
                _ => fake_try_bind(local, FREE_PORT_WAIT),
            }
        }

        /// A bind attempt of the forwarding fake ([`bind_when_free`] with `limit`), after it
        /// wrote the file [`FAKE_BIND_MARK_ENV`] names, if set.
        fn fake_try_bind(local: u16, limit: Duration) -> io::Result<TcpListener> {
            if let Some(mark) = std::env::var_os(FAKE_BIND_MARK_ENV) {
                std::fs::write(&mark, b"").expect("mark the bind attempt");
            }
            bind_when_free(local, limit)
        }

        /// Binds `127.0.0.1:port`, trying again every [`FREE_PORT_POLL`] while the port is in
        /// use, for up to `limit` (one attempt for a zero `limit`). On a busy host a bind of the
        /// port right after the reservation of `establish` was dropped failed with AddrInUse,
        /// whatever the [`PORTS`] lock serializes, and a retry a moment later bound it. Who held
        /// the port and for how long was not found. One possible holder, not confirmed, is a
        /// child that a test elsewhere in this binary starts at that moment, with a copy of the
        /// reservation's socket kept until the child runs its program.
        fn bind_when_free(port: u16, limit: Duration) -> io::Result<TcpListener> {
            let deadline = Instant::now() + limit;
            loop {
                match TcpListener::bind(("127.0.0.1", port)) {
                    Err(e) if e.kind() == io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                        std::thread::sleep(FREE_PORT_POLL);
                    }
                    bound => return bound,
                }
            }
        }

        /// Forwards channel `n` to `remote`, or to the port the file [`FAKE_REMOTE_FILE_ENV`]
        /// names when that file is there.
        fn forward(n: usize, client: TcpStream, remote: u16) {
            let remote = std::env::var_os(FAKE_REMOTE_FILE_ENV)
                .and_then(|file| std::fs::read_to_string(file).ok())
                .and_then(|text| text.trim().parse().ok())
                .unwrap_or(remote);
            let server = match TcpStream::connect(("127.0.0.1", remote)) {
                Ok(s) => s,
                Err(e) => {
                    // ssh's words for a refused connection; any other failure names its own
                    // reason, so a test can tell a refusal from the rest.
                    let reason = if e.kind() == io::ErrorKind::ConnectionRefused {
                        "Connection refused".to_string()
                    } else {
                        format!("{e} ({:?})", e.kind())
                    };
                    eprintln!("channel {n}: open failed: connect failed: {reason}");
                    return;
                }
            };
            let (mut c_read, mut s_write) = (
                client.try_clone().expect("clone"),
                server.try_clone().expect("clone"),
            );
            let up = std::thread::spawn(move || {
                let _copied = io::copy(&mut c_read, &mut s_write);
                let _closed = s_write.shutdown(std::net::Shutdown::Write);
            });
            let (mut s_read, mut c_write) = (server, client);
            let _copied = io::copy(&mut s_read, &mut c_write);
            let _closed = c_write.shutdown(std::net::Shutdown::Write);
            let _joined = up.join();
        }

        /// An echo server on a real port. It serves until the test process ends.
        fn echo_server() -> u16 {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("addr").port();
            std::thread::spawn(move || {
                for conn in listener.incoming() {
                    let Ok(mut conn) = conn else { continue };
                    std::thread::spawn(move || {
                        let mut reader = conn.try_clone().expect("clone");
                        let _copied = io::copy(&mut reader, &mut conn);
                    });
                }
            });
            port
        }

        /// A tunnel carries bytes over real ports to the remote listener, and dropping it reaps
        /// the child.
        #[test]
        fn a_tunnel_forwards_to_the_remote_port_and_drop_reaps_it() {
            let _ports = ports_to_myself();
            let fake = forwarder();
            let (hook, calls, pids) = counting_hook();
            let launcher = SshLauncher::new(fake.path()).with_spawn_hook(hook);
            let remote = echo_server();
            let tunnel = SshTunnel::establish(&launcher, &SshTarget::parse("fake-host"), remote)
                .expect("tunnel");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(tunnel.remote_port(), remote);
            assert_ne!(tunnel.local_port(), remote);
            assert!(tunnel.is_alive());

            let verdict = tunnel.listener_verdict();
            let mut conn = TcpStream::connect(("127.0.0.1", tunnel.local_port())).expect("connect");
            conn.set_read_timeout(Some(Duration::from_secs(10)))
                .expect("timeout");
            conn.write_all(b"hello").expect("write");
            let mut back = [0u8; 5];
            conn.read_exact(&mut back).expect("echo");
            assert_eq!(&back, b"hello");
            // A listener is present, so a dropped connection is not explained as absent.
            assert!(!verdict.remote_listener_absent(&connection_closed()));

            let pid = only_pid(&pids);
            let (_, drops_before) = tunnel_drop_totals();
            drop(tunnel);
            assert!(tunnel_drop_totals().1 > drops_before);
            assert!(pid_is_gone(pid), "the tunnel child {pid} was not reaped");
        }

        /// The local port of the `-L` forward in `args`.
        fn forward_local_port(args: &[String]) -> u16 {
            let spec = args
                .iter()
                .position(|a| a == "-L")
                .and_then(|i| args.get(i + 1))
                .expect("-L spec");
            spec.split(':')
                .nth(1)
                .and_then(|p| p.parse().ok())
                .expect("local port")
        }

        /// Another process takes the local port after the reservation is released and before
        /// ssh binds it: the hook binds it before it starts the fake ssh. That ssh cannot bind
        /// and exits 255 without its ready line, so the tunnel is not ready, and the ready wait
        /// made no connection to the other listener.
        #[test]
        fn a_local_port_taken_before_ssh_binds_it_is_not_ready() {
            let _ports = ports_to_myself();
            let fake = forwarder();
            establish_on_taken_ports(&fake, |result| {
                let error = result
                    .err()
                    .expect("a tunnel whose ssh could not bind its local port is not ready");
                match error {
                    TunnelError::ExitedBeforeReady { status } => {
                        assert_eq!(status.code(), Some(255));
                    }
                    other => panic!("unexpected error: {other:?}"),
                }
            });
        }

        /// The most rounds [`establish_on_taken_ports`] runs.
        const TAKEN_ROUNDS: usize = 5;

        /// Runs `establish` on `fake` through [`port_taking_hook`] and hands each round's
        /// result to `judge`. A round whose port stayed someone else's is judged too, but no
        /// listener of the test sat on that port to see a connection, so another round
        /// follows, until one in which the hook held the port and its listener got no
        /// connection ([`assert_untouched`]). Fails if none of [`TAKEN_ROUNDS`] got there.
        fn establish_on_taken_ports(fake: &Script, judge: impl Fn(Result<SshTunnel, TunnelError>)) {
            let remote = echo_server();
            for _ in 0..TAKEN_ROUNDS {
                let (hook, taken) = port_taking_hook();
                let launcher = SshLauncher::new(fake.path())
                    .with_spawn_hook(hook)
                    .with_settings(busy_host_drain_settings());
                judge(SshTunnel::establish_relaying_to(
                    &launcher,
                    &SshTarget::parse("fake-host"),
                    remote,
                    io::sink,
                ));
                if assert_untouched(&taken) {
                    return;
                }
            }
            panic!("the hook held the local port in none of {TAKEN_ROUNDS} rounds");
        }

        /// Who holds the local port when the fake ssh starts ([`port_taking_hook`]).
        enum Taken {
            /// The hook's listener.
            Here(TcpListener),
            /// Someone else, still after [`FREE_PORT_WAIT`]: the hook could not bind it.
            Elsewhere(u16),
        }

        /// Binds the `-L` local port of each ssh command before it starts that ssh, as another
        /// process could after the reservation is released. Returns the hook and where it keeps
        /// the listener. If the port stays in use past [`bind_when_free`]'s wait, someone else
        /// took it already, which is the case to imitate: the fake ssh then fails its bind
        /// without trying ([`fake_bind`]), whether or not that holder lets go later.
        fn port_taking_hook() -> (SpawnHook, Arc<Mutex<Option<Taken>>>) {
            let taken: Arc<Mutex<Option<Taken>>> = Arc::default();
            let slot = Arc::clone(&taken);
            let hook = SpawnHook::new(move |mut cmd| {
                let port = forward_local_port(&args_of(&cmd));
                let other = match bind_when_free(port, FREE_PORT_WAIT) {
                    Ok(listener) => {
                        cmd.env(FAKE_BIND_ENV, "once");
                        Taken::Here(listener)
                    }
                    Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                        cmd.env(FAKE_BIND_ENV, "taken");
                        Taken::Elsewhere(port)
                    }
                    Err(e) => panic!("take the port first: {e}"),
                };
                *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(other);
                cmd.spawn()
            });
            (hook, taken)
        }

        /// Asserts that the listener the hook took the port with accepted no connection, and
        /// returns true. Returns false, having checked nothing, when the port was someone
        /// else's: the caller runs another round ([`establish_on_taken_ports`]).
        fn assert_untouched(taken: &Mutex<Option<Taken>>) -> bool {
            let taken = taken
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .expect("the hook ran");
            let other = match taken {
                Taken::Here(other) => other,
                Taken::Elsewhere(port) => {
                    eprintln!("port {port} stayed someone else's; trying another round");
                    return false;
                }
            };
            other.set_nonblocking(true).expect("nonblocking");
            match other.accept() {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => true,
                Ok((_, peer)) => panic!("the other listener got a connection from {peer}"),
                Err(e) => panic!("accept: {e}"),
            }
        }

        /// The `ProxyJump` shape: the hop's ssh shares the tunnel ssh's stderr and `-v`, and
        /// writes the ready line from its own session loop before the tunnel's ssh got to its
        /// forward. Here the fake writes that line, waits 1 s, and then, as the tunnel's ssh,
        /// writes the listening line and fails its bind on the port another process took. The
        /// early ready line does not make the tunnel ready: it ends as an exit before ready,
        /// and the other listener got no connection.
        #[test]
        fn a_hop_ready_line_before_the_listening_line_is_not_ready() {
            let _ports = ports_to_myself();
            let fake = forwarder_after(
                "jump-shaped",
                "echo 'debug1: Entering interactive session.' >&2\nsleep 1\n",
            );
            establish_on_taken_ports(&fake, |result| match result {
                Err(TunnelError::ExitedBeforeReady { status }) => {
                    assert_eq!(status.code(), Some(255));
                }
                Err(other) => panic!("unexpected error: {other:?}"),
                Ok(_) => panic!("the hop's ready line made the tunnel ready"),
            });
        }

        /// Waits up to `limit` for `child` to exit. Past it, kills and reaps the child and
        /// returns `None`.
        fn exit_within(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
            let deadline = Instant::now() + limit;
            loop {
                if let Some(status) = child.try_wait().expect("try_wait") {
                    return Some(status);
                }
                if Instant::now() >= deadline {
                    let _killed = child.kill();
                    let _reaped = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        /// Removes `path`; one that is not there counts as removed.
        fn remove_if_there(path: &Path) -> io::Result<()> {
            match std::fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            }
        }

        /// A child of a test and the files it uses. On any way out of the test, dropping it
        /// kills and reaps the child if it still runs and removes the files; [`Self::finish`]
        /// does the same and reports a file it could not remove.
        struct ChildAndFiles {
            child: Child,
            files: Vec<PathBuf>,
        }

        impl ChildAndFiles {
            fn stop(&mut self) {
                if !matches!(self.child.try_wait(), Ok(Some(_))) {
                    let _killed = self.child.kill();
                    let _reaped = self.child.wait();
                }
            }

            /// Tries to remove every file, also after one could not be removed, and returns the
            /// first error.
            fn remove_files(&mut self) -> io::Result<()> {
                let mut first_error = None;
                for file in std::mem::take(&mut self.files) {
                    if let Err(e) = remove_if_there(&file) {
                        first_error.get_or_insert(e);
                    }
                }
                first_error.map_or(Ok(()), Err)
            }

            fn finish(mut self) -> io::Result<()> {
                self.stop();
                self.remove_files()
            }
        }

        impl Drop for ChildAndFiles {
            fn drop(&mut self) {
                self.stop();
                let _left = self.remove_files();
            }
        }

        /// A local port that someone else keeps past the hook's wait: the hook leaves it to
        /// them, and the fake ssh fails as on a taken port without trying to bind it, even
        /// though that holder let go of it before the fake got that far. The fake waits in its
        /// own process for a gate file before it runs on ([`wait_for_the_gate`]), so no child of
        /// its own is left behind, and the test opens the gate only after it let go of the port.
        /// Whether the fake tried a bind is read from the file it writes right before every
        /// attempt, so an attempt fails the test whatever the bind gave; a fake that does not
        /// exit by the deadline is killed and reaped and fails it too.
        #[test]
        fn a_port_someone_else_keeps_fails_the_fake_ssh_after_it_is_let_go() {
            let _ports = ports_to_myself();
            let dir = std::env::temp_dir();
            let id = std::process::id();
            let gate = dir.join(format!("tasty-net-ssh-tunnel-{id}-let-go-gate"));
            let mark = dir.join(format!("tasty-net-ssh-tunnel-{id}-let-go-bind"));
            for stale in [&gate, &mark] {
                remove_if_there(stale).expect("remove a stale file");
            }
            let fake = forwarder();
            let (hook, taken) = port_taking_hook();
            let (holder, local) = reserve_local_port().expect("port");
            let mut cmd = std::process::Command::new(fake.path());
            cmd.args([
                "-N",
                "-L",
                &format!("127.0.0.1:{local}:127.0.0.1:9"),
                "fake-host",
            ])
            .env(FAKE_GATE_ENV, &gate)
            .env(FAKE_BIND_MARK_ENV, &mark)
            .stdin(Stdio::null())
            .stderr(Stdio::null());
            let mut run = ChildAndFiles {
                child: hook.spawn(cmd).expect("fake ssh"),
                files: vec![gate.clone(), mark.clone()],
            };
            drop(holder);
            std::fs::write(&gate, b"").expect("open the gate");
            let status = exit_within(&mut run.child, Duration::from_secs(30));
            let attempted = mark.exists();
            run.finish().expect("remove the gate and the mark");
            assert!(
                !attempted,
                "the fake ssh tried to bind a port it was told was taken"
            );
            let status = status.expect("the fake ssh did not exit by the deadline");
            assert_eq!(status.code(), Some(255));
            let taken = taken
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .expect("the hook ran");
            assert!(matches!(taken, Taken::Elsewhere(port) if port == local));
        }

        /// An app stderr that is a full pipe nobody reads: every write blocks until the gate
        /// opens, and then fails.
        struct StuckStderr(Arc<(Mutex<bool>, std::sync::Condvar)>);

        impl Write for StuckStderr {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                let (open, opened) = &*self.0;
                let mut open = open.lock().unwrap_or_else(PoisonError::into_inner);
                while !*open {
                    open = opened.wait(open).unwrap_or_else(PoisonError::into_inner);
                }
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        /// ssh writes a line for the app's stderr before its ready line, and the app's stderr
        /// blocks every write. The relay still reads the ready line, so the tunnel is ready.
        #[test]
        fn a_blocked_app_stderr_does_not_hold_the_ready_wait() {
            let _ports = ports_to_myself();
            let fake = forwarder_after("chatty", "echo 'Warning: a line for the app stderr' >&2\n");
            let launcher = SshLauncher::new(fake.path());
            let remote = echo_server();
            let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
            let stuck = Arc::clone(&gate);
            let result = SshTunnel::establish_relaying_to(
                &launcher,
                &SshTarget::parse("fake-host"),
                remote,
                move || StuckStderr(Arc::clone(&stuck)),
            );
            // Let the held write fail, so the relay threads end with the tunnel.
            let (open, opened) = &*gate;
            *open.lock().unwrap_or_else(PoisonError::into_inner) = true;
            opened.notify_all();
            let tunnel =
                result.unwrap_or_else(|e| panic!("the ready wait waited for the app stderr: {e}"));
            assert!(tunnel.is_alive());
        }

        fn connection_closed() -> io::Error {
            crate::connection_closed_error("eof")
        }

        /// Opens a channel through `tunnel` and reads until it ends without an answer (EOF or a
        /// reset). A read timeout would be a different failure and fails the test.
        fn unanswered_channel(tunnel: &SshTunnel) -> io::Error {
            unanswered(TcpStream::connect(("127.0.0.1", tunnel.local_port())).expect("connect"))
        }

        /// Reads `conn`, a channel through a tunnel, until it ends without an answer (EOF or a
        /// reset). A read timeout would be a different failure and fails the test.
        fn unanswered(mut conn: TcpStream) -> io::Error {
            conn.set_read_timeout(Some(Duration::from_secs(10)))
                .expect("timeout");
            let mut buf = [0u8; 1];
            match conn.read(&mut buf) {
                Ok(0) => connection_closed(),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    e
                }
                other => panic!("expected EOF or a reset, got {other:?}"),
            }
        }

        /// A port that refuses connections while the test keeps it: the local end of a
        /// connection the test made to itself. Nothing listens there, and while that connection
        /// lives the kernel is expected not to pick the port for another bind (a reservation of
        /// `establish` or a listener of another test), so the refusal does not depend on the
        /// port staying free by chance. Not confirmed here: that a kernel-picked bind skips the
        /// port on Linux and macOS, and what a connect elsewhere that reuses it as its own
        /// source port toward another address (Linux shares a source port across different
        /// address pairs) would change. A test using it therefore checks that the connections
        /// to it were refused ([`failure_after`]), so a listener that lands there fails the
        /// test instead of passing it.
        ///
        /// The port is not bound again later: a connect elsewhere can share it as a source
        /// port toward another address, and such a connection (or its wait state after the
        /// close) keeps a new bind there failing for as long as it lives.
        struct RefusingPort {
            client: TcpStream,
            _server: TcpStream,
        }

        impl RefusingPort {
            fn new() -> Self {
                let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
                let client =
                    TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
                let (server, _) = listener.accept().expect("accept");
                Self {
                    client,
                    _server: server,
                }
            }

            fn port(&self) -> u16 {
                self.client.local_addr().expect("addr").port()
            }
        }

        /// Keeps every stderr chunk the relay passes on.
        struct Captured(Arc<Mutex<Vec<u8>>>);

        impl Write for Captured {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        /// The fake's channel failure lines in `captured` that ended with a newline, as the
        /// channel number and the reason after `connect failed: `.
        fn channel_failures(captured: &Mutex<Vec<u8>>) -> Vec<(usize, String)> {
            let bytes = captured
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let text = String::from_utf8_lossy(&bytes);
            let complete = text.rfind('\n').map_or("", |end| &text[..end]);
            complete
                .lines()
                .filter_map(|line| {
                    let rest = line.trim_end_matches('\r').strip_prefix("channel ")?;
                    let (n, reason) = rest.split_once(": open failed: connect failed: ")?;
                    Some((n.parse().ok()?, reason.to_owned()))
                })
                .collect()
        }

        /// Waits up to 10 s for a complete failure line of a channel numbered above `after`
        /// (any channel for `None`) and returns its number and reason. The relay hands a line to
        /// the sink before it counts it for the verdicts, so a line seen here may not be counted
        /// yet ([`wait_counted`]).
        fn failure_after(captured: &Mutex<Vec<u8>>, after: Option<usize>) -> (usize, String) {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let found = channel_failures(captured)
                    .into_iter()
                    .find(|(n, _)| after.is_none_or(|a| *n > a));
                if let Some(found) = found {
                    return found;
                }
                assert!(
                    Instant::now() < deadline,
                    "no channel failure line after {after:?}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        /// Waits up to 10 s until the relay of `tunnel` counted at least `failures` channel
        /// connect failure lines, so a verdict taken next starts after them.
        fn wait_counted(tunnel: &SshTunnel, failures: u64) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while tunnel.marks.connect_failures() < failures {
                assert!(
                    Instant::now() < deadline,
                    "the relay counted {} of {failures} connect failures",
                    tunnel.marks.connect_failures()
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        /// Accepts one connection on `listener` within `limit`.
        fn accept_within(listener: &TcpListener, limit: Duration) -> Option<TcpStream> {
            listener.set_nonblocking(true).expect("nonblocking");
            let deadline = Instant::now() + limit;
            loop {
                match listener.accept() {
                    Ok((conn, _)) => return Some(conn),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return None;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            }
        }

        /// With nothing on the remote port, the tunnel still comes up, the first channel closes,
        /// and its verdict says the listener is absent. Once a listener accepts, a later
        /// channel that closes without an answer is not blamed on the earlier refusals. That
        /// listener is a new one the fake forwards to from then on ([`FAKE_REMOTE_FILE_ENV`]):
        /// the refusing port is not bound again ([`RefusingPort`]). The fake numbers its
        /// channels in order: the ready probe's failure line comes first, and the test waits
        /// for it and for the relay to count it before it takes the first verdict, then for the
        /// line of a later channel, the first one of the test, checks that both connections
        /// were refused, and waits for the second count before it takes the second verdict.
        /// The second channel is seen to reach the new listener before that listener closes it.
        #[test]
        fn an_empty_remote_port_is_judged_absent_for_that_channel_only() {
            let _ports = ports_to_myself();
            let fake = forwarder();
            let redirect = std::env::temp_dir().join(format!(
                "tasty-net-ssh-tunnel-{}-absent-remote",
                std::process::id()
            ));
            remove_if_there(&redirect).expect("remove a stale file");
            let _remove = RemoveOnDrop(redirect.clone());
            let named = redirect.clone();
            let hook = SpawnHook::new(move |mut cmd| {
                cmd.env(FAKE_REMOTE_FILE_ENV, &named);
                cmd.spawn()
            });
            let launcher = SshLauncher::new(fake.path())
                .with_spawn_hook(hook)
                .with_settings(busy_host_settings());
            let refusing = RefusingPort::new();
            let remote = refusing.port();
            let captured = Arc::new(Mutex::new(Vec::new()));
            let into = Arc::clone(&captured);
            let tunnel = SshTunnel::establish_relaying_to(
                &launcher,
                &SshTarget::parse("fake-host"),
                remote,
                move || Captured(Arc::clone(&into)),
            )
            .expect("tunnel");
            // The ready probe's connection, refused, and counted before the first verdict.
            let (probe, reason) = failure_after(&captured, None);
            assert_eq!(reason, "Connection refused", "ready probe, channel {probe}");
            wait_counted(&tunnel, 1);
            let first = tunnel.listener_verdict();
            let failure = unanswered_channel(&tunnel);
            // The first channel's own connection was refused, not taken by a listener that
            // landed on the port.
            let (channel, reason) = failure_after(&captured, Some(probe));
            assert_eq!(
                reason, "Connection refused",
                "first channel, channel {channel}"
            );
            assert!(first.remote_listener_absent(&failure));
            assert_eq!(
                first.explain_failure(&failure),
                Some(RemoteListenerAbsent {
                    remote_port: remote
                })
            );

            // From here the fake forwards to a new listener, which closes the channel it gets
            // at once, so the channel opens but gets no answer.
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let there = listener.local_addr().expect("addr").port();
            let partial = redirect.with_extension("partial");
            let _remove_partial = RemoveOnDrop(partial.clone());
            std::fs::write(&partial, there.to_string()).expect("name the listener");
            std::fs::rename(&partial, &redirect).expect("name the listener");
            wait_counted(&tunnel, 2);
            let second = tunnel.listener_verdict();
            let conn = TcpStream::connect(("127.0.0.1", tunnel.local_port())).expect("connect");
            let reached = accept_within(&listener, Duration::from_secs(10))
                .expect("the second channel did not reach the new listener");
            drop(reached);
            let failure = unanswered(conn);
            assert!(
                !second.remote_listener_absent(&failure),
                "the listener is there now"
            );
            assert!(
                channel_failures(&captured)
                    .iter()
                    .all(|(n, _)| *n <= channel),
                "a channel after the first one failed to connect"
            );
            // The first verdict still covers the first channel's refusal.
            assert!(first.remote_listener_absent(&failure));

            let verdict = first;
            let status = tunnel.terminate_and_reap().expect("reaped");
            assert!(!status.success());
            assert!(!tunnel.is_alive());
            drop(tunnel);
            // The verdict handle outlives the tunnel.
            assert!(verdict.remote_listener_absent(&failure));
            drop((refusing, listener));
            remove_if_there(&redirect).expect("remove the redirect file");
        }

        /// Removes the file when dropped, on any way out of a test.
        struct RemoveOnDrop(PathBuf);

        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _left = remove_if_there(&self.0);
            }
        }

        /// Writes each stderr chunk late, so the relay ends after ssh exits.
        struct SlowSink(Arc<Mutex<Vec<u8>>>);

        impl Write for SlowSink {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(100));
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

        /// `tunnel.stderr_max_line` of the launcher reaches the stderr relay of its tunnels: a
        /// ForkAfterAuthentication refusal of about 370 bytes is judged with the default 1 KiB
        /// (the tunnel starts again without the option) and not with 256 B (no second start).
        /// The 1 KiB side waits up to 5 s for the refusal line ([`busy_host_drain_settings`]).
        #[test]
        fn the_line_limit_comes_from_the_settings() {
            use crate::settings::Value;
            let _ports = ports_to_myself();
            let refusal = format!(
                "{}command-line: line 0: Bad configuration option: forkafterauthentication",
                "x".repeat(300)
            );
            let ssh = Script::new(
                "long-refusal",
                &format!(
                    "#!/bin/sh\ncase \" $* \" in *\" ForkAfterAuthentication=no \"*)\n\
                     printf '%s\\n' '{refusal}' >&2;;\nesac\nexit 255\n"
                ),
            );
            let starts = |settings: crate::SshSettings| {
                let (hook, calls, _pids) = counting_hook();
                let launcher = SshLauncher::new(ssh.path())
                    .with_spawn_hook(hook)
                    .with_settings(settings);
                let result = SshTunnel::establish_relaying_to(
                    &launcher,
                    &SshTarget::parse("fake-host"),
                    45123,
                    io::sink,
                );
                assert!(matches!(result, Err(TunnelError::ExitedBeforeReady { .. })));
                calls.load(Ordering::SeqCst)
            };
            assert_eq!(starts(busy_host_drain_settings()), 2);
            let mut short = crate::SshSettings::new();
            short
                .set("tunnel.stderr_max_line", Value::Bytes(256))
                .unwrap();
            assert_eq!(starts(short), 1);
        }

        /// A ready timeout of 100 ms with a poll of 1 s gives up after about 100 ms, and the
        /// error says the time it waited.
        #[test]
        fn the_ready_wait_is_not_stretched_by_the_poll() {
            use crate::settings::Value;
            let _ports = ports_to_myself();
            let ssh = Script::new("never-ready-poll", "#!/bin/sh\nexec sleep 10\n");
            let mut settings = crate::SshSettings::new();
            settings
                .set(
                    "tunnel.ready_timeout",
                    Value::Duration(Duration::from_millis(100)),
                )
                .unwrap()
                .set("tunnel.ready_poll", Value::Duration(Duration::from_secs(1)))
                .unwrap();
            let launcher = SshLauncher::new(ssh.path()).with_settings(settings);
            let started = Instant::now();
            let error = SshTunnel::establish(&launcher, &SshTarget::parse("fake-host"), 45123)
                .err()
                .expect("the fake never forwards");
            let took = started.elapsed();
            match error {
                TunnelError::ReadyTimeout { waited, .. } => {
                    assert_eq!(waited, Duration::from_millis(100));
                }
                other => panic!("unexpected error: {other:?}"),
            }
            assert!(took >= Duration::from_millis(100), "{took:?}");
            assert!(took < Duration::from_millis(700), "{took:?}");
        }

        /// `tunnel.ready_timeout` of the launcher bounds the wait for the local end.
        #[test]
        fn the_ready_timeout_comes_from_the_settings() {
            let _ports = ports_to_myself();
            let ssh = Script::new("never-ready", "#!/bin/sh\nexec sleep 10\n");
            let mut settings = crate::SshSettings::new();
            settings
                .set(
                    "tunnel.ready_timeout",
                    crate::settings::Value::Duration(Duration::from_millis(300)),
                )
                .unwrap();
            let launcher = SshLauncher::new(ssh.path()).with_settings(settings);
            let started = Instant::now();
            let error = SshTunnel::establish(&launcher, &SshTarget::parse("fake-host"), 45123)
                .err()
                .expect("the fake never forwards");
            match error {
                TunnelError::ReadyTimeout { waited, .. } => {
                    assert_eq!(waited, Duration::from_millis(300));
                }
                other => panic!("unexpected error: {other:?}"),
            }
            assert!(started.elapsed() < Duration::from_secs(5));
        }

        /// An ssh that exits at once gives an error, its last stderr lines are passed on before
        /// the error, and its child is reaped.
        #[test]
        fn an_early_exit_is_an_error_after_its_stderr_and_the_child_is_reaped() {
            let _ports = ports_to_myself();
            let ssh = Script::new(
                "early-exit",
                "#!/bin/sh\necho 'first line' >&2\nsleep 0.05\necho 'Permission denied (publickey).' >&2\nexit 255\n",
            );
            let (hook, calls, pids) = counting_hook();
            let launcher = SshLauncher::new(ssh.path())
                .with_spawn_hook(hook)
                .with_settings(busy_host_drain_settings());
            let relayed = Arc::new(Mutex::new(Vec::new()));
            let into = Arc::clone(&relayed);
            let result = SshTunnel::establish_relaying_to(
                &launcher,
                &SshTarget::parse("fake-host"),
                45123,
                move || SlowSink(Arc::clone(&into)),
            );
            let error = result
                .err()
                .expect("the fake ssh exits before the tunnel is ready");
            match error {
                TunnelError::ExitedBeforeReady { status } => {
                    assert_eq!(status.code(), Some(255));
                }
                other => panic!("unexpected error: {other:?}"),
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let relayed = String::from_utf8(
                relayed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
            )
            .unwrap();
            assert_eq!(relayed, "first line\nPermission denied (publickey).\n");
            let pid = only_pid(&pids);
            assert!(pid_is_gone(pid), "the exited child {pid} was not reaped");
        }
    }
}
