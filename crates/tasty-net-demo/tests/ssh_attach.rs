//! SSH forward attach between two OS processes through a real `ssh -L` tunnel
//! (docs/design/done-criteria.md D2).
//!
//! Each test starts a test SSH server ([`support::sshd`]: OpenSSH sshd, or the test-only Rust
//! server when OpenSSH cannot serve), a `demo-server` process and a `demo-dialer` process. The
//! dialer reaches the server with the system `ssh`: record discovery over SSH, the `-L`
//! tunnel, handshake v2. The tests check what the dialer and the server print, and at the end
//! that no sshd, ssh or demo process is left. They run one at a time: the SSH crate reserves a
//! local port and releases it before ssh binds it, so two tunnels at once could meet on one
//! port.
//!
//! Evidence lines go to stderr unconditionally (`[ssh_attach] ...`): `sshd=<server>`, the
//! process IDs, the tunnel PIDs before and after a reconnect, and the connection table
//! entries of `connection_table_reports_ssh_forward` (docs/design/testing.md "연결 목록 시험").

mod support;

use std::net::TcpListener;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

#[cfg(feature = "embedded-ssh")]
use support::process::Proc;
use support::process::{Tracked, is_alive, log, terminate, wait_all_gone};
use support::scene::{
    DropReport, LOCAL_STEP, SSH_STEP, Scene, connect_and_check, decoded, echo, number,
    one_at_a_time,
};
use support::ssh_path;
use support::sshd::SshServer;
use support::table::{FORWARD, check_reconnected, check_tunnel_entries, dialer_instance};
use tasty_net_demo::field;
use tasty_net_identity::{ConnectionRecord, ConnectionToken};
use tasty_net_ssh::settings::Value;
use tasty_net_ssh::{SpawnHook, SshLauncher, SshSettings, SshTarget, SshTunnel, TunnelError};

#[test]
fn connect_and_echo() {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (mut server, ready) = scene.start_server();
    log(&format!(
        "server pid={} port={} instance={}",
        ready.pid, ready.port, ready.instance
    ));
    let record = scene.record.clone();
    let mut dialer = scene.start_dialer(&record);
    connect_and_check(&mut scene, &mut server, &ready, &mut dialer);
    echo(&mut dialer, "hello-2");
    scene.quit_dialer(dialer);
    let released = server.expect_prefix("server released ", LOCAL_STEP);
    assert_eq!(field(&released, "live"), Some("0"), "{released}");
    Scene::stop_server(server);
    scene.finish();
}

#[test]
fn reconnect_after_tunnel_kill() {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (mut server, ready) = scene.start_server();
    let record = scene.record.clone();
    let mut dialer = scene.start_dialer(&record);
    let before = connect_and_check(&mut scene, &mut server, &ready, &mut dialer);

    log(&format!("ending the tunnel ssh pid={before}"));
    terminate(&scene.tracked_tunnel(before));
    let lost = dialer.expect_prefix("dialer lost ", LOCAL_STEP);
    let failure = field(&lost, "failure").unwrap_or("");
    log(&format!("the dialer classified the loss as {failure}"));
    assert!(
        matches!(failure, "peer_closed" | "heartbeat_timeout"),
        "a dropped tunnel is a closed peer or a heartbeat timeout: {lost}"
    );

    let line = scene.connected(&mut dialer);
    let after: u32 = number(&line, "tunnel_pid");
    log(&format!("tunnel ssh pid before={before} after={after}"));
    assert_ne!(before, after, "the reconnect started a new tunnel ssh");
    assert_eq!(decoded(&line, "instance"), ready.instance, "{line}");
    echo(&mut dialer, "hello-again");

    // The first link's registration is gone and only the new link is live.
    let released = server.expect("\"server released client=1\"", LOCAL_STEP, |l| {
        l.starts_with("server released client=1 ")
    });
    let lines = server.transcript.lines();
    let attached = lines
        .iter()
        .find(|l| l.starts_with("server attached client=2 "))
        .expect("the second attach");
    let released_at = lines.iter().position(|l| *l == released).expect("released");
    let attached_at = lines.iter().position(|l| l == attached).expect("attached");
    let live_now = if released_at > attached_at {
        field(&released, "live")
    } else {
        field(attached, "live")
    };
    log(&format!(
        "server links live after the reconnect: {live_now:?}"
    ));
    assert_eq!(live_now, Some("1"), "{}", server.transcript.render());

    scene.quit_dialer(dialer);
    Scene::stop_server(server);
    scene.finish();
}

#[test]
fn reconnect_after_server_restart() {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (mut server, ready) = scene.start_server();
    let record = scene.record.clone();
    let mut dialer = scene.start_dialer(&record);
    let tunnel_before = connect_and_check(&mut scene, &mut server, &ready, &mut dialer);

    log(&format!("killing demo-server pid={}", server.pid()));
    server.kill();
    let lost = dialer.expect_prefix("dialer lost ", LOCAL_STEP);
    log(&format!("the dialer saw: {lost}"));

    let (mut restarted, ready2) = scene.start_server();
    log(&format!(
        "server instance before={} after={} pid before={} after={}",
        ready.instance, ready2.instance, ready.pid, ready2.pid
    ));
    assert_ne!(ready.instance, ready2.instance);
    // Attempts that still read the old record fail and are retried; the one that reads the
    // new record reaches the new instance.
    let line = scene.connected(&mut dialer);
    assert_eq!(
        decoded(&line, "instance"),
        ready2.instance,
        "the reconnect used the newly discovered record\n{}",
        dialer.transcript.render()
    );
    let tunnel_after: u32 = number(&line, "tunnel_pid");
    log(&format!(
        "tunnel ssh pid before={tunnel_before} after={tunnel_after}"
    ));
    assert_ne!(
        tunnel_before, tunnel_after,
        "a new record gives a new tunnel"
    );
    restarted.expect_prefix("server attached client=1 live=1", LOCAL_STEP);
    echo(&mut dialer, "hello-restarted");

    scene.quit_dialer(dialer);
    Scene::stop_server(restarted);
    drop(server);
    scene.finish();
}

/// The connection tables of both ends for a forward link whose tunnel also carries a bulk and
/// a request channel, before and after the tunnel is killed and the dialer connects again.
#[test]
fn connection_table_reports_ssh_forward() {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (mut server, ready) = scene.start_server();
    let record = scene.record.clone();
    let mut dialer = scene.start_dialer_with(&record, &["--channels"], &[]);
    // The channels open before the snapshot is read, so `connect_and_check` passed the
    // `channels-open` line; the dialer's table shows them.
    let before = connect_and_check(&mut scene, &mut server, &ready, &mut dialer);
    let instance = dialer_instance(&server, 1);
    let tunnel = check_tunnel_entries(
        &scene,
        &mut server,
        &ready,
        &mut dialer,
        &instance,
        &FORWARD,
    );

    log(&format!("ending the tunnel ssh pid={before}"));
    terminate(&scene.tracked_tunnel(before));
    dialer.expect_prefix("dialer lost ", LOCAL_STEP);
    let line = scene.connected(&mut dialer);
    assert_ne!(
        number::<u32>(&line, "tunnel_pid"),
        before,
        "a new tunnel ssh"
    );
    check_reconnected(&mut server, &mut dialer, &tunnel, &FORWARD);
    echo(&mut dialer, "hello-again");

    scene.quit_dialer(dialer);
    Scene::stop_server(server);
    scene.finish();
}

#[test]
fn wrong_token_is_rejected_without_retry() {
    wrong_token_is_rejected(|scene, record| scene.start_dialer(record));
}

/// The D2 refusal step on the embedded backend: the same wrong token, the same single attempt.
#[cfg(feature = "embedded-ssh")]
#[test]
fn wrong_token_is_rejected_without_retry_embedded() {
    wrong_token_is_rejected(|scene, record| start_embedded_dialer(scene, record, &[]));
}

/// A dialer started by `start` with a record whose token is wrong is refused once
/// (`token_invalid`, exit code 3) and does not try again.
fn wrong_token_is_rejected(
    start: impl FnOnce(&mut Scene, &std::path::Path) -> support::process::Proc,
) {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (mut server, ready) = scene.start_server();
    // A record with the server's port and instance but another token.
    let wrong = ConnectionRecord {
        port: ready.port,
        token: ConnectionToken::issue().expect("token"),
        instance_id: ready.instance.clone(),
    };
    let bad_record = scene
        .dir
        .as_ref()
        .expect("dir")
        .path()
        .join("wrong-token.json");
    std::fs::write(&bad_record, wrong.to_line()).expect("write the wrong record");
    let mut dialer = start(&mut scene, &bad_record);

    let rejected = dialer.expect_prefix("dialer rejected ", SSH_STEP);
    log(&format!("the dialer ended with: {rejected}"));
    assert_eq!(
        field(&rejected, "reason"),
        Some("token_invalid"),
        "{rejected}"
    );
    let status = dialer.wait_exit(LOCAL_STEP);
    assert_eq!(
        status.code(),
        Some(3),
        "the dialer ends with the rejection exit code"
    );
    scene.track_ssh_children();

    server.expect_prefix("server refused reason=token_invalid", LOCAL_STEP);
    // The dialer has exited, so nothing more can come; the server saw exactly one attempt.
    std::thread::sleep(Duration::from_secs(1));
    let lines = server.transcript.lines();
    let refused = lines
        .iter()
        .filter(|l| l.starts_with("server refused "))
        .count();
    let attached = lines
        .iter()
        .filter(|l| l.starts_with("server attached "))
        .count();
    let attempts = dialer
        .transcript
        .lines()
        .iter()
        .filter(|l| l.starts_with("dialer attempt "))
        .count();
    log(&format!(
        "attempts: dialer {attempts}, server refusals {refused}, server attaches {attached}"
    ));
    assert_eq!(
        (attempts, refused, attached),
        (1, 1, 0),
        "{}",
        server.transcript.render()
    );

    drop(dialer);
    Scene::stop_server(server);
    scene.finish();
}

/// A test that fails while waiting for the dialer leaves no process behind: the wait runs out
/// (as a reconnect that does not come would) while the tunnel ssh runs and before any ssh
/// child was tracked, and dropping the scene ends the dialer, its ssh children and the server
/// before the SSH server, and then sshd.
#[test]
fn a_failed_wait_leaves_no_ssh_behind() {
    let _one = one_at_a_time();
    let mut others: Vec<Tracked> = Vec::new();
    let mut tunnel: Option<Tracked> = None;
    let mut tunnel_ran_at_expiry: Option<Result<bool, String>> = None;
    let report: Arc<Mutex<Option<DropReport>>> = Arc::default();
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut scene = Scene::new();
        scene.drop_report = Some(Arc::clone(&report));
        if let Some(sshd) = scene.sshd().tracked() {
            others.push(sshd);
        }
        let (server, ready) = scene.start_server();
        assert_eq!(server.pid(), ready.pid);
        others.push(server.tracked().clone());
        let record = scene.record.clone();
        let mut dialer = scene.start_dialer(&record);
        let line = dialer.expect("\"role=tunnel\"", SSH_STEP, |l| {
            l.starts_with("dialer ssh-spawned ") && l.ends_with("role=tunnel")
        });
        // The tunnel as the process it is now, read when the test gets its line, and handed to
        // the scene for that line: the checks below and the scene's cleanup follow this one
        // entry, so a process that gets the PID later is not taken for it.
        let pid: u32 = number(&line, "pid");
        let fixed = Tracked::learn("ssh tunnel", pid);
        scene.adopt_reported(fixed.clone());
        tunnel = Some(fixed.clone());
        // Never matches: this wait runs out, and the test body panics with its message.
        let waited = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            dialer.expect("that never comes", Duration::from_secs(3), |_| false)
        }));
        let Err(expiry) = waited else {
            unreachable!("a wait that matches nothing returned")
        };
        // On Windows a tunnel without its creation time could only be checked by PID, which
        // another process may have by now: that does not show the tunnel ran.
        tunnel_ran_at_expiry = Some(if cfg!(windows) && fixed.created.is_none() {
            Err(format!(
                "the creation time of the tunnel ssh {fixed} was not read when it was reported"
            ))
        } else {
            is_alive(&fixed).map_err(|e| format!("checking the tunnel ssh {fixed}: {e}"))
        });
        let _kept = (server, dialer);
        std::panic::resume_unwind(expiry);
    }));
    assert!(failed.is_err(), "the inner wait was meant to run out");
    let tunnel = tunnel.expect("the dialer started a tunnel ssh");
    assert_eq!(
        tunnel_ran_at_expiry,
        Some(Ok(true)),
        "the tunnel ssh {tunnel} ran when the wait ran out"
    );

    // What the scene's drop saw before the SSH server ended.
    let seen = report
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .expect("the scene's drop reported");
    // The drop read the tunnel's line after the kept dialer ended, and used the entry the test
    // handed it for that line.
    assert!(
        seen.reported
            .iter()
            .any(|l| !l.ended && l.entry.what == tunnel.what && l.entry.same_as(&tunnel)),
        "the scene's drop used the tunnel entry {tunnel:?}: {:?}",
        seen.reported
    );
    let left_before_sshd = seen
        .left
        .unwrap_or_else(|e| panic!("checking the processes before sshd ended: {e}"));
    assert!(
        left_before_sshd.is_empty(),
        "still running before sshd ended: {left_before_sshd:?}"
    );

    // The lines the drop had read when it reported, so they are the lines its entries were made
    // from (the dialer's stdout reader may add lines to the transcript later).
    let lines = seen.lines;
    // The transcript's PIDs, each as the process the drop tracked for that line (with its
    // creation time on Windows): the drop kept one entry per `ssh-spawned` line, in line order.
    // An entry known to have ended (a later line reported its PID again) is not checked.
    let spawned: Vec<&String> = lines
        .iter()
        .filter(|l| l.starts_with("dialer ssh-spawned "))
        .collect();
    assert_eq!(
        spawned.len(),
        seen.reported.len(),
        "the drop kept one entry per ssh-spawned line: {spawned:?} {:?}",
        seen.reported
    );
    let mut pids = others;
    for line in &lines {
        if line.starts_with("dialer pid=") {
            let pid: u32 = number(line, "pid");
            let dialer = seen
                .tracked
                .iter()
                .find(|t| t.pid == pid && t.what == "demo-dialer")
                .unwrap_or_else(|| panic!("the drop tracked the dialer {pid}: {:?}", seen.tracked));
            pids.push(dialer.clone());
        }
    }
    for (line, reported) in spawned.iter().zip(&seen.reported) {
        let what = format!("ssh {}", field(line, "role").unwrap_or("?"));
        let pid: u32 = number(line, "pid");
        let entry = &reported.entry;
        assert!(
            entry.pid == pid && entry.what == what,
            "the drop's entry {entry:?} is for the line {line:?}"
        );
        if !reported.ended {
            pids.push(entry.clone());
        }
    }
    let tunnels = pids.iter().filter(|t| t.what == "ssh tunnel").count();
    assert!(tunnels >= 1, "the dialer started a tunnel ssh: {lines:?}");
    let left = wait_all_gone(&pids, Duration::from_secs(15))
        .unwrap_or_else(|e| panic!("checking the processes: {e}"));
    log(&format!(
        "processes left after a failed wait: {} of {} ({} tunnel ssh, running at expiry; \
         tracked by the drop: {}; left before sshd ended: 0; {})",
        left.len(),
        pids.len(),
        tunnels,
        seen.tracked.len(),
        pids.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    ));
    for t in &left {
        terminate(t);
    }
    assert!(
        left.is_empty(),
        "processes left after a failed wait: {left:?}"
    );
}

/// The dialer waits on `quit` until its stdin thread has let the link's writer go, which ends
/// the tunnel ssh. The test hook keeps the writer 1.5 s longer: the dialer must still end
/// after that, and leave no ssh.
///
/// Only the dialer's own end is timed: from right after `quit` is sent to the moment the
/// process exited. Listing its children before and checking its ssh after lie outside. The
/// server's `link-ended ... end=detach` line shows the Detach went through, so the writer's
/// hold has begun (the writer finishes when the server ends its side); the dialer must still
/// run then.
#[test]
fn quit_waits_for_the_detaching_writer() {
    const HOLD: Duration = Duration::from_millis(1500);
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (mut server, ready) = scene.start_server();
    let record = scene.record.clone();
    let hold = HOLD.as_millis().to_string();
    let mut dialer = scene.start_dialer_with(
        &record,
        &[],
        &[("TASTY_NET_DEMO_HOLD_WRITER_MS", hold.as_str())],
    );
    connect_and_check(&mut scene, &mut server, &ready, &mut dialer);
    scene.before_quit(&dialer);
    dialer.send_line("quit");
    let started = Instant::now();
    let ended = server.expect("\"link-ended ... end=detach\"", LOCAL_STEP, |l| {
        l.starts_with("server link-ended ") && field(l, "end") == Some("detach")
    });
    let detached_after = started.elapsed();
    let ran_in_hold = !dialer.has_exited();
    let status = dialer.wait_exit(LOCAL_STEP);
    let took = started.elapsed();
    log(&format!(
        "the dialer ended {} ms after quit with the writer held {} ms (the server saw the \
         Detach after {} ms; the dialer ran then: {ran_in_hold})",
        took.as_millis(),
        HOLD.as_millis(),
        detached_after.as_millis()
    ));
    scene.after_quit(&dialer, status);
    assert!(
        ran_in_hold,
        "the dialer had exited when the server saw its Detach ({ended}), before the writer's \
         hold ran out"
    );
    assert!(
        took >= HOLD,
        "the dialer ended {took:?} after quit, before its writer went ({HOLD:?})"
    );
    drop(dialer);
    let released = server.expect_prefix("server released ", LOCAL_STEP);
    assert_eq!(field(&released, "live"), Some("0"), "{released}");
    Scene::stop_server(server);
    scene.finish();
}

/// The values of the event lines go through the snapshot encoding: the server's instance ID
/// in `server ready instance=`, `dialer connected instance=` and `dialer channels-open
/// instance=`, and a called method in `dialer call method=` and `server request method=`,
/// hold a space, `=`, `%` and `"`, and read back unchanged. Without the encoding the space
/// would cut the value and the decoding of `%` would fail.
#[test]
fn channel_lines_encode_their_values() {
    const SERVER_ID: &str = "desk a=1%2\"b";
    const METHOD: &str = "no such=method%\"x";
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (mut server, ready) = scene.start_server_with(&["--instance-id", SERVER_ID]);
    assert_eq!(ready.instance, SERVER_ID, "the ready line keeps the ID");
    let record = scene.record.clone();
    let mut dialer = scene.start_dialer_with(&record, &["--channels", "--also-call", METHOD], &[]);
    let connected = scene.connected(&mut dialer);
    assert_eq!(decoded(&connected, "instance"), SERVER_ID, "{connected}");
    // The request channel discovers the record over SSH and runs a handshake.
    let call = dialer.expect_prefix("dialer call ", SSH_STEP);
    assert_eq!(decoded(&call, "method"), METHOD, "{call}");
    assert_eq!(
        field(&call, "answer"),
        Some("error"),
        "the server knows no such method"
    );
    let open = dialer.expect_prefix("dialer channels-open ", LOCAL_STEP);
    assert_eq!(decoded(&open, "instance"), SERVER_ID, "{open}");
    // The server's lines reach the test through another reader than the dialer's, so both
    // request lines are waited for on the server's stdout, in the order they were answered:
    // first the method of `--also-call`, then `system.info`.
    let first = server.expect_prefix("server request method=", LOCAL_STEP);
    assert_eq!(decoded(&first, "method"), METHOD, "{first}");
    let second = server.expect_prefix("server request method=", LOCAL_STEP);
    assert_eq!(decoded(&second, "method"), "system.info", "{second}");

    scene.quit_dialer(dialer);
    Scene::stop_server(server);
    scene.finish();
}

/// The local port of the `-L` forward in an ssh command line.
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

/// The `tunnel.ready_timeout` of the taken port tests: 20 s instead of 5 s, the bound
/// `ssh_exec.rs` gives every wait on a real SSH server (none should come near it). Through
/// `ProxyJump` two ssh processes start and authenticate one after the other; on a host whose
/// CPUs other builds kept busy, the hop's ssh had not written its first line after 5 s. Both
/// verdicts end as soon as ssh exits or the tunnel accepts, so the bound only adds time to a
/// run that fails.
const TUNNEL_READY_BOUND: Duration = Duration::from_secs(20);

/// A system backend launcher with `hook` and [`TUNNEL_READY_BOUND`].
fn bounded_launcher(hook: SpawnHook) -> SshLauncher {
    let mut settings = SshSettings::new();
    settings
        .set("tunnel.ready_timeout", Value::Duration(TUNNEL_READY_BOUND))
        .expect("tunnel.ready_timeout");
    SshLauncher::system()
        .with_settings(settings)
        .with_spawn_hook(hook)
}

/// The arguments of an ssh command.
fn args_of(cmd: &std::process::Command) -> Vec<String> {
    cmd.get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

/// A spawn hook that, when `take` is set, binds the `-L` local port of each ssh command before
/// it starts that ssh, as another process could after the SSH crate released its reservation.
/// With `config`, the ssh gets `-F <config>` in front of its arguments (a `ProxyJump` hop gets
/// no `-o` options, only the `-F` file).
fn tunnel_hook(
    take: bool,
    config: Option<std::path::PathBuf>,
) -> (SpawnHook, Arc<Mutex<Option<TcpListener>>>) {
    let taken: Arc<Mutex<Option<TcpListener>>> = Arc::default();
    let slot = Arc::clone(&taken);
    let hook = SpawnHook::new(move |cmd| {
        if take {
            let other = TcpListener::bind(("127.0.0.1", forward_local_port(&args_of(&cmd))))
                .expect("take the port first");
            *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(other);
        }
        let Some(config) = &config else {
            let mut cmd = cmd;
            return cmd.spawn();
        };
        let mut with_config = std::process::Command::new(cmd.get_program());
        with_config
            .arg("-F")
            .arg(ssh_path(config))
            .args(cmd.get_args());
        for (key, value) in cmd.get_envs() {
            match value {
                Some(value) => with_config.env(key, value),
                None => with_config.env_remove(key),
            };
        }
        if let Some(dir) = cmd.get_current_dir() {
            with_config.current_dir(dir);
        }
        // What the tunnel sets on its command.
        with_config
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        with_config.spawn()
    });
    (hook, taken)
}

/// The test server as an ssh target, with `extra` options after the server's client options.
fn sshd_target(sshd: &SshServer, extra: &[String]) -> SshTarget {
    let mut extra_options = sshd.client_options();
    extra_options.extend_from_slice(extra);
    SshTarget {
        destination: sshd.destination(),
        ssh_port: Some(sshd.port),
        identity_file: Some(ssh_path(&sshd.identity)),
        extra_options,
        memory_keys: Vec::new(),
    }
}

/// Starts a tunnel to `target` whose local port another process took first, and checks that
/// it is not ready and that the other listener got no connection. Logs `what` with the error.
fn assert_taken_port_not_ready(
    sshd: &SshServer,
    target: &SshTarget,
    config: Option<std::path::PathBuf>,
    what: &str,
) {
    let (hook, taken) = tunnel_hook(true, config);
    let launcher = bounded_launcher(hook);
    let remote = TcpListener::bind(("127.0.0.1", 0)).expect("remote listener");
    let remote_port = remote.local_addr().expect("remote address").port();
    let started = Instant::now();
    let error = SshTunnel::establish(&launcher, target, remote_port)
        .expect_err("a tunnel whose ssh could not bind its local port is not ready");
    log(&format!(
        "sshd={} {what}: {error} after {:?}",
        sshd.kind(),
        started.elapsed()
    ));
    assert!(
        matches!(error, TunnelError::ExitedBeforeReady { .. }),
        "{error:?}"
    );
    let other = taken
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .expect("the hook took the port");
    other.set_nonblocking(true).expect("nonblocking");
    match other.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok((_, peer)) => panic!("the other listener got a connection from {peer}"),
        Err(e) => panic!("accept: {e}"),
    }
}

/// Another process takes the tunnel's local port after the SSH crate released its reservation
/// and before ssh binds it (the spawn hook binds it just before it starts the real `ssh`). ssh
/// authenticates, cannot bind, and exits (`ExitOnForwardFailure`), so the tunnel is not ready
/// and the other listener got no connection. The bind failure text differs by OS (Windows:
/// `Permission denied`), so the test judges by the exit only.
#[test]
fn a_taken_local_port_is_not_a_ready_tunnel() {
    let _one = one_at_a_time();
    let sshd = SshServer::start();
    assert_taken_port_not_ready(&sshd, &sshd_target(&sshd, &[]), None, "taken local port");
    let left = wait_all_gone(&sshd.stop(), Duration::from_secs(15))
        .unwrap_or_else(|e| panic!("checking the processes: {e}"));
    assert!(left.is_empty(), "left running: {left:?}");
}

/// The same with `ProxyJump` through the same server (the hop is the host alias `tasty-jump`
/// for the server, so ssh sees no jump loop). The hop's ssh gets the tunnel's `-v` and its
/// stderr, and writes the ready line once it is in, before the tunnel's ssh authenticated to the
/// target and tried its bind; that line does not make the tunnel ready. The same target with a
/// free port gets a ready tunnel, so the hop works and the exit above is the bind's.
///
/// The hop gets no `-o` options, only `-F`, so its options are in a config file in the server's
/// folder, and every ssh gets `-F` with it. ssh writes that path unquoted into the hop's command.
#[test]
fn a_taken_local_port_behind_a_proxy_jump_is_not_a_ready_tunnel() {
    let _one = one_at_a_time();
    let sshd = SshServer::start();
    let config = sshd.dir().join("jump_config");
    let mut text = format!(
        "Host tasty-jump\n  HostName 127.0.0.1\n  Port {}\n  User {}\n  IdentityFile {}\n  \
         BatchMode yes\n",
        sshd.port,
        sshd.user,
        support::ssh_option_path(&sshd.identity)
    );
    for option in sshd.client_options() {
        text.push_str(&format!("  {option}\n"));
    }
    std::fs::write(&config, text).expect("the jump config file");
    let target = sshd_target(&sshd, &["ProxyJump=tasty-jump".to_string()]);
    assert_taken_port_not_ready(
        &sshd,
        &target,
        Some(config.clone()),
        "taken local port, jump",
    );

    let (hook, _) = tunnel_hook(false, Some(config));
    let launcher = bounded_launcher(hook);
    let remote = TcpListener::bind(("127.0.0.1", 0)).expect("remote listener");
    let remote_port = remote.local_addr().expect("remote address").port();
    let tunnel = SshTunnel::establish(&launcher, &target, remote_port)
        .unwrap_or_else(|e| panic!("a tunnel through the hop with a free port: {e}"));
    assert!(tunnel.is_alive());
    log(&format!(
        "sshd={} free local port, jump: ready on {}",
        sshd.kind(),
        tunnel.local_port()
    ));
    drop(tunnel);
    let left = wait_all_gone(&sshd.stop(), Duration::from_secs(15))
        .unwrap_or_else(|e| panic!("checking the processes: {e}"));
    assert!(left.is_empty(), "left running: {left:?}");
}

/// The dialer for the embedded backend (docs/design/ssh-backends.md "시험 목록" 내장 백엔드
/// attach): `--ssh ssh` (a name without a separator) and a `PATH` of one empty folder, so
/// `auto` finds no OpenSSH client on any OS and falls back to the embedded backend. It reads
/// the scene's configuration files, not the host's ([`Scene::embedded_config_args`]).
#[cfg(feature = "embedded-ssh")]
fn start_embedded_dialer(scene: &mut Scene, record: &std::path::Path, args: &[&str]) -> Proc {
    let empty = scene
        .dir
        .as_ref()
        .expect("the scene folder")
        .path()
        .join("empty-path");
    std::fs::create_dir_all(&empty).expect("the empty PATH folder");
    let empty = empty.to_string_lossy().into_owned();
    let config = scene.embedded_config_args();
    let mut all = vec!["--ssh", "ssh"];
    all.extend(config.iter().map(String::as_str));
    all.extend_from_slice(args);
    scene.start_dialer_with(record, &all, &[("PATH", empty.as_str())])
}

/// The `connected` line of the embedded backend: no tunnel `ssh` child, and an SSH session.
/// Returns the session number.
#[cfg(feature = "embedded-ssh")]
fn embedded_connected(scene: &mut Scene, dialer: &mut Proc, instance: &str) -> u64 {
    let line = scene.connected(dialer);
    assert_eq!(decoded(&line, "instance"), instance, "{line}");
    assert_eq!(field(&line, "backend"), Some("embedded"), "{line}");
    assert_eq!(number::<u32>(&line, "tunnel_pid"), 0, "{line}");
    let session: u64 = number(&line, "session");
    log(&format!("embedded session={session}"));
    session
}

/// The dialer's entry for `session`: the embedded backend, chosen because no OpenSSH client
/// file was found.
#[cfg(feature = "embedded-ssh")]
fn check_embedded_entry(dialer: &mut Proc, session: u64) -> tasty_net_demo::table::EntryView {
    let view = support::table::read_table(dialer, "dialer");
    let entry = view
        .entries
        .iter()
        .find(|e| e.get("ssh_session") == Some(session.to_string().as_str()))
        .unwrap_or_else(|| panic!("no entry of session {session}: {view:#?}"))
        .clone();
    assert_eq!(entry.value("ssh_backend"), "embedded", "{entry:?}");
    assert_eq!(entry.value("ssh_reason"), "not_found", "{entry:?}");
    assert_eq!(entry.value("state"), "connected", "{entry:?}");
    entry
}

#[cfg(feature = "embedded-ssh")]
#[test]
fn connect_and_echo_embedded() {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (mut server, ready) = scene.start_server();
    let record = scene.record.clone();
    let mut dialer = start_embedded_dialer(&mut scene, &record, &[]);
    let session = embedded_connected(&mut scene, &mut dialer, &ready.instance);
    let control = dialer.expect_prefix("dialer control ", SSH_STEP);
    assert!(control.contains(&ready.instance), "{control}");
    server.expect_prefix("server attached ", LOCAL_STEP);
    echo(&mut dialer, "hello-1");
    check_embedded_entry(&mut dialer, session);
    echo(&mut dialer, "hello-2");
    scene.quit_dialer(dialer);
    let released = server.expect_prefix("server released ", LOCAL_STEP);
    assert_eq!(field(&released, "live"), Some("0"), "{released}");
    Scene::stop_server(server);
    scene.finish();
}

/// The tunnel step of D2 with the embedded backend: the test ends the SSH session through
/// the session hook (instead of the tunnel's `ssh` child), and the dialer connects again over
/// a new session with a new entry that names the lost one.
#[cfg(feature = "embedded-ssh")]
#[test]
fn reconnect_after_session_drop_embedded() {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (mut server, ready) = scene.start_server();
    let record = scene.record.clone();
    let mut dialer = start_embedded_dialer(&mut scene, &record, &[]);
    let before = embedded_connected(&mut scene, &mut dialer, &ready.instance);
    dialer.expect_prefix("dialer control ", SSH_STEP);
    server.expect_prefix("server attached ", LOCAL_STEP);
    echo(&mut dialer, "hello-1");
    let first = check_embedded_entry(&mut dialer, before);

    dialer.send_line("drop-session");
    let dropped = dialer.expect_prefix("dialer session-dropped ", LOCAL_STEP);
    assert_eq!(number::<u64>(&dropped, "id"), before, "{dropped}");
    let lost = dialer.expect_prefix("dialer lost ", SSH_STEP);
    log(&format!("the dialer saw: {lost}"));

    let after = embedded_connected(&mut scene, &mut dialer, &ready.instance);
    assert_ne!(before, after, "the reconnect opened a new SSH session");
    echo(&mut dialer, "hello-again");
    let second = check_embedded_entry(&mut dialer, after);
    assert_ne!(first.id(), second.id(), "a new entry");
    assert_eq!(
        second.get("previous"),
        Some(first.id().to_string().as_str()),
        "{second:?}"
    );
    server.expect("\"server released client=1\"", LOCAL_STEP, |l| {
        l.starts_with("server released client=1 ")
    });

    scene.quit_dialer(dialer);
    Scene::stop_server(server);
    scene.finish();
}

#[cfg(feature = "embedded-ssh")]
#[test]
fn reconnect_after_server_restart_embedded() {
    let _one = one_at_a_time();
    let mut scene = Scene::new();
    let (mut server, ready) = scene.start_server();
    let record = scene.record.clone();
    let mut dialer = start_embedded_dialer(&mut scene, &record, &[]);
    embedded_connected(&mut scene, &mut dialer, &ready.instance);
    server.expect_prefix("server attached ", LOCAL_STEP);
    echo(&mut dialer, "hello-1");

    log(&format!("killing demo-server pid={}", server.pid()));
    server.kill();
    let lost = dialer.expect_prefix("dialer lost ", LOCAL_STEP);
    log(&format!("the dialer saw: {lost}"));

    let (mut restarted, ready2) = scene.start_server();
    assert_ne!(ready.instance, ready2.instance);
    // Attempts that still read the old record fail and are retried; the one that reads the
    // new record reaches the new instance.
    let session = embedded_connected(&mut scene, &mut dialer, &ready2.instance);
    restarted.expect_prefix("server attached client=1 live=1", LOCAL_STEP);
    echo(&mut dialer, "hello-restarted");
    check_embedded_entry(&mut dialer, session);

    scene.quit_dialer(dialer);
    Scene::stop_server(restarted);
    drop(server);
    scene.finish();
}
