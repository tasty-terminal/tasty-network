//! Memory keys on the test server (docs/design/ssh-backends.md "android 요구의 자리" #2, #13,
//! "시험 목록" 메모리 키): authentication with and without a passphrase, the default key files
//! and `IdentitiesOnly`, the session key, exec and SFTP sharing, the jump hosts, where the key
//! goes when its target goes, and that no output carries the key or its passphrase.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use russh::keys::PrivateKey;
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};

use super::*;
use crate::embedded::test_server::{
    AuthRule, DirectReply, Event, ExecReply, TestServer, client_key, second_key,
};
use crate::{ExecOptions, MemoryKey};

const PASSPHRASE: &str = "tasty-memory-passphrase";

/// A key the test server does not let in.
fn other_key() -> PrivateKey {
    let pair = Ed25519Keypair::from_seed(&[3; 32]);
    PrivateKey::new(KeypairData::Ed25519(pair), "other").expect("test key")
}

fn openssh_text(key: &PrivateKey) -> String {
    key.to_openssh(LineEnding::LF).expect("encode").to_string()
}

fn encrypted_text(key: &PrivateKey) -> String {
    use russh::keys::ssh_key::{Cipher, Kdf};
    let encrypted = key
        .encrypt_with(
            Cipher::Aes256Ctr,
            Kdf::Bcrypt {
                salt: vec![1; 16],
                rounds: 2,
            },
            7,
            PASSPHRASE,
        )
        .expect("encrypt");
    openssh_text(&encrypted)
}

fn memory(key: &PrivateKey) -> MemoryKey {
    MemoryKey::new(openssh_text(key).into_bytes(), None).expect("memory key")
}

fn target_with(keys: &[MemoryKey]) -> SshTarget {
    let mut target = SshTarget::parse("h.example");
    target.memory_keys = keys.to_vec();
    target
}

/// The test server, and its configuration without the `IdentityFile` line: only a memory key
/// (or a default key file) can get in. `IdentitiesOnly yes` and `IdentityAgent none` stay.
fn keyless_server(dir: &Dir, exec: ExecReply, direct: DirectReply) -> (TestServer, String) {
    keyless_server_with(dir, exec, direct, AuthRule::Key)
}

/// [`keyless_server`] with the server's `rule`.
fn keyless_server_with(
    dir: &Dir,
    exec: ExecReply,
    direct: DirectReply,
    rule: AuthRule,
) -> (TestServer, String) {
    let key = dir.0.join("id_test");
    let known = dir.0.join("known_hosts");
    let server = TestServer::start_with(&key, exec, direct, rule);
    std::fs::write(&known, format!("{}\n", server.known_hosts_line())).expect("known_hosts");
    let full = server.config(&key, &known);
    let config = full.replace(&format!("  IdentityFile \"{}\"\n", key.display()), "");
    assert_ne!(config, full, "the IdentityFile line is gone");
    assert!(config.contains("IdentitiesOnly yes"), "{config}");
    (server, config)
}

/// A connector on `config` whose session hook counts the new sessions.
fn counted(dir: &Dir, config: &str) -> (SshConnector, Arc<AtomicUsize>) {
    let sessions = Arc::new(AtomicUsize::new(0));
    let (connector, _) = embedded_with(dir, config);
    let connector = connector.with_session_hook(crate::embedded::SessionHook::new({
        let sessions = Arc::clone(&sessions);
        move |_| {
            sessions.fetch_add(1, Ordering::SeqCst);
        }
    }));
    (connector, sessions)
}

/// The session of `target` on `connector`: an open one with the same key, or a new one.
fn session_of(
    connector: &SshConnector,
    target: &SshTarget,
) -> Arc<crate::embedded::session::Session> {
    use crate::embedded::resolve::{Purpose, load, resolve_chain};
    let ctx = connector.embedded_ctx();
    let set = load(ctx.settings).expect("load");
    let chain =
        resolve_chain(&set, ctx.settings, target, Purpose::Tunnel, ctx.verify).expect("chain");
    crate::embedded::session::open(ctx, &chain).expect("session")
}

fn subsystems(server: &TestServer) -> Vec<String> {
    server
        .events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Subsystem(name) => Some(name),
            _ => None,
        })
        .collect()
}

fn keys_offered(server: &TestServer) -> usize {
    server
        .events()
        .iter()
        .filter(|e| matches!(e, Event::Key(_)))
        .count()
}

#[test]
fn a_memory_key_gets_in_with_and_without_a_passphrase_under_identities_only() {
    let dir = Dir::new("memory-auth");
    let (_server, config) = keyless_server(&dir, ExecReply::Silent, DirectReply::Refuse(2));
    // Without a memory key nothing gets in: the key file of the server is not configured.
    let (connector, _) = counted(&dir, &config);
    let error = open_session_to(&connector, &SshTarget::parse("h.example")).unwrap_err();
    assert!(
        matches!(error, SshBackendError::AuthFailed { .. }),
        "{error:?}"
    );
    let plain = memory(&client_key());
    open_session_to(&connector, &target_with(&[plain])).expect("the plain memory key gets in");
    // A new connector, so the encrypted key opens its own session.
    let (connector, sessions) = counted(&dir, &config);
    let encrypted = MemoryKey::new(
        encrypted_text(&client_key()).into_bytes(),
        Some(PASSPHRASE.into()),
    )
    .expect("encrypted memory key");
    open_session_to(&connector, &target_with(&[encrypted]))
        .expect("the encrypted memory key gets in");
    assert_eq!(sessions.load(Ordering::SeqCst), 1);
}

#[test]
fn a_memory_key_keeps_the_default_key_files_out() {
    let dir = Dir::new("memory-defaults");
    let (server, config) = keyless_server(&dir, ExecReply::Silent, DirectReply::Refuse(2));
    // The key the server lets in, at a default key file place of the home.
    std::fs::create_dir_all(dir.0.join(".ssh")).expect(".ssh");
    write_key_file(
        &dir.0.join(".ssh").join("id_ed25519"),
        &openssh_text(&client_key()),
    );
    // Without an identity the default key file is offered and gets in.
    let (connector, _) = counted(&dir, &config);
    open_session_to(&connector, &SshTarget::parse("h.example"))
        .expect("the default key file gets in");
    // With a memory key (one the server refuses) the default key file is not offered.
    let before = keys_offered(&server);
    let (connector, _) = counted(&dir, &config);
    let error = open_session_to(&connector, &target_with(&[memory(&other_key())])).unwrap_err();
    assert!(
        matches!(&error, SshBackendError::AuthFailed { tried, .. } if tried.iter().any(|m| m == "publickey")),
        "{error:?}"
    );
    assert_eq!(keys_offered(&server) - before, 1, "only the memory key");
    // The settings query shows it: the memory key, and no key file.
    let inspection = connector.inspect(
        Some(&target_with(&[memory(&other_key())])),
        SshPurpose::Tunnel,
    );
    let resolved = inspection
        .target
        .and_then(|t| t.resolved)
        .expect("resolved");
    assert_eq!(
        resolved.memory_keys,
        vec![memory(&other_key()).fingerprint().clone()]
    );
    assert!(resolved.identity_files.is_empty(), "{resolved:?}");
}

#[test]
fn targets_that_differ_only_in_memory_keys_do_not_share_a_session() {
    let dir = Dir::new("memory-session-key");
    let (server, config) = keyless_server(&dir, ExecReply::Silent, DirectReply::Refuse(2));
    let (connector, sessions) = counted(&dir, &config);
    let right = target_with(&[memory(&client_key())]);
    let session = {
        use crate::embedded::resolve::{Purpose, load, resolve_chain};
        let ctx = connector.embedded_ctx();
        let set = load(ctx.settings).expect("load");
        let chain =
            resolve_chain(&set, ctx.settings, &right, Purpose::Tunnel, ctx.verify).expect("chain");
        crate::embedded::session::open(ctx, &chain).expect("session")
    };
    assert_eq!(sessions.load(Ordering::SeqCst), 1);
    // The other key does not run on the open session: it authenticates on its own and fails.
    let before = keys_offered(&server);
    let error = open_session_to(&connector, &target_with(&[memory(&other_key())])).unwrap_err();
    assert!(
        matches!(error, SshBackendError::AuthFailed { .. }),
        "{error:?}"
    );
    assert!(keys_offered(&server) > before);
    // The same key, decoded again from its bytes, shares it.
    open_session_to(&connector, &target_with(&[memory(&client_key())])).expect("shared");
    assert_eq!(sessions.load(Ordering::SeqCst), 1);
    drop(session);
}

#[test]
fn execs_with_the_same_memory_key_share_one_session() {
    let dir = Dir::new("memory-exec");
    let (_server, config) = keyless_server(&dir, ExecReply::Answer("ok"), DirectReply::Refuse(2));
    let (connector, sessions) = counted(&dir, &config);
    let first = connector
        .exec(
            &target_with(&[memory(&client_key())]),
            "true",
            ExecOptions::default(),
        )
        .expect("first exec");
    let second = connector
        .exec(
            &target_with(&[memory(&client_key())]),
            "true",
            ExecOptions::default(),
        )
        .expect("second exec");
    assert_eq!(sessions.load(Ordering::SeqCst), 1, "one session for both");
    for exec in [first, second] {
        let out = exec
            .wait_with_output(Some(Duration::from_secs(20)))
            .expect("output");
        assert!(out.status.success(), "{out:?}");
        assert_eq!(out.stdout, b"ok");
    }
    let error = connector
        .exec(
            &target_with(&[memory(&other_key())]),
            "true",
            ExecOptions::default(),
        )
        .unwrap_err();
    assert!(
        matches!(
            error,
            crate::ExecError::Backend(SshBackendError::AuthFailed { .. })
        ),
        "{error:?}"
    );
}

/// An SFTP open within `bound`, cancelled then: the test server notes the subsystem request
/// and does not answer it, so an open whose session is up waits for the answer until the
/// cancel.
fn sftp_within(connector: &SshConnector, target: &SshTarget, bound: Duration) -> crate::SftpError {
    let cancel = crate::SshCancel::new();
    let later = cancel.clone();
    let (done, wait) = std::sync::mpsc::channel::<()>();
    // Cancels at `bound`, or ends at once when the open returns first (the sender goes).
    let stopper = std::thread::spawn(move || {
        if wait.recv_timeout(bound) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            later.cancel();
        }
    });
    let opened = {
        let _scope = cancel.scope();
        connector.sftp(target)
    };
    drop(done);
    stopper.join().expect("stopper");
    match opened {
        Ok(_) => panic!("the test server takes no SFTP subsystem"),
        Err(e) => e,
    }
}

/// SFTP opens on the session of its memory key: with the same key it shares the session of an
/// exec and authenticates no more; another key does not run on that session.
#[test]
fn sftp_takes_the_session_of_its_memory_key_only() {
    let dir = Dir::new("memory-sftp");
    let (server, config) = keyless_server(&dir, ExecReply::Answer("ok"), DirectReply::Refuse(2));
    let (connector, sessions) = counted(&dir, &config);
    let exec = connector
        .exec(
            &target_with(&[memory(&client_key())]),
            "true",
            ExecOptions::default(),
        )
        .expect("exec");
    assert_eq!(sessions.load(Ordering::SeqCst), 1);
    let before = keys_offered(&server);
    assert!(subsystems(&server).is_empty(), "{:?}", server.events());
    let error = sftp_within(
        &connector,
        &target_with(&[memory(&client_key())]),
        Duration::from_secs(3),
    );
    assert!(
        matches!(
            error,
            crate::SftpError::Cancelled | crate::SftpError::SubsystemUnavailable
        ),
        "{error:?}"
    );
    // The server got the subsystem request: the open reached it on the exec's session, and a
    // cancel before that (an open still connecting) would not pass.
    assert_eq!(subsystems(&server), ["sftp"], "{:?}", server.events());
    assert_eq!(sessions.load(Ordering::SeqCst), 1, "the exec's session");
    assert_eq!(keys_offered(&server), before, "no new authentication");
    let error = sftp_within(
        &connector,
        &target_with(&[memory(&other_key())]),
        Duration::from_secs(20),
    );
    assert!(
        matches!(
            error,
            crate::SftpError::Backend(SshBackendError::AuthFailed { .. })
        ),
        "{error:?}"
    );
    assert!(
        keys_offered(&server) > before,
        "it authenticated on its own"
    );
    assert_eq!(
        subsystems(&server),
        ["sftp"],
        "no subsystem without a session"
    );
    assert_eq!(sessions.load(Ordering::SeqCst), 1);
    let out = exec
        .wait_with_output(Some(Duration::from_secs(20)))
        .expect("output");
    assert!(out.status.success(), "{out:?}");
}

/// A jump host is authenticated by its own configuration: the memory key of the target is not
/// offered to it, as `ssh` does not pass `-i` to the `ssh -W` of a jump host.
#[test]
fn a_jump_host_is_not_offered_the_memory_key() {
    let dir = Dir::new("memory-jump");
    let (server, config) = keyless_server(&dir, ExecReply::Silent, DirectReply::Refuse(2));
    let jump = format!("Host h.example\n  ProxyJump j@hop\n\n{config}");
    // The control: with its own key file the jump host lets the client in, and the next hop's
    // channel is what fails (the server refuses `direct-tcpip`).
    let hop_key = format!(
        "Host hop\n  IdentityFile \"{}\"\n\n{jump}",
        dir.0.join("id_test").display()
    );
    let (connector, _) = counted(&dir, &hop_key);
    let error = open_session_to(&connector, &SshTarget::parse("h.example")).unwrap_err();
    assert!(
        matches!(&error, SshBackendError::Connect { detail, .. } if detail.contains("jump host")),
        "{error:?}"
    );
    // Without it the memory key, which the server would let in, is not tried at the jump host.
    let before = keys_offered(&server);
    let (connector, _) = counted(&dir, &jump);
    let error = open_session_to(&connector, &target_with(&[memory(&client_key())])).unwrap_err();
    assert!(
        matches!(&error, SshBackendError::AuthFailed { user, .. } if user == "j"),
        "{error:?}"
    );
    assert_eq!(
        keys_offered(&server),
        before,
        "no key was offered to the jump host"
    );
}

/// The key goes when the last target that holds it goes: an open session keeps none of it.
#[test]
fn an_open_session_keeps_no_hold_of_the_memory_key() {
    let dir = Dir::new("memory-drop");
    let (_server, config) = keyless_server(&dir, ExecReply::Silent, DirectReply::Refuse(2));
    let (connector, _) = counted(&dir, &config);
    let key = memory(&client_key());
    let watch = key.watch();
    let target = target_with(&[key]);
    let session = {
        use crate::embedded::resolve::{Purpose, load, resolve_chain};
        let ctx = connector.embedded_ctx();
        let set = load(ctx.settings).expect("load");
        let chain =
            resolve_chain(&set, ctx.settings, &target, Purpose::Tunnel, ctx.verify).expect("chain");
        crate::embedded::session::open(ctx, &chain).expect("session")
    };
    assert!(watch.upgrade().is_some(), "the target holds it");
    drop(target);
    assert!(
        watch.upgrade().is_none(),
        "nothing else holds the key once its target is gone"
    );
    assert!(!session.conn.is_closed(), "the session goes on without it");
}

/// Two sessions of two memory keys, both authenticated: a call with the same key rejoins each,
/// and authenticates no more.
#[test]
fn each_of_two_sessions_is_rejoined_by_its_own_memory_key() {
    let dir = Dir::new("memory-two-sessions");
    let (server, config) = keyless_server_with(
        &dir,
        ExecReply::Silent,
        DirectReply::Refuse(2),
        AuthRule::TwoKeys,
    );
    let (connector, sessions) = counted(&dir, &config);
    let first = session_of(&connector, &target_with(&[memory(&client_key())]));
    let second = session_of(&connector, &target_with(&[memory(&second_key())]));
    assert_eq!(sessions.load(Ordering::SeqCst), 2, "both got in");
    assert!(!Arc::ptr_eq(&first, &second));
    let offered = keys_offered(&server);
    let again = session_of(&connector, &target_with(&[memory(&client_key())]));
    assert!(Arc::ptr_eq(&again, &first), "the first key's session");
    let again = session_of(&connector, &target_with(&[memory(&second_key())]));
    assert!(Arc::ptr_eq(&again, &second), "the second key's session");
    assert_eq!(sessions.load(Ordering::SeqCst), 2);
    assert_eq!(keys_offered(&server), offered, "no new authentication");
}

/// An agent that lists the memory key is asked first, as `ssh` asks it; when it refuses to
/// sign it does not take the key away: the memory key signs itself.
#[cfg(unix)]
#[test]
fn a_memory_key_signs_when_the_agent_that_lists_it_refuses() {
    let dir = Dir::new("memory-agent");
    let (server, config) = keyless_server(&dir, ExecReply::Silent, DirectReply::Refuse(2));
    let socket = dir.0.join("a.sock");
    let config = config.replace(
        "IdentityAgent none",
        &format!("IdentityAgent \"{}\"", socket.display()),
    );
    assert!(config.contains("a.sock"), "{config}");
    let refused = server.refusing_agent(&socket, &[client_key()]);
    // The control: the agent's key alone (offered once `IdentitiesOnly` is off) is refused by
    // the agent, so nothing gets in.
    let (connector, _) = counted(
        &dir,
        &config.replace("IdentitiesOnly yes", "IdentitiesOnly no"),
    );
    let error = open_session_to(&connector, &SshTarget::parse("h.example")).unwrap_err();
    assert!(
        matches!(error, SshBackendError::AuthFailed { .. }),
        "{error:?}"
    );
    let before = refused.load(Ordering::SeqCst);
    assert!(before > 0, "the agent refused the control's signature");
    let (connector, sessions) = counted(&dir, &config);
    open_session_to(&connector, &target_with(&[memory(&client_key())]))
        .expect("the memory key signs");
    assert_eq!(sessions.load(Ordering::SeqCst), 1);
    assert_eq!(
        refused.load(Ordering::SeqCst),
        before + 1,
        "the agent was asked first and refused once"
    );
}

/// Runs an exec of a target with a memory key on `connector`, whose read of `fifo` does not
/// answer, cancels it once the read started, and drops the target: the key is gone while the
/// read still waits, as the blocking read holds only the number of keys.
#[cfg(unix)]
fn a_cancelled_read_holds_no_key(connector: SshConnector, fifo: &std::path::Path) {
    let limit = Duration::from_secs(10);
    let key = memory(&client_key());
    let watch = key.watch();
    let target = target_with(&[key]);
    let cancel = crate::SshCancel::new();
    let options = ExecOptions {
        cancel: Some(cancel.clone()),
        ..ExecOptions::default()
    };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let out = connector.exec(&target, "true", options).map(drop);
        drop(target);
        tx.send(out).unwrap_or_default();
    });
    let end = reader_of(fifo, limit);
    cancel.cancel();
    let out = rx
        .recv_timeout(limit)
        .expect("the cancel did not stop the exec");
    assert!(matches!(out, Err(crate::ExecError::Cancelled)), "{out:?}");
    assert!(
        watch.upgrade().is_none(),
        "the key is gone while the read of {} still waits",
        fifo.display()
    );
    drop(end);
}

/// The configuration and known_hosts files are read on a blocking thread, which a cancel
/// leaves running: it holds no memory key, so the key goes with its target.
#[cfg(unix)]
#[test]
fn a_cancelled_file_read_holds_no_memory_key() {
    let _ports = crate::test_ports::shared();
    let dir = Dir::new("memory-fifo");
    let config = dir.0.join("config-fifo");
    make_fifo(&config);
    a_cancelled_read_holds_no_key(embedded_on_file(&dir, &config), &config);
    let (_listener, port) = silent_server();
    let known = dir.0.join("known-hosts-fifo");
    make_fifo(&known);
    let config = dir.0.join("known-hosts.config");
    std::fs::write(
        &config,
        format!(
            "Host *\n  HostName 127.0.0.1\n  Port {port}\n  UserKnownHostsFile \"{}\"\n  \
             ConnectTimeout 60\n",
            known.display()
        ),
    )
    .expect("config");
    a_cancelled_read_holds_no_key(embedded_on_file(&dir, &config), &known);
}

/// More memory keys than `ssh` takes identities end at the door, before anything is resolved
/// or connected, with the refusal the resolution gives (`SSH_MAX_IDENTITY_FILES`).
#[test]
fn more_memory_keys_than_ssh_takes_end_at_once() {
    let dir = Dir::new("memory-many");
    let (server, config) = keyless_server(&dir, ExecReply::Silent, DirectReply::Refuse(2));
    let (connector, sessions) = counted(&dir, &config);
    let max = tasty_net_ssh_config::options::MAX_IDENTITY_FILES;
    let key = memory(&client_key());
    let full = target_with(&vec![key.clone(); max]);
    let selected = connector.select(&full).expect("as many as ssh takes");
    let over = target_with(&vec![key; max + 1]);
    let too_many = |e: &SshBackendError| {
        matches!(e, SshBackendError::ConfigRefused { refusal, .. }
            if refusal.kind == "config_error"
                && refusal.origin.as_deref() == Some("target")
                && refusal.message == format!("Too many identity files specified (max {max})"))
    };
    let error = connector.select(&over).unwrap_err();
    assert!(too_many(&error), "{error:?}");
    let (refused, shown) = connector.select_shown(&over);
    assert_eq!(refused, Err(error));
    assert_eq!(
        shown.and_then(|s| s.backend),
        Some(SshBackendKind::Embedded)
    );
    let error = connector
        .resolve(&selected, &over, &SshPurpose::Tunnel)
        .unwrap_err();
    assert!(too_many(&error), "{error:?}");
    let error = connector.tunnel(&selected, &over, 4100, None).unwrap_err();
    assert!(
        matches!(&error, TunnelError::Backend(e) if too_many(e)),
        "{error:?}"
    );
    let error = connector
        .exec(&over, "true", ExecOptions::default())
        .unwrap_err();
    assert!(
        matches!(&error, crate::ExecError::Backend(e) if too_many(e)),
        "{error:?}"
    );
    assert!(
        matches!(connector.sftp(&over), Err(crate::SftpError::Backend(e)) if too_many(&e)),
        "sftp"
    );
    let inspection = connector.inspect(Some(&over), SshPurpose::Tunnel);
    assert!(
        matches!(&inspection.backend, Err(e) if too_many(e)),
        "{:?}",
        inspection.backend
    );
    let refusal = inspection.target.and_then(|t| t.refusal).expect("refusal");
    assert!(
        refusal.message.contains("Too many identity files"),
        "{refusal:?}"
    );
    assert_eq!(sessions.load(Ordering::SeqCst), 0, "nothing connected");
    assert_eq!(keys_offered(&server), 0);
    // The full target gets in, so the refusal above is the count's.
    open_session_to(&connector, &full).expect("in");
    assert_eq!(sessions.load(Ordering::SeqCst), 1);
}

/// Whether `e` is the refusal of more memory keys than `ssh` takes identities.
fn too_many(e: &SshBackendError) -> bool {
    let max = tasty_net_ssh_config::options::MAX_IDENTITY_FILES;
    matches!(e, SshBackendError::ConfigRefused { refusal, .. }
        if refusal.kind == "config_error"
            && refusal.origin.as_deref() == Some("target")
            && refusal.message == format!("Too many identity files specified (max {max})"))
}

/// A target with one memory key more than `ssh` takes identities.
fn over_the_count() -> SshTarget {
    let max = tasty_net_ssh_config::options::MAX_IDENTITY_FILES;
    target_with(&vec![memory(&client_key()); max + 1])
}

/// An embedded connector whose only configuration file is `config`.
fn on_config(dir: &Dir, config: &std::path::Path) -> SshConnector {
    let mut s = settings("embedded");
    s.set_text("embedded.config_file", &config.to_string_lossy())
        .expect("config_file");
    s.set_text("embedded.system_config_file", "none")
        .expect("system");
    s.set_text("embedded.home", &dir.0.to_string_lossy())
        .expect("home");
    s.set_text("embedded.local_user", "u").expect("user");
    SshConnector::new(s)
}

/// Each public entry point that takes a target, given `over`: the names of those that did
/// not end with the count's refusal ([`too_many`]).
fn entries_past_the_door(connector: &SshConnector, over: &SshTarget) -> Vec<&'static str> {
    // The choice reads no file.
    let selected = connector
        .select(&SshTarget::parse("h"))
        .expect("the embedded backend");
    let discovered = crate::Discovered {
        value: 0_u16,
        remote_argv: Vec::new(),
        target: None,
    };
    let config = discovery_config();
    let mut past = Vec::new();
    let mut check = |name: &'static str, refused: bool| {
        if !refused {
            past.push(name);
        }
    };
    check(
        "select",
        connector.select(over).is_err_and(|e| too_many(&e)),
    );
    check(
        "select_shown",
        connector.select_shown(over).0.is_err_and(|e| too_many(&e)),
    );
    check(
        "resolve",
        connector
            .resolve(&selected, over, &SshPurpose::Tunnel)
            .is_err_and(|e| too_many(&e)),
    );
    check(
        "discover_remote_port",
        connector
            .discover_remote_port(
                &selected,
                over,
                crate::PortMode::Auto,
                &config,
                crate::decode_port,
            )
            .is_err_and(|e| e.config_refused().is_some_and(too_many)),
    );
    check(
        "detect_port_mode",
        connector
            .detect_port_mode(&selected, over, &config, crate::decode_port)
            .is_err_and(|e| e.config_refused().is_some_and(too_many)),
    );
    check(
        "discovery_target",
        connector
            .discovery_target(&selected, over, &discovered)
            .is_err_and(|e| too_many(&e)),
    );
    check(
        "tunnel",
        matches!(connector.tunnel(&selected, over, 4100, None),
            Err(TunnelError::Backend(e)) if too_many(&e)),
    );
    check(
        "exec",
        matches!(connector.exec(over, "true", ExecOptions::default()),
            Err(crate::ExecError::Backend(e)) if too_many(&e)),
    );
    check(
        "sftp",
        matches!(connector.sftp(over), Err(crate::SftpError::Backend(e)) if too_many(&e)),
    );
    let inspection = connector.inspect(Some(over), SshPurpose::Tunnel);
    check(
        "inspect",
        inspection.backend.as_ref().is_err_and(too_many)
            && inspection.files.is_empty()
            && inspection
                .target
                .and_then(|t| t.refusal)
                .is_some_and(|r| r.origin.as_deref() == Some("target")),
    );
    // The system backend's own entry points, on a launcher whose program is not there: the
    // count ends them before the refusal of the system backend would.
    #[cfg(feature = "system-ssh")]
    {
        let launcher = SshLauncher::new(std::env::temp_dir().join("tasty-net-ssh-no-ssh"));
        check(
            "SshTunnel::establish",
            matches!(crate::SshTunnel::establish(&launcher, over, 4100),
                Err(TunnelError::Backend(e)) if too_many(&e)),
        );
        check(
            "system discover_remote_port",
            crate::discover_remote_port(
                &launcher,
                over,
                crate::PortMode::Auto,
                &config,
                crate::decode_port,
            )
            .is_err_and(|e| e.config_refused().is_some_and(too_many)),
        );
        check(
            "system detect_port_mode",
            crate::detect_port_mode(&launcher, over, &config, crate::decode_port)
                .is_err_and(|e| e.config_refused().is_some_and(too_many)),
        );
    }
    past
}

/// The count of the memory keys is the first step of each entry point: with a configuration
/// file that cannot be opened, every entry point ends with the count's refusal, not the
/// file's, while a target within the count gets the file's.
#[test]
fn the_count_of_memory_keys_comes_before_the_configuration_is_read() {
    let dir = Dir::new("memory-door");
    let connector = on_config(&dir, &dir.0.join("no-such-config"));
    assert_eq!(
        entries_past_the_door(&connector, &over_the_count()),
        Vec::<&str>::new()
    );
    // The control: the file is read for a target within the count, and refused.
    let error = connector
        .resolve(
            &connector
                .select(&target_with(&[memory(&client_key())]))
                .expect("embedded"),
            &target_with(&[memory(&client_key())]),
            &SshPurpose::Tunnel,
        )
        .unwrap_err();
    assert!(
        matches!(&error, SshBackendError::ConfigRefused { refusal, .. }
            if refusal.kind == "config_error" && refusal.origin.as_deref() != Some("target")),
        "{error:?}"
    );
}

/// With a configuration file that does not answer (a FIFO nothing writes to), every entry
/// point still ends with the count's refusal at once: none opens the file.
#[cfg(unix)]
#[test]
fn the_count_of_memory_keys_ends_before_a_configuration_that_does_not_answer() {
    let dir = Dir::new("memory-door-fifo");
    let fifo = dir.0.join("config-fifo");
    make_fifo(&fifo);
    let connector = on_config(&dir, &fifo);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tx.send(entries_past_the_door(&connector, &over_the_count()))
            .unwrap_or_default();
    });
    let past = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("an entry point waited for the configuration file");
    assert_eq!(past, Vec::<&str>::new());
}

/// The 16-character pieces of the key's base64 text: none may be in an output.
fn pieces(text: &str) -> Vec<String> {
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
    body.as_bytes()
        .chunks(16)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect()
}

fn assert_clean(shown: &str, secrets: &[String]) {
    for secret in secrets {
        assert!(!shown.contains(secret.as_str()), "{secret} in {shown}");
    }
}

/// The passphrase [`no_output_carries_a_memory_key_or_its_passphrase`] gives that does not
/// decrypt the key.
const WRONG_PASSPHRASE: &str = "tasty-memory-not-it";

#[test]
fn no_output_carries_a_memory_key_or_its_passphrase() {
    let dir = Dir::new("memory-secret");
    let (_server, config) = keyless_server(&dir, ExecReply::Silent, DirectReply::Refuse(2));
    // A directive the embedded backend reads and does not support, so the resolution has
    // notes to show.
    let config = format!("Host h.example\n  GSSAPIAuthentication yes\n\n{config}");
    let (connector, _) = counted(&dir, &config);
    let (right_text, wrong_text) = (encrypted_text(&client_key()), encrypted_text(&other_key()));
    let mut secrets = pieces(&right_text);
    secrets.extend(pieces(&wrong_text));
    secrets.extend(pieces(&openssh_text(&client_key())));
    secrets.extend(pieces(&openssh_text(&other_key())));
    secrets.push(PASSPHRASE.to_string());
    secrets.push(WRONG_PASSPHRASE.to_string());
    let key = |text: &str| {
        MemoryKey::new(text.as_bytes().to_vec(), Some(PASSPHRASE.into())).expect("memory key")
    };
    let right = target_with(&[key(&right_text)]);
    let wrong = target_with(&[key(&wrong_text)]);
    let mut shown = vec![format!("{right:?}"), format!("{right:#?}")];
    for purpose in [
        SshPurpose::Tunnel,
        SshPurpose::Exec {
            command: "true".into(),
        },
    ] {
        let inspection = connector.inspect(Some(&right), purpose);
        let target = inspection.target.clone().expect("target");
        assert!(
            target
                .notes
                .iter()
                .any(|n| n.keyword == "gssapiauthentication"),
            "{:?}",
            target.notes
        );
        shown.extend(target.notes.iter().map(|n| format!("{n} {n:?}")));
        shown.push(format!("{inspection:?}"));
    }
    open_session_to(&connector, &right).expect("in");
    let error = open_session_to(&connector, &wrong).unwrap_err();
    shown.push(format!("{error} {error:?}"));
    let error = connector
        .exec(&wrong, "true", ExecOptions::default())
        .unwrap_err();
    shown.push(format!("{error} {error:?}"));
    let bad = MemoryKey::new(wrong_text.into_bytes(), Some(WRONG_PASSPHRASE.into())).unwrap_err();
    assert_eq!(bad, crate::MemoryKeyError::WrongPassphrase);
    shown.push(format!("{bad} {bad:?}"));
    for text in &shown {
        assert_clean(text, &secrets);
    }
    assert!(
        shown[0].contains(&key(&right_text).fingerprint().fingerprint),
        "{}",
        shown[0]
    );
}

fn discovery_config() -> crate::PortDiscoveryConfig {
    crate::PortDiscoveryConfig {
        remote_program: "tasty".into(),
        remote_args: Vec::new(),
        data_dir: ".tasty".into(),
        port_file: "port".into(),
        explicit_port_file: None,
    }
}

/// The system backend cannot use a memory key: it refuses the target at the choice and at each
/// of its entry points, without falling back and without starting `ssh`.
#[cfg(feature = "system-ssh")]
#[test]
fn the_system_backend_refuses_a_target_with_memory_keys() {
    let unavailable = SshBackendError::BackendUnavailable {
        backend: SshBackendKind::System,
        reason: crate::UnavailableReason::MemoryKey,
    };
    let spawned = Arc::new(AtomicUsize::new(0));
    let launcher = SshLauncher::new(std::env::current_exe().expect("exe")).with_spawn_hook(
        crate::SpawnHook::new({
            let spawned = Arc::clone(&spawned);
            move |_| {
                spawned.fetch_add(1, Ordering::SeqCst);
                Err(std::io::Error::other("no child in this test"))
            }
        }),
    );
    let target = target_with(&[memory(&client_key())]);
    let same_choice = |shown: Option<SelectedBackend>, want: &SelectedBackend| {
        let shown = shown.expect("a choice to show");
        assert_eq!(
            (shown.backend, &shown.reason, shown.program()),
            (want.backend, &want.reason, want.program())
        );
    };
    for backend in ["system", "auto"] {
        let connector = SshConnector::new(settings(backend)).with_launcher(launcher.clone());
        // Without memory keys the system backend is chosen.
        let plain = connector
            .select(&SshTarget::parse("h.example"))
            .expect("system");
        assert_eq!(plain.backend, Some(SshBackendKind::System));
        assert_eq!(
            connector.select(&target),
            Err(unavailable.clone()),
            "{backend}"
        );
        // The refusal still shows the backend and the program the settings chose.
        let (refused, shown) = connector.select_shown(&target);
        assert_eq!(refused, Err(unavailable.clone()));
        same_choice(shown, &plain);
        let inspection = connector.inspect(Some(&target), SshPurpose::Tunnel);
        assert_eq!(inspection.backend, Err(unavailable.clone()));
        same_choice(inspection.shown_backend, &plain);
        let error = connector
            .exec(&target, "true", ExecOptions::default())
            .unwrap_err();
        assert_eq!(error, crate::ExecError::Backend(unavailable.clone()));
        // The entry points with a choice made for another target refuse it too.
        let error = connector
            .discover_remote_port(
                &plain,
                &target,
                crate::PortMode::Auto,
                &discovery_config(),
                crate::decode_port,
            )
            .unwrap_err();
        assert_eq!(error.config_refused(), Some(&unavailable));
        let error = connector.tunnel(&plain, &target, 4100, None).unwrap_err();
        assert!(
            matches!(&error, TunnelError::Backend(e) if *e == unavailable),
            "{error:?}"
        );
        assert!(!error.to_string().contains(PASSPHRASE));
        // The `ssh -G` reads before a tunnel and for a discovery's target refuse it too.
        let expected = crate::EffectiveTarget {
            hostname: "h.example".into(),
            port: 22,
            user: "u".into(),
            jump: String::new(),
            hops: Vec::new(),
        };
        let error = connector
            .tunnel(&plain, &target, 4100, Some(&expected))
            .unwrap_err();
        assert!(
            matches!(&error, TunnelError::Backend(e) if *e == unavailable),
            "{error:?}"
        );
        let discovered = crate::Discovered {
            value: 4100u16,
            remote_argv: vec!["tasty-port-probe".into()],
            target: None,
        };
        assert_eq!(
            connector.discovery_target(&plain, &target, &discovered),
            Err(unavailable.clone())
        );
        assert!(
            matches!(connector.sftp(&target), Err(crate::SftpError::Backend(e)) if e == unavailable),
            "{backend}"
        );
        // The system SFTP entry itself, before its session type check.
        let opened =
            crate::system::sftp::sftp(&launcher, &connector.embedded, &target, plain.clone());
        assert!(
            matches!(opened, Err(crate::SftpError::Backend(e)) if e == unavailable),
            "{backend}"
        );
    }
    // With no program, `system` refuses the memory keys before it looks for one, and shows
    // the files it looked at; `auto` falls back to the embedded backend.
    let missing = SshLauncher::new(std::env::temp_dir().join("tasty-net-ssh-memory-no-such-ssh"));
    let connector = SshConnector::new(settings("system")).with_launcher(missing.clone());
    let not_found = connector
        .select(&SshTarget::parse("h.example"))
        .unwrap_err();
    assert!(
        matches!(not_found, SshBackendError::NotFound { .. }),
        "{not_found:?}"
    );
    assert_eq!(connector.select(&target), Err(unavailable.clone()));
    let (refused, shown) = connector.select_shown(&target);
    assert_eq!(refused, Err(unavailable.clone()));
    same_choice(shown, &not_found.selection().expect("not found"));
    same_choice(
        connector
            .inspect(Some(&target), SshPurpose::Tunnel)
            .shown_backend,
        &not_found.selection().expect("not found"),
    );
    let connector = SshConnector::new(settings("auto")).with_launcher(missing);
    assert_eq!(
        connector.select(&target).expect("embedded").backend,
        Some(SshBackendKind::Embedded)
    );
    // The launcher API applies the same rule.
    let error = crate::SshTunnel::establish(&launcher, &target, 4100).unwrap_err();
    assert!(
        matches!(&error, TunnelError::Backend(e) if *e == unavailable),
        "{error:?}"
    );
    let error = crate::discover_remote_port(
        &launcher,
        &target,
        crate::PortMode::Auto,
        &discovery_config(),
        crate::decode_port,
    )
    .unwrap_err();
    assert_eq!(error.config_refused(), Some(&unavailable));
    assert_eq!(spawned.load(Ordering::SeqCst), 0, "no ssh was started");
    assert_eq!(
        unavailable.to_string(),
        "The system SSH backend cannot use the memory keys of this target; the embedded backend can."
    );
}
