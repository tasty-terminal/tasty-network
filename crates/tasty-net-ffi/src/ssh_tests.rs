//! The SSH setup of `TastyNet::new_with_ssh` and the adapter of the app's `SshPrompt`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tasty_net_ssh::settings::Value;
use tasty_net_ssh::{
    JumpHop, KeyFingerprint, MemoryKeyError, PortDiscoveryConfig, PortMode, ResolvedTarget,
    SelectedBackend, SshPrompt as CorePrompt, SshPurpose, SshTarget, ValueSource,
};

use crate::error::{HandshakeFailure, SetupFailure};
use crate::net::{AttachOptions, RequestOptions, TastyNet};
use crate::prompt::{HostKeyQuestionRecord, KeyboardInteractiveRecord, SshPrompt, SshPromptError};
use crate::records::{
    JumpHopRecord, ResolvedTargetRecord, SettingEntry, SshBackendKindRecord, ValueSourceRecord,
    backend_of,
};
use crate::ssh::{
    AppPrompt, KeyFingerprintRecord, MemoryKeyFailure, PortDiscoveryInput, PortModeKind, SshKey,
    SshSettingInput, SshSettingValue, SshSetup, SshTargetFailure, SshTargetInput, TargetEntry,
    settings_of,
};
use crate::tests::{TempDir, config};

fn setup(dir: &TempDir, settings: Vec<SshSettingInput>) -> SshSetup {
    SshSetup {
        home: dir.0.join("home").to_string_lossy().into_owned(),
        ssh_dir: None,
        settings,
    }
}

fn input(key: &str, value: SshSettingValue) -> SshSettingInput {
    SshSettingInput {
        key: key.to_string(),
        value,
    }
}

fn row<'a>(rows: &'a [SettingEntry], key: &str) -> &'a SettingEntry {
    rows.iter()
        .find(|r| r.key == key)
        .unwrap_or_else(|| panic!("no row {key}"))
}

#[test]
fn the_ssh_settings_show_the_bindings_values_and_the_apps() {
    let dir = TempDir::new();
    let ssh = setup(
        &dir,
        vec![
            input(
                "embedded.auth_timeout",
                SshSettingValue::Duration {
                    value: Duration::from_secs(1),
                },
            ),
            input(
                "ssh.overrides",
                SshSettingValue::Strings {
                    values: vec!["ServerAliveInterval=5".to_string()],
                },
            ),
        ],
    );
    let net = TastyNet::new_with_ssh(config(&dir), ssh.clone(), None, None, None).expect("new");
    let rows = net.settings();
    let auth = row(&rows, "embedded.auth_timeout");
    assert_eq!(
        auth.value,
        Value::Duration(Duration::from_secs(1)).to_string()
    );
    assert_eq!(auth.source, "configured");
    assert_eq!(row(&rows, "ssh.backend").value, "embedded");
    assert_eq!(row(&rows, "embedded.home").value, ssh.home);
    assert_eq!(row(&rows, "embedded.system_config_file").value, "none");
    assert_eq!(
        row(&rows, "ssh.overrides").value,
        "GlobalKnownHostsFile=none, ServerAliveInterval=5"
    );
    // No value (the default configuration file is `<ssh_dir>/config` only when looked up) is
    // `-`, as the core shows it; `none` stays `none`.
    let core = settings_of(&ssh).expect("settings");
    for entry in core.text_entries() {
        let shown = row(&rows, entry.key);
        match &entry.value {
            Some(v) => assert_eq!(shown.value, v.to_string()),
            None => assert_eq!(shown.value, "-"),
        }
    }
    for entry in core.entries() {
        assert_eq!(row(&rows, entry.key).value, entry.value.to_string());
    }
    // The SSH rows come after this crate's own, in the core's order.
    let keys: Vec<&str> = rows.iter().map(|r| r.key.as_str()).collect();
    let core_keys: Vec<&str> = core
        .entries()
        .iter()
        .map(|e| e.key)
        .chain(core.text_entries().iter().map(|e| e.key))
        .collect();
    assert!(keys.ends_with(&core_keys));
}

#[test]
fn a_refused_ssh_setup_makes_no_device_key() {
    let cases: Vec<(SshSetup, &str)> = {
        let dir = TempDir::new();
        vec![
            (
                setup(
                    &dir,
                    vec![input(
                        "embedded.auth_timeout",
                        SshSettingValue::Duration {
                            value: Duration::ZERO,
                        },
                    )],
                ),
                "embedded.auth_timeout",
            ),
            (
                setup(
                    &dir,
                    vec![input(
                        "embedded.home",
                        SshSettingValue::Text {
                            value: "/elsewhere".to_string(),
                        },
                    )],
                ),
                "embedded.home",
            ),
            (
                setup(
                    &dir,
                    vec![input(
                        "ssh.backend",
                        SshSettingValue::Text {
                            value: "system".to_string(),
                        },
                    )],
                ),
                "ssh.backend",
            ),
            (
                setup(
                    &dir,
                    vec![input(
                        "embedded.ssh_dir",
                        SshSettingValue::Text {
                            value: "/elsewhere".to_string(),
                        },
                    )],
                ),
                "embedded.ssh_dir",
            ),
            (
                setup(
                    &dir,
                    vec![input("no.such.key", SshSettingValue::Count { value: 1 })],
                ),
                "no.such.key",
            ),
        ]
    };
    for (ssh, want) in cases {
        let dir = TempDir::new();
        match TastyNet::new_with_ssh(config(&dir), ssh, None, None, None) {
            Err(SetupFailure::InvalidSshSetting { key, .. }) => assert_eq!(key, want),
            other => panic!("{want}: {other:?}"),
        }
        assert!(!dir.0.join("keys").exists(), "{want} made a key");
    }
    let dir = TempDir::new();
    let relative = SshSetup {
        home: "home".to_string(),
        ssh_dir: None,
        settings: Vec::new(),
    };
    assert!(matches!(
        TastyNet::new_with_ssh(config(&dir), relative, None, None, None),
        Err(SetupFailure::InvalidSshHome { .. })
    ));
    assert!(!dir.0.join("keys").exists());
}

/// The bindings' own `ssh.overrides` entry counts against the core's 64.
#[test]
fn the_app_gives_up_to_63_overrides() {
    let dir = TempDir::new();
    let list = |n: usize| {
        input(
            "ssh.overrides",
            SshSettingValue::Strings {
                values: vec!["ServerAliveInterval=5".to_string(); n],
            },
        )
    };
    assert!(settings_of(&setup(&dir, vec![list(63)])).is_ok());
    assert!(matches!(
        settings_of(&setup(&dir, vec![list(64)])),
        Err(SetupFailure::InvalidSshSetting { .. })
    ));
}

/// The resolution the bindings set up reads no system configuration file.
#[test]
fn the_resolution_reads_no_system_configuration_file() {
    let dir = TempDir::new();
    let ssh = setup(&dir, Vec::new());
    let settings = settings_of(&ssh).expect("settings");
    let inspection = tasty_net_ssh::SshConnector::new(settings).inspect(None, SshPurpose::Tunnel);
    // The user configuration file is listed, read or missing: an empty list would check nothing.
    assert!(!inspection.files.is_empty(), "no configuration file listed");
    for file in &inspection.files {
        assert!(
            file.path.starts_with(&ssh.home),
            "{} is outside the SSH home",
            file.path.display()
        );
    }
}

#[derive(Default)]
struct Recorder {
    asked: Mutex<Vec<String>>,
    fail: bool,
}

impl SshPrompt for Recorder {
    fn passphrase(&self, key_file: String) -> Result<Option<String>, SshPromptError> {
        self.asked
            .lock()
            .unwrap()
            .push(format!("passphrase {key_file}"));
        self.answer(Some("p".to_string()))
    }

    fn password(&self, user: String, host: String) -> Result<Option<String>, SshPromptError> {
        self.asked
            .lock()
            .unwrap()
            .push(format!("password {user}@{host}"));
        self.answer(Some("w".to_string()))
    }

    fn keyboard_interactive(
        &self,
        request: KeyboardInteractiveRecord,
    ) -> Result<Option<Vec<String>>, SshPromptError> {
        self.asked
            .lock()
            .unwrap()
            .push(format!("kbd {} {}", request.name, request.prompts.len()));
        self.answer(Some(vec!["k".to_string(); request.prompts.len()]))
    }

    fn confirm_host_key(&self, question: HostKeyQuestionRecord) -> Result<bool, SshPromptError> {
        self.asked
            .lock()
            .unwrap()
            .push(format!("host {}", question.fingerprint));
        self.answer(true)
    }
}

impl Recorder {
    fn answer<T>(&self, value: T) -> Result<T, SshPromptError> {
        if self.fail {
            Err(SshPromptError::Failed {
                reason: "app-error-marker".to_string(),
            })
        } else {
            Ok(value)
        }
    }
}

/// The core's keyboard-interactive and host key questions cannot be made outside the core
/// (`#[non_exhaustive]`); the end-to-end tests of tasty-net-demo ask them.
#[test]
fn the_adapter_passes_the_apps_answers_and_drops_its_errors() {
    let app = Arc::new(Recorder::default());
    let prompt = AppPrompt(app.clone());
    assert_eq!(
        prompt.passphrase(Path::new("/app/.ssh/id_ed25519")),
        Some("p".to_string())
    );
    assert_eq!(prompt.password("me", "example"), Some("w".to_string()));
    assert_eq!(
        *app.asked.lock().unwrap(),
        ["passphrase /app/.ssh/id_ed25519", "password me@example"]
    );

    let failing = AppPrompt(Arc::new(Recorder {
        fail: true,
        ..Recorder::default()
    }));
    assert_eq!(failing.passphrase(Path::new("/k")), None);
    assert_eq!(failing.password("me", "example"), None);
    assert!(!format!("{failing:?}").contains("app-error-marker"));
}

fn discovery(mode: PortModeKind) -> PortDiscoveryInput {
    PortDiscoveryInput {
        mode,
        remote_program: "peer".to_string(),
        remote_args: vec!["port".to_string(), "--json".to_string()],
        data_dir: ".peer".to_string(),
        port_file: "port.json".to_string(),
        explicit_port_file: None,
    }
}

fn target(destination: &str, discovery: Option<PortDiscoveryInput>) -> SshTargetInput {
    SshTargetInput {
        destination: destination.to_string(),
        port: Some(2222),
        identity_file: Some("/app/keys/id".to_string()),
        options: vec!["ConnectTimeout=5".to_string()],
        discovery,
        keys: vec![],
    }
}

#[test]
fn a_target_is_registered_replaced_and_removed_by_alias() {
    let dir = TempDir::new();
    let net =
        TastyNet::new_with_ssh(config(&dir), setup(&dir, vec![]), None, None, None).expect("new");
    assert!(net.ssh_targets().is_empty());

    let keys = net
        .set_ssh_target(
            "b".to_string(),
            target("me@b", Some(discovery(PortModeKind::Auto))),
        )
        .expect("b");
    assert!(keys.is_empty());
    net.set_ssh_target("a".to_string(), target("a", None))
        .expect("a");
    let shown = net.ssh_targets();
    assert_eq!(
        shown.iter().map(|t| t.alias.as_str()).collect::<Vec<_>>(),
        ["a", "b"]
    );
    let b = &shown[1];
    assert_eq!(b.destination, "me@b");
    assert_eq!(b.port, Some(2222));
    assert_eq!(b.identity_file.as_deref(), Some("/app/keys/id"));
    assert_eq!(b.options, ["ConnectTimeout=5"]);
    assert_eq!(b.discovery, Some(discovery(PortModeKind::Auto)));
    assert!(b.keys.is_empty());

    net.set_ssh_target("b".to_string(), target("other", None))
        .expect("replace");
    let shown = net.ssh_targets();
    assert_eq!(shown.len(), 2);
    assert_eq!(shown[1].destination, "other");
    assert_eq!(shown[1].discovery, None);

    assert!(net.remove_ssh_target("a".to_string()));
    assert!(!net.remove_ssh_target("a".to_string()));
    assert_eq!(net.ssh_targets().len(), 1);

    net.shutdown();
    assert!(net.ssh_targets().is_empty());
}

#[test]
fn a_target_without_ssh_or_with_an_empty_field_is_refused() {
    let dir = TempDir::new();
    let plain = TastyNet::new(config(&dir), None).expect("new");
    assert!(matches!(
        plain.set_ssh_target("a".to_string(), target("a", None)),
        Err(SshTargetFailure::NoSshSetup)
    ));
    assert!(plain.ssh_targets().is_empty());
    assert!(!plain.remove_ssh_target("a".to_string()));

    let dir = TempDir::new();
    let net =
        TastyNet::new_with_ssh(config(&dir), setup(&dir, vec![]), None, None, None).expect("new");
    assert!(matches!(
        net.set_ssh_target(String::new(), target("a", None)),
        Err(SshTargetFailure::EmptyAlias)
    ));
    assert!(matches!(
        net.set_ssh_target("a".to_string(), target("", None)),
        Err(SshTargetFailure::EmptyDestination)
    ));

    // (mode, the field left empty, whether the mode reads it)
    let cases = [
        (PortModeKind::Auto, "remote_program", true),
        (PortModeKind::Auto, "data_dir", true),
        (PortModeKind::Auto, "port_file", true),
        (PortModeKind::Subcommand, "remote_program", true),
        (PortModeKind::Subcommand, "data_dir", false),
        (PortModeKind::Subcommand, "port_file", false),
        (PortModeKind::FileUnix, "remote_program", false),
        (PortModeKind::FileUnix, "data_dir", true),
        (PortModeKind::FileUnix, "port_file", true),
        (PortModeKind::FileWindows, "remote_program", false),
        (PortModeKind::FileWindows, "data_dir", true),
        (PortModeKind::FileWindows, "port_file", true),
    ];
    for (mode, field, read) in cases {
        let mut d = discovery(mode);
        match field {
            "remote_program" => d.remote_program.clear(),
            "data_dir" => d.data_dir.clear(),
            _ => d.port_file.clear(),
        }
        let result = net.set_ssh_target("a".to_string(), target("a", Some(d)));
        match result {
            Err(SshTargetFailure::EmptyDiscoveryField { field: got }) if read => {
                assert_eq!(got, field, "{mode:?}");
            }
            Ok(_) if !read => {}
            other => panic!("{mode:?} {field}: {other:?}"),
        }
    }

    // An explicit file is read alone: the other fields may be empty, the file may not.
    let explicit = |file: &str| PortDiscoveryInput {
        mode: PortModeKind::Auto,
        remote_program: String::new(),
        remote_args: vec![],
        data_dir: String::new(),
        port_file: String::new(),
        explicit_port_file: Some(file.to_string()),
    };
    net.set_ssh_target("a".to_string(), target("a", Some(explicit("/r/port"))))
        .expect("explicit");
    match net.set_ssh_target("a".to_string(), target("a", Some(explicit("")))) {
        Err(SshTargetFailure::EmptyDiscoveryField { field }) => {
            assert_eq!(field, "explicit_port_file");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_target_becomes_the_core_target_and_discovery_it_describes() {
    let modes = [
        (PortModeKind::Auto, PortMode::Auto),
        (PortModeKind::Subcommand, PortMode::Subcommand),
        (PortModeKind::FileUnix, PortMode::FileUnix),
        (PortModeKind::FileWindows, PortMode::FileWindows),
    ];
    for (kind, mode) in modes {
        let mut d = discovery(kind);
        d.explicit_port_file = Some("/r/port".to_string());
        let entry = TargetEntry::new(target("me@host", Some(d))).expect("entry");
        let mut want = SshTarget::parse("me@host");
        want.ssh_port = Some(2222);
        want.identity_file = Some("/app/keys/id".to_string());
        want.extra_options = vec!["ConnectTimeout=5".to_string()];
        assert_eq!(entry.target, want);
        let config = PortDiscoveryConfig {
            remote_program: "peer".to_string(),
            remote_args: vec!["port".to_string(), "--json".to_string()],
            data_dir: ".peer".to_string(),
            port_file: "port.json".to_string(),
            explicit_port_file: Some("/r/port".to_string()),
        };
        assert_eq!(entry.discovery, Some((config, mode)));
        assert_eq!(
            format!("{entry:?}"),
            "TargetEntry { discovery: true, memory_keys: 0, .. }"
        );
    }
    let entry = TargetEntry::new(target("host", None)).expect("entry");
    assert_eq!(entry.discovery, None);
}

fn attach_options() -> AttachOptions {
    AttachOptions {
        holder: crate::records::LinkHolder::Dialer,
        ext: None,
        name: None,
        peer_name: None,
    }
}

fn request_options() -> RequestOptions {
    RequestOptions {
        name: None,
        peer_name: None,
    }
}

#[test]
fn an_ssh_open_needs_the_ssh_setup_a_registered_alias_and_its_discovery() {
    let dir = TempDir::new();
    let plain = TastyNet::new(config(&dir), None).expect("new");
    assert!(matches!(
        plain.open_ssh_attach("a".to_string(), attach_options(), None),
        Err(HandshakeFailure::NoSshSetup)
    ));
    assert!(matches!(
        plain.open_ssh_request("a".to_string(), request_options(), None),
        Err(HandshakeFailure::NoSshSetup)
    ));

    let dir = TempDir::new();
    let net =
        TastyNet::new_with_ssh(config(&dir), setup(&dir, vec![]), None, None, None).expect("new");
    match net.open_ssh_attach("a".to_string(), attach_options(), None) {
        Err(HandshakeFailure::UnknownSshTarget { alias }) => assert_eq!(alias, "a"),
        other => panic!("{other:?}"),
    }
    net.set_ssh_target("a".to_string(), target("a", None))
        .expect("a");
    match net.open_ssh_attach("a".to_string(), attach_options(), None) {
        Err(HandshakeFailure::NoPortDiscovery { alias }) => assert_eq!(alias, "a"),
        other => panic!("{other:?}"),
    }
    match net.open_ssh_request("a".to_string(), request_options(), None) {
        Err(e @ HandshakeFailure::NoPortDiscovery { .. }) => {
            assert_eq!(e.to_string(), "the SSH target a has no port discovery set");
            assert!(!e.is_retryable());
        }
        other => panic!("{other:?}"),
    }
    assert!(net.connections().is_empty());
}

#[test]
fn the_ssh_entry_carries_the_backend_and_the_resolution() {
    let none = SelectedBackend::not_found(vec![PathBuf::from("/usr/bin/ssh")]);
    assert_eq!(
        backend_of(&none),
        (None, "not_found (1 files looked at)".to_string())
    );
    assert_eq!(
        SshBackendKindRecord::from(tasty_net_ssh::SshBackendKind::Embedded),
        SshBackendKindRecord::Embedded
    );

    let resolved = ResolvedTarget {
        hostname: "b".to_string(),
        user: Some("me".to_string()),
        port: 2222,
        identity_files: vec![PathBuf::from("/app/home/.ssh/id_ed25519")],
        proxy_jump: vec![JumpHop {
            hostname: "j".to_string(),
            port: 22,
            user: "me".to_string(),
        }],
        sources: vec![ValueSource {
            keyword: "hostname".to_string(),
            value: "b".to_string(),
            source: "file:/app/home/.ssh/config:2".to_string(),
        }],
        memory_keys: vec![KeyFingerprint {
            key_type: "ssh-ed25519".to_string(),
            fingerprint: "SHA256:k".to_string(),
        }],
    };
    assert_eq!(
        ResolvedTargetRecord::from(&resolved),
        ResolvedTargetRecord {
            hostname: "b".to_string(),
            user: Some("me".to_string()),
            port: 2222,
            identity_files: vec!["/app/home/.ssh/id_ed25519".to_string()],
            proxy_jump: vec![JumpHopRecord {
                hostname: "j".to_string(),
                port: 22,
                user: "me".to_string(),
            }],
            sources: vec![ValueSourceRecord {
                keyword: "hostname".to_string(),
                value: "b".to_string(),
                source: "file:/app/home/.ssh/config:2".to_string(),
            }],
            memory_keys: vec![KeyFingerprintRecord {
                key_type: "ssh-ed25519".to_string(),
                fingerprint: "SHA256:k".to_string(),
            }],
        }
    );
}

/// Every core `MemoryKeyError` has its own variant and the core's sentence. A key that does
/// not read gives no part of its text or its passphrase back (S2 for the paths a unit test
/// reaches; a valid key is in the demo tests, which can make one).
#[test]
fn a_memory_key_failure_keeps_the_core_kind_and_no_part_of_the_key() {
    for e in [
        MemoryKeyError::NotText,
        MemoryKeyError::Unreadable,
        MemoryKeyError::Unsupported,
        MemoryKeyError::PassphraseRequired,
        MemoryKeyError::WrongPassphrase,
    ] {
        let ffi = MemoryKeyFailure::from(e);
        assert!(!matches!(ffi, MemoryKeyFailure::Other { .. }), "{e:?}");
        assert_eq!(ffi.to_string(), e.to_string(), "{e:?}");
    }

    let text = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn-key-marker-71\n-----END OPENSSH PRIVATE KEY-----\n";
    let passphrase = "passphrase-marker-72";
    for result in [
        SshKey::new(text.to_string()),
        SshKey::new_encrypted(text.to_string(), passphrase.to_string()),
    ] {
        let failure = result.expect_err("not a key");
        assert!(
            !matches!(failure, MemoryKeyFailure::Other { .. }),
            "{failure:?}"
        );
        for shown in [failure.to_string(), format!("{failure:?}")] {
            assert!(!shown.contains("key-marker-71"), "{shown}");
            assert!(!shown.contains("passphrase-marker-72"), "{shown}");
        }
    }
}
