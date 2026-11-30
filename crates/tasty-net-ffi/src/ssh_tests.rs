//! The SSH setup of `TastyNet::new_with_ssh` and the adapter of the app's `SshPrompt`.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tasty_net_ssh::settings::Value;
use tasty_net_ssh::{SshPrompt as CorePrompt, SshPurpose};

use crate::error::SetupFailure;
use crate::net::TastyNet;
use crate::prompt::{HostKeyQuestionRecord, KeyboardInteractiveRecord, SshPrompt, SshPromptError};
use crate::records::SettingEntry;
use crate::ssh::{AppPrompt, SshSettingInput, SshSettingValue, SshSetup, settings_of};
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
                SshSettingValue::List {
                    values: vec!["ServerAliveInterval=5".to_string()],
                },
            ),
        ],
    );
    let net = TastyNet::new_with_ssh(config(&dir), ssh.clone(), None, None).expect("new");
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
        match TastyNet::new_with_ssh(config(&dir), ssh, None, None) {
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
        TastyNet::new_with_ssh(config(&dir), relative, None, None),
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
            SshSettingValue::List {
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
