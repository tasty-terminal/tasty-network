//! The adapter of the app's `LocalNetworkCheck` and where `TastyNet::new_with_ssh` installs it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tasty_net_ssh::LocalNetworkCheck as CoreCheck;
use tasty_net_ssh::settings::Value;
use uniffi::UnexpectedUniFFICallbackError;

use crate::local_network::{AppLocalNetworkCheck, LocalNetworkCheck, LocalNetworkCheckError};
use crate::net::TastyNet;
use crate::ssh::{SshSettingInput, SshSettingValue, SshSetup, SshState, settings_of};
use crate::tests::{TempDir, config};

/// The marker of the app's error text; it must not show anywhere.
const MARKER: &str = "app-check-error-marker";

/// What the app answers.
enum Answer {
    Allow(bool),
    Fail,
    Unexpected,
}

/// An app check that records what it was asked and answers as told.
struct Recorder {
    asked: Mutex<Vec<(String, Option<String>)>>,
    answer: Answer,
}

impl Recorder {
    fn new(answer: Answer) -> Arc<Self> {
        Arc::new(Self {
            asked: Mutex::new(Vec::new()),
            answer,
        })
    }
}

impl LocalNetworkCheck for Recorder {
    fn allow(&self, host: String, addr: Option<String>) -> Result<bool, LocalNetworkCheckError> {
        self.asked.lock().unwrap().push((host, addr));
        match self.answer {
            Answer::Allow(allowed) => Ok(allowed),
            Answer::Fail => Err(LocalNetworkCheckError::Failed {
                reason: MARKER.to_string(),
            }),
            Answer::Unexpected => Err(UnexpectedUniFFICallbackError::new(MARKER).into()),
        }
    }
}

#[test]
fn the_adapter_passes_the_host_and_the_address_as_text() {
    let app = Recorder::new(Answer::Allow(true));
    let check = AppLocalNetworkCheck(app.clone());
    let v4 = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 10)));
    let v6 = Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x10)));
    assert!(check.allow("nas", v4));
    assert!(check.allow("nas6", v6));
    assert!(check.allow("printer.local", None));
    assert_eq!(
        *app.asked.lock().unwrap(),
        [
            ("nas".to_string(), Some("192.168.0.10".to_string())),
            ("nas6".to_string(), Some("fe80::10".to_string())),
            ("printer.local".to_string(), None),
        ]
    );
}

#[test]
fn the_adapter_keeps_the_apps_answer_and_refuses_on_an_error() {
    let allowing = AppLocalNetworkCheck(Recorder::new(Answer::Allow(true)));
    assert!(allowing.allow("a.local", None));
    let refusing = AppLocalNetworkCheck(Recorder::new(Answer::Allow(false)));
    assert!(!refusing.allow("a.local", None));
    for answer in [Answer::Fail, Answer::Unexpected] {
        let check = AppLocalNetworkCheck(Recorder::new(answer));
        assert!(!check.allow("a.local", None));
        assert!(!format!("{check:?}").contains(MARKER));
    }
    let unexpected = LocalNetworkCheckError::from(UnexpectedUniFFICallbackError::new(MARKER));
    assert!(!format!("{unexpected:?}").contains(MARKER));
    assert!(!unexpected.to_string().contains(MARKER));
}

fn setup(dir: &TempDir, settings: Vec<SshSettingInput>) -> SshSetup {
    SshSetup {
        home: dir.0.join("home").to_string_lossy().into_owned(),
        ssh_dir: None,
        settings,
    }
}

/// The check goes on the one connector of the SSH side; with none, the core asks nothing.
/// The app's error text is not in the connector's `Debug`.
#[test]
fn the_ssh_side_installs_the_check_only_when_given() {
    let dir = TempDir::new();
    let settings = settings_of(&setup(&dir, vec![])).expect("settings");
    let check: Arc<dyn LocalNetworkCheck> = Recorder::new(Answer::Fail);
    let with = SshState::new(settings.clone(), None, Some(check));
    let shown = format!("{:?}", with.connector);
    assert!(shown.contains("local_network_check: true"), "{shown}");
    assert!(!shown.contains(MARKER));
    let without = SshState::new(settings, None, None);
    let shown = format!("{:?}", without.connector);
    assert!(shown.contains("local_network_check: false"), "{shown}");
}

/// The time limit of the check is an SSH setting the app gives like the others.
#[test]
fn the_check_time_limit_is_an_ssh_setting() {
    let dir = TempDir::new();
    let ssh = setup(
        &dir,
        vec![SshSettingInput {
            key: "embedded.local_network_check_timeout".to_string(),
            value: SshSettingValue::Duration {
                value: Duration::from_secs(1),
            },
        }],
    );
    let check: Arc<dyn LocalNetworkCheck> = Recorder::new(Answer::Allow(false));
    let net = TastyNet::new_with_ssh(config(&dir), ssh, None, None, Some(check)).expect("new");
    let rows = net.settings();
    let row = rows
        .iter()
        .find(|r| r.key == "embedded.local_network_check_timeout")
        .expect("row");
    assert_eq!(
        row.value,
        Value::Duration(Duration::from_secs(1)).to_string()
    );
    assert_eq!(row.source, "configured");
}
