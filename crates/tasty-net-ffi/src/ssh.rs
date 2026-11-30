//! The SSH side of [`TastyNet`](crate::TastyNet) (android #1, docs/design/mobile.md "바인딩 API
//! (2단계, SSH)"): the setup in the app's folder and the adapter of the app's
//! [`SshPrompt`](crate::SshPrompt).
//!
//! The bindings run the embedded backend only, with one `SshConnector` for every SSH call, so
//! calls to one target share a session as the core decides (android #6). The paths the
//! bindings pick by themselves are under `home` and `ssh_dir`; paths the app gives (in its
//! configuration file, `ssh.overrides` or a target) are opened as given.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tasty_net_ssh::settings::Value;
use tasty_net_ssh::{
    HostKeyQuestion, KeyboardInteractiveRequest, SshConnector, SshPrompt as CorePrompt, SshSettings,
};

use crate::error::SetupFailure;
use crate::prompt::SshPrompt;
use crate::records::SettingEntry;

/// The key of the SSH home folder setting; the bindings set it from [`SshSetup::home`].
const HOME: &str = "embedded.home";
/// The key of the SSH folder setting; the bindings set it from [`SshSetup::ssh_dir`].
const SSH_DIR: &str = "embedded.ssh_dir";
/// The key of the backend choice; the bindings run the embedded backend only.
const BACKEND: &str = "ssh.backend";
/// The key of the `-o` options list.
const OVERRIDES: &str = "ssh.overrides";
/// The key of the system configuration file.
const SYSTEM_CONFIG: &str = "embedded.system_config_file";
/// The first `ssh.overrides` entry: no known_hosts file of the system. The resolver fills an
/// empty list with `/etc/ssh/ssh_known_hosts{,2}`, on mobile too; this entry comes first and
/// the first list set wins, so the app's later entries and its configuration file do not
/// change it (a target's own options come earlier and do).
const NO_GLOBAL_KNOWN_HOSTS: &str = "GlobalKnownHostsFile=none";
/// The most `ssh.overrides` entries the core takes; one is the bindings' own.
const OVERRIDES_MAX: usize = 64;

/// A value of an SSH setting, in the type of the core's entry for its key.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SshSettingValue {
    /// A time setting.
    Duration {
        /// The time.
        value: Duration,
    },
    /// A count setting.
    Count {
        /// The count.
        value: u64,
    },
    /// A size setting, in bytes.
    Bytes {
        /// The size.
        value: u64,
    },
    /// A text setting (a path, a name; `none` for no file where the key allows it).
    Text {
        /// The text.
        value: String,
    },
    /// A list setting (`ssh.overrides`: `Keyword=Value` entries as `ssh -o` takes them).
    List {
        /// The entries, in order.
        values: Vec<String>,
    },
}

/// One SSH setting the app gives (`SshSettings`; the keys are the core's).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SshSettingInput {
    /// The key, such as `embedded.auth_timeout`.
    pub key: String,
    /// The value.
    pub value: SshSettingValue,
}

/// The SSH setup of [`TastyNet::new_with_ssh`](crate::TastyNet::new_with_ssh).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SshSetup {
    /// The home folder of the SSH files, in the app's storage: an absolute path. The OS home
    /// is not used.
    pub home: String,
    /// The SSH folder; `<home>/.ssh` when none.
    pub ssh_dir: Option<String>,
    /// The SSH settings, applied in order after the bindings' own. `ssh.backend`,
    /// `embedded.home` and `embedded.ssh_dir` are refused (the bindings set them).
    /// `ssh.overrides` takes up to 63 entries: the bindings put one entry first. The three
    /// `embedded.gex.*` values are checked at each change (min, preferred, max), so give the
    /// widening one first.
    pub settings: Vec<SshSettingInput>,
}

fn refused(key: &str, detail: impl fmt::Display) -> SetupFailure {
    SetupFailure::InvalidSshSetting {
        key: key.to_string(),
        detail: detail.to_string(),
    }
}

/// The core settings of `setup`: the bindings' values first, then the app's in order.
pub(crate) fn settings_of(setup: &SshSetup) -> Result<SshSettings, SetupFailure> {
    if setup.home.is_empty() || !Path::new(&setup.home).is_absolute() {
        return Err(SetupFailure::InvalidSshHome {
            detail: format!(
                "the SSH home must be an absolute path, not {:?}",
                setup.home
            ),
        });
    }
    let mut settings = SshSettings::new();
    settings
        .set_text(BACKEND, "embedded")
        .map_err(|e| refused(BACKEND, e))?;
    settings
        .set_text(HOME, &setup.home)
        .map_err(|e| refused(HOME, e))?;
    if let Some(dir) = &setup.ssh_dir {
        settings
            .set_text(SSH_DIR, dir)
            .map_err(|e| refused(SSH_DIR, e))?;
    }
    settings
        .set_text(SYSTEM_CONFIG, "none")
        .map_err(|e| refused(SYSTEM_CONFIG, e))?;
    settings
        .set_list(OVERRIDES, &[NO_GLOBAL_KNOWN_HOSTS])
        .map_err(|e| refused(OVERRIDES, e))?;
    for input in &setup.settings {
        let key = input.key.as_str();
        if matches!(key, BACKEND | HOME | SSH_DIR) {
            return Err(refused(
                key,
                "the bindings set this key (from SshSetup, or to the embedded backend)",
            ));
        }
        let done = match &input.value {
            SshSettingValue::Duration { value } => settings.set(key, Value::Duration(*value)),
            SshSettingValue::Count { value } => settings.set(key, Value::Count(*value)),
            SshSettingValue::Bytes { value } => settings.set(key, Value::Bytes(*value)),
            SshSettingValue::Text { value } => settings.set_text(key, value),
            SshSettingValue::List { values } => {
                if key == OVERRIDES && values.len() >= OVERRIDES_MAX {
                    return Err(refused(
                        key,
                        format!(
                            "at most {} entries: the bindings put {NO_GLOBAL_KNOWN_HOSTS} first",
                            OVERRIDES_MAX - 1
                        ),
                    ));
                }
                let mut all: Vec<&str> = Vec::with_capacity(values.len() + 1);
                if key == OVERRIDES {
                    all.push(NO_GLOBAL_KNOWN_HOSTS);
                }
                all.extend(values.iter().map(String::as_str));
                settings.set_list(key, &all)
            }
        };
        done.map_err(|e| refused(key, e))?;
    }
    Ok(settings)
}

/// The SSH side of a [`TastyNet`](crate::TastyNet): one connector for every SSH call.
pub(crate) struct SshState {
    pub(crate) connector: SshConnector,
}

impl fmt::Debug for SshState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshState").finish_non_exhaustive()
    }
}

impl SshState {
    pub(crate) fn new(settings: SshSettings, prompt: Option<Arc<dyn SshPrompt>>) -> Self {
        let mut connector = SshConnector::new(settings);
        if let Some(prompt) = prompt {
            connector = connector.with_prompt(Arc::new(AppPrompt(prompt)));
        }
        Self { connector }
    }

    /// The SSH settings in effect: times, counts and sizes, then the text settings, in the
    /// core's table order. A text setting without a value shows `-`, as the core does.
    pub(crate) fn settings(&self) -> Vec<SettingEntry> {
        let settings = self.connector.settings();
        let values = settings.entries().into_iter().map(|e| SettingEntry {
            key: e.key.to_string(),
            value: e.value.to_string(),
            source: e.source.to_string(),
        });
        let texts = settings.text_entries().into_iter().map(|e| SettingEntry {
            key: e.key.to_string(),
            value: e.value.map_or_else(|| "-".to_string(), |v| v.to_string()),
            source: e.source.to_string(),
        });
        values.chain(texts).collect()
    }
}

/// The core prompt over the app's. An error of the app is no answer, and its text is dropped;
/// the answers go to the core as they are, with no copy kept here.
pub(crate) struct AppPrompt(pub(crate) Arc<dyn SshPrompt>);

impl fmt::Debug for AppPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppPrompt").finish_non_exhaustive()
    }
}

impl CorePrompt for AppPrompt {
    fn passphrase(&self, key_file: &Path) -> Option<String> {
        let file = PathBuf::from(key_file).to_string_lossy().into_owned();
        self.0.passphrase(file).ok().flatten()
    }

    fn password(&self, user: &str, host: &str) -> Option<String> {
        self.0
            .password(user.to_string(), host.to_string())
            .ok()
            .flatten()
    }

    fn keyboard_interactive(&self, request: &KeyboardInteractiveRequest) -> Option<Vec<String>> {
        self.0.keyboard_interactive(request.into()).ok().flatten()
    }

    fn confirm_host_key(&self, question: &HostKeyQuestion) -> bool {
        self.0.confirm_host_key(question.into()).unwrap_or(false)
    }
}
