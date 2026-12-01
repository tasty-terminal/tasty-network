//! The SSH side of [`TastyNet`](crate::TastyNet) (android #1, docs/design/mobile.md "바인딩 API
//! (2단계, SSH)"): the setup in the app's folder and the adapters of the app's
//! [`SshPrompt`](crate::SshPrompt) and [`LocalNetworkCheck`](crate::LocalNetworkCheck).
//!
//! The bindings run the embedded backend only, with one `SshConnector` for every SSH call, so
//! calls to one target share a session as the core decides (android #6). The paths the
//! bindings pick by themselves are under `home` and `ssh_dir`; paths the app gives (in its
//! configuration file, `ssh.overrides` or a target) are opened as given.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use tasty_net_ssh::settings::Value;
use tasty_net_ssh::{
    HostKeyQuestion, KeyFingerprint, KeyboardInteractiveRequest, MemoryKey, MemoryKeyError,
    PortDiscoveryConfig, PortMode, SshConnector, SshPrompt as CorePrompt, SshSettings, SshTarget,
};
use tasty_net_transport::{ConnectionTable, SshTransport};

use crate::error::SetupFailure;
use crate::local_network::{AppLocalNetworkCheck, LocalNetworkCheck};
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
    Strings {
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
            SshSettingValue::Strings { values } => {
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

/// How the peer's connection record is read (`PortMode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PortModeKind {
    /// The subcommand, then the Unix file, then the Windows file.
    Auto,
    /// `<remote_program> <remote_args...>` on the remote host.
    Subcommand,
    /// Unix remote: `~/<data_dir>/<port_file>`.
    FileUnix,
    /// Windows remote: `%USERPROFILE%\<data_dir>\<port_file>`.
    FileWindows,
}

impl From<PortModeKind> for PortMode {
    fn from(kind: PortModeKind) -> Self {
        match kind {
            PortModeKind::Auto => Self::Auto,
            PortModeKind::Subcommand => Self::Subcommand,
            PortModeKind::FileUnix => Self::FileUnix,
            PortModeKind::FileWindows => Self::FileWindows,
        }
    }
}

impl From<PortMode> for PortModeKind {
    fn from(mode: PortMode) -> Self {
        match mode {
            PortMode::Auto => Self::Auto,
            PortMode::Subcommand => Self::Subcommand,
            PortMode::FileUnix => Self::FileUnix,
            PortMode::FileWindows => Self::FileWindows,
        }
    }
}

/// The port discovery of one SSH target (`PortDiscoveryConfig` and `PortMode`): where the peer
/// keeps its connection record on the remote host. The app gives every value.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PortDiscoveryInput {
    /// How the record is read.
    pub mode: PortModeKind,
    /// The program the subcommand mode runs (a name on the remote `PATH` or a full path).
    pub remote_program: String,
    /// The arguments after `remote_program`.
    pub remote_args: Vec<String>,
    /// The folder under the remote home that holds the record file.
    pub data_dir: String,
    /// The record file's name in `data_dir`.
    pub port_file: String,
    /// A remote path to read instead; when given, only this path is read and `mode` and the
    /// other fields are not used.
    pub explicit_port_file: Option<String>,
}

/// One SSH target (`SshTarget`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SshTargetInput {
    /// What `ssh` takes as the destination: `user@host`, `host`, or a `Host` alias of the
    /// configuration. Passed as is.
    pub destination: String,
    /// The SSH port; none leaves it to the configuration (or 22).
    pub port: Option<u16>,
    /// The identity file (`-i`).
    pub identity_file: Option<String>,
    /// `Key=Value` options, as `ssh -o` takes them. They come before `ssh.overrides`.
    pub options: Vec<String>,
    /// The port discovery; needed by `open_ssh_attach` and `open_ssh_request`, not by exec or
    /// SFTP.
    pub discovery: Option<PortDiscoveryInput>,
    /// Private keys in memory, offered first, in order, at the place of `-i`. The registration
    /// holds its own reference to each key, so the app can close its `SshKey` handles. Closing
    /// this record (Kotlin `destroy()` or `use {}`) also closes the `SshKey` objects in it: keep
    /// the record open while the app uses those keys elsewhere. A target with more than 100 keys
    /// is registered, but every call that opens it ends with `ConfigRefused`.
    pub keys: Vec<Arc<SshKey>>,
}

/// The fingerprint of a private key held in memory.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct KeyFingerprintRecord {
    /// The key type.
    pub key_type: String,
    /// The fingerprint (`SHA256:...`).
    pub fingerprint: String,
}

impl From<&KeyFingerprint> for KeyFingerprintRecord {
    fn from(fingerprint: &KeyFingerprint) -> Self {
        Self {
            key_type: fingerprint.key_type.clone(),
            fingerprint: fingerprint.fingerprint.clone(),
        }
    }
}

/// A private key held in memory for SSH targets ([`SshTargetInput::keys`]). It is made from
/// the text of a key file (OpenSSH or PEM); the format rules and limits are the core's
/// (docs/design/ssh-backends.md, memory keys). The constructors hand the text and the
/// passphrase to the core, which reads the key and wipes both values before it returns; the
/// object holds the read key only. Nothing gives the key or the passphrase back: the object
/// shows its fingerprint, and its `Debug` shows nothing else. The key is wiped when the app's
/// handles, every registration that holds it and every attempt in progress let it go.
#[derive(uniffi::Object)]
pub struct SshKey {
    key: MemoryKey,
}

impl fmt::Debug for SshKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshKey")
            .field("fingerprint", &self.key.fingerprint().to_string())
            .finish()
    }
}

impl PartialEq for SshKey {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key
    }
}

impl Eq for SshKey {}

#[uniffi::export]
impl SshKey {
    /// A key without a passphrase, from the text of its key file. The app decodes the file's
    /// bytes to this text.
    #[uniffi::constructor]
    pub fn new(key_text: String) -> Result<Arc<Self>, MemoryKeyFailure> {
        let key = MemoryKey::new(key_text.into_bytes(), None)?;
        Ok(Arc::new(Self { key }))
    }

    /// An encrypted key, from the text of its key file and its passphrase.
    #[uniffi::constructor]
    pub fn new_encrypted(
        key_text: String,
        passphrase: String,
    ) -> Result<Arc<Self>, MemoryKeyFailure> {
        let key = MemoryKey::new(key_text.into_bytes(), Some(passphrase))?;
        Ok(Arc::new(Self { key }))
    }

    /// The key's fingerprint.
    pub fn fingerprint(&self) -> KeyFingerprintRecord {
        KeyFingerprintRecord::from(self.key.fingerprint())
    }
}

/// Why a key in memory could not be read (`MemoryKeyError`). No variant carries the key or the
/// passphrase.
#[uniffi::export(Display)]
#[derive(Debug, uniffi::Error)]
#[non_exhaustive]
pub enum MemoryKeyFailure {
    /// The bytes are not text. The two constructors take a string, so they do not give it.
    NotText,
    /// The text is not a key the core can read, or it is past the core's limits.
    Unreadable,
    /// A key format or kind the core does not take (PuTTY, security keys, an encrypted PKCS#8
    /// it does not open).
    Unsupported,
    /// The key is encrypted and no passphrase was given.
    PassphraseRequired,
    /// The passphrase does not open the key.
    WrongPassphrase,
    /// A failure this version does not know.
    Other {
        /// The core sentence.
        detail: String,
    },
}

impl From<MemoryKeyError> for MemoryKeyFailure {
    fn from(error: MemoryKeyError) -> Self {
        match error {
            MemoryKeyError::NotText => Self::NotText,
            MemoryKeyError::Unreadable => Self::Unreadable,
            MemoryKeyError::Unsupported => Self::Unsupported,
            MemoryKeyError::PassphraseRequired => Self::PassphraseRequired,
            MemoryKeyError::WrongPassphrase => Self::WrongPassphrase,
            other => Self::Other {
                detail: other.to_string(),
            },
        }
    }
}

impl fmt::Display for MemoryKeyFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let core = match self {
            Self::NotText => MemoryKeyError::NotText,
            Self::Unreadable => MemoryKeyError::Unreadable,
            Self::Unsupported => MemoryKeyError::Unsupported,
            Self::PassphraseRequired => MemoryKeyError::PassphraseRequired,
            Self::WrongPassphrase => MemoryKeyError::WrongPassphrase,
            Self::Other { detail } => return f.write_str(detail),
        };
        write!(f, "{core}")
    }
}

impl std::error::Error for MemoryKeyFailure {}

/// A registered SSH target, as [`TastyNet::ssh_targets`](crate::TastyNet::ssh_targets) shows
/// it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SshTargetRecord {
    /// The alias it is registered under.
    pub alias: String,
    /// The destination.
    pub destination: String,
    /// The SSH port.
    pub port: Option<u16>,
    /// The identity file.
    pub identity_file: Option<String>,
    /// The options.
    pub options: Vec<String>,
    /// The port discovery.
    pub discovery: Option<PortDiscoveryInput>,
    /// The fingerprints of its private keys in memory.
    pub keys: Vec<KeyFingerprintRecord>,
}

/// Why an SSH target was not registered or queried.
#[uniffi::export(Display)]
#[derive(Debug, uniffi::Error)]
#[non_exhaustive]
pub enum SshTargetFailure {
    /// The [`TastyNet`](crate::TastyNet) was made without SSH.
    NoSshSetup,
    /// The alias is empty.
    EmptyAlias,
    /// The destination is empty.
    EmptyDestination,
    /// A port discovery field the chosen mode reads is empty.
    EmptyDiscoveryField {
        /// The field's name.
        field: String,
    },
    /// No SSH target is registered under the alias.
    UnknownSshTarget {
        /// The alias.
        alias: String,
    },
}

impl fmt::Display for SshTargetFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSshSetup => f.write_str("this TastyNet was made without SSH"),
            Self::EmptyAlias => f.write_str("the SSH target alias is empty"),
            Self::EmptyDestination => f.write_str("the SSH target destination is empty"),
            Self::EmptyDiscoveryField { field } => {
                write!(f, "the port discovery field {field} is empty")
            }
            Self::UnknownSshTarget { alias } => {
                write!(f, "no SSH target is registered as {alias}")
            }
        }
    }
}

impl std::error::Error for SshTargetFailure {}

/// The fields of `input` that its discovery reads: the explicit file alone when given, else
/// the fields of the mode.
fn check_discovery(input: &PortDiscoveryInput) -> Result<(), SshTargetFailure> {
    let empty = |field: &str| SshTargetFailure::EmptyDiscoveryField {
        field: field.to_string(),
    };
    if let Some(file) = &input.explicit_port_file {
        return if file.is_empty() {
            Err(empty("explicit_port_file"))
        } else {
            Ok(())
        };
    }
    let program = matches!(input.mode, PortModeKind::Auto | PortModeKind::Subcommand);
    let file = !matches!(input.mode, PortModeKind::Subcommand);
    if program && input.remote_program.is_empty() {
        return Err(empty("remote_program"));
    }
    if file && input.data_dir.is_empty() {
        return Err(empty("data_dir"));
    }
    if file && input.port_file.is_empty() {
        return Err(empty("port_file"));
    }
    Ok(())
}

/// One registered target: the core values made from the app's input, and the transport of
/// its port discovery, made by the first attach or request.
pub(crate) struct TargetEntry {
    pub(crate) target: SshTarget,
    pub(crate) discovery: Option<(PortDiscoveryConfig, PortMode)>,
    transport: OnceLock<SshTransport>,
}

impl fmt::Debug for TargetEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TargetEntry")
            .field("discovery", &self.discovery.is_some())
            .field("memory_keys", &self.target.memory_keys.len())
            .finish_non_exhaustive()
    }
}

impl TargetEntry {
    pub(crate) fn new(input: SshTargetInput) -> Result<Self, SshTargetFailure> {
        if input.destination.is_empty() {
            return Err(SshTargetFailure::EmptyDestination);
        }
        if let Some(discovery) = &input.discovery {
            check_discovery(discovery)?;
        }
        // `parse` then fields: a struct literal breaks when the core adds a field.
        let mut target = SshTarget::parse(&input.destination);
        target.ssh_port = input.port;
        target.identity_file = input.identity_file;
        target.extra_options = input.options;
        target.memory_keys = input.keys.iter().map(|k| k.key.clone()).collect();
        let discovery = input.discovery.map(|d| {
            let config = PortDiscoveryConfig {
                remote_program: d.remote_program,
                remote_args: d.remote_args,
                data_dir: d.data_dir,
                port_file: d.port_file,
                explicit_port_file: d.explicit_port_file,
            };
            (config, PortMode::from(d.mode))
        });
        Ok(Self {
            target,
            discovery,
            transport: OnceLock::new(),
        })
    }

    /// The transport of this target's port discovery over `connector` (a clone: one session
    /// pool), made on first use; none without a discovery.
    pub(crate) fn transport(
        &self,
        connector: &SshConnector,
        table: &ConnectionTable,
    ) -> Option<&SshTransport> {
        let (config, mode) = self.discovery.as_ref()?;
        Some(self.transport.get_or_init(|| {
            SshTransport::from_connector(connector.clone(), config.clone(), *mode)
                .with_connections(table.clone())
        }))
    }

    fn record(&self, alias: &str) -> SshTargetRecord {
        SshTargetRecord {
            alias: alias.to_string(),
            destination: self.target.destination.clone(),
            port: self.target.ssh_port,
            identity_file: self.target.identity_file.clone(),
            options: self.target.extra_options.clone(),
            discovery: self
                .discovery
                .as_ref()
                .map(|(config, mode)| PortDiscoveryInput {
                    mode: PortModeKind::from(*mode),
                    remote_program: config.remote_program.clone(),
                    remote_args: config.remote_args.clone(),
                    data_dir: config.data_dir.clone(),
                    port_file: config.port_file.clone(),
                    explicit_port_file: config.explicit_port_file.clone(),
                }),
            keys: self.fingerprints(),
        }
    }

    /// The fingerprints of the target's memory keys, in order.
    fn fingerprints(&self) -> Vec<KeyFingerprintRecord> {
        self.target
            .memory_keys
            .iter()
            .map(|k| KeyFingerprintRecord::from(k.fingerprint()))
            .collect()
    }
}

/// The SSH side of a [`TastyNet`](crate::TastyNet): one connector for every SSH call, and the
/// registered targets. The table lock is never held while connecting.
pub(crate) struct SshState {
    pub(crate) connector: SshConnector,
    targets: Mutex<HashMap<String, Arc<TargetEntry>>>,
}

impl fmt::Debug for SshState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshState").finish_non_exhaustive()
    }
}

impl SshState {
    pub(crate) fn new(
        settings: SshSettings,
        prompt: Option<Arc<dyn SshPrompt>>,
        check: Option<Arc<dyn LocalNetworkCheck>>,
    ) -> Self {
        let mut connector = SshConnector::new(settings);
        if let Some(prompt) = prompt {
            connector = connector.with_prompt(Arc::new(AppPrompt(prompt)));
        }
        if let Some(check) = check {
            let check = Arc::new(AppLocalNetworkCheck(check));
            connector = connector.with_local_network_check(check);
        }
        Self {
            connector,
            targets: Mutex::new(HashMap::new()),
        }
    }

    fn table(&self) -> MutexGuard<'_, HashMap<String, Arc<TargetEntry>>> {
        self.targets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Registers `input` under `alias`, in place of a target of the same alias.
    pub(crate) fn set_target(
        &self,
        alias: String,
        input: SshTargetInput,
    ) -> Result<Vec<KeyFingerprintRecord>, SshTargetFailure> {
        if alias.is_empty() {
            return Err(SshTargetFailure::EmptyAlias);
        }
        let entry = Arc::new(TargetEntry::new(input)?);
        let fingerprints = entry.fingerprints();
        self.table().insert(alias, entry);
        Ok(fingerprints)
    }

    /// The registered targets, by alias.
    pub(crate) fn targets(&self) -> Vec<SshTargetRecord> {
        let mut records: Vec<SshTargetRecord> = self
            .table()
            .iter()
            .map(|(alias, entry)| entry.record(alias))
            .collect();
        records.sort_by(|a, b| a.alias.cmp(&b.alias));
        records
    }

    /// The entry of `alias`. The lock is let go before the caller connects.
    pub(crate) fn entry(&self, alias: &str) -> Option<Arc<TargetEntry>> {
        self.table().get(alias).cloned()
    }

    /// Removes the target of `alias`; `true` when there was one.
    pub(crate) fn remove_target(&self, alias: &str) -> bool {
        self.table().remove(alias).is_some()
    }

    /// Drops every registered target.
    pub(crate) fn clear_targets(&self) {
        self.table().clear();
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
