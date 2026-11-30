//! The SSH settings query of [`TastyNet`](crate::TastyNet) (docs/design/mobile.md "바인딩 API
//! (2단계, SSH)", docs/design/ssh-backends.md "설정 조회"): the core's `SshInspection` as
//! records. It does not connect and runs no other program.

use std::time::SystemTime;

use tasty_net_ssh::{
    BackendReason, ConfigFileReport, ConfigFileState, InspectedSetting, ResolverState,
    SelectedBackend, SshBackendError, SshInspection, SshPurpose, TargetInspection,
};

use crate::records::{ResolvedTargetRecord, SettingEntry, SshBackendKindRecord};
use crate::ssh_error::{ConfigNoteRecord, RefusalRecord, SshFailure, notes};

/// What a settings query resolves for (`SshPurpose`): OpenSSH `Match command` and
/// `Match sessiontype` can choose another host, user or key per purpose.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SshPurposeInput {
    /// A tunnel (`sessiontype none`, no command).
    Tunnel,
    /// Port discovery. The query resolves it with an empty command, so `Match command` and
    /// `Match sessiontype` lines can differ from a real discovery, which resolves its remote
    /// command.
    Discovery,
    /// A remote command.
    Exec {
        /// The command.
        command: String,
    },
    /// SFTP (`sessiontype subsystem`).
    Sftp,
}

impl From<SshPurposeInput> for SshPurpose {
    fn from(purpose: SshPurposeInput) -> Self {
        match purpose {
            SshPurposeInput::Tunnel => Self::Tunnel,
            SshPurposeInput::Discovery => Self::Discovery,
            SshPurposeInput::Exec { command } => Self::Exec { command },
            SshPurposeInput::Sftp => Self::Sftp,
        }
    }
}

/// Why a backend was chosen, or none was (`BackendReason`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SelectedBackendReasonKind {
    /// The system program file was found at `path`.
    Found {
        /// The file the system backend runs.
        path: String,
    },
    /// The system program file was not found at any of `searched`.
    NotFound {
        /// The files looked at, in order.
        searched: Vec<String>,
    },
    /// `auto` in a build without the system backend.
    SystemNotBuilt,
    /// `ssh.backend` names the backend (the bindings name `embedded`).
    Configured,
}

impl From<&BackendReason> for SelectedBackendReasonKind {
    fn from(reason: &BackendReason) -> Self {
        match reason {
            BackendReason::Found { path } => Self::Found {
                path: path.to_string_lossy().into_owned(),
            },
            BackendReason::NotFound { searched } => Self::NotFound {
                searched: searched
                    .iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect(),
            },
            BackendReason::SystemNotBuilt => Self::SystemNotBuilt,
            BackendReason::Configured => Self::Configured,
        }
    }
}

/// A backend choice (`SelectedBackend`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SelectedBackendRecord {
    /// The backend; none when none could be chosen.
    pub backend: Option<SshBackendKindRecord>,
    /// Why.
    pub reason: SelectedBackendReasonKind,
    /// When the choice was made.
    pub selected_at: SystemTime,
    /// The file the system backend runs; none for the embedded backend.
    pub program: Option<String>,
}

impl From<&SelectedBackend> for SelectedBackendRecord {
    fn from(selected: &SelectedBackend) -> Self {
        Self {
            backend: selected.backend.map(SshBackendKindRecord::from),
            reason: (&selected.reason).into(),
            selected_at: selected.selected_at,
            program: selected.program().map(|p| p.to_string_lossy().into_owned()),
        }
    }
}

/// The backend choice of a query: the chosen backend, or why the target is refused.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SshBackendChoiceRecord {
    /// The backend was chosen.
    Selected {
        /// The choice.
        selected: SelectedBackendRecord,
    },
    /// The target is refused.
    Refused {
        /// Why.
        failure: SshFailure,
    },
}

impl From<&Result<SelectedBackend, SshBackendError>> for SshBackendChoiceRecord {
    fn from(choice: &Result<SelectedBackend, SshBackendError>) -> Self {
        match choice {
            Ok(selected) => Self::Selected {
                selected: selected.into(),
            },
            Err(e) => Self::Refused { failure: e.into() },
        }
    }
}

/// Which resolver the file and target diagnostics come from (`ResolverState`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ResolverStateKind {
    /// The embedded backend is chosen: the diagnostics are what it connects with.
    Embedded,
    /// Another backend or none is chosen: the embedded resolver's diagnostics are for
    /// reference.
    EmbeddedPreview,
    /// The build has no resolver.
    NotBuilt,
}

impl From<ResolverState> for ResolverStateKind {
    fn from(state: ResolverState) -> Self {
        match state {
            ResolverState::Embedded => Self::Embedded,
            ResolverState::EmbeddedPreview => Self::EmbeddedPreview,
            ResolverState::NotBuilt => Self::NotBuilt,
        }
    }
}

/// How a configuration file was read (`ConfigFileState`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum ConfigFileStateKind {
    /// Read.
    Loaded,
    /// Not there.
    Missing,
    /// Refused: its mode, or an unknown keyword at `line`.
    Refused {
        /// The line, from 1, when a line is the cause.
        line: Option<u64>,
        /// The keyword, when one is the cause.
        keyword: Option<String>,
    },
}

impl From<&ConfigFileState> for ConfigFileStateKind {
    fn from(state: &ConfigFileState) -> Self {
        match state {
            ConfigFileState::Loaded => Self::Loaded,
            ConfigFileState::Missing => Self::Missing,
            ConfigFileState::Refused { line, keyword } => Self::Refused {
                line: line.map(|l| l as u64),
                keyword: keyword.clone(),
            },
        }
    }
}

/// A configuration file of a query (`ConfigFileReport`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ConfigFileRecord {
    /// The file.
    pub path: String,
    /// How it was read.
    pub state: ConfigFileStateKind,
}

impl From<&ConfigFileReport> for ConfigFileRecord {
    fn from(report: &ConfigFileReport) -> Self {
        Self {
            path: report.path.to_string_lossy().into_owned(),
            state: (&report.state).into(),
        }
    }
}

/// The resolution of the queried target (`TargetInspection`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct TargetInspectionRecord {
    /// The resolution, up to the refusal when it was refused.
    pub resolved: Option<ResolvedTargetRecord>,
    /// The notes of the target's resolution.
    pub notes: Vec<ConfigNoteRecord>,
    /// Why the resolution was refused, if it was.
    pub refusal: Option<RefusalRecord>,
}

impl From<&TargetInspection> for TargetInspectionRecord {
    fn from(target: &TargetInspection) -> Self {
        Self {
            resolved: target.resolved.as_ref().map(ResolvedTargetRecord::from),
            notes: notes(&target.notes),
            refusal: target.refusal.as_ref().map(RefusalRecord::from),
        }
    }
}

/// The SSH settings query (`SshInspection`): the core's settings with their sources, the
/// backend choice, and the resolver's diagnostics for the target and purpose.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SshInspectionRecord {
    /// The SSH settings with their values and sources (the core's rows; the bindings' own are
    /// in [`TastyNet::settings`](crate::TastyNet::settings)).
    pub settings: Vec<SettingEntry>,
    /// The backend choice for the target.
    pub backend: SshBackendChoiceRecord,
    /// The choice to show: the chosen backend, or for a refused target the one the settings
    /// choose without it.
    pub shown_backend: Option<SelectedBackendRecord>,
    /// Which resolver the diagnostics come from.
    pub resolver: ResolverStateKind,
    /// The configuration files read.
    pub files: Vec<ConfigFileRecord>,
    /// The file-level notes.
    pub file_notes: Vec<ConfigNoteRecord>,
    /// The target's resolution; none without a target.
    pub target: Option<TargetInspectionRecord>,
}

fn setting(setting: &InspectedSetting) -> SettingEntry {
    SettingEntry {
        key: setting.key.to_string(),
        value: setting.value.clone(),
        source: setting.source.to_string(),
    }
}

impl From<&SshInspection> for SshInspectionRecord {
    fn from(inspection: &SshInspection) -> Self {
        Self {
            settings: inspection.settings.iter().map(setting).collect(),
            backend: (&inspection.backend).into(),
            shown_backend: inspection
                .shown_backend
                .as_ref()
                .map(SelectedBackendRecord::from),
            resolver: inspection.resolver.into(),
            files: inspection
                .files
                .iter()
                .map(ConfigFileRecord::from)
                .collect(),
            file_notes: notes(&inspection.file_notes),
            target: inspection.target.as_ref().map(TargetInspectionRecord::from),
        }
    }
}
