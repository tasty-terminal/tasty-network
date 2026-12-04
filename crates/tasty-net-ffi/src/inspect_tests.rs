//! The SSH settings query of `TastyNet::ssh_inspect` against the core's `SshInspection`.

use std::path::{Path, PathBuf};

use tasty_net_ssh::{ConfigFileState, SelectedBackend, SshPurpose};

use crate::inspect::{
    ConfigFileStateKind, ResolverStateKind, SelectedBackendReasonKind, SelectedBackendRecord,
    SshBackendChoiceRecord, SshInspectionRecord, SshPurposeInput,
};
use crate::net::TastyNet;
use crate::records::SshBackendKindRecord;
use crate::ssh::{
    SshSettingInput, SshSettingValue, SshSetup, SshState, SshTargetFailure, SshTargetInput,
    settings_of,
};
use crate::tests::{TempDir, config};

/// The app's setup with `config_file` as its SSH configuration file; none: the default file
/// `<home>/.ssh/config`.
fn setup(dir: &TempDir, config_file: Option<&Path>) -> SshSetup {
    let settings = config_file.map(|file| SshSettingInput {
        key: "embedded.config_file".to_string(),
        value: SshSettingValue::Text {
            value: file.to_string_lossy().into_owned(),
        },
    });
    SshSetup {
        home: dir.0.join("home").to_string_lossy().into_owned(),
        ssh_dir: None,
        settings: settings.into_iter().collect(),
    }
}

fn target(destination: &str) -> SshTargetInput {
    SshTargetInput {
        destination: destination.to_string(),
        port: None,
        identity_file: None,
        options: vec![],
        discovery: None,
        keys: vec![],
    }
}

/// A configuration file with a keyword the resolver does not know, on line 2.
fn refusing_config(dir: &TempDir) -> PathBuf {
    let ssh = dir.0.join("home").join(".ssh");
    std::fs::create_dir_all(&ssh).expect("the SSH folder");
    let file = ssh.join("config");
    std::fs::write(&file, "Host h.example\n  Frobnicate yes\n").expect("the configuration");
    file
}

/// The record carries the core's values: the settings rows, the files and their states, the
/// target's refusal and notes, and the backend choice.
#[test]
fn the_query_record_carries_the_core_inspection() {
    let dir = TempDir::new();
    let file = refusing_config(&dir);
    let settings = settings_of(&setup(&dir, Some(&file))).expect("settings");
    let ssh = SshState::new(settings, None, None);
    ssh.set_target("h".to_string(), target("h.example"))
        .expect("target");
    let entry = ssh.entry("h").expect("entry");
    let core = ssh
        .connector
        .inspect(Some(&entry.target), SshPurpose::Tunnel);
    let record = SshInspectionRecord::from(&core);

    assert_eq!(record.settings.len(), core.settings.len());
    for (row, setting) in record.settings.iter().zip(&core.settings) {
        assert_eq!(row.key, setting.key);
        assert_eq!(row.value, setting.value);
        assert_eq!(row.source, setting.source.to_string());
    }
    assert_eq!(record.files.len(), core.files.len());
    for (file, report) in record.files.iter().zip(&core.files) {
        assert_eq!(file.path, report.path.to_string_lossy());
        let want = match &report.state {
            ConfigFileState::Loaded => ConfigFileStateKind::Loaded,
            ConfigFileState::Missing => ConfigFileStateKind::Missing,
            ConfigFileState::Refused { line, keyword } => ConfigFileStateKind::Refused {
                line: line.map(|l| l as u64),
                keyword: keyword.clone(),
            },
        };
        assert_eq!(file.state, want);
    }
    let app_file = record
        .files
        .iter()
        .find(|f| f.path == file.to_string_lossy())
        .expect("the app's file");
    assert!(
        matches!(app_file.state, ConfigFileStateKind::Refused { .. }),
        "{record:?}"
    );
    let inspected = record.target.as_ref().expect("the target's resolution");
    let core_target = core.target.as_ref().expect("the core's target");
    assert!(inspected.refusal.is_some(), "{record:?}");
    assert_eq!(
        inspected.refusal.as_ref().map(|r| r.kind.as_str()),
        core_target.refusal.as_ref().map(|r| r.kind)
    );
    assert_eq!(inspected.notes.len(), core_target.notes.len());
    assert_eq!(record.resolver, ResolverStateKind::Embedded);
    match &record.backend {
        SshBackendChoiceRecord::Selected { selected } => {
            assert_eq!(selected.backend, Some(SshBackendKindRecord::Embedded));
            assert_eq!(selected.reason, SelectedBackendReasonKind::Configured);
            assert_eq!(selected.program, None);
            let core_selected = core.backend.as_ref().expect("the core's choice");
            assert_eq!(selected.selected_at, core_selected.selected_at);
        }
        other => panic!("{other:?}"),
    }
}

/// A choice that found no backend keeps the files looked at, in order.
#[test]
fn a_backend_not_found_keeps_the_files_looked_at_in_order() {
    let searched = vec![PathBuf::from("/usr/bin/ssh"), PathBuf::from("/bin/ssh")];
    let core = SelectedBackend::not_found(searched);
    let record = SelectedBackendRecord::from(&core);
    assert_eq!(record.backend, None);
    assert_eq!(
        record.reason,
        SelectedBackendReasonKind::NotFound {
            searched: vec!["/usr/bin/ssh".to_string(), "/bin/ssh".to_string()],
        }
    );
    assert_eq!(record.selected_at, core.selected_at);
    assert_eq!(record.program, None);
}

/// Through `TastyNet`: no target gives no target section, a missing default file is `Missing`
/// (a file the app names that is not there is an error of the resolution instead), a host
/// that cannot be looked up is resolved without connecting, an unknown alias and a `TastyNet`
/// without SSH are refused.
#[test]
fn the_query_through_tasty_net_reads_without_connecting() {
    let dir = TempDir::new();
    let missing = dir.0.join("home").join(".ssh").join("config");
    let ssh_setup = setup(&dir, None);
    let net = TastyNet::new_with_ssh(config(&dir), ssh_setup, None, None, None).expect("new");
    let plain = net
        .ssh_inspect(None, SshPurposeInput::Tunnel)
        .expect("inspect");
    assert_eq!(plain.target, None);
    let file = plain
        .files
        .iter()
        .find(|f| f.path == missing.to_string_lossy())
        .unwrap_or_else(|| panic!("no default file: {plain:?}"));
    assert_eq!(file.state, ConfigFileStateKind::Missing);

    net.set_ssh_target("far".to_string(), target("nowhere.invalid"))
        .expect("target");
    let purpose = SshPurposeInput::Exec {
        command: "true".to_string(),
    };
    let far = net
        .ssh_inspect(Some("far".to_string()), purpose)
        .expect("inspect");
    let resolved = far.target.and_then(|t| t.resolved).expect("the resolution");
    assert_eq!(resolved.hostname, "nowhere.invalid");

    assert!(matches!(
        net.ssh_inspect(Some("none".to_string()), SshPurposeInput::Sftp),
        Err(SshTargetFailure::UnknownSshTarget { alias }) if alias == "none"
    ));
    let without_dir = TempDir::new();
    let without = TastyNet::new(config(&without_dir), None).expect("new");
    assert!(matches!(
        without.ssh_inspect(None, SshPurposeInput::Discovery),
        Err(SshTargetFailure::NoSshSetup)
    ));
}
