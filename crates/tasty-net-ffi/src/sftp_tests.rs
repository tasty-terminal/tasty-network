//! The SFTP types of the bindings against the core values they come from. A session needs a
//! server, so `SftpSession` and `SftpReader` are tested in the demo crate.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tasty_net_ssh::{
    ExitStatus, SftpEntry, SftpError, SftpFileKind, SftpMetadata, SshBackendError,
};

use crate::exec::ExitRecord;
use crate::net::TastyNet;
use crate::sftp::{
    SftpEntryRecord, SftpFailure, SftpFileKindRecord, SftpMetadataRecord, max_len_of,
};
use crate::ssh_error::SshFailure;
use crate::tests::{TempDir, config};

fn every_sftp_error() -> Vec<SftpError> {
    vec![
        SftpError::PermissionDenied,
        SftpError::NotFound,
        SftpError::SubsystemUnavailable,
        SftpError::EndedBeforeSftp {
            ssh_exit: None,
            stderr_tail: "no".to_string(),
        },
        SftpError::EndedBeforeSftp {
            ssh_exit: Some(ExitStatus::Code(127)),
            stderr_tail: "sftp-server: not found".to_string(),
        },
        SftpError::EndedBeforeSftp {
            ssh_exit: Some(ExitStatus::Signal {
                name: "TERM".to_string(),
                core_dumped: false,
                message: String::new(),
            }),
            stderr_tail: String::new(),
        },
        SftpError::SessionLost,
        SftpError::Timeout,
        SftpError::ChannelTimeout {
            idle: Duration::from_secs(9),
        },
        SftpError::Cancelled,
        SftpError::TimedOut,
        SftpError::AlreadyExists,
        SftpError::DirNotEmpty,
        SftpError::NoSpace,
        SftpError::Unsupported,
        SftpError::Changed { found: None },
        SftpError::Changed {
            found: Some(SftpMetadata {
                kind: SftpFileKind::File,
                size: Some(7),
                modified: Some(UNIX_EPOCH),
                permissions: Some(0o600),
            }),
        },
        SftpError::Backend(SshBackendError::Session {
            detail: "lost".to_string(),
        }),
        SftpError::Other {
            code: Some(31),
            message: "odd".to_string(),
        },
        SftpError::Other {
            code: None,
            message: "past".to_string(),
        },
    ]
}

#[test]
fn every_sftp_error_keeps_its_fields_and_the_core_sentence() {
    for e in every_sftp_error() {
        let ffi = SftpFailure::from(&e);
        assert_eq!(ffi.to_string(), e.to_string(), "{e:?}");
        // Only the core's `Other` may come as `Other`: an app tells the rest by the variant.
        assert_eq!(
            matches!(ffi, SftpFailure::Other { .. }),
            matches!(e, SftpError::Other { .. }),
            "{e:?} came as {ffi:?}"
        );
    }
    let exited = SftpError::EndedBeforeSftp {
        ssh_exit: Some(ExitStatus::Code(127)),
        stderr_tail: "sftp-server: not found".to_string(),
    };
    match SftpFailure::from(&exited) {
        SftpFailure::EndedBeforeSftp {
            ssh_exit,
            stderr_tail,
        } => {
            assert_eq!(ssh_exit, Some(ExitRecord::Code { code: 127 }));
            assert_eq!(stderr_tail, "sftp-server: not found");
        }
        other => panic!("{other:?}"),
    }
    let lost = SftpError::Backend(SshBackendError::Session {
        detail: "lost".to_string(),
    });
    match SftpFailure::from(&lost) {
        SftpFailure::Ssh { failure } => assert!(matches!(failure, SshFailure::Session { .. })),
        other => panic!("{other:?}"),
    }
    let odd = SftpError::Other {
        code: Some(31),
        message: "odd".to_string(),
    };
    match SftpFailure::from(&odd) {
        SftpFailure::Other { code, detail } => {
            assert_eq!((code, detail.as_str()), (Some(31), "odd"))
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn each_failure_of_a_write_has_its_own_variant() {
    let of = |e: SftpError| SftpFailure::from(&e);
    assert!(matches!(of(SftpError::TimedOut), SftpFailure::TimedOut));
    assert!(matches!(
        of(SftpError::AlreadyExists),
        SftpFailure::AlreadyExists
    ));
    assert!(matches!(
        of(SftpError::DirNotEmpty),
        SftpFailure::DirNotEmpty
    ));
    assert!(matches!(of(SftpError::NoSpace), SftpFailure::NoSpace));
    assert!(matches!(
        of(SftpError::Unsupported),
        SftpFailure::Unsupported
    ));
    assert!(matches!(
        of(SftpError::Changed { found: None }),
        SftpFailure::Changed { found: None }
    ));
    let meta = SftpMetadata {
        kind: SftpFileKind::File,
        size: Some(7),
        modified: Some(UNIX_EPOCH),
        permissions: Some(0o600),
    };
    match of(SftpError::Changed {
        found: Some(meta.clone()),
    }) {
        SftpFailure::Changed { found: Some(found) } => {
            assert_eq!(found, SftpMetadataRecord::from(meta.clone()));
            assert_eq!(SftpMetadata::from(found), meta);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn entries_and_metadata_keep_their_fields() {
    let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let entry = SftpEntry {
        name: "l".to_string(),
        kind: SftpFileKind::Symlink,
        size: Some(4),
        modified: Some(at),
        permissions: Some(0o777),
        link_target: Some("f".to_string()),
    };
    assert_eq!(
        SftpEntryRecord::from(entry),
        SftpEntryRecord {
            name: "l".to_string(),
            kind: SftpFileKindRecord::Symlink,
            size: Some(4),
            modified: Some(at),
            permissions: Some(0o777),
            link_target: Some("f".to_string()),
        }
    );
    let meta = SftpMetadata {
        kind: SftpFileKind::Other,
        size: None,
        modified: None,
        permissions: None,
    };
    assert_eq!(
        SftpMetadataRecord::from(meta),
        SftpMetadataRecord {
            kind: SftpFileKindRecord::Other,
            size: None,
            modified: None::<SystemTime>,
            permissions: None,
        }
    );
    for (core, want) in [
        (SftpFileKind::File, SftpFileKindRecord::File),
        (SftpFileKind::Dir, SftpFileKindRecord::Dir),
        (SftpFileKind::Symlink, SftpFileKindRecord::Symlink),
        (SftpFileKind::Other, SftpFileKindRecord::Other),
    ] {
        assert_eq!(SftpFileKindRecord::from(core), want);
        assert_eq!(SftpFileKind::from(want), core);
    }
}

#[test]
fn a_reader_length_past_usize_is_the_most_it_holds() {
    assert_eq!(max_len_of(0), 0);
    assert_eq!(max_len_of(4096), 4096);
    assert_eq!(
        max_len_of(u64::MAX),
        usize::try_from(u64::MAX).unwrap_or(usize::MAX)
    );
}

#[test]
fn an_sftp_open_needs_the_ssh_setup_and_a_registered_alias() {
    let dir = TempDir::new();
    let plain = TastyNet::new(config(&dir), None).expect("new");
    assert!(matches!(
        plain.sftp("a".to_string(), None),
        Err(SftpFailure::NoSshSetup)
    ));

    let dir = TempDir::new();
    let ssh = crate::ssh::SshSetup {
        home: dir.0.join("home").to_string_lossy().into_owned(),
        ssh_dir: None,
        settings: vec![],
    };
    let net = TastyNet::new_with_ssh(config(&dir), ssh, None, None, None).expect("new");
    match net.sftp("a".to_string(), None) {
        Err(e @ SftpFailure::UnknownSshTarget { .. }) => {
            assert_eq!(e.to_string(), "no SSH target is registered as a");
        }
        other => panic!("{other:?}"),
    }
}
