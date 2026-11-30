//! The exec types of the bindings against the core values they come from. An `ExecChannel`
//! needs a started exec, so its behaviour is tested in the demo crate against a test server.

use std::time::{Duration, Instant};

use tasty_net_ssh::{ExecError, ExecEvent, ExecOutput, ExecStream, ExitStatus, SshBackendError};

use crate::exec::{
    ExecEventRecord, ExecFailure, ExecOptionsInput, ExecOutputRecord, ExecStreamKind, ExitRecord,
    deadline_of,
};
use crate::net::TastyNet;
use crate::ssh_error::SshFailure;
use crate::tests::{TempDir, config};

fn every_exec_error() -> Vec<ExecError> {
    vec![
        ExecError::EmptyCommand,
        ExecError::Backend(SshBackendError::Session {
            detail: "the channel did not open".to_string(),
        }),
        ExecError::OutputLimitExceeded {
            stream: ExecStream::Stdout,
        },
        ExecError::OutputLimitExceeded {
            stream: ExecStream::Stderr,
        },
        ExecError::TimedOut,
        ExecError::Cancelled,
        ExecError::ChannelTimeout {
            idle: Duration::from_secs(30),
        },
    ]
}

#[test]
fn every_exec_error_has_its_own_variant_and_the_core_sentence() {
    for e in every_exec_error() {
        let ffi = ExecFailure::from(&e);
        assert!(!matches!(ffi, ExecFailure::Other { .. }), "{e:?}");
        assert_eq!(ffi.to_string(), e.to_string(), "{e:?}");
    }
    let backend = SshBackendError::Session {
        detail: "the channel did not open".to_string(),
    };
    match ExecFailure::from(&ExecError::Backend(backend.clone())) {
        ExecFailure::Ssh { failure } => assert_eq!(failure, SshFailure::from(&backend)),
        other => panic!("{other:?}"),
    }
    match ExecFailure::from(&ExecError::OutputLimitExceeded {
        stream: ExecStream::Stderr,
    }) {
        ExecFailure::OutputLimitExceeded { stream } => assert_eq!(stream, ExecStreamKind::Stderr),
        other => panic!("{other:?}"),
    }
}

#[test]
fn every_exit_and_event_keeps_its_fields() {
    let cases = [
        (ExitStatus::Code(3), ExitRecord::Code { code: 3 }),
        (
            ExitStatus::Signal {
                name: "TERM".to_string(),
                core_dumped: true,
                message: "bye".to_string(),
            },
            ExitRecord::Signal {
                name: "TERM".to_string(),
                core_dumped: true,
                message: "bye".to_string(),
            },
        ),
        (
            ExitStatus::Ambiguous255 {
                stderr_tail: "tail".to_string(),
            },
            ExitRecord::Ambiguous255 {
                stderr_tail: "tail".to_string(),
            },
        ),
        (ExitStatus::SessionLost, ExitRecord::SessionLost),
        (ExitStatus::NoStatus, ExitRecord::NoStatus),
    ];
    for (core, want) in cases {
        assert_eq!(ExitRecord::from(&core), want);
        assert_eq!(
            ExecEventRecord::from(ExecEvent::Exit(core)),
            ExecEventRecord::Exit { status: want }
        );
    }
    assert_eq!(
        ExecEventRecord::from(ExecEvent::Stdout(b"o".to_vec())),
        ExecEventRecord::Stdout {
            bytes: b"o".to_vec()
        }
    );
    assert_eq!(
        ExecEventRecord::from(ExecEvent::Stderr(b"e".to_vec())),
        ExecEventRecord::Stderr {
            bytes: b"e".to_vec()
        }
    );
    assert_eq!(
        ExecOutputRecord::from(ExecOutput {
            status: ExitStatus::Code(0),
            stdout: b"o".to_vec(),
            stderr: b"e".to_vec(),
        }),
        ExecOutputRecord {
            status: ExitRecord::Code { code: 0 },
            stdout: b"o".to_vec(),
            stderr: b"e".to_vec(),
        }
    );
}

#[test]
fn a_deadline_too_far_to_represent_is_no_deadline() {
    assert_eq!(deadline_of(None), None);
    assert_eq!(deadline_of(Some(Duration::MAX)), None);
    let before = Instant::now();
    let at = deadline_of(Some(Duration::from_secs(5))).expect("a deadline");
    assert!(at >= before + Duration::from_secs(5));
}

#[test]
fn an_exec_needs_the_ssh_setup_and_a_registered_alias() {
    let options = ExecOptionsInput {
        env: vec![],
        close_stdin: true,
        deadline: None,
    };
    let dir = TempDir::new();
    let plain = TastyNet::new(config(&dir), None).expect("new");
    assert!(matches!(
        plain.ssh_exec("a".to_string(), "true".to_string(), options.clone(), None),
        Err(ExecFailure::NoSshSetup)
    ));

    let dir = TempDir::new();
    let ssh = crate::ssh::SshSetup {
        home: dir.0.join("home").to_string_lossy().into_owned(),
        ssh_dir: None,
        settings: vec![],
    };
    let net = TastyNet::new_with_ssh(config(&dir), ssh, None, None, None).expect("new");
    match net.ssh_exec("a".to_string(), "true".to_string(), options, None) {
        Err(e @ ExecFailure::UnknownSshTarget { .. }) => {
            assert_eq!(e.to_string(), "no SSH target is registered as a");
        }
        other => panic!("{other:?}"),
    }
}
