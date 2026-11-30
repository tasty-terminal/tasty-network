//! The SSH session records against the core values they come from. A whole `SshSessionInfo`
//! cannot be made outside the core; the demo tests see those through real sessions.

use tasty_net_ssh::{SshSessionCause, SshSessionHandles, SshSessionState};

use crate::net::TastyNet;
use crate::sessions::{
    SshSessionCauseKind, SshSessionCauseRecord, SshSessionHandlesRecord, SshSessionStateKind,
};
use crate::tests::{TempDir, config};

#[test]
fn a_session_cause_keeps_the_core_code_text_and_retry_answer() {
    let cases = [
        (SshSessionCause::Released, SshSessionCauseKind::Released),
        (
            SshSessionCause::Lost {
                detail: "the server said bye".to_string(),
            },
            SshSessionCauseKind::Lost {
                detail: "the server said bye".to_string(),
            },
        ),
    ];
    for (core, kind) in cases {
        let ffi = SshSessionCauseRecord::from(&core);
        assert_eq!(ffi.kind, kind);
        assert_eq!(ffi.code, core.name());
        assert_eq!(ffi.text, core.to_string());
        assert_eq!(ffi.retryable, core.is_retryable());
    }
}

#[test]
fn the_handles_and_the_state_are_the_cores() {
    let handles = SshSessionHandles {
        tunnels: 1,
        execs: 2,
        sftp: 3,
        shells: 4,
    };
    assert_eq!(
        SshSessionHandlesRecord::from(handles),
        SshSessionHandlesRecord {
            tunnels: 1,
            execs: 2,
            sftp: 3,
            shells: 4,
        }
    );
    assert_eq!(
        SshSessionStateKind::from(SshSessionState::Open),
        SshSessionStateKind::Open
    );
    assert_eq!(
        SshSessionStateKind::from(SshSessionState::Closed),
        SshSessionStateKind::Closed
    );
}

#[test]
fn a_tasty_net_without_ssh_has_no_sessions() {
    let dir = TempDir::new();
    let net = TastyNet::new(config(&dir), None).expect("new");
    assert!(net.ssh_sessions().is_empty());
}
