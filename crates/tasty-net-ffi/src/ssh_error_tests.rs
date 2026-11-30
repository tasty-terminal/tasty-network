//! The SSH failures of the bindings against the core values they come from: one FFI variant
//! for each core variant, the core's sentence, and the core's `is_retryable`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::Duration;

use tasty_net_ssh::{
    ChannelOpenRefused, ConfigNote, ExecError, HostKeyReason, HostKeyRefusal, NoteAction,
    NoteClass, PortDiscoveryFailureKind, RefusalNote, RemoteListenerAbsent, SftpError,
    SshBackendError, SshBackendKind, TunnelError, UnavailableReason,
};
use tasty_net_transport::{Cause, ConnectError, HandshakeError};

use crate::error::HandshakeFailure;
use crate::exec::ExecFailure;
use crate::records::{CauseKind, ConnectionCause, SshBackendKindRecord};
use crate::sftp::SftpFailure;
use crate::ssh_error::{
    DiscoveryFailureKind, EffectiveTargetRecord, HostKeyReasonKind, SshFailure, TunnelFailure,
    UnavailableReasonKind,
};

fn note(keyword: &str, class: NoteClass) -> ConfigNote {
    ConfigNote {
        keyword: keyword.to_string(),
        origin: "file:/app/ssh/config:3".to_string(),
        file: Some(PathBuf::from("/app/ssh/config")),
        line: Some(3),
        action: NoteAction::Shown,
        class,
    }
}

fn host_key(reason: HostKeyReason) -> SshBackendError {
    SshBackendError::HostKey(Box::new(HostKeyRefusal {
        host: "example".to_string(),
        key_type: "ssh-ed25519".to_string(),
        reason,
    }))
}

/// Every core `SshBackendError` this version makes, each reason and optional field included.
fn every_backend_error() -> Vec<SshBackendError> {
    vec![
        SshBackendError::NotFound { searched: vec![] },
        SshBackendError::NotFound {
            searched: vec![PathBuf::from("/usr/bin/ssh")],
        },
        SshBackendError::NotFound {
            searched: vec![PathBuf::from("/usr/bin/ssh"), PathBuf::from("/bin/ssh")],
        },
        SshBackendError::TargetUnresolved {
            purpose: "tunnel",
            detail: "ssh -G failed".to_string(),
        },
        SshBackendError::ConfigRefused {
            refusal: Box::new(RefusalNote {
                kind: "unknown_keyword",
                keyword: Some("frobnicate".to_string()),
                origin: Some("file:/app/ssh/config:3".to_string()),
                message: "unsupported option".to_string(),
            }),
            notes: vec![note("frobnicate", NoteClass::UnknownKeyword)],
        },
        SshBackendError::ConfigRefused {
            refusal: Box::new(RefusalNote {
                kind: "config_error",
                keyword: None,
                origin: None,
                message: "Too many identity files specified (max 100)".to_string(),
            }),
            notes: vec![],
        },
        SshBackendError::UserRequired {
            host: "example".to_string(),
        },
        SshBackendError::Connect {
            host: "example".to_string(),
            port: 22,
            detail: "connection refused".to_string(),
        },
        SshBackendError::TimedOut {
            host: "example".to_string(),
            waited: Duration::from_secs(10),
        },
        host_key(HostKeyReason::Changed {
            file: PathBuf::from("/app/.ssh/known_hosts"),
            line: 4,
        }),
        host_key(HostKeyReason::Revoked {
            file: PathBuf::from("/app/.ssh/revoked"),
            line: None,
        }),
        host_key(HostKeyReason::Revoked {
            file: PathBuf::from("/app/.ssh/known_hosts"),
            line: Some(2),
        }),
        host_key(HostKeyReason::Unknown),
        host_key(HostKeyReason::RevokedListUnreadable {
            file: PathBuf::from("/app/.ssh/revoked"),
        }),
        host_key(HostKeyReason::RsaTooSmall {
            bits: 1024,
            required: 2048,
        }),
        SshBackendError::AuthFailed {
            user: "me".to_string(),
            host: "example".to_string(),
            tried: vec!["none".to_string(), "publickey".to_string()],
            notes: vec![note("identityfile", NoteClass::UnknownKeyword)],
        },
        SshBackendError::AuthFailed {
            user: "me".to_string(),
            host: "example".to_string(),
            tried: vec![],
            notes: vec![],
        },
        SshBackendError::Session {
            detail: "the channel closed".to_string(),
        },
        SshBackendError::BackendUnavailable {
            backend: SshBackendKind::System,
            reason: UnavailableReason::MemoryKey,
        },
        SshBackendError::BackendUnavailable {
            backend: SshBackendKind::Embedded,
            reason: UnavailableReason::MemoryKey,
        },
        SshBackendError::LocalNetworkDenied {
            host: "printer.local".to_string(),
        },
        SshBackendError::LocalNetworkBlocked {
            host: "nas".to_string(),
            addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 10)),
        },
        SshBackendError::LocalNetworkBlocked {
            host: "nas6".to_string(),
            addr: IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x10)),
        },
    ]
}

#[test]
fn a_backend_that_cannot_serve_the_target_keeps_the_backend_and_the_reason() {
    let core = SshBackendError::BackendUnavailable {
        backend: SshBackendKind::System,
        reason: UnavailableReason::MemoryKey,
    };
    assert_eq!(
        SshFailure::from(&core),
        SshFailure::BackendUnavailable {
            backend: SshBackendKindRecord::System,
            reason: UnavailableReasonKind::MemoryKey,
        }
    );
    for kind in [SshBackendKindRecord::Embedded, SshBackendKindRecord::System] {
        assert_eq!(SshBackendKindRecord::from(SshBackendKind::from(kind)), kind);
    }
}

#[test]
fn every_backend_error_has_its_own_variant_and_the_core_sentence() {
    for e in every_backend_error() {
        let ffi = SshFailure::from(&e);
        assert!(!matches!(ffi, SshFailure::Other { .. }), "{e:?}");
        if let SshFailure::HostKey { reason, .. } = &ffi {
            assert!(!matches!(reason, HostKeyReasonKind::Other { .. }), "{e:?}");
        }
        assert_eq!(ffi.to_string(), e.to_string(), "{e:?}");
    }
}

#[test]
fn the_fields_carry_what_the_core_error_carries() {
    let e = SshBackendError::AuthFailed {
        user: "me".to_string(),
        host: "example".to_string(),
        tried: vec!["publickey".to_string()],
        notes: vec![note("identityfile", NoteClass::UnknownKeyword)],
    };
    match SshFailure::from(&e) {
        SshFailure::AuthFailed {
            user,
            host,
            tried,
            notes,
        } => {
            assert_eq!((user.as_str(), host.as_str()), ("me", "example"));
            assert_eq!(tried, ["publickey"]);
            assert_eq!(notes.len(), 1);
            assert_eq!(notes[0].keyword, "identityfile");
            assert_eq!(notes[0].file.as_deref(), Some("/app/ssh/config"));
            assert_eq!(notes[0].line, Some(3));
            assert_eq!(notes[0].action, NoteAction::Shown.name());
            assert_eq!(notes[0].class, NoteClass::UnknownKeyword.name());
        }
        other => panic!("{other:?}"),
    }
    let refused = &every_backend_error()[4];
    match SshFailure::from(refused) {
        SshFailure::ConfigRefused { refusal, notes } => {
            assert_eq!(refusal.kind, "unknown_keyword");
            assert_eq!(refusal.keyword.as_deref(), Some("frobnicate"));
            assert_eq!(refusal.origin.as_deref(), Some("file:/app/ssh/config:3"));
            assert_eq!(notes.len(), 1);
        }
        other => panic!("{other:?}"),
    }
}

/// The handshake error of a failed SSH attempt: its sentence is the outer core error's
/// (`ConnectError`, `HandshakeError`), and `is_retryable` is the core's. Inside
/// `HandshakeError::Connect` (whose own sentence is a fixed one) it is the `ConnectError`'s, as
/// for the P2P path.
#[test]
fn ssh_connect_failures_keep_the_outer_sentence_and_the_retry_answer() {
    let mut errors: Vec<HandshakeError> = every_backend_error()
        .into_iter()
        .map(|e| HandshakeError::Connect(ConnectError::Backend(e)))
        .collect();
    errors.push(HandshakeError::Connect(ConnectError::Tunnel(
        TunnelError::LocalPort(io::Error::other("in use")),
    )));
    errors.push(HandshakeError::Connect(ConnectError::Tunnel(
        TunnelError::ReadyTimeout {
            local_port: 40000,
            waited: Duration::from_secs(5),
        },
    )));
    errors.push(HandshakeError::Connect(ConnectError::Tunnel(
        TunnelError::Backend(SshBackendError::Session {
            detail: "lost".to_string(),
        }),
    )));
    errors.push(HandshakeError::RemoteListenerAbsent(RemoteListenerAbsent {
        remote_port: 41000,
    }));
    for code in [1, 2, 3, 4, 99] {
        errors.push(HandshakeError::ChannelOpenRefused(ChannelOpenRefused {
            code,
        }));
    }
    for e in &errors {
        let ffi = HandshakeFailure::from(e);
        assert!(!matches!(ffi, HandshakeFailure::Other { .. }), "{e:?}");
        let sentence = match e {
            HandshakeError::Connect(connect) => connect.to_string(),
            other => other.to_string(),
        };
        assert_eq!(ffi.to_string(), sentence, "{e:?}");
        assert_eq!(ffi.is_retryable(), e.is_retryable(), "{e:?}");
    }
}

#[test]
fn tunnel_and_backend_failures_keep_their_inner_error() {
    let inner = SshBackendError::Session {
        detail: "lost".to_string(),
    };
    match HandshakeFailure::from(&ConnectError::Tunnel(TunnelError::Backend(inner.clone()))) {
        HandshakeFailure::Tunnel {
            failure: TunnelFailure::Ssh { failure },
        } => assert_eq!(failure, SshFailure::from(&inner)),
        other => panic!("{other:?}"),
    }
    match HandshakeFailure::from(&ConnectError::Tunnel(TunnelError::ReadyTimeout {
        local_port: 40000,
        waited: Duration::from_secs(5),
    })) {
        HandshakeFailure::Tunnel {
            failure: TunnelFailure::ReadyTimeout { local_port, waited },
        } => assert_eq!((local_port, waited), (40000, Duration::from_secs(5))),
        other => panic!("{other:?}"),
    }
    match HandshakeFailure::from(&HandshakeError::RemoteListenerAbsent(
        RemoteListenerAbsent { remote_port: 41000 },
    )) {
        HandshakeFailure::RemoteListenerAbsent { remote_port } => assert_eq!(remote_port, 41000),
        other => panic!("{other:?}"),
    }
}

/// The core's target text: `user@host:port`, with ` via <jump>` when there are jump hosts.
#[test]
fn a_target_mismatch_names_both_targets_as_the_core_does() {
    let discovery = EffectiveTargetRecord {
        hostname: "a".to_string(),
        port: 22,
        user: "me".to_string(),
        jump: String::new(),
    };
    let tunnel = EffectiveTargetRecord {
        hostname: "b".to_string(),
        port: 2222,
        user: "me".to_string(),
        jump: "me@j:22".to_string(),
    };
    let ffi = HandshakeFailure::TargetMismatch {
        discovery: Box::new(discovery),
        tunnel: Box::new(tunnel),
    };
    assert_eq!(
        ffi.to_string(),
        "the tunnel would reach me@b:2222 via me@j:22, not me@a:22 where the record was read"
    );
    assert!(!ffi.is_retryable());
}

#[test]
fn the_ssh_causes_of_the_connection_list_have_their_own_kinds() {
    let cases = [
        (
            Cause::Discovery(PortDiscoveryFailureKind::TimedOut),
            CauseKind::Discovery {
                kind: DiscoveryFailureKind::TimedOut,
            },
        ),
        (
            Cause::SshBackendUnavailable,
            CauseKind::SshBackendUnavailable,
        ),
        (Cause::SshConfigRefused, CauseKind::SshConfigRefused),
        (Cause::TargetMismatch, CauseKind::TargetMismatch),
        (
            Cause::ChannelOpenRefused(4),
            CauseKind::ChannelOpenRefused { code: 4 },
        ),
        (Cause::LocalNetworkDenied, CauseKind::LocalNetworkDenied),
        (Cause::LocalNetworkBlocked, CauseKind::LocalNetworkBlocked),
    ];
    for (core, want) in cases {
        let ffi = ConnectionCause::from(&core);
        assert_eq!(ffi.kind, want);
        assert_eq!(ffi.code, core.as_str());
        assert_eq!(ffi.text, core.to_string());
        assert_eq!(ffi.retryable, core.is_retryable());
    }
}

/// The two local network errors keep the host and the address (as the core's `IpAddr` text),
/// and arrive the same way through the handshake, exec and SFTP errors.
#[test]
fn the_local_network_errors_keep_the_host_and_the_address_at_every_entry() {
    let denied = SshBackendError::LocalNetworkDenied {
        host: "printer.local".to_string(),
    };
    assert_eq!(
        SshFailure::from(&denied),
        SshFailure::LocalNetworkDenied {
            host: "printer.local".to_string(),
        }
    );
    for (addr, text) in [
        (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 10)), "192.168.0.10"),
        (
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x10)),
            "fe80::10",
        ),
    ] {
        let blocked = SshBackendError::LocalNetworkBlocked {
            host: "nas".to_string(),
            addr,
        };
        assert_eq!(
            SshFailure::from(&blocked),
            SshFailure::LocalNetworkBlocked {
                host: "nas".to_string(),
                addr: text.to_string(),
            }
        );
    }
    let blocked = SshBackendError::LocalNetworkBlocked {
        host: "nas".to_string(),
        addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 10)),
    };
    for core in [denied, blocked] {
        let connect = ConnectError::Backend(core.clone());
        let handshake = HandshakeFailure::from(&connect);
        match &handshake {
            HandshakeFailure::Ssh { failure } => assert_eq!(*failure, SshFailure::from(&core)),
            other => panic!("{other:?}"),
        }
        assert_eq!(handshake.to_string(), connect.to_string());
        assert!(!handshake.is_retryable());
        assert_eq!(handshake.is_retryable(), connect.is_retryable());
        match ExecFailure::from(&ExecError::Backend(core.clone())) {
            ExecFailure::Ssh { failure } => assert_eq!(failure, SshFailure::from(&core)),
            other => panic!("{other:?}"),
        }
        match SftpFailure::from(&SftpError::Backend(core.clone())) {
            SftpFailure::Ssh { failure } => assert_eq!(failure, SshFailure::from(&core)),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn every_discovery_kind_maps_to_its_own() {
    let cases = [
        (
            PortDiscoveryFailureKind::SshConnectionFailed,
            DiscoveryFailureKind::SshConnectionFailed,
        ),
        (
            PortDiscoveryFailureKind::RemoteInstanceNotRunning,
            DiscoveryFailureKind::RemoteInstanceNotRunning,
        ),
        (
            PortDiscoveryFailureKind::RemoteInstanceExited,
            DiscoveryFailureKind::RemoteInstanceExited,
        ),
        (
            PortDiscoveryFailureKind::PortParseFailed,
            DiscoveryFailureKind::PortParseFailed,
        ),
        (
            PortDiscoveryFailureKind::TimedOut,
            DiscoveryFailureKind::TimedOut,
        ),
        (
            PortDiscoveryFailureKind::Cancelled,
            DiscoveryFailureKind::Cancelled,
        ),
    ];
    for (core, want) in cases {
        assert_eq!(DiscoveryFailureKind::from(core), want);
    }
}
