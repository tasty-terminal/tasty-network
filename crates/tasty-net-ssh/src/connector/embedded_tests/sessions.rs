//! The session list over embedded sessions (docs/design/ssh-backends.md "SSH 세션 목록"):
//! one entry per SSH session, its handles, and its close.

use std::time::Duration;

use super::*;
use crate::embedded::test_server::ExecReply;
use crate::{
    ExecOptions, SshSessionCause, SshSessionEvent, SshSessionEvents, SshSessionHandles,
    SshSessionInfo, SshSessionState,
};

/// How long an event may take to come.
const EVENT: Duration = Duration::from_secs(20);

fn next(events: &SshSessionEvents) -> SshSessionEvent {
    events
        .next(Some(EVENT))
        .unwrap_or_else(|| panic!("no event within {EVENT:?}"))
}

fn handles(tunnels: u32, execs: u32, sftp: u32) -> SshSessionHandles {
    SshSessionHandles {
        tunnels,
        execs,
        sftp,
        shells: 0,
    }
}

fn only(connector: &SshConnector) -> SshSessionInfo {
    let all = connector.sessions();
    assert_eq!(all.len(), 1, "{all:#?}");
    all.into_iter().next().expect("one entry")
}

#[test]
fn an_exec_only_session_is_listed_and_closes_with_its_last_handle() {
    let dir = Dir::new("sessions-exec");
    let (server, connector) = on_test_server(&dir, ExecReply::Silent);
    let events = connector.session_events();
    let target = SshTarget::parse("h.example");
    let first = connector
        .exec(&target, "sleep 60", ExecOptions::default())
        .expect("the first exec");
    let SshSessionEvent::Opened(opened) = next(&events) else {
        panic!("not an open");
    };
    assert_eq!(opened.backend, SshBackendKind::Embedded);
    // The resolved values, not the alias.
    assert_eq!(opened.host, "127.0.0.1");
    assert_eq!(opened.user.as_deref(), Some("u"));
    assert!(opened.port.is_some_and(|p| p != 22), "{opened:?}");
    assert_eq!(opened.handles, SshSessionHandles::default());
    let id = opened.id;
    assert_eq!(
        next(&events),
        SshSessionEvent::HandlesChanged {
            id,
            handles: handles(0, 1, 0)
        }
    );
    // A second exec shares the session.
    let second = connector
        .exec(&target, "sleep 60", ExecOptions::default())
        .expect("the second exec");
    assert_eq!(
        next(&events),
        SshSessionEvent::HandlesChanged {
            id,
            handles: handles(0, 2, 0)
        }
    );
    let open = only(&connector);
    assert_eq!(
        (open.id, open.state, open.handles, open.cause),
        (id, SshSessionState::Open, handles(0, 2, 0), None)
    );
    drop(first);
    assert_eq!(
        next(&events),
        SshSessionEvent::HandlesChanged {
            id,
            handles: handles(0, 1, 0)
        }
    );
    assert_eq!(only(&connector).state, SshSessionState::Open);
    drop(second);
    assert_eq!(
        next(&events),
        SshSessionEvent::HandlesChanged {
            id,
            handles: handles(0, 0, 0)
        }
    );
    // The last handle went while the connection was up: let go here.
    assert_eq!(
        next(&events),
        SshSessionEvent::Closed {
            id,
            cause: SshSessionCause::Released
        }
    );
    let closed = only(&connector);
    assert_eq!(closed.state, SshSessionState::Closed);
    assert_eq!(closed.cause, Some(SshSessionCause::Released));
    assert!(!closed.is_retryable());
    // The next exec opens a session of its own number.
    let third = connector
        .exec(&target, "sleep 60", ExecOptions::default())
        .expect("the third exec");
    let SshSessionEvent::Opened(again) = next(&events) else {
        panic!("not an open");
    };
    assert_ne!(again.id, id);
    drop((third, server));
}

#[test]
fn a_tunnel_s_session_id_is_its_session_s_entry() {
    let dir = Dir::new("sessions-tunnel");
    let (_server, connector) = on_test_server(&dir, ExecReply::Silent);
    let selected = connector
        .select(&SshTarget::parse("h.example"))
        .expect("embedded");
    let tunnel = connector
        .tunnel(&selected, &SshTarget::parse("h.example"), 4100, None)
        .expect("the tunnel");
    let exec = connector
        .exec(
            &SshTarget::parse("h.example"),
            "sleep 60",
            ExecOptions::default(),
        )
        .expect("the exec");
    let entry = only(&connector);
    assert_eq!(tunnel.session_id(), Some(entry.id));
    assert_eq!(entry.handles, handles(1, 1, 0));
    let events = connector.session_events();
    drop((tunnel, exec));
    // The channel tasks let the session go soon after the handles.
    loop {
        if let SshSessionEvent::Closed { id, cause } = next(&events) {
            assert_eq!((id, cause), (entry.id, SshSessionCause::Released));
            break;
        }
    }
}

#[test]
fn a_session_whose_connection_ends_under_its_handles_is_lost_at_that_end() {
    let dir = Dir::new("sessions-lost");
    let (_server, connector) = on_test_server(&dir, ExecReply::Silent);
    let controls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&controls);
    let connector = connector.with_session_hook(crate::SessionHook::new(move |c| {
        seen.lock().expect("controls").push(c);
    }));
    let events = connector.session_events();
    let exec = connector
        .exec(
            &SshTarget::parse("h.example"),
            "sleep 60",
            ExecOptions::default(),
        )
        .expect("the exec");
    let control = controls.lock().expect("controls")[0].clone();
    let id = only(&connector).id;
    assert_eq!(control.id(), id);
    control.disconnect();
    // The entry closes at the connection's end, while the exec is still held.
    let cause = loop {
        if let SshSessionEvent::Closed { id: closed, cause } = next(&events) {
            assert_eq!(closed, id);
            break cause;
        }
    };
    assert!(matches!(cause, SshSessionCause::Lost { .. }), "{cause:?}");
    assert!(cause.is_retryable());
    let entry = only(&connector);
    assert_eq!(entry.state, SshSessionState::Closed);
    // The handles it ended under, kept after the handle goes.
    assert_eq!(entry.handles, handles(0, 1, 0));
    drop(exec);
    assert_eq!(only(&connector).handles, handles(0, 1, 0));
    assert_eq!(events.next(Some(Duration::from_millis(200))), None);
}
