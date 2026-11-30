use std::time::{Duration, Instant};

use super::*;
use crate::settings::Value;

fn list(keep_closed: u64, queue: u64) -> ListOwner {
    let mut settings = SshSettings::new();
    settings
        .set("sessions.keep_closed", Value::Count(keep_closed))
        .expect("keep_closed");
    settings
        .set("sessions.event_queue_limit", Value::Count(queue))
        .expect("queue");
    ListOwner(SessionList::new(&settings))
}

fn new(id: u64) -> NewSession {
    NewSession {
        id,
        backend: SshBackendKind::Embedded,
        host: "h.example".into(),
        port: Some(22),
        user: Some("u".into()),
    }
}

/// Every event queued now.
fn drain(events: &SshSessionEvents) -> Vec<SshSessionEvent> {
    std::iter::from_fn(|| events.next(Some(Duration::ZERO))).collect()
}

fn handles(tunnels: u32, execs: u32, sftp: u32) -> SshSessionHandles {
    SshSessionHandles {
        tunnels,
        execs,
        sftp,
        shells: 0,
    }
}

#[cfg(feature = "embedded-ssh")]
#[test]
fn a_session_opens_counts_its_handles_and_closes_once_with_its_cause() {
    let owner = list(16, 256);
    let events = owner.0.events();
    let record = owner.0.open(new(1));
    let tunnel = record.hold(HandleKind::Tunnel);
    let exec = record.hold(HandleKind::Exec);
    let sftp = record.hold(HandleKind::Sftp);
    drop(exec);
    record.close(SshSessionCause::Lost {
        detail: "the server disconnected".into(),
    });
    // A second close and a handle that goes after the close change nothing.
    record.close(SshSessionCause::Released);
    drop(tunnel);
    drop(sftp);
    let got = drain(&events);
    let SshSessionEvent::Opened(opened) = &got[0] else {
        panic!("{got:?}");
    };
    assert_eq!(
        (opened.id, opened.state, opened.handles),
        (1, SshSessionState::Open, SshSessionHandles::default())
    );
    assert_eq!(opened.cause, None);
    assert!(!opened.is_retryable());
    let lost = SshSessionCause::Lost {
        detail: "the server disconnected".into(),
    };
    assert_eq!(
        got[1..],
        [
            SshSessionEvent::HandlesChanged {
                id: 1,
                handles: handles(1, 0, 0)
            },
            SshSessionEvent::HandlesChanged {
                id: 1,
                handles: handles(1, 1, 0)
            },
            SshSessionEvent::HandlesChanged {
                id: 1,
                handles: handles(1, 1, 1)
            },
            SshSessionEvent::HandlesChanged {
                id: 1,
                handles: handles(1, 0, 1)
            },
            SshSessionEvent::Closed {
                id: 1,
                cause: lost.clone()
            },
        ]
    );
    let [entry] = owner.0.sessions().try_into().expect("one entry");
    assert_eq!(entry.state, SshSessionState::Closed);
    assert_eq!(entry.cause, Some(lost));
    // The handles it closed with.
    assert_eq!(entry.handles, handles(1, 0, 1));
    assert!(entry.is_retryable());
    assert_eq!(
        entry.cause.as_ref().map(SshSessionCause::name),
        Some("lost")
    );
}

#[cfg(feature = "system-ssh")]
#[test]
fn a_session_of_its_own_handle_is_released_with_it() {
    let owner = list(16, 256);
    let events = owner.0.events();
    let listed = Listed::alone(owner.0.open(new(7)), HandleKind::Exec);
    drop(listed);
    let got = drain(&events);
    assert_eq!(
        got[1..],
        [
            SshSessionEvent::HandlesChanged {
                id: 7,
                handles: handles(0, 1, 0)
            },
            SshSessionEvent::HandlesChanged {
                id: 7,
                handles: handles(0, 0, 0)
            },
            SshSessionEvent::Closed {
                id: 7,
                cause: SshSessionCause::Released
            },
        ]
    );
    let entry = &owner.0.sessions()[0];
    assert_eq!(entry.cause, Some(SshSessionCause::Released));
    assert!(!entry.is_retryable());
}

#[test]
fn only_the_last_closed_sessions_are_kept_and_open_ones_stay() {
    let owner = list(2, 256);
    let open = owner.0.open(new(1));
    for id in 2..=5 {
        owner.0.open(new(id)).close(SshSessionCause::Released);
    }
    let ids: Vec<(u64, SshSessionState)> =
        owner.0.sessions().iter().map(|s| (s.id, s.state)).collect();
    assert_eq!(
        ids,
        [
            (1, SshSessionState::Open),
            (4, SshSessionState::Closed),
            (5, SshSessionState::Closed),
        ]
    );
    // An entry no longer kept takes no change.
    drop(open);
    let none = list(0, 256);
    none.0.open(new(1)).close(SshSessionCause::Released);
    assert!(none.0.sessions().is_empty());
}

#[test]
fn events_past_the_queue_go_and_the_next_read_says_how_many() {
    let owner = list(16, 2);
    let events = owner.0.events();
    for id in 1..=5 {
        owner.0.open(new(id));
    }
    let got = drain(&events);
    assert_eq!(got[0], SshSessionEvent::Lagged { dropped: 3 });
    let ids: Vec<u64> = got[1..]
        .iter()
        .map(|e| match e {
            SshSessionEvent::Opened(info) => info.id,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(ids, [4, 5]);
    // The count is given once, and the list itself holds every open entry.
    assert_eq!(events.next(Some(Duration::ZERO)), None);
    assert_eq!(owner.0.sessions().len(), 5);
}

#[test]
fn a_read_waits_for_its_timeout_or_an_event() {
    let owner = list(16, 256);
    let events = owner.0.events();
    let started = Instant::now();
    assert_eq!(events.next(Some(Duration::from_millis(100))), None);
    assert!(started.elapsed() >= Duration::from_millis(100));
    let waiter = {
        let events = events.clone();
        std::thread::spawn(move || events.next(Some(Duration::from_secs(30))))
    };
    std::thread::sleep(Duration::from_millis(50));
    let started = Instant::now();
    owner.0.open(new(1));
    let got = waiter.join().expect("the reader");
    assert!(matches!(got, Some(SshSessionEvent::Opened(_))), "{got:?}");
    assert!(started.elapsed() < Duration::from_secs(10));
    // A timeout too long for the clock waits like none.
    owner.0.open(new(2));
    assert!(matches!(
        events.next(Some(Duration::MAX)),
        Some(SshSessionEvent::Opened(_))
    ));
}

#[test]
fn a_read_without_a_timeout_ends_when_the_last_connector_goes() {
    let owner = list(16, 256);
    let events = owner.0.events();
    let record = owner.0.open(new(1));
    let waiter = {
        let events = events.clone();
        std::thread::spawn(move || {
            // The open, then the wait that the owner's end stops.
            let first = events.next(None);
            (first, events.next(None))
        })
    };
    std::thread::sleep(Duration::from_millis(50));
    drop(owner);
    let (first, second) = waiter.join().expect("the reader");
    assert!(
        matches!(first, Some(SshSessionEvent::Opened(_))),
        "{first:?}"
    );
    assert_eq!(second, None);
    // A close after the connector went is still queued and read, and then the read ends.
    record.close(SshSessionCause::Released);
    assert_eq!(
        events.next(None),
        Some(SshSessionEvent::Closed {
            id: 1,
            cause: SshSessionCause::Released
        })
    );
    assert_eq!(events.next(None), None);
}
