//! The whole exchange without a network (docs/design/pairing.md "승인 교환").

use std::io::{self, Read, Write};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::Duration;

use tasty_net_identity::{DeviceId, DeviceKey};
use tasty_net_pairing::settings::{PairingSettings, Value};
use tasty_net_pairing::{
    Decision, Invitation, InvitationError, Joiner, PairError, PairedPeer, PairingHost,
    PairingServer, RefusalReason, run_host, run_joiner,
};

const NOW: u64 = 1_800_000_000;

fn id(n: u8) -> DeviceId {
    DeviceKey::from_seed([n; 32]).id()
}

fn server() -> PairingServer {
    PairingServer::new("r.example", 3478, id(9), false).unwrap()
}

fn settings(pairs: &[(&str, Value)]) -> PairingSettings {
    let mut s = PairingSettings::new();
    for (k, v) in pairs {
        s.set(k, *v).unwrap();
    }
    s
}

fn host_with(pairs: &[(&str, Value)]) -> PairingHost {
    PairingHost::new(id(1), "Desk", server(), settings(pairs))
}

fn joiner(invitation: &Invitation, n: u8) -> Joiner {
    let read = Invitation::parse(&invitation.encode()).unwrap();
    Joiner::new(read, id(n), "Phone").unwrap()
}

fn begin_error(h: &PairingHost, now: u64, by: u8, line: &str) -> PairError {
    h.begin(now, id(by), line.as_bytes()).unwrap_err()
}

#[test]
fn an_approved_request_pairs_both_devices() {
    let h = host_with(&[]);
    assert!(!h.is_open(NOW));
    let invitation = h.open_invitation(NOW).unwrap();
    assert!(h.is_open(NOW + 299) && !h.is_open(NOW + 300));
    let mut j = joiner(&invitation, 2);
    let c = h.begin(NOW, id(2), j.request_line().as_bytes()).unwrap();
    assert_eq!(c.joiner_name(), "Phone");
    assert_eq!(c.joiner_id(), id(2));
    assert_eq!(c.time_left(NOW + 20), Duration::from_secs(100));
    let code = j.on_challenge(c.line().as_bytes()).unwrap();
    assert_eq!(code, c.code());
    assert_eq!(code.to_string().len(), 6);
    assert_eq!(j.host_name(), Some("Desk"));
    let at_host = h.finish(c, Decision::Approved, NOW + 5).unwrap();
    let at_joiner = j
        .on_result(PairingHost::approval().as_bytes(), NOW + 6)
        .unwrap();
    let peer = |device: u8, name: &str, paired_at| PairedPeer {
        device_id: id(device),
        name: name.into(),
        server: server(),
        paired_at,
    };
    assert_eq!(at_host, peer(2, "Phone", NOW + 5));
    assert_eq!(at_joiner, peer(1, "Desk", NOW + 6));
    // The invitation is used up.
    assert!(!h.is_open(NOW + 6));
    let again = joiner(&invitation, 3).request_line();
    assert_eq!(
        begin_error(&h, NOW + 6, 3, &again),
        PairError::Refused(RefusalReason::Consumed)
    );
}

#[test]
fn requests_are_refused_by_reason() {
    let h = host_with(&[]);
    let old = h.open_invitation(NOW).unwrap();
    let invitation = h.open_invitation(NOW).unwrap();
    let line = joiner(&invitation, 2).request_line();
    let refused = |now, by, line: &str| match begin_error(&h, now, by, line) {
        PairError::Refused(r) => r,
        e => panic!("{e:?}"),
    };
    // A new invitation closes the old one.
    let stale = joiner(&old, 2).request_line();
    assert_eq!(refused(NOW, 2, &stale), RefusalReason::UnknownInvitation);
    assert_eq!(refused(NOW + 300, 2, &line), RefusalReason::Expired);
    let newer = line.replacen("\"v\":1", "\"v\":2", 1);
    assert_eq!(refused(NOW, 2, &newer), RefusalReason::UnsupportedVersion);
    // The line of one device sent by another: the TLS identity is part of the proof. It does
    // not use a request up.
    for _ in 0..5 {
        assert_eq!(refused(NOW, 3, &line), RefusalReason::Tampered);
    }
    for _ in 0..3 {
        h.begin(NOW, id(2), line.as_bytes()).unwrap();
    }
    assert_eq!(refused(NOW, 2, &line), RefusalReason::Busy);
    assert!(h.close_invitation());
    assert!(!h.close_invitation());
    assert_eq!(refused(NOW, 2, &line), RefusalReason::UnknownInvitation);
    for bad in ["", "{}", "hello", &PairingHost::approval()] {
        assert_eq!(begin_error(&h, NOW, 2, bad), PairError::Protocol, "{bad}");
    }
}

#[test]
fn a_waiting_request_ends_by_reason() {
    let cases = [
        (Decision::Rejected, 1, RefusalReason::Rejected),
        (Decision::NoAnswer, 120, RefusalReason::ApprovalTimeout),
        (Decision::Approved, 121, RefusalReason::ApprovalTimeout),
        (Decision::Approved, 300, RefusalReason::Expired),
        (Decision::NoAnswer, 300, RefusalReason::Expired),
    ];
    for (decision, after, reason) in cases {
        let h = host_with(&[]);
        let invitation = h.open_invitation(NOW).unwrap();
        let line = joiner(&invitation, 2).request_line();
        let c = h.begin(NOW, id(2), line.as_bytes()).unwrap();
        assert_eq!(
            h.finish(c, decision, NOW + after),
            Err(PairError::Refused(reason)),
            "{decision:?} after {after} s"
        );
        // A refusal leaves the invitation usable.
        assert_eq!(h.is_open(NOW + after), after < 300);
    }
    // One approval of two waiting requests, and an invitation closed under a request.
    let h = host_with(&[]);
    let invitation = h.open_invitation(NOW).unwrap();
    let mut begun = [2, 3, 4].map(|n| {
        let line = joiner(&invitation, n).request_line();
        Some(h.begin(NOW, id(n), line.as_bytes()).unwrap())
    });
    let mut finish = |n: usize| h.finish(begun[n].take().unwrap(), Decision::Approved, NOW);
    assert_eq!(finish(0).unwrap().device_id, id(2));
    assert_eq!(finish(1), Err(PairError::Refused(RefusalReason::Consumed)));
    h.close_invitation();
    assert_eq!(
        finish(2),
        Err(PairError::Refused(RefusalReason::UnknownInvitation))
    );
}

#[test]
fn the_joiner_checks_the_inviting_device() {
    let h = host_with(&[]);
    let invitation = h.open_invitation(NOW).unwrap();
    assert_eq!(
        Joiner::new(invitation.clone(), id(1), "Desk").unwrap_err(),
        InvitationError::SelfInvitation
    );
    let mut j = joiner(&invitation, 2);
    // A result before the challenge pairs nothing.
    let approval = PairingHost::approval();
    assert_eq!(
        j.on_result(approval.as_bytes(), NOW),
        Err(PairError::Protocol)
    );
    assert_eq!(
        j.on_challenge(approval.as_bytes()),
        Err(PairError::Protocol)
    );
    for reason in RefusalReason::ALL {
        assert_eq!(
            j.on_challenge(PairingHost::refusal(*reason).as_bytes()),
            Err(PairError::Refused(*reason))
        );
    }
    // The challenge made for another device.
    let other = joiner(&invitation, 3).request_line();
    let c = h.begin(NOW, id(3), other.as_bytes()).unwrap();
    assert_eq!(
        j.on_challenge(c.line().as_bytes()),
        Err(PairError::Tampered)
    );
    assert_eq!(j.host_name(), None);
}

#[test]
fn nothing_shown_holds_the_secret() {
    let h = host_with(&[]);
    let invitation = h.open_invitation(NOW).unwrap();
    let text = invitation.encode();
    let j = joiner(&invitation, 2);
    let c = h.begin(NOW, id(2), j.request_line().as_bytes()).unwrap();
    for shown in [
        format!("{invitation:?}"),
        format!("{h:?}"),
        format!("{j:?}"),
        format!("{c:?}"),
    ] {
        for hidden in ["secret", "payload", "invite_id", &text] {
            assert!(!shown.contains(hidden), "{hidden} in {shown}");
        }
    }
}

/// One end of a pipe in memory.
struct End {
    tx: Sender<Vec<u8>>,
    rx: Receiver<Vec<u8>>,
    held: Vec<u8>,
    limit: Duration,
}

fn pipe() -> (End, End) {
    let (a, b) = (channel(), channel());
    let end = |tx, rx| End {
        tx,
        rx,
        held: Vec::new(),
        limit: Duration::ZERO,
    };
    (end(a.0, b.1), end(b.0, a.1))
}

impl Read for End {
    /// Gives a few bytes at a time, so lines come in pieces.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.held.is_empty() {
            match self.rx.recv_timeout(self.limit) {
                Ok(b) => self.held = b,
                Err(RecvTimeoutError::Timeout) => return Err(io::ErrorKind::TimedOut.into()),
                Err(RecvTimeoutError::Disconnected) => return Ok(0),
            }
        }
        let n = self.held.len().min(buf.len()).min(7);
        buf[..n].copy_from_slice(&self.held[..n]);
        self.held.drain(..n);
        Ok(n)
    }
}

impl Write for End {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tx
            .send(buf.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn limit(end: &mut End, limit: Duration) -> io::Result<()> {
    end.limit = limit;
    Ok(())
}

/// Run both sides; what each got, the peers stored at the host, and the codes they saw.
#[allow(clippy::type_complexity)]
fn run(
    h: &PairingHost,
    j: Joiner,
    decision: Decision,
) -> (
    Result<PairedPeer, PairError>,
    Result<PairedPeer, PairError>,
    Vec<PairedPeer>,
    [Option<String>; 2],
) {
    let (mut near, far) = pipe();
    let mut stored = Vec::new();
    let mut codes = [None, None];
    let [host_code, joiner_code] = &mut codes;
    let (at_host, at_joiner) = std::thread::scope(|s| {
        let joining = s.spawn(move || {
            run_joiner(
                far,
                j,
                &settings(&[]),
                limit,
                || NOW,
                |code, name| {
                    assert_eq!(name, "Desk");
                    *joiner_code = Some(code.to_string());
                    Ok(())
                },
            )
        });
        let at_host = run_host(
            &mut near,
            h,
            id(2),
            |s: &mut &mut End, l| limit(s, l),
            || NOW,
            |c, left| {
                assert_eq!(left, Duration::from_secs(120));
                *host_code = Some(c.code().to_string());
                decision
            },
            |p| {
                stored.push(p.clone());
                Ok(())
            },
        );
        (at_host, joining.join().unwrap())
    });
    (at_host, at_joiner, stored, codes)
}

#[test]
fn both_drivers_pair_over_a_stream() {
    let h = host_with(&[]);
    let invitation = h.open_invitation(NOW).unwrap();
    let (at_host, at_joiner, stored, codes) = run(&h, joiner(&invitation, 2), Decision::Approved);
    let at_host = at_host.unwrap();
    assert_eq!(at_host.device_id, id(2));
    assert_eq!(stored, [at_host]);
    assert_eq!(at_joiner.unwrap().device_id, id(1));
    assert!(codes[0].is_some());
    assert_eq!(codes[0], codes[1]);
}

#[test]
fn both_drivers_end_with_the_refusal() {
    let h = host_with(&[]);
    let invitation = h.open_invitation(NOW).unwrap();
    let rejected = Err(PairError::Refused(RefusalReason::Rejected));
    let (at_host, at_joiner, stored, _) = run(&h, joiner(&invitation, 2), Decision::Rejected);
    assert_eq!((at_host, at_joiner), (rejected.clone(), rejected));
    assert!(stored.is_empty());
    // Refused before anybody is asked.
    h.close_invitation();
    let unknown = Err(PairError::Refused(RefusalReason::UnknownInvitation));
    let (at_host, at_joiner, _, codes) = run(&h, joiner(&invitation, 2), Decision::Approved);
    assert_eq!((at_host, at_joiner), (unknown.clone(), unknown));
    assert_eq!(codes, [None, None]);
}

#[test]
fn a_silent_or_broken_peer_ends_the_drivers() {
    let short = [(
        "pairing.message_timeout",
        Value::Duration(Duration::from_millis(50)),
    )];
    let h = host_with(&short);
    let invitation = h.open_invitation(NOW).unwrap();
    let answer = |lines: &[&[u8]], keep: bool| {
        let (mut near, mut far) = pipe();
        for l in lines {
            far.write_all(l).unwrap();
        }
        let far = keep.then_some(far);
        let got = run_host(
            &mut near,
            &h,
            id(2),
            |s: &mut &mut End, l| limit(s, l),
            || NOW,
            |_, _| panic!("nobody is asked"),
            |_| panic!("nothing is stored"),
        );
        drop(far);
        got.unwrap_err()
    };
    assert_eq!(answer(&[], true), PairError::Timeout);
    assert_eq!(answer(&[b"{\"type\""], true), PairError::Timeout);
    assert_eq!(
        answer(&[], false),
        PairError::Io(io::ErrorKind::UnexpectedEof)
    );
    assert_eq!(answer(&[b"hello\n"], true), PairError::Protocol);
    assert_eq!(answer(&[&[b'x'; 5000]], true), PairError::Protocol);

    let (near, far) = pipe();
    let got = run_joiner(
        near,
        joiner(&invitation, 2),
        &settings(&short),
        limit,
        || NOW,
        |_, _| panic!("no code"),
    );
    assert_eq!(got, Err(PairError::Timeout));
    drop(far);
}

#[test]
fn a_code_that_is_not_shown_ends_the_joiner() {
    let h = host_with(&[]);
    let invitation = h.open_invitation(NOW).unwrap();
    let (mut near, far) = pipe();
    let j = joiner(&invitation, 2);
    let at_joiner = std::thread::scope(|s| {
        let joining = s.spawn(move || {
            run_joiner(
                far,
                j,
                &settings(&[]),
                limit,
                || NOW,
                |_, _| Err(io::ErrorKind::Other.into()),
            )
        });
        // The approval of the host changes nothing, whether it is still sent or not.
        let _at_host = run_host(
            &mut near,
            &h,
            id(2),
            |s: &mut &mut End, l| limit(s, l),
            || NOW,
            |_, _| Decision::Approved,
            |_| Ok(()),
        );
        joining.join().unwrap()
    });
    assert_eq!(at_joiner, Err(PairError::CodeNotShown));
}

#[test]
fn a_peer_that_cannot_be_stored_is_not_approved() {
    let h = host_with(&[]);
    let invitation = h.open_invitation(NOW).unwrap();
    let (mut near, mut far) = pipe();
    let request = joiner(&invitation, 2).request_line();
    far.write_all(request.as_bytes()).unwrap();
    let got = run_host(
        &mut near,
        &h,
        id(2),
        |s: &mut &mut End, l| limit(s, l),
        || NOW,
        |_, _| Decision::Approved,
        |_| Err(io::ErrorKind::PermissionDenied.into()),
    );
    assert_eq!(got, Err(PairError::Io(io::ErrorKind::PermissionDenied)));
    drop(near);
    let mut sent = String::new();
    far.limit = Duration::from_secs(5);
    far.read_to_string(&mut sent).unwrap();
    assert_eq!(sent.lines().count(), 1, "only the challenge: {sent}");
    assert!(sent.contains("pair_challenge"));
}
