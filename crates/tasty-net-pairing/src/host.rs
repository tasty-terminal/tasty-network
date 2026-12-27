//! The inviting side: one open invitation and its verdicts (docs/design/pairing.md "만료와
//! 일회성", "승인 교환").

use std::fmt;
use std::io;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tasty_net_identity::DeviceId;
use tracing::{debug, info};

use crate::error::PairError;
use crate::invitation::{Invitation, PairingServer};
use crate::message::{
    ChallengeMessage, Message, RefusalReason, ResultMessage, own_name, peer_name, refusal_line,
};
use crate::proof::{Code, InviteId, Nonce, Transcript, invite_id, same};
use crate::record::PairedPeer;
use crate::settings::PairingSettings;

/// The device that invites. It keeps at most one invitation, in memory only. Times are Unix
/// seconds of this device's clock, which is the one that counts for the end of an invitation.
#[derive(Debug)]
pub struct PairingHost {
    id: DeviceId,
    name: String,
    server: PairingServer,
    settings: PairingSettings,
    open: Mutex<Option<Open>>,
}

#[derive(Debug)]
struct Open {
    invitation: Invitation,
    requests: u64,
    consumed: bool,
}

/// What the person at the inviting device did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// The codes are the same and the person approved.
    Approved,
    /// The person refused.
    Rejected,
    /// The person did nothing within [`Challenge::time_left`].
    NoAnswer,
}

/// A request that waits for the person.
pub struct Challenge {
    line: String,
    code: Code,
    joiner_name: String,
    joiner_id: DeviceId,
    invite_id: InviteId,
    deadline: u64,
    expires: u64,
}

impl fmt::Debug for Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Challenge")
            .field("code", &self.code)
            .field("joiner_name", &self.joiner_name)
            .field("joiner_id", &self.joiner_id)
            .field("deadline", &self.deadline)
            .finish_non_exhaustive()
    }
}

impl Challenge {
    /// `pair_challenge`, to send before the person is asked.
    pub fn line(&self) -> &str {
        &self.line
    }

    /// The digits to show. The person compares them with the other device's.
    pub fn code(&self) -> Code {
        self.code
    }

    /// The name the joining device gave itself. It proves nothing.
    pub fn joiner_name(&self) -> &str {
        &self.joiner_name
    }

    /// The device that asks.
    pub fn joiner_id(&self) -> DeviceId {
        self.joiner_id
    }

    /// How long the person may still take at `now_unix`: to the approval limit or to the end
    /// of the invitation, whichever is first.
    pub fn time_left(&self, now_unix: u64) -> Duration {
        Duration::from_secs(self.deadline.min(self.expires).saturating_sub(now_unix))
    }
}

impl PairingHost {
    /// The device `id`, which shows itself as `name` and waits on `server`.
    pub fn new(id: DeviceId, name: &str, server: PairingServer, settings: PairingSettings) -> Self {
        PairingHost {
            id,
            name: own_name(name),
            server,
            settings,
            open: Mutex::default(),
        }
    }

    /// The settings in effect.
    pub fn settings(&self) -> &PairingSettings {
        &self.settings
    }

    fn lock(&self) -> MutexGuard<'_, Option<Open>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Make a new invitation; one that was open is closed. The caller takes candidates on its
    /// endpoint from now until [`PairingHost::is_open`] is false. It fails only when the OS
    /// gives no random bytes.
    pub fn open_invitation(&self, now_unix: u64) -> io::Result<Invitation> {
        let end = now_unix.saturating_add(self.settings.invite_ttl().as_secs());
        let expires = u32::try_from(end).unwrap_or(u32::MAX);
        let invitation = Invitation::issue(self.id, self.server.clone(), expires)?;
        *self.lock() = Some(Open {
            invitation: invitation.clone(),
            requests: u64::MIN,
            consumed: false,
        });
        info!(expires, "pairing invitation opened");
        Ok(invitation)
    }

    /// Close the invitation; whether one was kept. A request in progress is refused.
    pub fn close_invitation(&self) -> bool {
        let had = self.lock().take().is_some();
        if had {
            info!("pairing invitation closed");
        }
        had
    }

    /// Whether an invitation can still be used at `now_unix`.
    pub fn is_open(&self, now_unix: u64) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|o| !o.consumed && now_unix < o.invitation.expires_unix())
    }

    /// Judge the first line of a candidate whose device ID the connection's TLS verified.
    /// After `Refused(reason)` the caller sends [`PairingHost::refusal`] of the reason.
    pub fn begin(
        &self,
        now_unix: u64,
        joiner_id: DeviceId,
        request_line: &[u8],
    ) -> Result<Challenge, PairError> {
        let judged = self.judge(now_unix, joiner_id, request_line);
        match &judged {
            Ok(_) => info!(device = %joiner_id, "pairing request waits for approval"),
            Err(e) => info!(device = %joiner_id, error = %e, "pairing request refused"),
        }
        judged
    }

    fn judge(
        &self,
        now_unix: u64,
        joiner_id: DeviceId,
        request_line: &[u8],
    ) -> Result<Challenge, PairError> {
        let Message::Request(request) = Message::parse(request_line)? else {
            return Err(PairError::Protocol);
        };
        let joiner_name = peer_name(&request.device_name)?;
        let refused = |r| Err(PairError::Refused(r));
        let mut open = self.lock();
        let Some(open) = open
            .as_mut()
            .filter(|o| invite_id(o.invitation.secret()) == request.invite_id)
        else {
            return refused(RefusalReason::UnknownInvitation);
        };
        let expires = open.invitation.expires_unix();
        if now_unix >= expires {
            return refused(RefusalReason::Expired);
        }
        if open.consumed {
            return refused(RefusalReason::Consumed);
        }
        let transcript = Transcript::new(&open.invitation, joiner_id);
        if !same(&transcript.request(), &request.proof) {
            return refused(RefusalReason::Tampered);
        }
        // Only a device that holds the invitation uses a request up.
        if open.requests >= self.settings.max_requests_per_invite() {
            return refused(RefusalReason::Busy);
        }
        let mut nonce = Nonce::default();
        getrandom::fill(&mut nonce).map_err(|_| PairError::Io(io::ErrorKind::Other))?;
        let line = Message::Challenge(ChallengeMessage {
            nonce,
            device_name: self.name.clone(),
            proof: transcript.challenge(&nonce),
        })
        .to_line();
        let code = transcript.code(&nonce);
        open.requests = open.requests.saturating_add(1);
        Ok(Challenge {
            line,
            code,
            joiner_name,
            joiner_id,
            invite_id: request.invite_id,
            deadline: now_unix.saturating_add(self.settings.approval_timeout().as_secs()),
            expires,
        })
    }

    /// End a request with what the person did. An approval in time uses the invitation up and
    /// gives the peer to store **before** the line, [`PairingHost::approval`], is sent: the
    /// joining device connects again as soon as it reads it. After `Refused(reason)` the caller
    /// sends [`PairingHost::refusal`].
    pub fn finish(
        &self,
        challenge: Challenge,
        decision: Decision,
        now_unix: u64,
    ) -> Result<PairedPeer, PairError> {
        let device = challenge.joiner_id;
        let done = self.settle(challenge, decision, now_unix);
        match &done {
            Ok(_) => info!(device = %device, "pairing approved"),
            Err(r) => info!(device = %device, reason = r.name(), "pairing refused"),
        }
        done.map_err(PairError::Refused)
    }

    fn settle(
        &self,
        challenge: Challenge,
        decision: Decision,
        now_unix: u64,
    ) -> Result<PairedPeer, RefusalReason> {
        let mut open = self.lock();
        let open = open
            .as_mut()
            .filter(|o| invite_id(o.invitation.secret()) == challenge.invite_id)
            .ok_or(RefusalReason::UnknownInvitation)?;
        if decision == Decision::Rejected {
            return Err(RefusalReason::Rejected);
        }
        if now_unix >= challenge.expires {
            return Err(RefusalReason::Expired);
        }
        if open.consumed {
            return Err(RefusalReason::Consumed);
        }
        if decision == Decision::NoAnswer || now_unix > challenge.deadline {
            return Err(RefusalReason::ApprovalTimeout);
        }
        open.consumed = true;
        debug!("pairing invitation used");
        Ok(PairedPeer {
            device_id: challenge.joiner_id,
            name: challenge.joiner_name,
            server: self.server.clone(),
            paired_at: now_unix,
        })
    }

    /// `pair_result` for an approval.
    pub fn approval() -> String {
        Message::Result(ResultMessage {
            ok: true,
            reason: None,
        })
        .to_line()
    }

    /// `pair_result` for a refusal.
    pub fn refusal(reason: RefusalReason) -> String {
        refusal_line(reason)
    }
}
