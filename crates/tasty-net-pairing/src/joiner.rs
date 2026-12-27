//! The side that scanned the invitation (docs/design/pairing.md "승인 교환").

use tasty_net_identity::DeviceId;

use crate::error::{InvitationError, PairError};
use crate::invitation::Invitation;
use crate::message::{Message, PROTOCOL, Request, own_name, peer_name};
use crate::proof::{Code, Transcript, invite_id, same};
use crate::record::PairedPeer;

/// One request of the device that scanned an invitation. The caller connected to
/// [`Invitation::host_id`] and its TLS verified that ID.
#[derive(Debug)]
pub struct Joiner {
    invitation: Invitation,
    id: DeviceId,
    name: String,
    /// The name of the inviting device, once its challenge was right.
    host_name: Option<String>,
}

impl Joiner {
    /// The device `id`, which shows itself as `name`, with the invitation it scanned.
    pub fn new(invitation: Invitation, id: DeviceId, name: &str) -> Result<Self, InvitationError> {
        if invitation.host_id() == id {
            return Err(InvitationError::SelfInvitation);
        }
        Ok(Joiner {
            invitation,
            id,
            name: own_name(name),
            host_name: None,
        })
    }

    /// `pair_request`, the first line.
    pub fn request_line(&self) -> String {
        Message::Request(Request {
            v: PROTOCOL,
            invite_id: invite_id(self.invitation.secret()),
            device_name: self.name.clone(),
            proof: Transcript::new(&self.invitation, self.id).request(),
        })
        .to_line()
    }

    /// Read the answer to the request: the digits to show, or the refusal.
    pub fn on_challenge(&mut self, line: &[u8]) -> Result<Code, PairError> {
        let challenge = match Message::parse(line)? {
            Message::Challenge(c) => c,
            Message::Result(r) => {
                r.verdict()?;
                // An approval nobody was asked for.
                return Err(PairError::Protocol);
            }
            Message::Request(_) => return Err(PairError::Protocol),
        };
        let transcript = Transcript::new(&self.invitation, self.id);
        if !same(&transcript.challenge(&challenge.nonce), &challenge.proof) {
            return Err(PairError::Tampered);
        }
        self.host_name = Some(peer_name(&challenge.device_name)?);
        Ok(transcript.code(&challenge.nonce))
    }

    /// The name the inviting device gave itself, after [`Joiner::on_challenge`].
    pub fn host_name(&self) -> Option<&str> {
        self.host_name.as_deref()
    }

    /// Read the verdict, after [`Joiner::on_challenge`]: the peer to put on the allow list
    /// before the connection is closed.
    pub fn on_result(&self, line: &[u8], now_unix: u64) -> Result<PairedPeer, PairError> {
        let Message::Result(result) = Message::parse(line)? else {
            return Err(PairError::Protocol);
        };
        result.verdict()?;
        Ok(PairedPeer {
            device_id: self.invitation.host_id(),
            name: self.host_name.clone().ok_or(PairError::Protocol)?,
            server: self.invitation.server().clone(),
            paired_at: now_unix,
        })
    }
}
