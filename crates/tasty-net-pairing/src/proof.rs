//! What the two sides compute from the invitation and their device IDs: the proofs and the
//! code (docs/design/pairing.md "승인 교환"). Only devices that hold the same invitation, byte
//! for byte, and see each other's real device IDs get the same values.

use std::fmt;

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tasty_net_identity::DeviceId;

use crate::invitation::{Invitation, SECRET_LEN};

const ID_LABEL: &[u8] = b"id";
const REQUEST_LABEL: &[u8] = b"tasty-pair/1 request";
const CHALLENGE_LABEL: &[u8] = b"tasty-pair/1 challenge";
const CODE_LABEL: &[u8] = b"tasty-pair/1 code";
const INVITE_ID_LEN: usize = 8;
const PROOF_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 16;
/// The code is a number below this, written in [`CODE_DIGITS`] digits.
const CODE_RANGE: u32 = 1_000_000;
const CODE_DIGITS: usize = 6;

pub(crate) type InviteId = [u8; INVITE_ID_LEN];
pub(crate) type Proof = [u8; PROOF_LEN];
pub(crate) type Nonce = [u8; NONCE_LEN];

/// The six digits both devices show. The person compares them before approving.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Code(u32);

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:0width$}", self.0, width = CODE_DIGITS)
    }
}

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Code({self})")
    }
}

/// The name of an invitation in a request; it does not give the secret away.
pub(crate) fn invite_id(secret: &[u8; SECRET_LEN]) -> InviteId {
    let mut out = [u8::MIN; INVITE_ID_LEN];
    let hash = Sha256::new()
        .chain_update(ID_LABEL)
        .chain_update(secret)
        .finalize();
    for (o, b) in out.iter_mut().zip(hash) {
        *o = b;
    }
    out
}

/// One invitation between two devices.
pub(crate) struct Transcript<'a> {
    secret: &'a [u8; SECRET_LEN],
    payload_hash: [u8; PROOF_LEN],
    joiner: DeviceId,
    host: DeviceId,
}

impl<'a> Transcript<'a> {
    pub(crate) fn new(invitation: &'a Invitation, joiner: DeviceId) -> Self {
        Transcript {
            secret: invitation.secret(),
            payload_hash: Sha256::digest(invitation.payload()).into(),
            joiner,
            host: invitation.host_id(),
        }
    }

    fn mac(&self, label: &[u8], nonce: &[u8]) -> Proof {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.secret).expect("HMAC takes any key");
        for part in [
            label,
            &self.payload_hash,
            self.joiner.as_bytes(),
            self.host.as_bytes(),
            nonce,
        ] {
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    pub(crate) fn request(&self) -> Proof {
        self.mac(REQUEST_LABEL, &[])
    }

    pub(crate) fn challenge(&self, nonce: &Nonce) -> Proof {
        self.mac(CHALLENGE_LABEL, nonce)
    }

    pub(crate) fn code(&self, nonce: &Nonce) -> Code {
        let mac = self.mac(CODE_LABEL, nonce);
        let head = mac.first_chunk().expect("a MAC is longer than a u32");
        Code(u32::from_be_bytes(*head) % CODE_RANGE)
    }
}

/// Whether two proofs are equal, in a time that does not depend on where they differ.
pub(crate) fn same(a: &Proof, b: &Proof) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::invitation::PairingServer;
    use tasty_net_identity::DeviceKey;

    fn id(n: u8) -> DeviceId {
        DeviceKey::from_seed([n; 32]).id()
    }

    fn invitation(host: u8, secret: u8, expires: u32) -> Invitation {
        let server = PairingServer::new("r.example", 3478, id(9), false).unwrap();
        Invitation::build(id(host), server, expires, [secret; 16], &[])
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn fixed_vectors() {
        let i = invitation(1, 7, 1_800_000_000);
        let t = Transcript::new(&i, id(2));
        let nonce = [3; NONCE_LEN];
        let got = [
            i.encode(),
            hex(&invite_id(i.secret())),
            hex(&t.request()),
            hex(&t.challenge(&nonce)),
            t.code(&nonce).to_string(),
        ];
        assert_eq!(got, VECTORS);
    }

    /// Computed from docs/design/pairing.md by another program (Python hashlib and hmac).
    const VECTORS: [&str; 5] = [
        "TASTY-PAIR:AEAGWSOSACFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVZ7IXEQ4FVIGHLNSPW6GNMAX2DWMR7XV7O2YTYWHNOAXKZA26T5QYA4DQOBYHA4DQOBYHA4DQOBYHA4GZMCLSFZSXQYLNOBWGLMPYLN4Q",
        "51a1993fabfdbeb5",
        "c7efe24e9253962e19de7ae3130733e7641163e601f4fbe023876760b82763d5",
        "0bcd800e4221f0e4d43348a8d8057bbebd4631930de006a72a7326fd363b31b8",
        "386519",
    ];

    #[test]
    fn every_input_changes_the_values() {
        let base = invitation(1, 7, 1_800_000_000);
        let nonce = [3; NONCE_LEN];
        let values = |i: &Invitation, joiner: u8, nonce: &Nonce| {
            let t = Transcript::new(i, id(joiner));
            (t.request(), t.challenge(nonce), t.code(nonce))
        };
        let (request, challenge, code) = values(&base, 2, &nonce);
        assert_ne!(request, challenge);
        for (i, joiner) in [
            (base.clone(), 4),
            (invitation(5, 7, 1_800_000_000), 2),
            (invitation(1, 8, 1_800_000_000), 2),
            (invitation(1, 7, 1_800_000_001), 2),
        ] {
            let other = values(&i, joiner, &nonce);
            assert!(!same(&other.0, &request));
            assert!(!same(&other.1, &challenge));
            assert_ne!(other.2, code);
        }
        let other = values(&base, 2, &[4; NONCE_LEN]);
        assert!(same(&other.0, &request));
        assert!(!same(&other.1, &challenge));
        assert_ne!(other.2, code);
    }

    #[test]
    fn a_code_is_six_digits() {
        assert_eq!(Code(42).to_string(), "000042");
        assert_eq!(Code(CODE_RANGE - 1).to_string(), "999999");
    }
}
