//! What a device keeps of a device it paired with (docs/design/pairing.md "저장과 해제").

use serde::{Deserialize, Serialize};
use tasty_net_identity::DeviceId;

use crate::error::RecordError;
use crate::invitation::PairingServer;

/// The version of the record.
const VERSION: u64 = 1;

/// A paired device. It holds no address and no secret: the device ID goes on the allow list,
/// and the server is where the two meet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedPeer {
    /// The peer's device ID.
    pub device_id: DeviceId,
    /// The name the peer gave itself, for the screen only.
    pub name: String,
    /// The rendezvous server the two devices meet on.
    pub server: PairingServer,
    /// When they were paired, in Unix seconds, by this device's clock.
    pub paired_at: u64,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    v: u64,
    device_id: String,
    name: String,
    server_host: String,
    server_port: u16,
    server_key: String,
    credential_required: bool,
    paired_at: u64,
}

impl PairedPeer {
    /// The record as one line of JSON.
    pub fn to_json(&self) -> String {
        serde_json::to_string(&Stored {
            v: VERSION,
            device_id: self.device_id.to_string(),
            name: self.name.clone(),
            server_host: self.server.host().to_string(),
            server_port: self.server.port(),
            server_key: self.server.key().to_string(),
            credential_required: self.server.credential_required(),
            paired_at: self.paired_at,
        })
        .expect("the record has a JSON form")
    }

    /// Read a record [`PairedPeer::to_json`] wrote. Unknown fields are dropped.
    pub fn from_json(text: &str) -> Result<Self, RecordError> {
        let value: serde_json::Value =
            serde_json::from_str(text).map_err(|_| RecordError::Malformed)?;
        match value["v"].as_u64() {
            Some(VERSION) => {}
            Some(v) => return Err(RecordError::UnsupportedVersion(v)),
            None => return Err(RecordError::Malformed),
        }
        let s: Stored = serde_json::from_value(value).map_err(|_| RecordError::Malformed)?;
        let id = |t: &str| t.parse::<DeviceId>().map_err(|_| RecordError::Malformed);
        Ok(PairedPeer {
            device_id: id(&s.device_id)?,
            name: s.name,
            server: PairingServer::new(
                s.server_host,
                s.server_port,
                id(&s.server_key)?,
                s.credential_required,
            )
            .map_err(|_| RecordError::Malformed)?,
            paired_at: s.paired_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tasty_net_identity::DeviceKey;

    #[test]
    fn a_record_round_trips_and_other_versions_are_refused() {
        let id = |n| DeviceKey::from_seed([n; 32]).id();
        let peer = PairedPeer {
            device_id: id(1),
            name: "Desk \"PC\"".into(),
            server: PairingServer::new("r.example", 3478, id(2), true).unwrap(),
            paired_at: 1_800_000_000,
        };
        let json = peer.to_json();
        assert!(json.starts_with(r#"{"v":1,"#), "{json}");
        assert_eq!(PairedPeer::from_json(&json), Ok(peer));
        assert_eq!(
            PairedPeer::from_json(&json.replacen(r#""v":1"#, r#""v":2"#, 1)),
            Err(RecordError::UnsupportedVersion(2))
        );
        for bad in ["", "[]", "{}", r#"{"v":1}"#, &json.replace("3478", "0")] {
            assert_eq!(
                PairedPeer::from_json(bad),
                Err(RecordError::Malformed),
                "{bad}"
            );
        }
    }
}
