//! The three messages, one JSON object per line (docs/design/pairing.md "승인 교환").

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::PairError;
use crate::hex;
use crate::proof::{InviteId, Nonce, Proof};

/// The version of the exchange, `v` of a request.
pub(crate) const PROTOCOL: u64 = 1;
/// The longest line in bytes, with its LF.
pub const MAX_LINE_BYTES: usize = 4096;
/// The longest device name in bytes.
const NAME_MAX_BYTES: usize = 128;

/// Why the inviting device refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    /// The person refused.
    Rejected,
    /// The invitation ran out.
    Expired,
    /// The invitation was used already.
    Consumed,
    /// The invitation differs from the one the inviting device made.
    Tampered,
    /// The inviting device has no such invitation open.
    UnknownInvitation,
    /// The invitation took as many requests as it may.
    Busy,
    /// The inviting device does not know this version of the exchange.
    UnsupportedVersion,
    /// The person did not answer in time.
    ApprovalTimeout,
}

impl RefusalReason {
    /// Every reason.
    pub const ALL: &'static [RefusalReason] = &[
        RefusalReason::Rejected,
        RefusalReason::Expired,
        RefusalReason::Consumed,
        RefusalReason::Tampered,
        RefusalReason::UnknownInvitation,
        RefusalReason::Busy,
        RefusalReason::UnsupportedVersion,
        RefusalReason::ApprovalTimeout,
    ];

    /// The name in the message.
    pub fn name(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Consumed => "consumed",
            Self::Tampered => "tampered",
            Self::UnknownInvitation => "unknown_invitation",
            Self::Busy => "busy",
            Self::UnsupportedVersion => "unsupported_version",
            Self::ApprovalTimeout => "approval_timeout",
        }
    }
}

impl fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Rejected => "it was rejected on the inviting device",
            Self::Expired => "the invitation has expired",
            Self::Consumed => "the invitation was already used",
            Self::Tampered => "the invitation was changed on its way",
            Self::UnknownInvitation => "the invitation is no longer open",
            Self::Busy => "the invitation took too many requests",
            Self::UnsupportedVersion => "the inviting device does not support this version",
            Self::ApprovalTimeout => "nobody approved it in time",
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
pub(crate) enum Message {
    #[serde(rename = "pair_request")]
    Request(Request),
    #[serde(rename = "pair_challenge")]
    Challenge(ChallengeMessage),
    #[serde(rename = "pair_result")]
    Result(ResultMessage),
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Request {
    pub(crate) v: u64,
    #[serde(with = "hex")]
    pub(crate) invite_id: InviteId,
    pub(crate) device_name: String,
    #[serde(with = "hex")]
    pub(crate) proof: Proof,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ChallengeMessage {
    #[serde(with = "hex")]
    pub(crate) nonce: Nonce,
    pub(crate) device_name: String,
    #[serde(with = "hex")]
    pub(crate) proof: Proof,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ResultMessage {
    pub(crate) ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<RefusalReason>,
}

impl ResultMessage {
    /// Whether the pairing was approved.
    pub(crate) fn verdict(&self) -> Result<(), PairError> {
        match (self.ok, self.reason) {
            (true, _) => Ok(()),
            (false, Some(r)) => Err(PairError::Refused(r)),
            (false, None) => Err(PairError::Protocol),
        }
    }
}

impl Message {
    /// The line, with its LF.
    pub(crate) fn to_line(&self) -> String {
        let mut line = serde_json::to_string(self).expect("the messages have JSON forms");
        line.push('\n');
        line
    }

    /// Read a line, with or without its LF. A request of another version is
    /// `Refused(UnsupportedVersion)` whatever else it holds.
    pub(crate) fn parse(line: &[u8]) -> Result<Self, PairError> {
        if line.len() > MAX_LINE_BYTES {
            return Err(PairError::Protocol);
        }
        let value: serde_json::Value =
            serde_json::from_slice(line).map_err(|_| PairError::Protocol)?;
        if !value.is_object() {
            return Err(PairError::Protocol);
        }
        if value["type"] == "pair_request" && value["v"].as_u64().is_some_and(|v| v != PROTOCOL) {
            return Err(PairError::Refused(RefusalReason::UnsupportedVersion));
        }
        serde_json::from_value(value).map_err(|_| PairError::Protocol)
    }
}

/// `pair_result` for a refusal.
pub(crate) fn refusal_line(reason: RefusalReason) -> String {
    Message::Result(ResultMessage {
        ok: false,
        reason: Some(reason),
    })
    .to_line()
}

/// `name` cut to what a message takes, between two characters.
pub(crate) fn own_name(name: &str) -> String {
    let mut end = name.len().min(NAME_MAX_BYTES);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].to_string()
}

/// The peer's name for the screen: characters that would change how the text around it reads
/// are replaced.
pub(crate) fn peer_name(name: &str) -> Result<String, PairError> {
    if name.len() > NAME_MAX_BYTES {
        return Err(PairError::Protocol);
    }
    let disturbs = |c: char| {
        c.is_control()
            || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    Ok(name
        .chars()
        .map(|c| {
            if disturbs(c) {
                char::REPLACEMENT_CHARACTER
            } else {
                c
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reasons_have_their_names_in_the_message() {
        for r in RefusalReason::ALL {
            let line = refusal_line(*r);
            assert_eq!(
                line,
                format!(
                    "{{\"type\":\"pair_result\",\"ok\":false,\"reason\":\"{}\"}}\n",
                    r.name()
                )
            );
            let Ok(Message::Result(m)) = Message::parse(line.as_bytes()) else {
                panic!("{line}");
            };
            assert_eq!(m.verdict(), Err(PairError::Refused(*r)));
        }
    }

    #[test]
    fn unknown_fields_are_dropped_and_other_shapes_refused() {
        let parse = |t: &str| match Message::parse(t.as_bytes()) {
            Ok(Message::Result(m)) => m.verdict(),
            Ok(_) => panic!("{t}"),
            Err(e) => Err(e),
        };
        assert_eq!(
            parse(r#"{"type":"pair_result","ok":true,"ext":{"a":1},"new":[]}"#),
            Ok(())
        );
        for bad in [
            "",
            "[]",
            r#"["pair_result",true]"#,
            r#"{"ok":true}"#,
            r#"{"type":"pair_result"}"#,
            r#"{"type":"pair_result","ok":false}"#,
            r#"{"type":"pair_result","ok":false,"reason":"other"}"#,
            r#"{"type":"pair_request","v":1}"#,
            r#"{"type":"pair_request","v":1,"invite_id":"00","device_name":"a","proof":"00"}"#,
            &format!(
                r#"{{"type":"pair_result","ok":true,"x":"{}"}}"#,
                "x".repeat(MAX_LINE_BYTES)
            ),
        ] {
            assert_eq!(parse(bad), Err(PairError::Protocol), "{bad}");
        }
        assert_eq!(
            parse(r#"{"type":"pair_request","v":2}"#),
            Err(PairError::Refused(RefusalReason::UnsupportedVersion))
        );
    }

    #[test]
    fn names_are_cut_and_cleaned() {
        assert_eq!(own_name("PC"), "PC");
        let long = "\u{ac00}".repeat(50);
        assert_eq!(own_name(&long), "\u{ac00}".repeat(42));
        assert_eq!(
            peer_name("a\u{202e}b\nc\u{2067}").as_deref(),
            Ok("a\u{fffd}b\u{fffd}c\u{fffd}")
        );
        assert_eq!(peer_name(&"x".repeat(128)), Ok("x".repeat(128)));
        assert_eq!(peer_name(&"x".repeat(129)), Err(PairError::Protocol));
    }
}
