//! Pairing of two devices: the invitation one shows as a QR code, the approval exchange over a
//! stream between them, and the record each keeps of the other.
//!
//! The design is `docs/design/pairing.md`. This crate opens no socket and runs no runtime: it
//! makes and reads the texts and lines, and [`run_host`] and [`run_joiner`] drive the exchange
//! over any stream the caller opened. The caller connects the two devices (over
//! `tasty-net-p2p`, whose TLS tells each the device ID of the other), draws the QR code, asks
//! the person, and stores the records.
//!
//! - [`PairingHost`]: the inviting side. [`Joiner`]: the side that scanned.
//! - [`Invitation`]: the text of the QR code.
//! - [`PairedPeer`]: what a device keeps of a device it paired with.
//! - [`settings`]: every time and count, with defaults and sources.
#![forbid(unsafe_code)]

mod base32;
mod drive;
mod error;
mod hex;
mod host;
mod invitation;
mod joiner;
mod message;
mod proof;
mod record;
pub mod settings;

pub use drive::{run_host, run_joiner};
pub use error::{InvalidServer, InvitationError, PairError, RecordError};
pub use host::{Challenge, Decision, PairingHost};
pub use invitation::{Invitation, PairingServer};
pub use joiner::Joiner;
pub use message::{MAX_LINE_BYTES, RefusalReason};
pub use proof::Code;
pub use record::PairedPeer;
