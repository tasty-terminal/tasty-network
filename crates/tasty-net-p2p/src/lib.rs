//! P2P transport of the Tasty network: QUIC (quinn) over one UDP socket, punched through NAT
//! with the help of a rendezvous server.
//!
//! The design is `docs/design/p2p.md`. One UDP socket carries STUN, punch probes and QUIC,
//! split by the first byte. The endpoint registers on a rendezvous server, learns its address
//! as seen from outside, judges its NAT, and punches with a paired device when one side calls
//! [`P2pEndpoint::connect`]. Both sides authenticate with their device keys (RFC 7250 raw
//! public keys); only devices in the pairing store are accepted, and, while the consumer has a
//! pairing invitation open, candidates on a queue of their own ([`P2pEndpoint::accept_pairing`]). The server never relays data.
//!
//! - [`P2pEndpoint`], [`P2pConfig`], [`ServerCredential`]: binding, the owned runtime and the blocking API.
//! - [`AppEvent`]: app visibility and network notifications.
//! - [`P2pConnection`], [`P2pStream`]: a connection and its bidirectional streams.
//! - [`settings`]: every time, count and limit, with defaults and sources.
//! - [`P2pStatus`], [`P2pConnectionInfo`], [`P2pEvent`]: state, connection info and events.
//! - [`P2pCloseReason`]: the QUIC application close codes.
//! - [`in_async_context`]: the judgement that refuses a blocking call in an async task.
#![deny(unsafe_code)]

mod attempt;
mod close;
mod conn;
mod credential;
mod endpoint;
mod error;
mod events;
mod info;
mod lifecycle;
mod nat;
mod pairing;
mod probe;
mod runtime;
mod server;
pub mod settings;
mod socket;
#[cfg(test)]
mod wait_tests;

pub use close::P2pCloseReason;
pub use conn::{P2pCancel, P2pConnection, P2pRecvStream, P2pSendStream, P2pStream};
pub use credential::{InvalidCredential, ServerCredential};
pub use endpoint::{BackgroundRegistration, P2pConfig, P2pEndpoint};
pub use error::{P2pConnectError, P2pError, StopCause};
pub use events::{AttemptPhase, Cause, CauseDetail, EndpointPhase, P2pEvent, Phase, Subject};
pub use info::{
    AddressPair, AppliedSetting, AttemptInfo, HistoryEntry, NatInfo, P2pConnectionInfo, P2pStatus,
    RendezvousServer, Side,
};
pub use lifecycle::AppEvent;
pub use nat::{NatJudgement, StunAnswer, judge};
pub use pairing::{Admission, PairingList, PairingStore};
pub use socket::{RemoteCandidate, RemoteKind, StunCounters};

/// Whether this thread runs an async task now, so that a blocking call of this crate made here
/// is refused with [`P2pError::InAsyncContext`] (docs/design/transport.md "동기·비동기 경계").
/// It is the judgement every blocking call makes first: it enters no runtime, waits for
/// nothing, leaves the task's budget as it found it and defers no waker to the scheduler, so a
/// caller can refuse its own blocking work the same way before it waits on anything of this
/// crate. In a task, a build with `tokio_unstable` runtime metrics counts one
/// `budget_forced_yield_count` for it (tokio has no read-only call that shows a budget). A
/// task wrapped in `tokio::task::coop::unconstrained` is judged as no task (the limit of that
/// section).
pub fn in_async_context() -> bool {
    runtime::in_async_task()
}
