//! Whose connections a device takes: the allow list of paired devices, and the candidates it
//! takes while a pairing invitation is open (docs/design/p2p.md "페어링").
//!
//! The key that finds a device is its device ID alone; no address is stored, since the server
//! tells it at every connection. A device is judged twice: when a `punch_offer` arrives (a
//! denied device gets no address) and right after a QUIC connection comes in (a denied device
//! is closed with `not_paired`). The pairing messages are not this crate's
//! (docs/design/pairing.md).

use std::collections::HashSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use tasty_net_identity::DeviceId;

/// How a device's connection is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Admission {
    /// The device is on the allow list: [`crate::P2pEndpoint::accept`] gives its connection.
    Paired,
    /// The device is not on the list and an invitation is open: only
    /// [`crate::P2pEndpoint::accept_pairing`] gives its connection, for the pairing exchange.
    Candidate,
    /// The device is refused.
    Denied,
}

/// The allow list of paired devices. Calls come from the endpoint's runtime and must return
/// quickly.
pub trait PairingStore: Send + Sync + fmt::Debug + 'static {
    /// Whether `device` is paired with this device.
    fn is_paired(&self, device: &DeviceId) -> bool;

    /// How a connection of `device` is taken now. A store that opens no invitations keeps this
    /// default, which takes paired devices only.
    fn admission(&self, device: &DeviceId) -> Admission {
        if self.is_paired(device) {
            Admission::Paired
        } else {
            Admission::Denied
        }
    }
}

/// An in-memory allow list.
#[derive(Debug, Default)]
pub struct PairingList {
    devices: Mutex<HashSet<DeviceId>>,
    candidates_open: AtomicBool,
}

impl PairingList {
    /// An empty list that takes no candidates.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashSet<DeviceId>> {
        self.devices.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Add a device. A listed device is never a candidate, also while candidates are taken: to
    /// pair with it again, remove it first.
    pub fn add(&self, device: DeviceId) {
        self.lock().insert(device);
    }

    /// Remove a device; whether it was there. An open connection of it stays open.
    pub fn remove(&self, device: &DeviceId) -> bool {
        self.lock().remove(device)
    }

    /// The listed devices, in no order.
    pub fn devices(&self) -> Vec<DeviceId> {
        self.lock().iter().copied().collect()
    }

    /// Take devices that are not on the list as pairing candidates, or stop taking them. A
    /// listed device does not become a candidate: [`crate::P2pEndpoint::accept`] gives it. Open
    /// it only while an invitation is open: until it is closed, a registered device that knows
    /// this device's ID can learn its address. Closing it does not end candidate connections
    /// that are up.
    pub fn set_candidates_open(&self, open: bool) {
        self.candidates_open.store(open, Ordering::SeqCst);
    }
}

impl PairingStore for PairingList {
    fn is_paired(&self, device: &DeviceId) -> bool {
        self.lock().contains(device)
    }

    fn admission(&self, device: &DeviceId) -> Admission {
        if self.is_paired(device) {
            Admission::Paired
        } else if self.candidates_open.load(Ordering::SeqCst) {
            Admission::Candidate
        } else {
            Admission::Denied
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tasty_net_identity::DeviceKey;

    #[test]
    fn the_list_and_the_open_invitation_decide_the_admission() {
        let id = DeviceKey::from_seed([7; 32]).id();
        let list = PairingList::new();
        assert_eq!(list.admission(&id), Admission::Denied);
        list.set_candidates_open(true);
        assert_eq!(list.admission(&id), Admission::Candidate);
        assert!(!list.is_paired(&id));
        list.add(id);
        assert_eq!(list.admission(&id), Admission::Paired);
        assert_eq!(list.devices(), vec![id]);
        list.set_candidates_open(false);
        assert_eq!(list.admission(&id), Admission::Paired);
        assert!(list.remove(&id));
        assert_eq!(list.admission(&id), Admission::Denied);
    }
}
