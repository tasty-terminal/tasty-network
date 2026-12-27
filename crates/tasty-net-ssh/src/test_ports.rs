//! The lock over the loopback ports the kernel picks that the tests of both SSH backends share.
//!
//! A test that lets go of a port and binds it again needs every other listener of this process
//! to stay away meanwhile, so it holds the lock alone. A test that only opens listeners and
//! keeps them is no trouble to others of its kind, so those hold it together.

use std::cell::Cell;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::ThreadId;

/// Who may open loopback listeners on ports the kernel picks, in this test binary.
///
/// `establish` of the system backend lets go of its reserved local port before ssh starts, and
/// a test may free a port it reserved and bind it again later. A listener that another test
/// opens meanwhile on a port the kernel picks can land on that port: the fake ssh's bind fails,
/// or the later bind fails.
///
/// - Held alone ([`exclusive`]): the tests of `system/tunnel.rs` that open a listener on a
///   kernel-picked port (an `establish` or `reserve_local_port` call, an echo server, a
///   forwarding fake ssh), for their whole run.
/// - Held together ([`shared`]): the embedded backend's tests, for as long as a `TestServer`
///   lives (its listener, the listeners of the embedded tunnels opened through it and the
///   loopback connections made meanwhile), and for the whole run of a test that uses
///   `silent_server`, `closed_port` or `own_port`.
///
/// Not covered: the children that tests elsewhere in this binary start (see `bind_when_free` in
/// `system/tunnel.rs`), and other processes.
static PORTS: Gate = Gate::new();

/// Holds [`PORTS`] alone. The thread must not hold it already, in either way.
#[cfg(feature = "system-ssh")]
pub(crate) fn exclusive() -> Exclusive<'static> {
    PORTS.exclusive()
}

/// Holds [`PORTS`] together with the other shared holders. A thread that holds it so may take
/// it again (a test with two servers).
#[cfg(feature = "embedded-ssh")]
pub(crate) fn shared() -> Shared<'static> {
    PORTS.shared()
}

thread_local! {
    /// How many [`Shared`] this thread took and still holds.
    static SHARED_HERE: Cell<usize> = const { Cell::new(0) };
}

/// A lock held by one or shared by many. A waiting [`Exclusive`] goes before new sharers, but
/// not before another [`Shared`] of a thread that holds one: that thread would wait for the
/// waiter, which waits for it. `std::sync::RwLock` does not promise the second part.
struct Gate {
    state: Mutex<State>,
    changed: Condvar,
}

struct State {
    shared: usize,
    exclusive: bool,
    waiting_exclusive: usize,
}

impl State {
    fn admits_exclusive(&self) -> bool {
        !self.exclusive && self.shared == 0
    }

    /// `held_here`: the asking thread holds a [`Shared`] already.
    fn admits_shared(&self, held_here: bool) -> bool {
        !self.exclusive && (held_here || self.waiting_exclusive == 0)
    }
}

impl Gate {
    const fn new() -> Self {
        Self {
            state: Mutex::new(State {
                shared: 0,
                exclusive: false,
                waiting_exclusive: 0,
            }),
            changed: Condvar::new(),
        }
    }

    /// A test that failed while it held the lock does not fail the others.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn exclusive(&self) -> Exclusive<'_> {
        let mut state = self.state();
        state.waiting_exclusive += 1;
        let mut state = self
            .changed
            .wait_while(state, |s| !s.admits_exclusive())
            .unwrap_or_else(PoisonError::into_inner);
        state.waiting_exclusive -= 1;
        state.exclusive = true;
        Exclusive { gate: self }
    }

    fn shared(&self) -> Shared<'_> {
        let held_here = SHARED_HERE.get() > 0;
        let mut state = self
            .changed
            .wait_while(self.state(), |s| !s.admits_shared(held_here))
            .unwrap_or_else(PoisonError::into_inner);
        state.shared += 1;
        SHARED_HERE.set(SHARED_HERE.get() + 1);
        Shared {
            gate: self,
            taken_on: std::thread::current().id(),
        }
    }
}

/// The lock held alone, until it is dropped.
#[must_use]
pub(crate) struct Exclusive<'a> {
    gate: &'a Gate,
}

impl Drop for Exclusive<'_> {
    fn drop(&mut self) {
        self.gate.state().exclusive = false;
        self.gate.changed.notify_all();
    }
}

/// The lock held together with others, until it is dropped (on any thread).
#[must_use]
pub(crate) struct Shared<'a> {
    gate: &'a Gate,
    taken_on: ThreadId,
}

impl Drop for Shared<'_> {
    fn drop(&mut self) {
        if std::thread::current().id() == self.taken_on {
            SHARED_HERE.set(SHARED_HERE.get() - 1);
        }
        self.gate.state().shared -= 1;
        self.gate.changed.notify_all();
    }
}

// On gates of their own, not on `PORTS`.
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    /// Returns once a thread waits for `gate` alone, or once `waiter` ended without waiting.
    fn until_waiting(gate: &Gate, waiter: &std::thread::ScopedJoinHandle<'_, ()>) {
        while gate.state().waiting_exclusive == 0 && !waiter.is_finished() {
            std::thread::yield_now();
        }
    }

    #[test]
    fn an_exclusive_holder_and_a_shared_one_keep_each_other_out() {
        let gate = Gate::new();
        let (entered, seen) = mpsc::channel();
        let (leave, left) = mpsc::channel::<()>();
        std::thread::scope(|s| {
            // Goes with this closure, so a failed assertion below does not leave the waiter
            // waiting for it.
            let leave = leave;
            let held = gate.shared();
            let gate = &gate;
            let waiter = s.spawn(move || {
                let _alone = gate.exclusive();
                entered.send(()).expect("the test listens");
                left.recv().expect("the test lets go");
            });
            until_waiting(gate, &waiter);
            assert_eq!(seen.try_recv(), Err(mpsc::TryRecvError::Empty));
            drop(held);
            seen.recv().expect("the exclusive holder entered");
            assert!(!gate.state().admits_shared(false));
            leave.send(()).expect("the holder listens");
            // Waits until the exclusive holder is gone.
            let _shared = gate.shared();
            assert!(!gate.state().exclusive);
        });
    }

    #[test]
    fn a_sharing_thread_shares_again_past_a_waiting_exclusive() {
        let gate = Gate::new();
        std::thread::scope(|s| {
            let first = gate.shared();
            let gate = &gate;
            let waiter = s.spawn(move || drop(gate.exclusive()));
            until_waiting(gate, &waiter);
            assert!(!gate.state().admits_shared(false), "a new sharer waits");
            let second = gate.shared();
            assert_eq!(gate.state().shared, 2);
            drop((first, second));
        });
        assert!(gate.state().admits_exclusive());
        assert!(gate.state().admits_shared(false));
    }
}
