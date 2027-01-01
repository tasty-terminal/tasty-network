//! Visibility, connectivity and their effects on the transports.
use super::*;
use crate::{AppEvent, AttemptCancel, Cancellable, Cancelled};
use std::time::Duration;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AppState {
    pub background: bool,
    pub offline_since: Option<Instant>,
    offline_time: Duration,
    pub network_changes: u64,
    pub foregrounds: u64,
}

impl AppState {
    pub(crate) fn offline_time(&self, now: Instant) -> Duration {
        self.offline_time.saturating_add(
            self.offline_since
                .map_or(Duration::ZERO, |at| now.saturating_duration_since(at)),
        )
    }

    fn apply(&mut self, event: AppEvent, now: Instant) {
        match event {
            AppEvent::Background => self.background = true,
            AppEvent::Foreground => {
                if self.background {
                    self.foregrounds = self.foregrounds.wrapping_add(1);
                }
                self.background = false;
            }
            AppEvent::NetworkLost => {
                self.offline_since.get_or_insert(now);
            }
            AppEvent::NetworkChanged => {
                self.offline_time = self.offline_time(now);
                self.offline_since = None;
                self.network_changes = self.network_changes.wrapping_add(1);
            }
        }
    }
}

impl ConnectionTable {
    /// Update redial policy and close outgoing SSH tunnels on a network change
    /// when configured to reconnect. Call on a blocking thread.
    pub fn app_event(&self, event: AppEvent) {
        self.app_event_at(event, Instant::now());
    }

    pub(crate) fn app_event_at(&self, event: AppEvent, now: Instant) {
        let mut state = lock(&self.inner.state);
        let before = state.app;
        state.app.apply(event, now);
        if state.app == before {
            return;
        }
        #[cfg(feature = "ssh")]
        let closures = {
            let config = &self.inner.config;
            let mut closures = Vec::new();
            if event == AppEvent::NetworkChanged
                && config.ssh_on_network_change() == OnNetworkChange::Reconnect
            {
                for (&id, stored) in &state.entries {
                    if stored.info.state != ConnectionState::Disconnected
                        && matches!(
                            stored.info.path,
                            PathKind::SshForward | PathKind::SshRoleReversed
                        )
                        && let Some(tunnel) =
                            stored.tunnel.as_ref().and_then(std::sync::Weak::upgrade)
                    {
                        tunnel.retire();
                        let channels = stored
                            .channels
                            .iter()
                            .filter_map(|c| c.control.upgrade())
                            .collect::<Vec<_>>();
                        closures.push((id, tunnel, channels));
                    }
                }
                for (id, _, _) in &closures {
                    state.end(config, *id, Cause::NetworkChanged);
                }
            }
            closures
        };
        self.inner.changed.notify_all();
        drop(state);
        #[cfg(feature = "ssh")]
        for (_, tunnel, channels) in closures {
            tunnel.cancel();
            for channel in channels {
                crate::end::shutdown_quietly(channel.as_ref());
            }
        }
    }

    pub(crate) fn app_state(&self) -> AppState {
        lock(&self.inner.state).app
    }

    pub(crate) fn keep_home(&self) -> bool {
        self.inner.config.home_background() == InBackground::Keep
    }

    pub(crate) fn follow_home(&self, endpoint: &tasty_net_p2p::P2pEndpoint) {
        if !self.keep_home() {
            return;
        }
        let mut registration = lock(&self.inner.registration);
        if let Some(old) = registration.take() {
            old.hold(false);
        }
        *registration = endpoint.background_registration();
        drop(registration);
        self.refresh_hold();
    }

    fn holds_background(&self) -> bool {
        self.keep_home()
            && lock(&self.inner.state).entries.values().any(|e| {
                e.info.home
                    && e.info.path == PathKind::P2pUdp
                    && e.info.state != ConnectionState::Disconnected
            })
    }

    pub(super) fn refresh_hold(&self) {
        // Serialize the re-read and enqueue, never calling the endpoint under the table lock.
        if let Some(registration) = lock(&self.inner.registration).as_ref() {
            registration.hold(self.holds_background());
        }
    }

    /// Compare under the same lock as the notification. An event between the
    /// caller's snapshot and this wait must not leave a redialer asleep.
    pub(crate) fn wait_for_app(
        &self,
        seen: AppState,
        wait: Option<Duration>,
        cancel: &AttemptCancel,
    ) -> Result<(), Cancelled> {
        let _registration = cancel.register(Arc::new(Wake(self.clone())))?;
        let state = lock(&self.inner.state);
        let unchanged = |s: &mut State| s.app == seen && !cancel.is_cancelled();
        let cv = &self.inner.changed;
        if let Some(wait) = wait {
            drop(
                cv.wait_timeout_while(state, wait, unchanged)
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
        } else {
            drop(
                cv.wait_while(state, unchanged)
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
        }
        if cancel.is_cancelled() {
            Err(Cancelled)
        } else {
            Ok(())
        }
    }
}

struct Wake(ConnectionTable);

impl Cancellable for Wake {
    fn cancel(&self) {
        let _state = lock(&self.0.inner.state);
        self.0.inner.changed.notify_all();
    }
}

#[cfg(feature = "ssh")]
impl EntryRef {
    pub(crate) fn register_tunnel(&self, tunnel: &Arc<crate::ssh::TunnelHold>) {
        if let Some(stored) = lock(&self.table.inner.state).entries.get_mut(&self.id) {
            stored.tunnel = Some(Arc::downgrade(tunnel));
        }
    }
}
