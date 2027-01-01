//! The redialer: connecting again after a loss with a backoff the settings give
//! (docs/design/transport.md "보관 상한과 재연결 도우미").

#[cfg(feature = "p2p")]
use crate::connection_table::AppState;
use std::fmt;
use std::sync::Arc;
#[cfg(not(feature = "p2p"))]
use std::sync::Condvar;
#[cfg(any(not(feature = "p2p"), test))]
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[cfg(not(feature = "p2p"))]
use crate::cancel::Cancellable;
use crate::cancel::{AttemptCancel, Cancelled};
use crate::connection_table::{
    Cause, ConnectionId, ConnectionPeer, ConnectionState, ConnectionTable, EntryRef, NewEntry,
    PathKind, Phase, RedialProgress, Via,
};
use crate::hex::random_unit;
#[cfg(any(not(feature = "p2p"), test))]
use crate::lock::lock;
use crate::reject::HandshakeError;
use crate::role::Side;
use crate::settings::{
    BACKGROUND_REDIAL, InBackground, InvalidSetting, REDIAL_GIVE_UP_AFTER, REDIAL_INITIAL,
    REDIAL_JITTER, REDIAL_MAX_ATTEMPTS, REDIAL_MAX_DELAY, REDIAL_MULTIPLIER, Setting, SettingValue,
    check_redial, default_count, default_duration, default_ratio, shown,
};
use crate::transport::ConnectOptions;

/// The redialer's values. A value not given is the default of
/// [`settings::DEFAULTS`](crate::settings::DEFAULTS).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RedialerConfig {
    background_redial: Option<InBackground>,
    initial: Option<Duration>,
    multiplier: Option<f64>,
    max_delay: Option<Duration>,
    jitter: Option<f64>,
    give_up_after: Option<Duration>,
    max_attempts: Option<u64>,
}

impl RedialerConfig {
    /// Every value at its default.
    pub fn new() -> Self {
        Self::default()
    }

    /// `redial.initial`: the first wait.
    pub fn with_initial(mut self, wait: Duration) -> Self {
        self.initial = Some(wait);
        self
    }

    /// `redial.multiplier`: the factor between two waits (finite, at least 1).
    pub fn with_multiplier(mut self, factor: f64) -> Self {
        self.multiplier = Some(factor);
        self
    }

    /// `redial.max_delay`: the longest wait.
    pub fn with_max_delay(mut self, wait: Duration) -> Self {
        self.max_delay = Some(wait);
        self
    }

    /// `redial.jitter`: the random width of a wait, a fraction in [0, 1].
    pub fn with_jitter(mut self, fraction: f64) -> Self {
        self.jitter = Some(fraction);
        self
    }

    /// `redial.give_up_after`: how long to try after the loss; zero turns redialing off.
    pub fn with_give_up_after(mut self, limit: Duration) -> Self {
        self.give_up_after = Some(limit);
        self
    }

    /// `redial.max_attempts`: the most attempts; zero is no bound.
    pub fn with_max_attempts(mut self, attempts: u64) -> Self {
        self.max_attempts = Some(attempts);
        self
    }

    /// The `redial.initial` in use.
    pub fn initial(&self) -> Duration {
        self.initial
            .unwrap_or_else(|| default_duration(REDIAL_INITIAL))
    }

    /// The `redial.multiplier` in use.
    pub fn multiplier(&self) -> f64 {
        self.multiplier
            .unwrap_or_else(|| default_ratio(REDIAL_MULTIPLIER))
    }

    /// The `redial.max_delay` in use.
    pub fn max_delay(&self) -> Duration {
        self.max_delay
            .unwrap_or_else(|| default_duration(REDIAL_MAX_DELAY))
    }

    /// The `redial.jitter` in use.
    pub fn jitter(&self) -> f64 {
        self.jitter.unwrap_or_else(|| default_ratio(REDIAL_JITTER))
    }

    /// The `redial.give_up_after` in use.
    pub fn give_up_after(&self) -> Duration {
        self.give_up_after
            .unwrap_or_else(|| default_duration(REDIAL_GIVE_UP_AFTER))
    }

    /// The `redial.max_attempts` in use.
    pub fn max_attempts(&self) -> u64 {
        self.max_attempts
            .unwrap_or_else(|| default_count(REDIAL_MAX_ATTEMPTS))
    }

    /// Set `lifecycle.background_redial`.
    pub fn with_background_redial(mut self, policy: InBackground) -> Self {
        self.background_redial = Some(policy);
        self
    }
    /// The background redial policy in use.
    pub fn background_redial(&self) -> InBackground {
        self.background_redial
            .unwrap_or_else(|| InBackground::default_for(BACKGROUND_REDIAL))
    }

    /// Every value with its source, in the order of the design table.
    pub fn settings(&self) -> Vec<Setting> {
        vec![
            shown(REDIAL_INITIAL, self.initial.map(SettingValue::Duration)),
            shown(REDIAL_MULTIPLIER, self.multiplier.map(SettingValue::Ratio)),
            shown(REDIAL_MAX_DELAY, self.max_delay.map(SettingValue::Duration)),
            shown(REDIAL_JITTER, self.jitter.map(SettingValue::Ratio)),
            shown(
                REDIAL_GIVE_UP_AFTER,
                self.give_up_after.map(SettingValue::Duration),
            ),
            shown(
                REDIAL_MAX_ATTEMPTS,
                self.max_attempts.map(SettingValue::Count),
            ),
            shown(
                BACKGROUND_REDIAL,
                self.background_redial.map(InBackground::value),
            ),
        ]
    }

    /// The wait before attempt `attempt` (1 for the first) with the random value `u` in
    /// [−1, 1]: min(max_delay, initial × multiplier^(attempt − 1)) × (1 + u × jitter), cut to
    /// [0, max_delay]. A zero `initial` gives zero; a product past `max_delay` stops there
    /// without being computed, and a `u` that is not a number counts as 0.
    pub fn wait_before(&self, attempt: u64, u: f64) -> Duration {
        let max = self.max_delay().as_secs_f64();
        let initial = self.initial().as_secs_f64();
        let steps = attempt.saturating_sub(1) as f64;
        // multiplier ≥ 1 and finite, so its logarithm is finite and not negative.
        let base = if initial == 0.0 {
            0.0
        } else if initial.ln() + steps * self.multiplier().ln() >= max.ln() {
            max
        } else {
            (initial * self.multiplier().powf(steps)).min(max)
        };
        let u = if u.is_nan() {
            NO_JITTER
        } else {
            u.clamp(-1.0, 1.0)
        };
        let wait = (base * (1.0 + u * self.jitter())).clamp(0.0, max);
        Duration::try_from_secs_f64(wait)
            .map_or_else(|_| self.max_delay(), |w| w.min(self.max_delay()))
    }
}

/// Why [`Redialer::redial`] gave no connection.
#[derive(Debug)]
#[non_exhaustive]
pub enum RedialError {
    /// The loss is not one to redial: its cause is not retryable ([`Cause::is_retryable`],
    /// this side closing it included), or `redial.give_up_after` is zero. No entry was made.
    NotRedialed,
    /// An attempt failed in a way connecting again does not change
    /// ([`HandshakeError::is_retryable`]).
    Failed(HandshakeError),
    /// `redial.give_up_after` or `redial.max_attempts` ran out; the last attempt's error, if
    /// one ran.
    Exhausted(Option<HandshakeError>),
    /// The attempt was cancelled while waiting.
    Cancelled,
}

impl fmt::Display for RedialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRedialed => f.write_str("the loss is not one to redial"),
            Self::Failed(e) => write!(f, "redialing failed: {e}"),
            Self::Exhausted(_) => f.write_str("redialing gave up"),
            Self::Cancelled => f.write_str("redialing was cancelled"),
        }
    }
}

impl std::error::Error for RedialError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Failed(e) | Self::Exhausted(Some(e)) => Some(e),
            _ => None,
        }
    }
}

/// Connects again after a loss, with the waits of a [`RedialerConfig`].
///
/// [`Redialer::redial`] makes one `reconnecting` entry naming the lost one, waits, and calls
/// the consumer's attempt with [`ConnectOptions`] that make the transport fill that entry.
/// Between attempts the entry stays `reconnecting` in the `retry_wait` phase with the attempt
/// number and the time left. Each call starts again from the first wait, so a connection
/// that came up resets the backoff. When to call it stays the consumer's decision.
#[derive(Clone)]
pub struct Redialer {
    table: ConnectionTable,
    config: RedialerConfig,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for Redialer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redialer")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Where the redialer reads the time and waits; the system clock outside the unit tests.
trait Clock: Send + Sync {
    fn now(&self) -> Instant;
    /// Waits `wait`, or until `cancel` stops the attempt.
    fn sleep(
        &self,
        wait: Duration,
        cancel: &AttemptCancel,
        #[cfg(feature = "p2p")] app: (&ConnectionTable, AppState),
    ) -> Result<(), Cancelled>;
}

struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(
        &self,
        wait: Duration,
        cancel: &AttemptCancel,
        #[cfg(feature = "p2p")] app: (&ConnectionTable, AppState),
    ) -> Result<(), Cancelled> {
        #[cfg(feature = "p2p")]
        {
            app.0.wait_for_app(app.1, Some(wait), cancel)
        }
        #[cfg(not(feature = "p2p"))]
        sleep(wait, cancel)
    }
}

impl Redialer {
    /// A redialer over `table` with `config`. A multiplier below 1 or not finite, a jitter
    /// outside [0, 1], or a time too long to add to the present instant is refused.
    pub fn new(table: &ConnectionTable, config: RedialerConfig) -> Result<Self, InvalidSetting> {
        Self::with_clock(table, config, Arc::new(SystemClock))
    }

    fn with_clock(
        table: &ConnectionTable,
        config: RedialerConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, InvalidSetting> {
        check_redial(
            config.multiplier(),
            config.jitter(),
            [
                (REDIAL_INITIAL, config.initial()),
                (REDIAL_MAX_DELAY, config.max_delay()),
                (REDIAL_GIVE_UP_AFTER, config.give_up_after()),
            ],
        )?;
        Ok(Self {
            table: table.clone(),
            config,
            clock,
        })
    }

    /// The values in use with their sources.
    pub fn settings(&self) -> Vec<Setting> {
        self.config.settings()
    }

    /// The values.
    pub fn config(&self) -> &RedialerConfig {
        &self.config
    }

    /// Redials the connection of the entry `lost` with `attempt` (which connects with the
    /// options it is given and runs the handshake) until an attempt succeeds, one fails with
    /// an error that is not retryable, the settings run out, or `cancel` stops it.
    ///
    /// `why` is the cause the consumer saw for the loss (the cause of the entry's last
    /// transition event). A cause that is not retryable ([`Cause::is_retryable`]), given
    /// here or still on the entry, ends the call with [`RedialError::NotRedialed`] before any
    /// attempt, also when `connections.keep_closed` already dropped the entry.
    pub fn redial<T>(
        &self,
        lost: ConnectionId,
        why: Option<&Cause>,
        cancel: &AttemptCancel,
        mut attempt: impl FnMut(&ConnectOptions) -> Result<T, HandshakeError>,
    ) -> Result<T, RedialError> {
        let config = &self.config;
        let clock = &*self.clock;
        let lost_entry = self.table.connection(lost);
        let permanent = why
            .into_iter()
            .chain(lost_entry.as_ref().and_then(|e| e.last_cause.as_ref()))
            .any(|cause| !cause.is_retryable());
        if permanent || config.give_up_after().is_zero() {
            return Err(RedialError::NotRedialed);
        }
        let started = clock.now();
        // The lost entry's path, side and route until an attempt's transport says.
        let path = lost_entry.as_ref().map_or(PathKind::SshForward, |e| e.path);
        let local_side = lost_entry.as_ref().map_or(Side::Dialer, |e| e.local_side);
        let via = lost_entry.as_ref().map_or(Via::Loopback, |e| e.via.clone());
        let home = lost_entry.as_ref().is_some_and(|e| e.home);
        let pending = self.table.open(NewEntry {
            home,
            previous: Some(lost),
            parent: None,
            peer: lost_entry
                .as_ref()
                .map(|e| ConnectionPeer {
                    name: e.peer.name.clone(),
                    ..ConnectionPeer::default()
                })
                .unwrap_or_default(),
            path,
            local_side,
            segments: Vec::new(),
            via: via.clone(),
            state: ConnectionState::Reconnecting,
            phase: Some(Phase::RetryWait),
            held: true,
            // The lost entry's path until the attempt's options or its first link say.
            path_fixed: false,
        });
        let applied = config.settings();
        pending.update(|info| info.applied = applied.clone());
        let options = ConnectOptions {
            home,
            previous: Some(lost),
            name: lost_entry.as_ref().and_then(|e| e.peer.name.clone()),
            holder: None,
            pending: Some(pending.clone()),
        };
        let mut number: u64 = 1;
        let mut interval = number;
        let mut last = None;
        #[cfg(feature = "p2p")]
        let mut policy = RedialPolicy::new(
            self,
            started,
            home,
            why.or_else(|| lost_entry.as_ref()?.last_cause.as_ref()),
        );
        loop {
            let wait = config.wait_before(interval, jitter_unit());
            #[cfg(feature = "p2p")]
            let ready = policy.wait(self, &pending, number, wait, cancel);
            #[cfg(not(feature = "p2p"))]
            let ready = if fits(config, clock.since(started), wait) {
                progress(&pending, clock, number, Some(wait));
                clock.sleep(wait, cancel).map(|()| Ready::AfterDelay)
            } else {
                Ok(Ready::Exhausted)
            };
            match ready {
                Err(Cancelled) => {
                    pending.hold(false, None);
                    pending.transition(ConnectionState::Disconnected, None, Some(Cause::Cancelled));
                    return Err(RedialError::Cancelled);
                }
                Ok(Ready::Exhausted) => return Err(exhausted(&pending, last)),
                #[cfg(feature = "p2p")]
                Ok(Ready::Immediately) => interval = 1,
                Ok(Ready::AfterDelay) => interval += 1,
            }
            progress(&pending, clock, number, None);
            #[cfg(feature = "p2p")]
            let elapsed = policy.elapsed(clock.now(), self.table.app_state());
            #[cfg(not(feature = "p2p"))]
            let elapsed = clock.since(started);
            if elapsed > config.give_up_after() {
                return Err(exhausted(&pending, last));
            }
            // Each attempt shows what it runs with: what an earlier attempt's transport put
            // goes (an SSH attempt's rows and `ssh` field before a P2P one, a P2P attempt's
            // path, route and P2P fields before an SSH one, and the peer either found or
            // proved, all but the name the consumer gave), and so does an earlier P2P
            // attempt's hold on the entry. The attempt's transport and handshake fill them
            // again.
            let own = applied.clone();
            let route = via.clone();
            let name = options.name.clone();
            pending.disown_p2p(|info| {
                info.applied = own;
                info.peer = ConnectionPeer {
                    name,
                    ..ConnectionPeer::default()
                };
                info.path = path;
                info.local_side = local_side;
                info.segments = Vec::new();
                info.via = route;
                info.rtt = None;
                info.p2p_id = None;
                #[cfg(feature = "p2p")]
                {
                    info.attempt = None;
                }
                #[cfg(feature = "ssh")]
                {
                    info.ssh = None;
                }
            });
            match attempt(&options) {
                Ok(connected) => {
                    pending.hold(false, None);
                    // An attempt that did not report in this table leaves no entry behind.
                    if matches!(pending.status(), Some((ConnectionState::Reconnecting, _))) {
                        pending.remove();
                    }
                    return Ok(connected);
                }
                Err(error) if !error.is_retryable() => {
                    pending.hold(false, None);
                    pending.transition(
                        ConnectionState::Disconnected,
                        None,
                        Some(Cause::of_handshake(&error)),
                    );
                    return Err(RedialError::Failed(error));
                }
                Err(error) => {
                    let cause = Cause::of_handshake(&error);
                    last = Some(error);
                    number += 1;
                    let bounded = config.max_attempts();
                    if bounded != 0 && number > bounded {
                        return Err(exhausted(&pending, last));
                    }
                    pending.transition(
                        ConnectionState::Reconnecting,
                        Some(Phase::RetryWait),
                        Some(cause),
                    );
                }
            }
        }
    }
}

#[cfg(not(feature = "p2p"))]
impl dyn Clock + '_ {
    /// The time since `started`.
    fn since(&self, started: Instant) -> Duration {
        self.now().saturating_duration_since(started)
    }
}

enum Ready {
    AfterDelay,
    #[cfg(feature = "p2p")]
    Immediately,
    Exhausted,
}

/// The backoff interval resets on resume, while the attempt count and online
/// time budget belong to the whole redial.
#[cfg(feature = "p2p")]
struct RedialPolicy {
    seen: AppState,
    started: Instant,
    offline_at_start: Duration,
    keep: bool,
    immediate: bool,
}

#[cfg(feature = "p2p")]
impl RedialPolicy {
    fn new(redialer: &Redialer, started: Instant, home: bool, why: Option<&Cause>) -> Self {
        let seen = redialer.table.app_state();
        Self {
            seen,
            started,
            offline_at_start: seen.offline_time(started),
            keep: redialer.config.background_redial() == InBackground::Keep
                || (home && redialer.table.keep_home()),
            immediate: matches!(why, Some(Cause::NetworkChanged)),
        }
    }

    fn elapsed(&self, now: Instant, app: AppState) -> Duration {
        now.saturating_duration_since(self.started)
            .saturating_sub(app.offline_time(now).saturating_sub(self.offline_at_start))
    }

    fn wait(
        &mut self,
        redialer: &Redialer,
        pending: &EntryRef,
        number: u64,
        wait: Duration,
        cancel: &AttemptCancel,
    ) -> Result<Ready, Cancelled> {
        let clock = &*redialer.clock;
        let table = &redialer.table;
        let config = &redialer.config;
        let start = clock.now();
        let mut paused = None;
        loop {
            if cancel.is_cancelled() {
                return Err(Cancelled);
            }
            let app = table.app_state();
            let network = app.network_changes != self.seen.network_changes;
            let resumed = !self.keep && app.foregrounds != self.seen.foregrounds;
            self.seen = app;
            let now = clock.now();
            let elapsed = self.elapsed(now, app);
            let reason = if app.offline_since.is_some() {
                Some(Cause::NetworkLost)
            } else if app.background && !self.keep {
                Some(Cause::AppBackground)
            } else {
                None
            };
            if let Some(reason) = reason {
                if paused.as_ref() != Some(&reason) {
                    progress(pending, clock, number, None);
                    pending.transition(
                        ConnectionState::Reconnecting,
                        Some(Phase::RetryWait),
                        Some(reason.clone()),
                    );
                    paused = Some(reason);
                }
                let limit = if app.offline_since.is_some() {
                    None
                } else {
                    if elapsed >= config.give_up_after() {
                        return Ok(Ready::Exhausted);
                    }
                    Some(config.give_up_after() - elapsed)
                };
                table.wait_for_app(app, limit, cancel)?;
                continue;
            }
            if network || resumed || self.immediate || paused.is_some() {
                let cause = if network || self.immediate {
                    Cause::NetworkChanged
                } else {
                    Cause::AppForeground
                };
                self.immediate = false;
                pending.transition(
                    ConnectionState::Reconnecting,
                    Some(Phase::RetryWait),
                    Some(cause),
                );
                return Ok(Ready::Immediately);
            }
            let remaining = wait.saturating_sub(now.saturating_duration_since(start));
            if !fits(config, elapsed, remaining) {
                return Ok(Ready::Exhausted);
            }
            progress(pending, clock, number, Some(remaining));
            clock.sleep(remaining, cancel, (table, app))?;
            if table.app_state() == app {
                return Ok(Ready::AfterDelay);
            }
        }
    }
}

/// Whether a wait of `wait` after `elapsed` still ends within `redial.give_up_after`.
fn fits(config: &RedialerConfig, elapsed: Duration, wait: Duration) -> bool {
    elapsed
        .checked_add(wait)
        .is_some_and(|at| at <= config.give_up_after())
}

fn exhausted(pending: &EntryRef, last: Option<HandshakeError>) -> RedialError {
    pending.hold(false, None);
    pending.transition(
        ConnectionState::Disconnected,
        None,
        Some(Cause::RedialExhausted),
    );
    RedialError::Exhausted(last)
}

/// Shows attempt `number` on the entry, and the wait before it if it is waiting.
fn progress(pending: &EntryRef, clock: &dyn Clock, number: u64, wait: Option<Duration>) {
    pending.hold(true, wait.and_then(|w| clock.now().checked_add(w)));
    pending.update(|info| {
        info.redial = Some(RedialProgress {
            attempt: number,
            next_attempt_in: wait,
        });
    });
}

/// The random value in [−1, 1] that leaves a wait as the formula gives it.
const NO_JITTER: f64 = 0.0;

/// A uniform value in [−1, 1]; without the OS random source, no jitter.
fn jitter_unit() -> f64 {
    match random_unit() {
        Ok(unit) => unit * 2.0 - 1.0,
        Err(error) => {
            tracing::debug!(%error, "no random value for the redial jitter");
            NO_JITTER
        }
    }
}

/// Wakes a sleeping redialer when the attempt is cancelled.
#[cfg(not(feature = "p2p"))]
#[derive(Default)]
struct Wake {
    woken: Mutex<bool>,
    cv: Condvar,
}

#[cfg(not(feature = "p2p"))]
impl Cancellable for Wake {
    fn cancel(&self) {
        *lock(&self.woken) = true;
        self.cv.notify_all();
    }
}

/// Sleeps `wait`, or until `cancel` stops the attempt.
#[cfg(not(feature = "p2p"))]
fn sleep(wait: Duration, cancel: &AttemptCancel) -> Result<(), Cancelled> {
    let wake = Arc::new(Wake::default());
    let _registration = cancel.register(Arc::clone(&wake) as Arc<dyn Cancellable>)?;
    let Some(deadline) = Instant::now().checked_add(wait) else {
        return Ok(());
    };
    let mut woken = lock(&wake.woken);
    while !*woken {
        let now = Instant::now();
        if now >= deadline {
            return Ok(());
        }
        woken = match wake.cv.wait_timeout(woken, deadline - now) {
            Ok((guard, _)) => guard,
            Err(poisoned) => poisoned.into_inner().0,
        };
    }
    Err(Cancelled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_table::ConnectionTableConfig;
    #[cfg(feature = "p2p")]
    use crate::reject::P2pCloseReason;
    use crate::reject::{RejectReason, TooOldEvidence};
    use crate::transport::ConnectError;
    use tasty_net_identity::DeviceKey;
    #[cfg(feature = "p2p")]
    use tasty_net_p2p::settings::SettingsError;
    #[cfg(feature = "p2p")]
    use tasty_net_p2p::{P2pConnectError, P2pError};
    #[cfg(feature = "p2p")]
    use tasty_net_rendezvous::tls::TlsError;

    /// A clock that moves only when the redialer sleeps (by the wait plus `late`) or when an
    /// attempt says so.
    struct FakeClock {
        now: Mutex<Instant>,
        late: Duration,
        waits: Mutex<Vec<Duration>>,
    }

    impl FakeClock {
        fn new(late: Duration) -> Arc<Self> {
            Arc::new(Self {
                now: Mutex::new(Instant::now()),
                late,
                waits: Mutex::new(Vec::new()),
            })
        }

        fn advance(&self, by: Duration) {
            let mut now = lock(&self.now);
            *now += by;
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Instant {
            *lock(&self.now)
        }

        fn sleep(
            &self,
            wait: Duration,
            cancel: &AttemptCancel,
            #[cfg(feature = "p2p")] app: (&ConnectionTable, AppState),
        ) -> Result<(), Cancelled> {
            #[cfg(feature = "p2p")]
            if app.0.app_state() != app.1 {
                return Ok(());
            }
            if cancel.is_cancelled() {
                return Err(Cancelled);
            }
            lock(&self.waits).push(wait);
            self.advance(wait + self.late);
            Ok(())
        }
    }

    const LOST: ConnectionId = ConnectionId(1000);

    /// Redials `LOST` on a fake clock with attempts that take `takes` and time out; gives the
    /// result, the attempt count, the waits and the table.
    fn fake_redial(
        config: RedialerConfig,
        late: Duration,
        takes: Duration,
    ) -> (Result<(), RedialError>, u64, Vec<Duration>, ConnectionTable) {
        let table = ConnectionTable::default();
        let clock = FakeClock::new(late);
        let redialer = Redialer::with_clock(&table, config, Arc::clone(&clock) as Arc<dyn Clock>)
            .expect("valid settings");
        let mut attempts = 0;
        let result = redialer.redial(LOST, None, &AttemptCancel::new(), |_| {
            attempts += 1;
            clock.advance(takes);
            Err::<(), _>(HandshakeError::TimedOut)
        });
        let waits = lock(&clock.waits).clone();
        (result, attempts, waits, table)
    }

    fn last_cause(table: &ConnectionTable) -> Option<Cause> {
        table.connections().pop().and_then(|e| e.last_cause)
    }

    #[test]
    fn attempts_run_out_after_max_attempts_with_the_set_waits() {
        let ms = Duration::from_millis;
        let config = RedialerConfig::new()
            .with_initial(ms(40))
            .with_multiplier(2.0)
            .with_max_delay(ms(100))
            .with_jitter(0.0)
            .with_max_attempts(4);
        let (result, attempts, waits, table) = fake_redial(config, Duration::ZERO, ms(5));
        assert!(
            matches!(
                result,
                Err(RedialError::Exhausted(Some(HandshakeError::TimedOut)))
            ),
            "{result:?}"
        );
        assert_eq!(attempts, 4);
        assert_eq!(waits, [ms(40), ms(80), ms(100), ms(100)]);
        assert_eq!(last_cause(&table), Some(Cause::RedialExhausted));
    }

    #[test]
    fn attempts_stop_when_the_next_wait_ends_past_give_up_after() {
        let ms = Duration::from_millis;
        // Waits of 100 ms end at 100, 200 and 300 ms; a fourth would end at 400, past 350.
        let config = RedialerConfig::new()
            .with_initial(ms(100))
            .with_multiplier(1.0)
            .with_jitter(0.0)
            .with_give_up_after(ms(350));
        let (result, attempts, waits, table) = fake_redial(config.clone(), Duration::ZERO, ms(0));
        assert!(
            matches!(result, Err(RedialError::Exhausted(_))),
            "{result:?}"
        );
        assert_eq!(attempts, 3);
        assert_eq!(waits.len(), 3);
        assert_eq!(last_cause(&table), Some(Cause::RedialExhausted));

        // Attempts that take 60 ms each: the third wait would end at 100 + 60 + 100 + 60 +
        // 100 = 420, past 350, so two attempts.
        let (_, attempts, _, _) = fake_redial(config, Duration::ZERO, ms(60));
        assert_eq!(attempts, 2);
    }

    #[test]
    fn a_late_wake_past_give_up_after_makes_no_attempt() {
        let ms = Duration::from_millis;
        // The first wait fits (100 ≤ 350) but the sleep wakes at 400.
        let config = RedialerConfig::new()
            .with_initial(ms(100))
            .with_jitter(0.0)
            .with_give_up_after(ms(350));
        let (result, attempts, waits, table) = fake_redial(config, ms(300), Duration::ZERO);
        assert!(
            matches!(result, Err(RedialError::Exhausted(None))),
            "{result:?}"
        );
        assert_eq!((attempts, waits.len()), (0, 1));
        assert_eq!(last_cause(&table), Some(Cause::RedialExhausted));
    }

    #[test]
    fn waits_stay_finite_at_the_bounds() {
        let ms = Duration::from_millis;
        let defaults = RedialerConfig::new();
        // 2^1024 does not fit in a float: the wait stops at max_delay.
        assert_eq!(defaults.wait_before(1025, 0.0), defaults.max_delay());
        assert_eq!(defaults.wait_before(u64::MAX, 1.0), defaults.max_delay());
        assert_eq!(
            defaults.wait_before(0, 0.0),
            defaults.initial(),
            "as attempt 1"
        );
        // A zero first wait stays zero however many attempts, not 0 × ∞.
        let zero = RedialerConfig::new().with_initial(Duration::ZERO);
        assert_eq!(zero.wait_before(1025, 0.0), Duration::ZERO);
        assert_eq!(zero.wait_before(u64::MAX, 1.0), Duration::ZERO);
        // A zero max_delay caps every wait at zero.
        let capped = RedialerConfig::new().with_max_delay(Duration::ZERO);
        assert_eq!(capped.wait_before(1, 1.0), Duration::ZERO);
        assert_eq!(capped.wait_before(1025, 0.0), Duration::ZERO);
        // A random value that is not a number counts as 0.
        let exact = RedialerConfig::new().with_initial(ms(40)).with_jitter(0.5);
        assert_eq!(exact.wait_before(1, f64::NAN), ms(40));
        // The largest multiplier the settings allow.
        let steep = RedialerConfig::new()
            .with_multiplier(f64::MAX)
            .with_jitter(0.5);
        assert_eq!(steep.wait_before(2, 0.0), steep.max_delay());
        assert_eq!(steep.wait_before(u64::MAX, -1.0), steep.max_delay() / 2);
    }

    #[test]
    fn times_that_cannot_be_counted_from_now_are_refused() {
        let table = ConnectionTable::default();
        let cases = [
            (
                RedialerConfig::new().with_initial(Duration::MAX),
                REDIAL_INITIAL,
            ),
            (
                RedialerConfig::new().with_max_delay(Duration::MAX),
                REDIAL_MAX_DELAY,
            ),
            (
                RedialerConfig::new().with_give_up_after(Duration::MAX),
                REDIAL_GIVE_UP_AFTER,
            ),
        ];
        for (config, key) in cases {
            match Redialer::new(&table, config) {
                Err(error) => assert_eq!(error.key, key),
                Ok(_) => panic!("{key}: Duration::MAX was accepted"),
            }
        }
        // A long but countable limit is kept.
        let year = Duration::from_secs(365 * 24 * 60 * 60);
        assert!(Redialer::new(&table, RedialerConfig::new().with_give_up_after(year)).is_ok());
    }

    /// Opens an entry and ends it with `cause`, as a lost connection.
    fn ended(table: &ConnectionTable, cause: Cause) -> ConnectionId {
        ended_target(table, cause, false)
    }

    fn ended_target(table: &ConnectionTable, cause: Cause, home: bool) -> ConnectionId {
        let entry = table.open(NewEntry {
            home,
            previous: None,
            parent: None,
            peer: ConnectionPeer::default(),
            path: PathKind::SshForward,
            local_side: Side::Dialer,
            segments: Vec::new(),
            via: Via::Loopback,
            state: ConnectionState::Connected,
            phase: None,
            held: false,
            path_fixed: true,
        });
        entry.transition(ConnectionState::Disconnected, None, Some(cause));
        entry.id()
    }

    /// Redials `lost` with one attempt at most; gives the result and whether it attempted.
    fn redial_once(
        table: &ConnectionTable,
        lost: ConnectionId,
        why: Option<&Cause>,
    ) -> (Result<(), RedialError>, bool) {
        let config = RedialerConfig::new()
            .with_initial(Duration::ZERO)
            .with_max_attempts(1);
        let redialer = Redialer::with_clock(table, config, FakeClock::new(Duration::ZERO))
            .expect("valid settings");
        let mut attempted = false;
        let result = redialer.redial(lost, why, &AttemptCancel::new(), |_| {
            attempted = true;
            Err::<(), _>(HandshakeError::TimedOut)
        });
        (result, attempted)
    }

    #[test]
    fn a_loss_that_is_not_retryable_makes_no_attempt() {
        let token = Cause::Rejected(RejectReason::TokenInvalid);
        // Still on the entry.
        let table = ConnectionTable::default();
        let lost = ended(&table, token.clone());
        let before = table.connections().len();
        let (result, attempted) = redial_once(&table, lost, None);
        assert!(
            matches!(result, Err(RedialError::NotRedialed)),
            "{result:?}"
        );
        assert!(!attempted);
        assert_eq!(table.connections().len(), before, "no entry was made");

        // Dropped by connections.keep_closed = 0: the cause the consumer gives.
        let table = ConnectionTable::new(ConnectionTableConfig::new().with_keep_closed(0));
        for cause in [Cause::PeerTooOld, Cause::ClosedHere, token] {
            let lost = ended(&table, cause.clone());
            assert!(table.connection(lost).is_none(), "dropped");
            let (result, attempted) = redial_once(&table, lost, Some(&cause));
            assert!(
                matches!(result, Err(RedialError::NotRedialed)),
                "{cause}: {result:?}"
            );
            assert!(!attempted, "{cause}");
        }

        // Contrast: a busy peer is retried, from the entry or from the cause given.
        let busy = Cause::Rejected(RejectReason::Busy);
        let table = ConnectionTable::default();
        let lost = ended(&table, busy.clone());
        let (result, attempted) = redial_once(&table, lost, None);
        assert!(
            matches!(result, Err(RedialError::Exhausted(_))),
            "{result:?}"
        );
        assert!(attempted);
        let (_, attempted) = redial_once(&table, LOST, Some(&busy));
        assert!(attempted);
    }

    #[test]
    fn causes_classify_as_the_errors_they_come_from() {
        let errors = [
            HandshakeError::TimedOut,
            HandshakeError::PeerClosed,
            HandshakeError::Cancelled,
            HandshakeError::SelfAttach,
            HandshakeError::SignatureInvalid,
            HandshakeError::Protocol("x"),
            HandshakeError::Refused(RejectReason::Busy),
            HandshakeError::Rejected {
                reason: RejectReason::Busy,
                error: String::new(),
                ext: None,
            },
            HandshakeError::Rejected {
                reason: RejectReason::TokenInvalid,
                error: String::new(),
                ext: None,
            },
            HandshakeError::PeerTooOld {
                evidence: TooOldEvidence::V1Ack,
            },
            HandshakeError::Io(std::io::Error::other("reset")),
            HandshakeError::Connect(ConnectError::Cancelled),
            HandshakeError::Connect(ConnectError::Io(std::io::Error::other("refused"))),
            HandshakeError::Connect(ConnectError::SelfAttach),
        ];
        #[cfg(feature = "p2p")]
        let errors = errors.into_iter().chain(p2p_errors());
        for error in errors {
            let cause = Cause::of_handshake(&error);
            assert_eq!(
                cause.is_retryable(),
                error.is_retryable(),
                "{error}: {cause}"
            );
            if let HandshakeError::Connect(connect) = &error {
                assert_eq!(
                    Cause::of_connect(connect).is_retryable(),
                    connect.is_retryable(),
                    "{connect}"
                );
            }
            #[cfg(feature = "p2p")]
            p2p_classified(&error, &cause);
        }
    }

    /// The P2P errors of [`causes_classify_as_the_errors_they_come_from`]: the QUIC close codes
    /// and every P2P endpoint error.
    #[cfg(feature = "p2p")]
    fn p2p_errors() -> impl Iterator<Item = HandshakeError> {
        let closed = [
            P2pCloseReason::Closed,
            P2pCloseReason::NotPaired,
            P2pCloseReason::SessionMismatch,
            P2pCloseReason::Unknown(7),
        ];
        let p2p = [
            P2pError::Disabled,
            P2pError::Connect(P2pConnectError::Disabled),
            P2pError::Connect(P2pConnectError::Busy),
            P2pError::Connect(P2pConnectError::RendezvousLost),
            P2pError::Connect(P2pConnectError::Declined),
            P2pError::Connect(P2pConnectError::SelfAttach),
            P2pError::Settings(SettingsError::UnknownKey("x".to_owned())),
            P2pError::NoServer,
            P2pError::EndpointInUse,
            P2pError::InAsyncContext,
            P2pError::Closed,
            P2pError::TimedOut,
            P2pError::Io(std::io::Error::other("bind")),
            P2pError::Tls(TlsError::InvalidKey),
        ];
        closed.into_iter().map(HandshakeError::Closed).chain(
            p2p.into_iter()
                .map(|e| HandshakeError::Connect(ConnectError::P2p(e))),
        )
    }

    /// The P2P part of [`causes_classify_as_the_errors_they_come_from`] for one error.
    #[cfg(feature = "p2p")]
    fn p2p_classified(error: &HandshakeError, cause: &Cause) {
        // A QUIC close keeps its code, the plain close too.
        if let HandshakeError::Closed(reason) = error {
            assert_eq!(*cause, Cause::P2pClosed(*reason), "{error}");
        }
        // An endpoint that is off fails the attempt as a connect error.
        if let HandshakeError::Connect(ConnectError::P2p(P2pError::Connect(
            P2pConnectError::Disabled,
        ))) = error
        {
            assert_eq!(
                *cause,
                Cause::P2pConnect(P2pConnectError::Disabled),
                "{error}"
            );
        }
    }

    /// An attempt starts from the lost entry's path, side and route and with no P2P fields:
    /// what an earlier P2P attempt put on the redialer's entry (its path, route, RTT and
    /// connection number) does not stay on the next attempt, which may go over SSH.
    #[cfg(feature = "p2p")]
    #[test]
    fn an_attempt_does_not_keep_an_earlier_p2p_attempts_path_and_fields() {
        let table = ConnectionTable::default();
        let lost = ended(&table, Cause::Lost);
        let config = RedialerConfig::new()
            .with_initial(Duration::ZERO)
            .with_max_attempts(2);
        let redialer = Redialer::with_clock(&table, config, FakeClock::new(Duration::ZERO))
            .expect("valid settings");
        let mut seen = Vec::new();
        let result = redialer.redial(lost, None, &AttemptCancel::new(), |options| {
            let pending = options.pending.as_ref().expect("the redialer's entry");
            let entry = table.connection(pending.id()).expect("listed");
            seen.push((entry.path, entry.via.clone(), entry.rtt, entry.p2p_id));
            // What a P2P attempt leaves behind when it fails.
            pending.update(|info| {
                info.path = PathKind::P2pUdp;
                info.via = Via::Rendezvous {
                    server: None,
                    candidate: None,
                    nat: None,
                };
                info.rtt = Some(Duration::from_millis(7));
                info.p2p_id = Some(3);
            });
            Err::<(), _>(HandshakeError::TimedOut)
        });
        assert!(result.is_err(), "{result:?}");
        let fresh = (PathKind::SshForward, Via::Loopback, None, None);
        assert_eq!(seen, [fresh.clone(), fresh]);
    }

    /// An attempt starts with no peer but the name the consumer gave: the device ID and
    /// instance ID an earlier attempt found or proved (a P2P attempt's peer, an SSH attempt's
    /// discovery record) do not stay on the next attempt, which may reach another peer.
    #[test]
    fn an_attempt_does_not_keep_an_earlier_attempts_peer() {
        let table = ConnectionTable::default();
        let entry = table.open(NewEntry {
            home: false,
            previous: None,
            parent: None,
            peer: ConnectionPeer {
                name: Some("desk".to_owned()),
                ..ConnectionPeer::default()
            },
            path: PathKind::SshForward,
            local_side: Side::Dialer,
            segments: Vec::new(),
            via: Via::Loopback,
            state: ConnectionState::Connected,
            phase: None,
            held: false,
            path_fixed: true,
        });
        entry.transition(ConnectionState::Disconnected, None, Some(Cause::Lost));
        let lost = entry.id();
        let config = RedialerConfig::new()
            .with_initial(Duration::ZERO)
            .with_max_attempts(2);
        let redialer = Redialer::with_clock(&table, config, FakeClock::new(Duration::ZERO))
            .expect("valid settings");
        let mut seen = Vec::new();
        let result = redialer.redial(lost, None, &AttemptCancel::new(), |options| {
            let pending = options.pending.as_ref().expect("the redialer's entry");
            seen.push(table.connection(pending.id()).expect("listed").peer);
            // What an attempt leaves behind when it fails after finding its peer.
            pending.update(|info| {
                info.peer.device_id = Some(DeviceKey::from_seed([4; 32]).id());
                info.peer.instance_id = Some("instance-a".to_owned());
                info.peer.instance_verified = true;
            });
            Err::<(), _>(HandshakeError::TimedOut)
        });
        assert!(result.is_err(), "{result:?}");
        let fresh = ConnectionPeer {
            name: Some("desk".to_owned()),
            ..ConnectionPeer::default()
        };
        assert_eq!(seen, [fresh.clone(), fresh]);
    }

    #[cfg(feature = "p2p")]
    mod lifecycle {
        use super::*;
        use crate::AppEvent::*;

        fn until(mut ready: impl FnMut() -> bool) {
            let end = Instant::now() + Duration::from_secs(5);
            while !ready() {
                assert!(Instant::now() < end);
                std::thread::yield_now();
            }
        }

        #[test]
        fn background_resume_is_immediate_and_resets_the_interval() {
            let table = ConnectionTable::default();
            let clock = FakeClock::new(Duration::ZERO);
            let initial = Duration::from_secs(1);
            let config = RedialerConfig::new().with_initial(initial).with_jitter(0.0);
            let redialer = Redialer::with_clock(&table, config, clock.clone()).unwrap();
            let cancel = AttemptCancel::new();
            std::thread::scope(|scope| {
                let dial = scope.spawn(|| {
                    let mut n = 0;
                    redialer.redial(LOST, None, &cancel, |_| {
                        n += 1;
                        match n {
                            1 => {
                                table.app_event(Background);
                                Err(HandshakeError::TimedOut)
                            }
                            2 => {
                                assert_eq!(last_cause(&table), Some(Cause::AppForeground));
                                Err(HandshakeError::TimedOut)
                            }
                            _ => Ok(()),
                        }
                    })
                });
                until(|| last_cause(&table) == Some(Cause::AppBackground));
                assert_eq!(
                    table.connections()[0]
                        .redial
                        .as_ref()
                        .unwrap()
                        .next_attempt_in,
                    None
                );
                table.app_event(Foreground);
                dial.join().unwrap().unwrap();
            });
            assert_eq!(*lock(&clock.waits), [initial, initial]);
        }

        #[test]
        fn foreground_without_a_network_does_not_spend_the_budget() {
            let table = ConnectionTable::default();
            let clock = FakeClock::new(Duration::ZERO);
            let config = RedialerConfig::new().with_give_up_after(Duration::from_secs(2));
            let redialer = Redialer::with_clock(&table, config, clock.clone()).unwrap();
            table.app_event_at(NetworkLost, clock.now());
            table.app_event_at(Background, clock.now());
            std::thread::scope(|scope| {
                let dial = scope.spawn(|| {
                    redialer.redial(LOST, None, &AttemptCancel::new(), |_| {
                        assert_eq!(last_cause(&table), Some(Cause::NetworkChanged));
                        Ok(())
                    })
                });
                until(|| last_cause(&table) == Some(Cause::NetworkLost));
                clock.advance(Duration::from_secs(30));
                table.app_event_at(Foreground, clock.now());
                assert!(!dial.is_finished());
                table.app_event_at(NetworkChanged, clock.now());
                dial.join().unwrap().unwrap();
            });
            assert!(lock(&clock.waits).is_empty());
        }

        #[test]
        fn only_kept_targets_continue_in_the_background() {
            for (general, home, keep_home, runs) in [
                (true, false, false, true),
                (false, true, true, true),
                (false, false, true, false),
                (false, true, false, false),
            ] {
                let policy = |keep| {
                    if keep {
                        InBackground::Keep
                    } else {
                        InBackground::Pause
                    }
                };
                let table = ConnectionTable::new(
                    ConnectionTableConfig::new().with_home_background(policy(keep_home)),
                );
                table.app_event(Background);
                let clock = FakeClock::new(Duration::ZERO);
                let redialer = Redialer::with_clock(
                    &table,
                    RedialerConfig::new().with_background_redial(policy(general)),
                    clock.clone(),
                )
                .unwrap();
                let cancel = AttemptCancel::new();
                let lost = ended_target(&table, Cause::Lost, home);
                std::thread::scope(|scope| {
                    let dial = scope.spawn(|| {
                        redialer.redial(lost, None, &cancel, |options| Ok(options.is_home()))
                    });
                    until(|| {
                        dial.is_finished() || last_cause(&table) == Some(Cause::AppBackground)
                    });
                    cancel.cancel();
                    let result = dial.join().unwrap();
                    if runs {
                        assert_eq!(result.unwrap(), home)
                    } else {
                        assert!(matches!(result, Err(RedialError::Cancelled)))
                    }
                });
                assert_eq!(!lock(&clock.waits).is_empty(), runs);
            }
        }

        #[test]
        fn network_change_wakes_a_sleeping_redialer() {
            let table = ConnectionTable::default();
            let redialer = Redialer::new(
                &table,
                RedialerConfig::new().with_initial(Duration::from_secs(20)),
            )
            .unwrap();
            std::thread::scope(|scope| {
                let dial =
                    scope.spawn(|| redialer.redial(LOST, None, &AttemptCancel::new(), |_| Ok(())));
                until(|| {
                    table.connections().iter().any(|e| {
                        e.redial
                            .as_ref()
                            .is_some_and(|r| r.next_attempt_in.is_some())
                    })
                });
                table.app_event(Background);
                until(|| last_cause(&table) == Some(Cause::AppBackground));
                table.app_event(NetworkChanged);
                assert!(!dial.is_finished());
                table.app_event(Foreground);
                until(|| dial.is_finished());
                dial.join().unwrap().unwrap();
            });
        }
    }
}
