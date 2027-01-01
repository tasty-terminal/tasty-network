//! The settings of this crate: their keys, their defaults and how they are shown
//! (docs/design/crates.md "설정값 규칙", docs/design/transport.md "전송 설정값",
//! "보관 상한과 재연결 도우미", "P2P 받는 쪽 대기 상한").
//!
//! [`DEFAULTS`] is the one source of the default values: the `Default` of
//! [`LinkTimeouts`](crate::LinkTimeouts), [`ConnectionTableConfig`](crate::ConnectionTableConfig),
//! [`RedialerConfig`](crate::RedialerConfig) and the P2P listener's config (the `p2p` feature)
//! and every `settings()` read it, and a test
//! compares it with the tables of the design document.

use std::fmt;
use std::time::{Duration, Instant};

/// SSH tunnel policy on a network change.
pub const SSH_ON_NETWORK_CHANGE: &str = "lifecycle.ssh_on_network_change";
/// Background policy for home targets.
pub const HOME_BACKGROUND: &str = "lifecycle.home_background";
/// Background policy for the redialer.
pub const BACKGROUND_REDIAL: &str = "lifecycle.background_redial";

/// What to do with an existing transport when the network changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnNetworkChange {
    /// Close it so it can be reconnected.
    Reconnect,
    /// Leave it to keepalive.
    Keep,
}

impl OnNetworkChange {
    pub(crate) fn value(self) -> SettingValue {
        SettingValue::Word(match self {
            Self::Reconnect => "reconnect",
            Self::Keep => "keep",
        })
    }
    pub(crate) fn default_for_ssh() -> Self {
        match default_of(SSH_ON_NETWORK_CHANGE) {
            SettingValue::Word("keep") => Self::Keep,
            SettingValue::Word("reconnect") => Self::Reconnect,
            _ => unreachable!(),
        }
    }
}

/// Whether an operation continues in the background.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InBackground {
    /// Suspend until the app returns.
    Pause,
    /// Continue while the network is available.
    Keep,
}

impl InBackground {
    pub(crate) fn value(self) -> SettingValue {
        SettingValue::Word(match self {
            Self::Pause => "pause",
            Self::Keep => "keep",
        })
    }
    pub(crate) fn default_for(key: &str) -> Self {
        match default_of(key) {
            SettingValue::Word("keep") => Self::Keep,
            SettingValue::Word("pause") => Self::Pause,
            _ => unreachable!(),
        }
    }
}

/// `connections.history_limit`: the transitions kept per entry.
pub const HISTORY_LIMIT: &str = "connections.history_limit";
/// `connections.keep_closed`: the `disconnected` entries kept.
pub const KEEP_CLOSED: &str = "connections.keep_closed";
/// `connections.event_queue_limit`: the events kept for a consumer that does not read them.
pub const EVENT_QUEUE_LIMIT: &str = "connections.event_queue_limit";
/// `redial.initial`: the first wait.
pub const REDIAL_INITIAL: &str = "redial.initial";
/// `redial.multiplier`: the factor between two waits.
pub const REDIAL_MULTIPLIER: &str = "redial.multiplier";
/// `redial.max_delay`: the longest wait.
pub const REDIAL_MAX_DELAY: &str = "redial.max_delay";
/// `redial.jitter`: the random width of a wait.
pub const REDIAL_JITTER: &str = "redial.jitter";
/// `redial.give_up_after`: how long the redialer tries after the loss (0: it does not redial).
pub const REDIAL_GIVE_UP_AFTER: &str = "redial.give_up_after";
/// `redial.max_attempts`: the most attempts (0: no bound).
pub const REDIAL_MAX_ATTEMPTS: &str = "redial.max_attempts";
/// `p2p.accept_queue_limit`: the channels a P2P listener keeps waiting for its `accept`.
pub const P2P_ACCEPT_QUEUE_LIMIT: &str = "p2p.accept_queue_limit";

/// The keys of [`LinkTimeouts`](crate::LinkTimeouts), as its `settings()` and an entry's
/// `applied` show them.
pub const LINK_READ_TIMEOUT: &str = "link.read_timeout";
/// See [`LINK_READ_TIMEOUT`].
pub const LINK_WRITE_TIMEOUT: &str = "link.write_timeout";
/// See [`LINK_READ_TIMEOUT`].
pub const LINK_HEARTBEAT_INTERVAL: &str = "link.heartbeat_interval";
/// See [`LINK_READ_TIMEOUT`].
pub const LINK_HANDSHAKE_TIMEOUT: &str = "link.handshake_timeout";
/// See [`LINK_READ_TIMEOUT`].
pub const LINK_ROLE_PROPOSAL_TIMEOUT: &str = "link.role_proposal_timeout";
/// See [`LINK_READ_TIMEOUT`].
pub const LINK_DRAIN_CAP: &str = "link.drain_cap";
/// The Ping interval a link runs with, as an entry's `applied` shows it next to
/// [`LINK_HEARTBEAT_INTERVAL`]: the shorter of `link.heartbeat_interval` and a sixth of
/// `link.read_timeout`, at least 1 ms, with the source of the value that gave it. It is no
/// setting of its own.
pub const LINK_HEARTBEAT_EFFECTIVE_INTERVAL: &str = "link.heartbeat_effective_interval";

/// `accept.max_handshakes`: the handshakes one accepting end runs at once.
pub const ACCEPT_MAX_HANDSHAKES: &str = "accept.max_handshakes";
/// `accept.proposal_poll`: how long one look at the channel waits while a role proposal waits
/// for the consumer.
pub const ACCEPT_PROPOSAL_POLL: &str = "accept.proposal_poll";

/// The default of `accept.max_handshakes`
/// ([`AcceptConfig::with_max_handshakes`](crate::AcceptConfig::with_max_handshakes)).
pub const DEFAULT_MAX_HANDSHAKES: usize = 64;

/// `ssh_transport.local_connect_timeout`: the bound of one loopback connect to an SSH
/// tunnel's local port.
pub const SSH_TRANSPORT_LOCAL_CONNECT_TIMEOUT: &str = "ssh_transport.local_connect_timeout";

/// `ssh_transport.tunnel_exit_grace`: how long letting a tunnel go waits for its child to
/// exit after the last link ended with a loss.
pub const SSH_TRANSPORT_TUNNEL_EXIT_GRACE: &str = "ssh_transport.tunnel_exit_grace";
/// `ssh_transport.tunnel_exit_poll`: how often that wait looks at the child.
pub const SSH_TRANSPORT_TUNNEL_EXIT_POLL: &str = "ssh_transport.tunnel_exit_poll";

/// The default of `ssh_transport.local_connect_timeout` (the SSH transport's
/// `with_local_connect_timeout`, in a build with the `ssh` feature: `system-ssh` or
/// `embedded-ssh`).
pub const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The default of `link.drain_cap` ([`ChannelConfig::drain_cap`](crate::ChannelConfig::drain_cap),
/// [`LinkTimeouts::drain_cap`](crate::LinkTimeouts::drain_cap)).
pub const DEFAULT_DRAIN_CAP: Duration = Duration::from_secs(2);

/// A setting's value. Non-exhaustive: the `ssh` and `p2p` features add variants, and turning a
/// feature on must not break a consumer's `match`.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub enum SettingValue {
    /// A choice from the setting's allowed words.
    Word(&'static str),
    /// A count or a bound.
    Count(u64),
    /// A time.
    Duration(Duration),
    /// A factor or a fraction.
    Ratio(f64),
    /// A value a P2P connection was given (`tasty-net-p2p`'s own form, shown as it is).
    #[cfg(feature = "p2p")]
    P2p(tasty_net_p2p::settings::Value),
    /// A value of the SSH crate's settings an SSH connection runs with (`tasty-net-ssh`'s own
    /// form, shown as it is).
    #[cfg(feature = "ssh")]
    Ssh(tasty_net_ssh::settings::Value),
}

impl fmt::Display for SettingValue {
    /// The form of the design tables: `32`, `500 ms`, `30 s`, `0.2`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Word(word) => f.write_str(word),
            Self::Count(n) => write!(f, "{n}"),
            Self::Duration(d) if d.subsec_nanos() == 0 => write!(f, "{} s", d.as_secs()),
            Self::Duration(d) if d.subsec_nanos() % NANOS_PER_MILLI == 0 => {
                write!(f, "{} ms", d.as_millis())
            }
            Self::Duration(d) => write!(f, "{} ns", d.as_nanos()),
            Self::Ratio(r) => write!(f, "{r}"),
            #[cfg(feature = "p2p")]
            Self::P2p(value) => write!(f, "{value}"),
            #[cfg(feature = "ssh")]
            Self::Ssh(value) => write!(f, "{value}"),
        }
    }
}

const NANOS_PER_MILLI: u32 = 1_000_000;

/// Where a setting's value came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SettingSource {
    /// The default of [`DEFAULTS`].
    Default,
    /// Given by the consumer.
    Configured,
    /// The source a P2P connection names for a value it was given (`tasty-net-p2p`'s own,
    /// `server` included).
    #[cfg(feature = "p2p")]
    P2p(tasty_net_p2p::settings::Source),
    /// The source the SSH crate names for one of its values (`tasty-net-ssh`'s own).
    #[cfg(feature = "ssh")]
    Ssh(tasty_net_ssh::settings::Source),
    /// The source of an ssh option that wins over the SSH crate's setting: the SSH target's
    /// own option (`target`) or an entry of `ssh.overrides` (`override`)
    /// ([`tasty_net_ssh::SshConnector::applied_options`]).
    #[cfg(feature = "ssh")]
    SshOption(tasty_net_ssh::OptionSource),
}

impl SettingSource {
    /// `default` or `configured`, or the name of the P2P or SSH source.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Configured => "configured",
            #[cfg(feature = "p2p")]
            Self::P2p(source) => source.name(),
            #[cfg(feature = "ssh")]
            Self::Ssh(source) => source.name(),
            #[cfg(feature = "ssh")]
            Self::SshOption(source) => source.name(),
        }
    }
}

impl fmt::Display for SettingSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One setting as `settings()` shows it.
#[derive(Clone, Debug, PartialEq)]
pub struct Setting {
    /// The key of the design table.
    pub key: &'static str,
    /// The value in use.
    pub value: SettingValue,
    /// Where the value came from.
    pub source: SettingSource,
}

/// One row of [`DEFAULTS`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DefaultSetting {
    /// The key.
    pub key: &'static str,
    /// The default value.
    pub value: SettingValue,
}

/// The defaults of this crate, the rows of the design tables in their order. The keys are
/// written out here (not as the key constants) so that the `no-hidden-constants` check can
/// compare them with the design table; the `settings_list_matches_query` test keeps them equal
/// to the constants.
pub const DEFAULTS: &[DefaultSetting] = &[
    entry(
        "link.read_timeout",
        SettingValue::Duration(Duration::from_secs(30)),
    ),
    entry(
        "link.write_timeout",
        SettingValue::Duration(Duration::from_secs(30)),
    ),
    entry(
        "link.heartbeat_interval",
        SettingValue::Duration(Duration::from_secs(5)),
    ),
    entry(
        "link.handshake_timeout",
        SettingValue::Duration(Duration::from_secs(10)),
    ),
    entry(
        "link.role_proposal_timeout",
        SettingValue::Duration(Duration::from_secs(60)),
    ),
    entry("link.drain_cap", SettingValue::Duration(DEFAULT_DRAIN_CAP)),
    entry(
        "accept.max_handshakes",
        SettingValue::Count(DEFAULT_MAX_HANDSHAKES as u64),
    ),
    entry(
        "accept.proposal_poll",
        SettingValue::Duration(Duration::from_millis(50)),
    ),
    entry(
        "ssh_transport.local_connect_timeout",
        SettingValue::Duration(LOCAL_CONNECT_TIMEOUT),
    ),
    entry(
        "ssh_transport.tunnel_exit_grace",
        SettingValue::Duration(Duration::from_millis(500)),
    ),
    entry(
        "ssh_transport.tunnel_exit_poll",
        SettingValue::Duration(Duration::from_millis(10)),
    ),
    entry("connections.history_limit", SettingValue::Count(32)),
    entry("connections.keep_closed", SettingValue::Count(16)),
    entry("connections.event_queue_limit", SettingValue::Count(256)),
    entry(
        "lifecycle.ssh_on_network_change",
        SettingValue::Word("reconnect"),
    ),
    entry("lifecycle.home_background", SettingValue::Word("pause")),
    entry(
        "redial.initial",
        SettingValue::Duration(Duration::from_millis(500)),
    ),
    entry("redial.multiplier", SettingValue::Ratio(2.0)),
    entry(
        "redial.max_delay",
        SettingValue::Duration(Duration::from_secs(30)),
    ),
    entry("redial.jitter", SettingValue::Ratio(0.2)),
    entry(
        "redial.give_up_after",
        SettingValue::Duration(Duration::from_secs(300)),
    ),
    entry("redial.max_attempts", SettingValue::Count(0)),
    entry("lifecycle.background_redial", SettingValue::Word("pause")),
    entry("p2p.accept_queue_limit", SettingValue::Count(64)),
];

/// One row of [`DEFAULTS`].
const fn entry(key: &'static str, value: SettingValue) -> DefaultSetting {
    DefaultSetting { key, value }
}

/// The default of `key`. Every key this crate reads is in [`DEFAULTS`] with the type its
/// reader asks for (the `defaults_*` tests read every one).
fn default_of(key: &str) -> SettingValue {
    match DEFAULTS.iter().find(|row| row.key == key) {
        Some(row) => row.value,
        None => panic!("{key} is not in settings::DEFAULTS"),
    }
}

pub(crate) fn default_count(key: &str) -> u64 {
    match default_of(key) {
        SettingValue::Count(n) => n,
        other => panic!("the default of {key} is {other:?}, not a count"),
    }
}

pub(crate) fn default_duration(key: &str) -> Duration {
    match default_of(key) {
        SettingValue::Duration(d) => d,
        other => panic!("the default of {key} is {other:?}, not a time"),
    }
}

pub(crate) fn default_ratio(key: &str) -> f64 {
    match default_of(key) {
        SettingValue::Ratio(r) => r,
        other => panic!("the default of {key} is {other:?}, not a ratio"),
    }
}

/// The setting `key` with `configured` if given, else its default.
pub(crate) fn shown(key: &'static str, configured: Option<SettingValue>) -> Setting {
    match configured {
        Some(value) => Setting {
            key,
            value,
            source: SettingSource::Configured,
        },
        None => Setting {
            key,
            value: default_of(key),
            source: SettingSource::Default,
        },
    }
}

/// The setting `key` holding a time: `configured` if given, else its default.
pub(crate) fn shown_duration(key: &'static str, configured: Option<Duration>) -> Setting {
    shown(key, configured.map(SettingValue::Duration))
}

/// A socket timeout as it runs: zero is "no timeout" to the socket API, so a timeout under
/// [`SMALLEST_TIMEOUT`] takes that one. The getters and `settings()` show this value too.
pub(crate) fn socket_timeout(timeout: Duration) -> Duration {
    timeout.max(SMALLEST_TIMEOUT)
}

/// The smallest socket timeout: zero means "no timeout" to the socket API and is refused
/// there, so a zero timeout and a Ping interval shorter than this one take this one.
pub(crate) const SMALLEST_TIMEOUT: Duration = Duration::from_millis(1);

/// The longest `ssh_transport.tunnel_exit_grace`: a longer one waits this long. The wait
/// blocks the consumer's thread that lets the tunnel go, and a dying `ssh` exits within
/// milliseconds of closing its sockets, so a grace past this one only blocks.
#[cfg(feature = "ssh")]
pub(crate) const LONGEST_TUNNEL_EXIT_GRACE: Duration = Duration::from_secs(10);

/// The `ssh_transport.tunnel_exit_grace` that runs for `grace`: at most
/// [`LONGEST_TUNNEL_EXIT_GRACE`]. The wait, the getter and `settings()` all use it.
#[cfg(feature = "ssh")]
pub(crate) fn tunnel_exit_grace_in_use(grace: Duration) -> Duration {
    grace.min(LONGEST_TUNNEL_EXIT_GRACE)
}

/// The `ssh_transport.tunnel_exit_poll` that runs for `poll`: at least [`SMALLEST_TIMEOUT`],
/// so a zero poll does not spin. The wait, the getter and `settings()` all use it.
#[cfg(feature = "ssh")]
pub(crate) fn tunnel_exit_poll_in_use(poll: Duration) -> Duration {
    poll.max(SMALLEST_TIMEOUT)
}

/// Pings a peer sees within its read timeout at the shortest interval: a read timeout shorter
/// than this many `link.heartbeat_interval`s shortens the interval to its share.
pub(crate) const PINGS_PER_READ_TIMEOUT: u32 = 6;

/// The Ping interval of a channel that asks for `interval` and reads with `read_timeout`: the
/// shorter of `interval` and a sixth of `read_timeout`, at least [`SMALLEST_TIMEOUT`]. Whether
/// the read timeout gave it, so a query can name its source.
pub(crate) fn effective_heartbeat(interval: Duration, read_timeout: Duration) -> (Duration, bool) {
    let share = read_timeout / PINGS_PER_READ_TIMEOUT;
    if share < interval {
        (share.max(SMALLEST_TIMEOUT), true)
    } else {
        (interval.max(SMALLEST_TIMEOUT), false)
    }
}

/// What an entry's `applied` shows of a link's timeouts: every `link.*` setting with its source
/// and the Ping interval the link runs with ([`LINK_HEARTBEAT_EFFECTIVE_INTERVAL`]).
pub(crate) fn link_timeouts(timeouts: &crate::LinkTimeouts) -> Vec<Setting> {
    let mut shown = timeouts.settings();
    let source = |key: &str| {
        shown
            .iter()
            .find(|s| s.key == key)
            .map_or(SettingSource::Default, |s| s.source)
    };
    let (effective, by_read) =
        effective_heartbeat(timeouts.heartbeat_interval(), timeouts.read_timeout());
    let source = source(if by_read {
        LINK_READ_TIMEOUT
    } else {
        LINK_HEARTBEAT_INTERVAL
    });
    shown.push(Setting {
        key: LINK_HEARTBEAT_EFFECTIVE_INTERVAL,
        value: SettingValue::Duration(effective),
        source,
    });
    shown
}

/// Puts `new` into an entry's `applied`: each replaces the row of its key, or comes after the
/// others.
#[cfg(feature = "ssh")]
pub(crate) fn put_applied(applied: &mut Vec<Setting>, new: Vec<Setting>) {
    applied.retain(|s| !new.iter().any(|n| n.key == s.key));
    applied.extend(new);
}

/// A `usize` bound as a count; one past `u64` is the largest count.
pub(crate) fn count_of(n: usize) -> SettingValue {
    SettingValue::Count(u64::try_from(n).unwrap_or(u64::MAX))
}

/// A count as a `usize` bound; a count past `usize` is the largest bound.
pub(crate) fn as_bound(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// A setting that cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidSetting {
    /// The key.
    pub key: &'static str,
    /// What is wrong with it.
    pub reason: &'static str,
}

impl fmt::Display for InvalidSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.key, self.reason)
    }
}

impl std::error::Error for InvalidSetting {}

/// The smallest `p2p.accept_queue_limit`: a listener keeps at least one channel waiting.
#[cfg(feature = "p2p")]
pub(crate) const MIN_ACCEPT_QUEUE_LIMIT: u64 = 1;

/// Checks `p2p.accept_queue_limit`: at least [`MIN_ACCEPT_QUEUE_LIMIT`].
#[cfg(feature = "p2p")]
pub(crate) fn check_accept_queue_limit(limit: u64) -> Result<(), InvalidSetting> {
    if limit < MIN_ACCEPT_QUEUE_LIMIT {
        return Err(InvalidSetting {
            key: P2P_ACCEPT_QUEUE_LIMIT,
            reason: "must be at least 1",
        });
    }
    Ok(())
}

/// The smallest multiplier: the waits never shrink.
pub(crate) const MIN_MULTIPLIER: f64 = 1.0;
/// The jitter is a fraction of the wait.
pub(crate) const MAX_JITTER: f64 = 1.0;

/// Checks the redial values: a finite multiplier of at least 1, a jitter in [0, 1], and
/// times (`redial.initial`, `redial.max_delay`, `redial.give_up_after`) that can be added to
/// the present instant.
pub(crate) fn check_redial(
    multiplier: f64,
    jitter: f64,
    times: [(&'static str, Duration); 3],
) -> Result<(), InvalidSetting> {
    let now = Instant::now();
    if let Some((key, _)) = times.iter().find(|(_, d)| now.checked_add(*d).is_none()) {
        return Err(InvalidSetting {
            key,
            reason: "is too long to count from now",
        });
    }
    if !(multiplier.is_finite() && multiplier >= MIN_MULTIPLIER) {
        return Err(InvalidSetting {
            key: REDIAL_MULTIPLIER,
            reason: "must be a finite number of at least 1",
        });
    }
    if !(jitter.is_finite() && (0.0..=MAX_JITTER).contains(&jitter)) {
        return Err(InvalidSetting {
            key: REDIAL_JITTER,
            reason: "must be between 0 and 1",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_print_as_the_design_tables_write_them() {
        assert_eq!(SettingValue::Count(32).to_string(), "32");
        assert_eq!(
            SettingValue::Duration(Duration::from_millis(500)).to_string(),
            "500 ms"
        );
        assert_eq!(
            SettingValue::Duration(Duration::from_secs(30)).to_string(),
            "30 s"
        );
        assert_eq!(SettingValue::Ratio(0.2).to_string(), "0.2");
        assert_eq!(SettingValue::Ratio(2.0).to_string(), "2");
    }

    /// The default read timeout leaves a margin over the default Ping interval: a peer is gone
    /// only after it missed six Pings in a row, so a brief stall or jitter does not end a link.
    #[test]
    fn the_default_read_timeout_is_six_heartbeats() {
        let interval = default_duration(LINK_HEARTBEAT_INTERVAL);
        let read_timeout = default_duration(LINK_READ_TIMEOUT);
        assert!(read_timeout >= interval * 2);
        assert_eq!(read_timeout, interval * PINGS_PER_READ_TIMEOUT);
        assert_eq!(
            effective_heartbeat(interval, read_timeout),
            (interval, false),
            "the defaults run at the interval asked for"
        );
    }
}
