//! Settings of this crate (docs/design/pairing.md "설정값", docs/design/crates.md "설정값
//! 규칙").
//!
//! [`DEFAULTS`] is the one source of every default: [`PairingSettings`] gives the values in
//! effect from it, and the tests compare it with the table of the design document. The sizes of
//! the wire format are not settings.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

/// Where a value comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// The default in [`DEFAULTS`].
    Default,
    /// Given with [`PairingSettings::set`].
    Configured,
}

impl Source {
    /// `default` or `configured`.
    pub fn name(self) -> &'static str {
        match self {
            Source::Default => "default",
            Source::Configured => "configured",
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The type of a setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A time.
    Duration,
    /// A count.
    Count,
}

/// A setting value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    /// A time.
    Duration(Duration),
    /// A count.
    Count(u64),
}

const NANOS_PER_MILLI: u32 = 1_000_000;
const MILLIS_PER_SEC: u128 = 1000;
const MILLIS_PER_MIN: u128 = 60 * MILLIS_PER_SEC;
const MILLIS_PER_HOUR: u128 = 60 * MILLIS_PER_MIN;

impl Value {
    fn kind(self) -> Kind {
        match self {
            Value::Duration(_) => Kind::Duration,
            Value::Count(_) => Kind::Count,
        }
    }
}

impl fmt::Display for Value {
    /// The form the design table writes: `1 ms`, `10 s`, `5 min`, `24 h`, `3`. A time that is not a
    /// whole number of milliseconds is written in the `Debug` form of `Duration`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Value::Duration(d) if d.subsec_nanos() % NANOS_PER_MILLI != 0 => write!(f, "{d:?}"),
            Value::Duration(d) => {
                let ms = d.as_millis();
                if ms != 0 && ms % MILLIS_PER_HOUR == 0 {
                    write!(f, "{} h", ms / MILLIS_PER_HOUR)
                } else if ms != 0 && ms % MILLIS_PER_MIN == 0 {
                    write!(f, "{} min", ms / MILLIS_PER_MIN)
                } else if ms != 0 && ms % MILLIS_PER_SEC == 0 {
                    write!(f, "{} s", ms / MILLIS_PER_SEC)
                } else {
                    write!(f, "{ms} ms")
                }
            }
            Value::Count(n) => write!(f, "{n}"),
        }
    }
}

/// One setting: key, type, default and the accepted range (both ends included).
#[derive(Clone, Copy, Debug)]
pub struct Setting {
    /// The key.
    pub key: &'static str,
    /// The type.
    pub kind: Kind,
    /// The default.
    pub default: Value,
    /// The smallest accepted value.
    pub min: Value,
    /// The largest accepted value.
    pub max: Value,
}

impl Setting {
    /// The range in the form of the design table: `1 ~ 100`.
    pub fn range_text(&self) -> String {
        format!("{} ~ {}", self.min, self.max)
    }
}

const fn entry(key: &'static str, kind: Kind, default: Value, min: Value, max: Value) -> Setting {
    Setting {
        key,
        kind,
        default,
        min,
        max,
    }
}

const INVITE_TTL: &str = "pairing.invite_ttl";
const CLOCK_SKEW: &str = "pairing.clock_skew";
const MAX_REQUESTS: &str = "pairing.max_requests_per_invite";
const APPROVAL_TIMEOUT: &str = "pairing.approval_timeout";
const MESSAGE_TIMEOUT: &str = "pairing.message_timeout";

const fn secs(n: u64) -> Value {
    Value::Duration(Duration::from_secs(n))
}

const HOUR: Value = secs(3600);
const DAY: Value = secs(24 * 3600);

/// Every setting with its default and range, in the order of the design table.
pub static DEFAULTS: &[Setting] = &[
    entry(
        "pairing.invite_ttl",
        Kind::Duration,
        secs(300),
        secs(1),
        DAY,
    ),
    entry(
        "pairing.clock_skew",
        Kind::Duration,
        secs(120),
        secs(0),
        DAY,
    ),
    entry(
        "pairing.max_requests_per_invite",
        Kind::Count,
        Value::Count(3),
        Value::Count(1),
        Value::Count(100),
    ),
    entry(
        "pairing.approval_timeout",
        Kind::Duration,
        secs(120),
        secs(1),
        DAY,
    ),
    entry(
        "pairing.message_timeout",
        Kind::Duration,
        secs(10),
        Value::Duration(Duration::from_millis(1)),
        HOUR,
    ),
];

/// The setting with `key`.
pub fn setting(key: &str) -> Option<&'static Setting> {
    DEFAULTS.iter().find(|s| s.key == key)
}

/// A value [`PairingSettings::set`] refuses.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettingsError {
    /// The key is not a setting.
    UnknownKey(String),
    /// The value does not have the type of the setting.
    WrongType {
        /// The key.
        key: &'static str,
        /// What was given.
        given: Value,
    },
    /// The value is outside the accepted range.
    OutOfRange {
        /// The key.
        key: &'static str,
        /// The value.
        value: Value,
        /// The accepted range, as [`Setting::range_text`] writes it.
        range: String,
    },
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SettingsError::UnknownKey(k) => write!(f, "unknown setting key {k}"),
            SettingsError::WrongType { key, given } => {
                write!(f, "setting {key} does not take the value {given}")
            }
            SettingsError::OutOfRange { key, value, range } => {
                write!(f, "setting {key} = {value} is out of range ({range})")
            }
        }
    }
}

impl std::error::Error for SettingsError {}

/// One line of the settings query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingEntry {
    /// The key.
    pub key: &'static str,
    /// The value in effect.
    pub value: Value,
    /// Where it comes from.
    pub source: Source,
}

impl fmt::Display for SettingEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} = {} ({})", self.key, self.value, self.source)
    }
}

/// The settings a [`crate::PairingHost`] and [`crate::run_joiner`] take. Keys that are not
/// given take their default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairingSettings {
    configured: BTreeMap<&'static str, Value>,
}

impl PairingSettings {
    /// No configured values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set one value. The key must be a setting, and the value must have its type and lie in
    /// its range.
    pub fn set(&mut self, key: &str, value: Value) -> Result<&mut Self, SettingsError> {
        let s = setting(key).ok_or_else(|| SettingsError::UnknownKey(key.to_owned()))?;
        if value.kind() != s.kind {
            return Err(SettingsError::WrongType {
                key: s.key,
                given: value,
            });
        }
        if value < s.min || value > s.max {
            return Err(SettingsError::OutOfRange {
                key: s.key,
                value,
                range: s.range_text(),
            });
        }
        self.configured.insert(s.key, value);
        Ok(self)
    }

    /// The value in effect for `key` and its source.
    pub fn get(&self, key: &str) -> Option<SettingEntry> {
        let s = setting(key)?;
        Some(match self.configured.get(s.key) {
            Some(v) => SettingEntry {
                key: s.key,
                value: *v,
                source: Source::Configured,
            },
            None => SettingEntry {
                key: s.key,
                value: s.default,
                source: Source::Default,
            },
        })
    }

    /// Every setting with the value in effect and its source, in [`DEFAULTS`] order.
    pub fn entries(&self) -> Vec<SettingEntry> {
        DEFAULTS.iter().filter_map(|s| self.get(s.key)).collect()
    }

    fn duration(&self, key: &'static str) -> Duration {
        match self.get(key).map(|e| e.value) {
            Some(Value::Duration(d)) => d,
            other => panic!("{key} is a time of DEFAULTS, got {other:?}"),
        }
    }

    fn count(&self, key: &'static str) -> u64 {
        match self.get(key).map(|e| e.value) {
            Some(Value::Count(n)) => n,
            other => panic!("{key} is a count of DEFAULTS, got {other:?}"),
        }
    }

    /// `pairing.invite_ttl`: how long an invitation can be used.
    pub fn invite_ttl(&self) -> Duration {
        self.duration(INVITE_TTL)
    }

    /// `pairing.clock_skew`: how far the joining device's clock may be ahead before it takes an
    /// invitation for expired by itself.
    pub fn clock_skew(&self) -> Duration {
        self.duration(CLOCK_SKEW)
    }

    /// `pairing.max_requests_per_invite`: how many requests one invitation takes.
    pub fn max_requests_per_invite(&self) -> u64 {
        self.count(MAX_REQUESTS)
    }

    /// `pairing.approval_timeout`: how long the person at the inviting device may take.
    pub fn approval_timeout(&self) -> Duration {
        self.duration(APPROVAL_TIMEOUT)
    }

    /// `pairing.message_timeout`: the limit of a line no person is waited for.
    pub fn message_timeout(&self) -> Duration {
        self.duration(MESSAGE_TIMEOUT)
    }
}

#[cfg(test)]
mod tests;
