//! The app's direct LAN check (android #14, docs/design/mobile.md "직접 LAN 연결").
//!
//! The embedded backend asks it before the first SSH hop of a new session connects to the
//! local network, on a blocking thread of its runtime, not on the app thread that opened the
//! connection; that thread waits meanwhile. The wait, its time limit, the cancel and the late
//! answers are the core's rules (`tasty_net_ssh::LocalNetworkCheck`).

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use tasty_net_ssh::LocalNetworkCheck as CoreCheck;

/// Why the app did not answer the local network check. The library treats it as a refusal and
/// keeps no part of it.
#[derive(Debug, uniffi::Error)]
pub enum LocalNetworkCheckError {
    /// The app's check failed.
    Failed {
        /// The app's error text. The library does not show or keep it.
        reason: String,
    },
}

impl fmt::Display for LocalNetworkCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed { .. } => f.write_str("the app did not answer the local network check"),
        }
    }
}

impl std::error::Error for LocalNetworkCheckError {}

impl From<uniffi::UnexpectedUniFFICallbackError> for LocalNetworkCheckError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        // The text of an unexpected foreign exception is its stack trace: not kept.
        Self::Failed {
            reason: String::new(),
        }
    }
}

/// The app's answer to whether the embedded backend may connect to a host on the local
/// network. Android asks the user for the local network permission before such a connection;
/// an iOS app can ask its own local network permission here too.
///
/// It is asked once per new SSH session, before the socket of the first hop is opened, on a
/// library thread while the opening call waits; hand the question to the UI thread and return
/// its answer. Opens that reuse an open session are not asked, nor are hosts off the local
/// network. `false`, an error, or no answer within `embedded.local_network_check_timeout`
/// (counted from when the check starts, a wait for a library thread included) ends the
/// connection with `SshFailure::LocalNetworkDenied`. A cancel ends the wait; an answer that
/// comes after the opening call returned is dropped.
///
/// Up to four checks of one [`TastyNet`](crate::TastyNet) wait at a time; a fifth is refused
/// without asking, and a check holds its place until it returns, so always return, and answer
/// checks that come together with one dialog. Hold the `TastyNet` weakly, if at all: a strong
/// reference keeps both alive. In Kotlin, catch every `Throwable` and return `false`: only an
/// `Exception` becomes a refusal by itself.
#[uniffi::export(with_foreign)]
pub trait LocalNetworkCheck: Send + Sync {
    /// Whether to connect to `host`, the first hop's effective `HostName`. `addr` is the local
    /// network address it resolved to (IPv4 dotted, IPv6 compressed), or none for a `.local`
    /// name, which is asked before the name is looked up.
    fn allow(&self, host: String, addr: Option<String>) -> Result<bool, LocalNetworkCheckError>;
}

/// The core check over the app's. An error of the app is a refusal, and its text is dropped.
pub(crate) struct AppLocalNetworkCheck(pub(crate) Arc<dyn LocalNetworkCheck>);

impl fmt::Debug for AppLocalNetworkCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppLocalNetworkCheck")
            .finish_non_exhaustive()
    }
}

impl CoreCheck for AppLocalNetworkCheck {
    fn allow(&self, host: &str, addr: Option<IpAddr>) -> bool {
        self.0
            .allow(host.to_string(), addr.map(|a| a.to_string()))
            .unwrap_or(false)
    }
}
