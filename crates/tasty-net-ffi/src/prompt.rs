//! The SSH questions the app answers (android #1, docs/design/mobile.md "바인딩 API (2단계,
//! SSH)").
//!
//! The embedded backend asks on a blocking thread of its runtime, not on the app thread that
//! opened the connection; that thread waits meanwhile. An answer that comes after
//! `embedded.prompt_timeout`, or after the opening call returned (a cancel, a deadline), is
//! dropped. Each method has the core method's answer shape, so a passphrase question cannot
//! get a host key answer.

use std::fmt;

use tasty_net_ssh::{HostKeyQuestion, KeyboardInteractiveRequest};

/// Why the app did not answer. The library treats it as no answer and keeps no part of it.
#[derive(Debug, uniffi::Error)]
pub enum SshPromptError {
    /// The app's prompt failed.
    Failed {
        /// The app's error text. The library does not show or keep it.
        reason: String,
    },
}

impl fmt::Display for SshPromptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Failed { .. } => f.write_str("the app did not answer the SSH question"),
        }
    }
}

impl std::error::Error for SshPromptError {}

impl From<uniffi::UnexpectedUniFFICallbackError> for SshPromptError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        // The text of an unexpected foreign exception is its stack trace: not kept.
        Self::Failed {
            reason: String::new(),
        }
    }
}

/// One line of a keyboard-interactive round.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PromptLine {
    /// The server's prompt text.
    pub text: String,
    /// Whether the answer may be shown while typed.
    pub echo: bool,
}

/// One keyboard-interactive round of the server (`KeyboardInteractiveRequest`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct KeyboardInteractiveRecord {
    /// The round's name.
    pub name: String,
    /// The server's instructions.
    pub instructions: String,
    /// The prompts, in order; the answer has one entry for each.
    pub prompts: Vec<PromptLine>,
}

impl From<&KeyboardInteractiveRequest> for KeyboardInteractiveRecord {
    fn from(request: &KeyboardInteractiveRequest) -> Self {
        Self {
            name: request.name.clone(),
            instructions: request.instructions.clone(),
            prompts: request
                .prompts
                .iter()
                .map(|(text, echo)| PromptLine {
                    text: text.clone(),
                    echo: *echo,
                })
                .collect(),
        }
    }
}

/// A host key the configuration does not know, asked under `StrictHostKeyChecking ask`
/// (`HostKeyQuestion`). Changed or revoked keys are not asked: they end the connection with
/// `SshFailure::HostKey`.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct HostKeyQuestionRecord {
    /// The host.
    pub host: String,
    /// The key type.
    pub key_type: String,
    /// The key's fingerprint (`SHA256:...`).
    pub fingerprint: String,
}

impl From<&HostKeyQuestion> for HostKeyQuestionRecord {
    fn from(question: &HostKeyQuestion) -> Self {
        Self {
            host: question.host.clone(),
            key_type: question.key_type.clone(),
            fingerprint: question.fingerprint.clone(),
        }
    }
}

/// The app's answers to SSH questions. Every method is called on a library thread while the
/// opening call waits; hand the question to the UI thread and return its answer. `None`,
/// `false` or an error means no answer: the backend goes on to the next method or ends the
/// connection, as `ssh` does. An attempt can ask a method more than once (a password asked
/// again, several keyboard-interactive rounds).
#[uniffi::export(with_foreign)]
pub trait SshPrompt: Send + Sync {
    /// The passphrase of the key file `key_file`.
    fn passphrase(&self, key_file: String) -> Result<Option<String>, SshPromptError>;
    /// The password of `user` on `host`.
    fn password(&self, user: String, host: String) -> Result<Option<String>, SshPromptError>;
    /// The answers to one keyboard-interactive round, one for each prompt.
    fn keyboard_interactive(
        &self,
        request: KeyboardInteractiveRecord,
    ) -> Result<Option<Vec<String>>, SshPromptError>;
    /// Whether to accept a host key the configuration does not know.
    fn confirm_host_key(&self, question: HostKeyQuestionRecord) -> Result<bool, SshPromptError>;
}
