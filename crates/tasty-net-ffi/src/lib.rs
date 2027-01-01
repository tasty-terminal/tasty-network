//! UniFFI bindings of the Tasty network library for Kotlin and Swift apps.
//!
//! The design is `docs/design/mobile.md` "바인딩 층". The bindings copy the core types into
//! FFI records, error enums and objects; no other crate of this repository depends on UniFFI.
//!
//! - [`TastyNet`]: the entry object. It makes or reads the device key in a directory the app
//!   gives, owns the connection table and the P2P endpoint, and opens attach links and
//!   request channels. [`TastyNet::new_with_ssh`] adds an SSH setup in the app's folder:
//!   SSH targets by alias, attach and request over SSH, remote commands
//!   ([`TastyNet::ssh_exec`]), SFTP reads and writes ([`TastyNet::sftp`]), the SSH session
//!   list ([`TastyNet::ssh_sessions`]) and the settings query ([`TastyNet::ssh_inspect`]).
//!   [`TastyNet::app_event`] forwards app visibility and network changes to the endpoint and table.
//! - [`parse_invitation`], [`TastyNet::pair`]: pairing with the device whose QR code the app
//!   scanned. The app shows the code [`PairingCodeListener`] gets and keeps the record.
//! - [`EventStream`]: the connection table's events and, with an SSH setup, the SSH session
//!   list's events, pulled with a blocking [`EventStream::next`] on an app thread.
//! - [`AttachLink`], [`FrameChannel`], [`BulkChannel`], [`RequestChannel`]: the links and
//!   channels after handshake v2. Frame payloads are the app's.
//! - [`ExecChannel`], [`SftpSession`], [`SftpReader`], [`SftpWriter`]: a remote command and an
//!   SFTP session over SSH. Their output and file contents are the app's.
//! - [`PeerKeyStore`]: the app's trust store of peer device IDs (TOFU), called only inside a
//!   connection attempt, on the attempt's thread.
//! - [`SshPrompt`]: the app's answers to SSH questions (passphrase, password,
//!   keyboard-interactive, unknown host key). It is called on a library thread while an
//!   attempt the app started waits for the answer; an attempt that ends first (cancel or a
//!   time limit) can leave a call running until the app returns, and a late answer is dropped.
//! - [`LocalNetworkCheck`]: the app's answer to whether the embedded backend may connect to a
//!   host on the local network. It is called on a library thread inside a connection attempt,
//!   before the attempt's first socket, with the same late-answer rule as [`SshPrompt`].
//!
//! No callback runs unless an attempt the app called started it. Every call that waits blocks
//! the calling thread; call it off the UI thread. Connection tokens, the server credential, an
//! invitation's secret and the app's SSH answers
//! never cross this boundary as diagnostics: no record, error, event or `Debug` output
//! carries one.
//!
//! # Linking into an app's library
//!
//! The crate is a `lib` too, so an app links it as an rlib into its own cdylib and generates
//! the bindings of both from that one library. The scaffolding uses the namespace
//! `tasty_net` and its symbols carry this crate's name, so they do not collide with the app's.
//! The crate sets up no process-wide state (no global logger, runtime or hand-written
//! `#[no_mangle]` entry).
#![deny(unsafe_code)]

uniffi::setup_scaffolding!("tasty_net");

mod channel;
mod error;
mod exec;
mod inspect;
mod local_network;
mod net;
mod pairing;
mod prompt;
mod records;
mod sessions;
mod settings;
mod sftp;
mod sftp_write;
mod ssh;
mod ssh_error;
mod store;

pub use channel::{
    AttachLink, BulkChannel, CancelHandle, FinishResult, Frame, FrameChannel, FrameTag, PeerRecord,
    RequestChannel,
};
pub use error::{
    ChannelFailure, HandshakeFailure, IdentityFailureKind, P2pClose, P2pConnectFailure,
    P2pFailureKind, P2pStop, PunchCancelReason, ReadEnd, Rejection, RequestFailure, SetupFailure,
    TooOld,
};
pub use exec::{
    EnvVar, ExecChannel, ExecEventRecord, ExecFailure, ExecOptionsInput, ExecOutputRecord,
    ExecStreamKind, ExitRecord,
};
pub use inspect::{
    ConfigFileRecord, ConfigFileStateKind, ResolverStateKind, SelectedBackendReasonKind,
    SelectedBackendRecord, SshBackendChoiceRecord, SshInspectionRecord, SshPurposeInput,
    TargetInspectionRecord,
};
pub use local_network::{LocalNetworkCheck, LocalNetworkCheckError};
pub use net::{
    AppEvent, AttachOptions, DurationSetting, EventStream, P2pSetup, RequestOptions, TastyNet,
    TastyNetConfig,
};
pub use pairing::{
    InvitationFailureKind, InvitationRecord, PairedPeerRecord, PairingCodeError,
    PairingCodeListener, PairingFailure, PairingRefusal, parse_invitation,
};
pub use prompt::{
    HostKeyQuestionRecord, KeyboardInteractiveRecord, PromptLine, SshPrompt, SshPromptError,
};
pub use records::{
    AddressSegment, AttemptRecord, CandidateRecord, CauseKind, ChannelTransport, ConnectionCause,
    ConnectionPath, ConnectionPeerInfo, ConnectionRecord, ConnectionStatus, ConnectionVia,
    JumpHopRecord, LinkDirection, LinkHolder, LinkRecord, LocalSide, NatMappingKind, NatRecord,
    NetEvent, PunchModeKind, RedialRecord, ResolvedTargetRecord, SettingEntry,
    SshBackendKindRecord, SshEntryRecord, Transition, ValueSourceRecord,
};
pub use sessions::{
    SshSessionCauseKind, SshSessionCauseRecord, SshSessionEventRecord, SshSessionHandlesRecord,
    SshSessionRecord, SshSessionStateKind,
};
pub use sftp::{
    SftpEntryRecord, SftpFailure, SftpFileKindRecord, SftpMetadataRecord, SftpReader, SftpSession,
};
pub use sftp_write::{
    SftpReadRecord, SftpRenameKind, SftpStampRecord, SftpWriteFailure, SftpWriteOptionsInput,
    SftpWriter,
};
pub use ssh::{
    KeyFingerprintRecord, MemoryKeyFailure, PortDiscoveryInput, PortModeKind, SshKey,
    SshSettingInput, SshSettingValue, SshSetup, SshTargetFailure, SshTargetInput, SshTargetRecord,
};
pub use ssh_error::{
    ConfigNoteRecord, DiscoveryFailureKind, EffectiveTargetRecord, HostKeyReasonKind,
    RefusalRecord, SshFailure, TunnelFailure, UnavailableReasonKind,
};
pub use store::{PeerKeyStore, PeerStoreError, PinResult};
#[cfg(test)]
mod exec_tests;
#[cfg(test)]
mod inspect_tests;
#[cfg(test)]
mod local_network_tests;
#[cfg(test)]
mod p2p_tests;
#[cfg(test)]
mod sessions_tests;
#[cfg(test)]
mod sftp_tests;
#[cfg(test)]
mod sftp_write_tests;
#[cfg(test)]
mod ssh_error_tests;
#[cfg(test)]
mod ssh_tests;
#[cfg(test)]
mod tests;
