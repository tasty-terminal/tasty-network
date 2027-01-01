# Changelog

One section per release tag. Each section has two parts: "Wire" lists changes to the wire format (handshake `proto`, capabilities in `caps`, ALPN and other protocol numbers), and "API" lists changes to the public API of the crates. When Tasty moves its `rev` to a new tag, these two parts are what it needs to read. The rules are in [Versions and compatibility](docs/design/versioning.md).

All crates share one workspace version and are not published to crates.io. Consumers depend on them through git with `rev` pinned to the commit of a tag.

## Unreleased

## v0.4.0

### Wire

- Handshake `proto`, `caps`, ALPN and the frame format are the same as v0.3.1.
- Coordination protocol (`proto` 1, unchanged): `hello` may carry `credential`, the device's access credential for the server (1 to 4096 bytes of visible ASCII, 0x21–0x7E; anything else is `malformed`), and the server may close with the new code 7 `credential_rejected` ([rendezvous](docs/design/rendezvous.md#기기-인증)). A device without a credential sends the same bytes as before, and a server without a credential policy admits a device whatever its well-formed credential is (a credential outside that form is still `malformed`).
- New: the pairing invitation (`TASTY-PAIR:`, version 1) and the approval exchange (`v` 1) between two devices over P2P ([pairing](docs/design/pairing.md)).

### API

Breaking changes, each with what a consumer changes:

- `tasty-net-p2p`: the unused message types `PairingOffer`, `PairingAccept` and `PairingError` are gone. The messages are now in `tasty-net-pairing`.
  Change: a consumer that used them moves to `PairingHost` and `Joiner`. `PairingStore` and `PairingList` stay, and a `PairingStore` written before needs no change.
- `tasty-net-p2p`: `P2pConfig` has the new field `server_credential`, and `StopCause` the new variant `CredentialRejected`. `tasty-net-rendezvous`: `Hello` has the new field `credential`, `ServerStatus` the new field `credential_rejected`, and `CloseCode` the new variant `CredentialRejected`.
  Change: a struct literal of `P2pConfig` or `Hello` adds the field (`None`; `P2pConfig::new` needs nothing), and an exhaustive `match` adds the variant.
- `tasty-net-ffi`: `P2pSetup` has the new field `server_credential`, `P2pStop` the new variant `CredentialRejected`, `SetupFailure` the new variant `InvalidCredential`, and `TastyNet` new methods (below).
  Change: Rust struct literals add the field; it defaults to `null` / `nil` in Kotlin and Swift. Kotlin and Swift apps add the cases to exhaustive `when` and `switch`, and test doubles of `TastyNet` add the methods.
- `tasty-net-ffi`: `SftpFailure` has the new variants `TimedOut`, `AlreadyExists`, `DirNotEmpty`, `NoSpace`, `Unsupported` and `Changed { found }`, and `SftpSession` new methods (below).
  Change: Kotlin and Swift apps add the cases to exhaustive `when` and `switch`, and test doubles of `SftpSession` add the methods. Only the new calls return these variants.
- `tasty-net-ffi`: `CauseKind` adds `AppBackground`, `AppForeground`, `NetworkChanged` and `NetworkLost`.
  Add these cases to exhaustive Kotlin `when` and Swift `switch` expressions and implement `appEvent` in test doubles of `TastyNet`.

Update the generated Kotlin and Swift sources and the native library together, both from this version.

Additions:

- New crate `tasty-net-pairing`: the invitation behind a QR code (`Invitation`), the inviting side (`PairingHost`, `run_host`), the scanning side (`Joiner`, `run_joiner`), the six-digit confirmation code and the record of a paired device (`PairedPeer`). It opens no socket.
- `tasty-net-p2p`: while `PairingList::set_candidates_open(true)` is in effect, devices off the list can connect as candidates, at most `pairing.max_candidates` (default 4) at a time. Only `P2pEndpoint::accept_pairing` gives their connections, and `P2pConnection::admission` tells how one was taken. Other stores decide with `PairingStore::admission`.
- `tasty-net-p2p`: `ServerCredential`, `P2pConfig::server_credential` and `P2pEndpoint::set_server_credential`. `tasty-net-rendezvous`: `AccessPolicy::allows_credential`, which lets every device in by default, and `wire::message::credential_is_valid`, the range of a credential.
- `tasty-net-ffi`: `TastyNet::app_event(AppEvent)` forwards [app visibility and network changes](docs/design/mobile.md#앱-수명) to the P2P endpoint when present and then to the connection table. Call it off the UI thread because it can wait for SSH tunnels to close.
- `tasty-net-ffi`: `parse_invitation` and `TastyNet::pair` for the device that scans (a `PairingCodeListener` that fails ends the pairing with `PairingFailure.CodeNotShown`), `add_paired_device`, `remove_paired_device`, `paired_devices` and `set_server_credential`.
- `tasty-net-rendezvous`: a device that closes its connection or goes silent is logged as `connection ended` or `connection timed out`, no longer as `coordination stream failed code=malformed`.
- The embedded SSH backend supports interactive shells through `SshConnector::shell` and `ExecStdinHandle::resize`. UniFFI exposes `TastyNet::ssh_shell` and `ExecChannel::resize_pty`. Regenerate the mobile bindings when updating.
- `tasty-net-ssh` writes files and manages names over SFTP, with either backend ([SSH backends](docs/design/ssh-backends.md#공개-api-tasty-net-ssh)). `SftpClient::write` replaces a file in one step through a temporary name and `posix-rename@openssh.com`, and `SftpClient::upload` streams a new file from a `Read` with progress. Both take a deadline and a cancel, and their `SftpWriteError` tells whether the final rename was not sent, refused, or left without an answer (then look at the remote file again). `read_stamped` and `read_at_stamped` give the stamp that `SftpWriteOptions::if_unchanged` checks. `create_file`, `create_dir`, `rename`, `remove_file` and `remove_dir` are new too.
- `tasty-net-ffi` exposes them on `SftpSession` ([mobile](docs/design/mobile.md#바인딩-api-2단계-ssh)): `write`, `open_upload`, `create_file`, `create_dir`, `rename` (`SftpRenameKind`), `remove_file`, `remove_dir`, `read_all_stamped` and `read_at_stamped`. `open_upload` gives an `SftpWriter`: hand the file over with `write`, then call `finish`, or `abort` to give up. `write` and the writer fail with `SftpWriteFailure`: with `NotSent` and `Refused` the remote file is as it was, and after `Unanswered` the app looks at it again. The `failure` field is the `SftpFailure`. A name that exists is `NotSent` with `AlreadyExists` from the writer's first `write` or `finish`.
- `SftpError` (`#[non_exhaustive]`) has the new variants `TimedOut`, `AlreadyExists`, `DirNotEmpty`, `NoSpace`, `Unsupported` and `Changed`. Only the new calls return them: the reading calls give the same errors as before.

## v0.3.1

### Wire

- No change. Handshake `proto` 2, `caps`, ALPN and the frame format are the same as v0.3.0.

### API

No breaking change. Consumers change nothing.

Additions:

- `tasty-net-transport`: `Link::open_bulk_with_cancel(ext, cancel: &AttemptCancel)` opens a bulk channel under the caller's attempt cancel ([transport](docs/design/transport.md#시도-취소-닫기-회수)). `cancel()` from another thread ends that opening with `HandshakeError::Cancelled` and force closes only its channel: the link, its ordered channel, the bulk channels already open and the shared SSH tunnel or QUIC connection stay. A handle that is already cancelled gives `Cancelled` at once. A cancel wins until the opening takes its channel out of the attempt, right after the handshake's outcome is in; a later one changes nothing. Use a new handle for each opening. Two waits stay bounded rather than cancelled: an SSH loopback connect to the tunnel, within `ssh_transport.local_connect_timeout`, and, for a channel that dropped during the handshake before the cancel and whose verdict has no record of its own connection (as on the system backend), the SSH listener verdict, within `tunnel.verdict_grace` (`ListenerVerdict::remote_listener_absent`). `Link::open_bulk(ext)` is unchanged.

## v0.3.0

### Wire

- No change. Handshake `proto` 2, `caps`, ALPN and the frame format are the same as v0.2.0.

### API

Rust consumers of the crates other than `tasty-net-ffi` (Tasty included) change nothing, except that a consumer of `tasty-net-transport` that uses P2P turns on the `p2p` feature (the first entry).

Breaking changes, each with what a consumer changes:

- `tasty-net-transport`: the P2P adapter is behind the new feature `p2p`, off by default ([transport](docs/design/transport.md#feature-p2p)).
  Before: every build of `tasty-net-transport` depended on `tasty-net-p2p`, so every consumer got quinn, rustls and tokio, and quinn's `log` feature turned on the `log` feature of `tracing` for the whole build. After: without `p2p` the build has no `tasty-net-p2p`, quinn or rustls, and tracing's `log` feature is not turned on by them; tokio stays only when `embedded-ssh` is on, which brings it for the embedded SSH backend. These items are left out: `P2pTransport`, `P2pListener`, `P2pListenerConfig`, `P2pInbound`, the re-export `P2pCloseReason`, `ConnectError::P2p`, `HandshakeError::Closed`, `Cause::P2pConnect`, `Cause::P2p`, `Cause::P2pClosed`, `Phase::P2p`, `Via::Rendezvous`, `SettingValue::P2p`, `SettingSource::P2p`, `ConnectionInfo::attempt`, `ChannelControl::close_reason`, `Link::close_reason`, and `From<&P2pError> for P2pFailureKind`. The enums and `ConnectionInfo` are `#[non_exhaustive]`, so a `match` without the P2P names compiles in every build. Outside the P2P adapter module, items that carry no `tasty-net-p2p` type stay in every build: `TransportKind::P2p`, `DialAuth::P2p`, `PathKind::P2pUdp`, `EdgeTransport::P2pUdp`, `HandshakeError::PeerMismatch`, `ConnectError::SelfAttach`, `Cause::P2pUnavailable`, `P2pFailureKind`, `ConnectionInfo::p2p_id`, `accept_p2p_handshake`, and the `p2p.accept_queue_limit` setting key.
  Change: a consumer that uses P2P turns on `features = ["p2p"]` for `tasty-net-transport`. A consumer that uses only SSH, the memory transport or handshake v2 changes nothing.
- `tasty-net-ffi`: `TastyNet::new_with_ssh` takes a fifth argument, `local_network_check: Option<Arc<dyn LocalNetworkCheck>>`.
  Before: `new_with_ssh(config, ssh, peer_store, ssh_prompt)`. After: `new_with_ssh(config, ssh, peer_store, ssh_prompt, local_network_check)`.
  Change: Rust callers add `None`, or the app's check. Kotlin and Swift: the argument defaults to `null` / `nil`, so existing calls compile unchanged. A Swift function reference written with the four labels `newWithSsh(config:ssh:peerStore:sshPrompt:)` needs the fifth label.
- `tasty-net-ffi`: `NetEvent` has the new variant `SshSession { event: SshSessionEventRecord }` and is now `#[non_exhaustive]`.
  Before: a Rust `match` could list every variant. After: it needs a `_` arm.
  Change (Kotlin and Swift apps): an exhaustive `when` or `switch` over `NetEvent` needs the new case. After `SshSession { event: Lagged }`, read `ssh_sessions()` again; after `NetEvent::Lagged`, read `connections()` again, as before.
- `tasty-net-ffi`: `SshFailure` has the new variants `LocalNetworkDenied { host }` and `LocalNetworkBlocked { host, addr }`, and `CauseKind` has `LocalNetworkDenied` and `LocalNetworkBlocked`.
  Before: v0.2.0 installed no local network check, so `LocalNetworkDenied` could not happen. `LocalNetworkBlocked` (Android only) came as `SshFailure::Other { detail }`, and in the connection list as `CauseKind::Other` with the `code` `local_network_blocked`. After: both have their own variants in the handshake (`HandshakeFailure::Ssh`), exec (`ExecFailure::Ssh`) and SFTP (`SftpFailure::Ssh`) errors and in the connection list; `LocalNetworkDenied` comes only when the app gives a check.
  Change: Rust code needs no new arm (both enums are `#[non_exhaustive]`), but code that told these errors apart by the text of `Other` reads the new variants instead. Code that used the connection `code` keeps working. Kotlin and Swift apps add the new cases to exhaustive `when` and `switch`.
- `tasty-net-ffi`: `TastyNet` has the new methods `ssh_sessions()` and `ssh_inspect()`.
  Before: a Kotlin or Swift test double could implement the generated `TastyNetInterface` / `TastyNetProtocol` with the v0.2.0 methods. After: those interfaces require the new methods.
  Change: test doubles add the two methods. Calls on `TastyNet` itself need no change.
- `tasty-net-ffi`: `SshTargetFailure` has the new variant `UnknownSshTarget { alias }` (returned by `ssh_inspect` for an alias that is not registered).
  Before: a Kotlin `when` or Swift `switch` could list every case. After: it needs the new case. Rust code needs no change (the enum is `#[non_exhaustive]`).
- `tasty-net-ffi`: the binding variant `SshSettingValue::List { values }` is renamed to `SshSettingValue::Strings { values }`. This fixes generated Kotlin that did not compile: inside the generated sealed class the variant class `List` hid `kotlin.collections.List`, so its own field type `List<String>` failed (`No type arguments expected`).
  Before: Rust `SshSettingValue::List { values }`, Kotlin `SshSettingValue.List(values)` (did not compile), Swift `.list(values:)`. After: Rust `SshSettingValue::Strings { values }`, Kotlin `SshSettingValue.Strings(values)`, Swift `.strings(values:)`. The field and its meaning (`ssh.overrides` entries, in order) are the same.
  Change: Rust, Kotlin and Swift code that builds or matches this variant uses the new name.

Update the generated Kotlin and Swift sources and the native library together, both from this version.

Additions:

- `tasty-net-ffi`: the callback interface `LocalNetworkCheck` (`allow(host, addr) -> bool`, the error `LocalNetworkCheckError`), asked before the embedded backend connects to a host on the local network ([mobile](docs/design/mobile.md#직접-lan-연결-android-지역망-권한)). An error the app's Kotlin or Swift check throws (a Kotlin `Exception`, a Swift `Error`) is a refusal. Without a check the backend connects without asking. The check should not hold the `TastyNet` strongly (a cycle keeps both alive).
- `tasty-net-ffi`: the SSH session list: `TastyNet::ssh_sessions()` with `SshSessionRecord`, `SshSessionHandlesRecord`, `SshSessionStateKind`, `SshSessionCauseRecord` and `SshSessionCauseKind`, and its events in the `EventStream` as `NetEvent::SshSession` with `SshSessionEventRecord`. The bounds are the SSH settings `sessions.keep_closed` and `sessions.event_queue_limit`.
- `tasty-net-ffi`: the SSH settings query `TastyNet::ssh_inspect(alias, purpose)` with `SshPurposeInput`, `SshInspectionRecord` and its records. It does not connect. For `Discovery` it reads the settings with an empty remote command, so `Match command` and `Match sessiontype` lines can differ from a real discovery.

## v0.2.0

- The repository moved to `https://github.com/tasty-terminal/tasty-network`. Consumers change the `git` address of the dependency and keep the same `rev`. GitHub redirects the old address, but do not rely on the redirect.

### Wire

- No change. Handshake `proto` 2, `caps`, ALPN and the frame format are the same as v0.1.0.

### API

Breaking changes, each with what a consumer changes:

- `tasty-net-ssh`: `SshTarget` has the new public field `memory_keys: Vec<MemoryKey>`.
  Before: `SshTarget { destination, ssh_port, identity_file, extra_options }` listed every field. After: a struct literal also needs `memory_keys`.
  Change: add `memory_keys: Vec::new()` to struct literals, or build the target with `SshTarget::parse` and set fields.
- `tasty-net-ssh-config`: `CommandLine` has the new variant `MemoryIdentity`.
  Before: an exhaustive `match` over `CommandLine` listed every variant. After: it lacks `MemoryIdentity` and does not compile.
  Change: an exhaustive `match` over `CommandLine` needs an arm for it.
- `tasty-net-ssh`: `ResolvedTarget` has the new public field `memory_keys: Vec<KeyFingerprint>`, and `SshInspection` has `shown_backend: Option<SelectedBackend>`.
  Before: a struct literal or pattern could list every field of `ResolvedTarget` and `SshInspection`. After: it also needs `memory_keys` and `shown_backend`.
  Change: struct literals and patterns that list every field of these types need the new fields (or `..` in patterns).
- `tasty-net-ssh-config`: `Options` has the new public field `memory_identities: usize`.
  Before: a struct literal or pattern could list every field of `Options`. After: it also needs `memory_identities`.
  Change: struct literals that list every field add `memory_identities: 0` (or end with `..Options::default()`); patterns that list every field add it or `..`.
- `tasty-net-ffi`: `HandshakeFailure`, `SetupFailure` and `CauseKind` have new variants, and are now `#[non_exhaustive]`.
  New variants: `HandshakeFailure::{UnknownSshTarget, NoPortDiscovery, NoSshSetup, Discovery, Tunnel, Ssh, TargetMismatch, RemoteListenerAbsent, ChannelOpenRefused}`, `SetupFailure::{InvalidSshSetting, InvalidSshHome}`, `CauseKind::{Discovery, SshBackendUnavailable, SshConfigRefused, TargetMismatch, ChannelOpenRefused}`.
  Before: a Rust `match` could list every variant. After: it needs a `_` arm.
  Change (Kotlin and Swift apps): an exhaustive `when` or `switch` over these types needs the new cases; the generated code has no catch-all, so later versions can add cases the same way.
- `tasty-net-ffi`: `ConnectionRecord` has the new field `ssh: SshEntryRecord?`.
  Before: the record had no SSH entry. After: code that builds a `ConnectionRecord` passes the new field; code that only reads it needs no change.

Additions:

- `tasty-net-ssh` (`embedded-ssh`): SFTP reads over both backends: `SshConnector::sftp`, `SftpClient`, `SftpFile`, `SftpEntry`, `SftpMetadata`, `SftpFileKind`, `SftpError`, and the `sftp.*` settings ([SSH backends](docs/design/ssh-backends.md#공개-api-tasty-net-ssh)). `SftpClient::shutdown` closes the client through a shared reference.
- `tasty-net-ssh`: memory keys: `MemoryKey`, `KeyFingerprint`, `MemoryKeyError`, and the new variant `SshBackendError::BackendUnavailable { backend, reason }` with `UnavailableReason` (the system backend refuses a target with memory keys). `SshBackendError` was already `#[non_exhaustive]`, so a `match` keeps working; add an arm to handle this case on its own.
- `tasty-net-ssh`: `PortDiscoveryError::ssh_error`, the SSH backend error a port discovery ended with.
- `tasty-net-ssh`: the SSH sessions of a connector, with or without a tunnel: `SshConnector::sessions` (`SshSessionInfo`, `SshSessionHandles`, `SshSessionState`, `SshSessionCause`) and `SshConnector::session_events` (`SshSessionEvents`, `SshSessionEvent`), and the settings `sessions.keep_closed` and `sessions.event_queue_limit` ([SSH backends](docs/design/ssh-backends.md#ssh-세션-목록)).
- `tasty-net-ssh`: the local network check of the embedded backend: the trait `LocalNetworkCheck` with `SshConnector::with_local_network_check`, the new variants `SshBackendError::LocalNetworkDenied` and `SshBackendError::LocalNetworkBlocked`, `PortDiscoveryError::local_network` (the refusal of a port discovery for the local network, beside `PortDiscoveryError::config_refused`), and the setting `embedded.local_network_check_timeout`. `SshBackendError` is `#[non_exhaustive]`, so a `match` keeps working.
- `tasty-net-transport`: the attempt's cancel now reaches the tunnel step too: when the tunnel opens a new session, connecting, the host key check, authentication (its prompt waits included) and the wait for the local network check end at the cancel, as in port discovery.
- `tasty-net-transport`: the connection list causes `Cause::LocalNetworkDenied` and `Cause::LocalNetworkBlocked`. `Cause` is `#[non_exhaustive]`, so a `match` keeps working.
- `tasty-net-ffi`: in this version the two local network errors reach the bindings as `SshFailure::Other` and `CauseKind::Other`; v0.3.0 (the FFI's next SSH step) moves them to their own variants.
- `tasty-net-ssh`: an exec's input handle and closer (`SshExec::stdin_handle` with `ExecStdinHandle`, `SshExec::closer` with `ExecCloser`), to write stdin or close the exec while another thread reads its output.
- `tasty-net-ffi`: the embedded SSH path ([mobile](docs/design/mobile.md#바인딩-api-2단계-ssh)):
  - `TastyNet::new_with_ssh` with `SshSetup` (the app's home and SSH directory, and SSH settings as `SshSettingInput`); `TastyNet::settings()` also lists the SSH settings.
  - The callback interface `SshPrompt` for passphrases, passwords, keyboard-interactive rounds and unknown host keys.
  - SSH targets with their own port discovery: `set_ssh_target`, `ssh_targets`, `remove_ssh_target`, `SshTargetInput`, `PortDiscoveryInput`, and the error `SshTargetFailure`; private keys in memory as `SshKey`, made from the key's text (`SshKey::new`, `SshKey::new_encrypted`, the error `MemoryKeyFailure`), and `SshFailure::BackendUnavailable`.
  - `open_ssh_attach` and `open_ssh_request`, which return the `AttachLink` and `RequestChannel` of v0.1.0 (`open_bulk` works on SSH links too).
  - Remote commands (`ssh_exec`, `ExecChannel`) and SFTP reads (`sftp`, `SftpSession`, `SftpReader`), with the errors `ExecFailure`, `SftpFailure` and the shared `SshFailure`.

## v0.1.0

First release. Everything below is new.

### Wire

- Handshake `proto` 2 for both the SSH and the P2P path ([handshake v2](docs/design/handshake.md)). A peer on another `proto` does not connect ([compatibility table](docs/design/versioning.md#구버전-peer와의-호환-범위)). On the SSH path, an acceptor on v2 rejects a `proto` 1 peer (the current Tasty) with `legacy_protocol`, a dialer on v2 reports `PeerTooOld`, and a `proto` 3 or later peer gets the rejection `unsupported_protocol`. On the P2P path the ALPN differs, so the QUIC/TLS negotiation fails before any application stream opens: there is no rejection, and the dialer gets `P2pConnectError::AlpnMismatch`.
- Frame format: the same as `proto` 1 (5-byte header, tag values, and frame limit). `tasty-net-frame` is the source of truth.
- Capabilities in `caps`: `net.request` (request channel) and `net.topology` (topology query) ([capability](docs/design/handshake.md#capability)). Unknown names are ignored.
- Topology messages: `net.topology.query`, `net.topology.result`, `net.topology.suppressed`, `net.topology.done` ([topology](docs/design/topology.md)). Edges carry a required `link_id`, and `transport` is one of three values.
- P2P between devices: QUIC with raw public keys, ALPN `tasty-net/2`. The number follows the handshake `proto` ([P2P](docs/design/p2p.md)).
- Rendezvous coordination protocol: `hello.proto` 1 over QUIC with ALPN `tasty-rendezvous/1`. The server accepts one version at a time and closes an unknown `proto` with `unsupported_proto` ([rendezvous](docs/design/rendezvous.md#메시지)).
- Punch probe: STUN Binding with the attribute `TASTY-PUNCH` (type `0xC0A1`, a 16-byte token). It is tied to the rendezvous protocol number ([punch probe](docs/design/rendezvous.md#펀칭-프로브)).

### API

Crate names, paths, and dependency directions are in [Crates](docs/design/crates.md).

- `tasty-net-frame`: frame codec (`write_frame`, `read_frame`, `StreamTag`, `StreamFrame`), read failure classes (`ReadFailure`), mesh chunking, and the bulk chunk and mux byte formats.
- `tasty-net-identity`: device key and device ID, signing and verification, connection token (`ConnectionToken`), private secret files, and TOFU ([device key and token](docs/design/identity.md)).
- `tasty-net-ssh`: SSH backends behind the features `system-ssh` (default) and `embedded-ssh` (not default) ([SSH backends](docs/design/ssh-backends.md)). It runs `-L` tunnels (`SshConnector`, `SshTunnel`), discovers the remote port, detects the remote shell (`detect_port_mode`), runs remote commands (`SshExec`), and provides cancellation (`SshCancel`) and backoff (`Backoff`).
- `tasty-net-ssh-config`: `ssh_config` and known_hosts parsing ported from OpenSSH portable 10.6p2, and host key verdicts (`KnownHosts`, `HostKeyVerdict`). This crate has its own license terms ([license](docs/design/ssh-backends.md#openssh-해석-이식-크레이트)).
- `tasty-net-transport`: transport traits and logical channels, handshake v2, roles (`Holder`, `Roles`), bulk grants (`BulkRegistry`), request channel, heartbeat (`HeartbeatPolicy`), and links (`Link`, `LinkTimeouts`). It provides the SSH forward and role-reversed transports, the memory transport (`MemoryTransport`), the P2P adapter (`P2pTransport`, `P2pListener`), and reconnection (`Redialer`). It also keeps a connection table across the three paths ([transport](docs/design/transport.md)). The features `system-ssh` (default) and `embedded-ssh` choose the SSH backend. With neither, the SSH transport is left out.
- `tasty-net-p2p`: direct UDP P2P (`P2pEndpoint`, `P2pConfig`, `P2pConnection`, `P2pStream`). It covers NAT judgement (`judge`), hole punching through a rendezvous server, QUIC authenticated by device keys, the pairing list (`PairingList`, `PairingStore`), events and connection info (`P2pEvent`), and close reasons (`P2pCloseReason`) ([P2P](docs/design/p2p.md)).
- `tasty-net-rendezvous`: coordination messages (`wire`), STUN subset codec, punch probe format, raw public key TLS (`tls`), and the server (`server`, `access`). It also builds the server program `tasty-rendezvous`. The image build files and configuration example are in `rendezvous/` ([rendezvous](docs/design/rendezvous.md)).
- `tasty-net-topology`: node and edge model, query and result messages, and depth exploration ([topology](docs/design/topology.md)).
- `tasty-net-ffi`: UniFFI bindings for Kotlin (package `uniffi.tasty_net`) and Swift (module `tasty_net`) ([mobile](docs/design/mobile.md#바인딩-층)).
- Settings: seven crates have a public `settings` module. In `tasty-net-identity`, `tasty-net-ssh`, `tasty-net-transport`, `tasty-net-p2p`, `tasty-net-rendezvous`, and `tasty-net-topology`, timers, counts, and limits are settings, and the module reports the applied value and its source ([settings rule](docs/design/crates.md#설정값-규칙)). `tasty-net-ssh-config` has no settable values: its `settings::FIXED` reports the fixed values that keep the files read the same way as OpenSSH (the `Include` nesting limit and the base OpenSSH version) with the source `fixed`. Wire format values are not settings: the frame limit is the constant `MAX_FRAME_LEN` in `tasty-net-frame`. The bindings report the settings in effect through `TastyNet::settings()`.
- Not for consumers: `tasty-net-demo` (examples and integration tests) and `tasty-net-ffi-link-test` (test-only cdylib).
