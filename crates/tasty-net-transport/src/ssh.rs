//! The SSH forward transport: port discovery over SSH, one shared `-L` tunnel per discovered
//! endpoint, and loopback TCP channels through it (docs/design/transport.md "채널 대응",
//! "터널 수명과 재연결").

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
#[cfg(feature = "p2p")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tasty_net_identity::{ConnectionRecord, ParsedRecord};
#[cfg(feature = "system-ssh")]
use tasty_net_ssh::SshLauncher;
use tasty_net_ssh::{
    Discovered, PortDiscoveryConfig, PortDiscoveryError, PortDiscoveryFailureKind, PortMode,
    SelectedBackend, SshBackendError, SshBackendKind, SshConnector, SshPurpose, SshTarget,
    SshTunnel, TunnelError,
};

use crate::cancel::{AttemptCancel, Cancellable, Registration};
use crate::channel::{ChannelControl, RawChannel};
use crate::connection_table::{
    Cause, ConnectionInfo, ConnectionPeer, ConnectionState, ConnectionTable, EntryRef, JoinGuard,
    Joined, NewEntry, PathKind, Phase, Segment, SshEntryInfo, Via,
};
use crate::lock::lock;
use crate::reject::{HandshakeError, TooOldEvidence};
use crate::role::{Holder, Side};
use crate::secrets::Secrets;
use crate::settings::{
    SMALLEST_TIMEOUT, SSH_TRANSPORT_LOCAL_CONNECT_TIMEOUT, SSH_TRANSPORT_TUNNEL_EXIT_GRACE,
    SSH_TRANSPORT_TUNNEL_EXIT_POLL, Setting, SettingSource, SettingValue, default_duration,
    put_applied, shown_duration, socket_timeout, tunnel_exit_grace_in_use, tunnel_exit_poll_in_use,
};
use crate::transport::{
    ConnectError, ConnectOptions, Connection, DialAuth, Endpoint, EndpointHandle, Transport,
    TransportKind,
};

/// What makes two connections share a tunnel: the same target, the same discovery result and
/// the same backend choice (the backend and, for the system backend, the file it runs). A new
/// port or instance ID after a restart gives a new key, so an old tunnel is not used for new
/// channels. A new choice gives a new key too, so an attempt that chose another backend (or
/// found another `ssh` on `PATH`) does not run over a tunnel of the old choice, and the
/// connection table's backend is the one of the tunnel the channel uses
/// (docs/design/ssh-backends.md "선택 규칙"). The target's memory keys are in it by their
/// public keys: a target that differs only in them does not run over a tunnel another key got
/// in with.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct TunnelKey {
    destination: String,
    ssh_port: Option<u16>,
    identity_file: Option<String>,
    extra_options: Vec<String>,
    memory_keys: Vec<tasty_net_ssh::KeyFingerprint>,
    remote_port: u16,
    instance_id: String,
    backend: Option<SshBackendKind>,
    program: Option<PathBuf>,
}

impl TunnelKey {
    fn new(target: &SshTarget, record: &ConnectionRecord, selected: &SelectedBackend) -> Self {
        Self {
            destination: target.destination.clone(),
            ssh_port: target.ssh_port,
            identity_file: target.identity_file.clone(),
            extra_options: target.extra_options.clone(),
            memory_keys: target
                .memory_keys
                .iter()
                .map(|k| k.fingerprint().clone())
                .collect(),
            remote_port: record.port,
            instance_id: record.instance_id.clone(),
            backend: selected.backend,
            program: selected.program().map(Path::to_path_buf),
        }
    }
}

type Published = Arc<Mutex<HashMap<TunnelKey, Weak<TunnelHold>>>>;

/// The key prefix of the embedded backend's settings. An entry's `applied` leaves them out
/// (docs/design/ssh-backends.md "transport 연결 목록"): the entry's `ssh` field names its
/// backend, and those values are seen in [`tasty_net_ssh::SshConnector::inspect`].
const EMBEDDED_KEYS: &str = "embedded.";

/// A tunnel and its entry in the connection table. Every channel through the tunnel and the
/// endpoint hold it; when the last one goes, the entry ends (and the tunnel is reaped).
pub(crate) struct TunnelHold {
    #[cfg(feature = "p2p")]
    retired: AtomicBool,
    #[cfg(feature = "p2p")]
    published: Published,
    /// What the entry of the attempt that opened the tunnel shows in `applied` from its
    /// transport. A reconnection that joins the tunnel shows these: its channel runs with
    /// the values the tunnel was opened with, whatever its own transport says.
    applied: Vec<Setting>,
    tunnel: Arc<SshTunnel>,
    entry: Option<EntryRef>,
    /// `ssh_transport.local_connect_timeout` of the transport that opened the tunnel.
    local_connect_timeout: Duration,
    /// `ssh_transport.tunnel_exit_grace` and `ssh_transport.tunnel_exit_poll` of that
    /// transport.
    exit_grace: Duration,
    exit_poll: Duration,
    /// The selection and session of the attempt that opened the tunnel. A reconnection that
    /// joins the tunnel shows these, since its channel passes through this tunnel and not
    /// through one of its own selection (the selection can name other files looked at).
    ssh: SshEntryInfo,
}

#[cfg(feature = "p2p")]
impl TunnelHold {
    // The table marks this tunnel under its lock. A redial can reuse the entry
    // for another tunnel before this one is reaped.
    pub(crate) fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    pub(crate) fn retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }
}

#[cfg(feature = "p2p")]
impl Cancellable for TunnelHold {
    fn cancel(&self) {
        lock(&self.published).retain(|_, hold| !std::ptr::eq(hold.as_ptr(), self));
        OwnedTunnel(self.tunnel.clone()).cancel();
    }
}

impl Drop for TunnelHold {
    /// Ends the entry. A dying `ssh` closes its sockets before it exits, so the last link can
    /// end with a loss while the tunnel child still runs: when the entry would end with such a
    /// loss, the drop waits up to `ssh_transport.tunnel_exit_grace` for the child to exit, and
    /// a child that exits meanwhile names the end `tunnel_exited`.
    ///
    /// The wait blocks the thread that lets the last hold go. That is the consumer's, as it
    /// drops a link, a channel half, a request client or an endpoint: a request client's
    /// reader worker holds a channel half too, but the client's drop joins that worker before
    /// it lets its writer go. A query that upgrades holds for a moment
    /// ([`SshTransport::live_tunnels`]) can be the last to let one go when another thread drops
    /// its own meanwhile, and then waits on the querying thread. No lock of this crate is held
    /// here (the queries let their upgraded holds go after their lock). An async consumer
    /// drops and queries on a blocking thread. Only that end waits; a link that ends
    /// otherwise, or a tunnel already seen dead, does not.
    fn drop(&mut self) {
        // The table ends a retired tunnel's entry on the network change or at
        // peer_up. A retry may already have registered another tunnel there.
        #[cfg(feature = "p2p")]
        if self.retired() {
            return;
        }
        let Some(entry) = &self.entry else {
            return;
        };
        let mut alive = self.tunnel.is_alive();
        if alive && entry.would_end_lost() {
            alive = !exits_within(&self.tunnel, self.exit_grace, self.exit_poll);
        }
        entry.end_by(|state, recorded| tunnel_end(alive, state, recorded));
    }
}

/// Whether `tunnel` is seen dead within `grace`, looking every `poll`.
fn exits_within(tunnel: &SshTunnel, grace: Duration, poll: Duration) -> bool {
    seen_dead_within(|| !tunnel.is_alive(), grace, poll)
}

/// Whether `dead` says so within `grace`, asking every `poll`, both as they run
/// ([`tunnel_exit_grace_in_use`]: at most 10 s; [`tunnel_exit_poll_in_use`]: at least 1 ms,
/// so a zero poll does not spin).
fn seen_dead_within(mut dead: impl FnMut() -> bool, grace: Duration, poll: Duration) -> bool {
    let grace = tunnel_exit_grace_in_use(grace);
    let poll = tunnel_exit_poll_in_use(poll);
    let start = Instant::now();
    loop {
        if dead() {
            return true;
        }
        let waited = start.elapsed();
        if waited >= grace {
            return false;
        }
        std::thread::sleep(poll.min(grace - waited));
    }
}

/// What the entry of a tunnel ends with, once nothing holds the tunnel (`alive` if it still
/// runs), on an entry in `state` whose last cause is `recorded`. Once the entry was connected,
/// a tunnel that exited names the end whatever was recorded: a link or channel closed here
/// after the tunnel died only cleaned up; a live one ends with the last link's end. A cause
/// recorded before the entry was connected is the attempt's own failure (such as a cancel that
/// reaped the tunnel) and stays, so the redialer reads it.
fn tunnel_end(
    alive: bool,
    state: ConnectionState,
    recorded: Option<&Cause>,
) -> crate::connection_table::EndBy {
    use crate::connection_table::EndBy;
    match (state, recorded) {
        (ConnectionState::Connected, _) if !alive => EndBy::Connection(Cause::TunnelExited),
        (ConnectionState::Connected, _) => EndBy::LastLink,
        (_, Some(cause)) => EndBy::Connection(cause.clone()),
        _ if !alive => EndBy::Connection(Cause::TunnelExited),
        _ => EndBy::Connection(Cause::Ended),
    }
}

/// The `ssh` segment: the profile's target as given.
fn ssh_target_text(target: &SshTarget) -> String {
    match target.ssh_port {
        Some(port) => format!("{}:{port}", target.destination),
        None => target.destination.clone(),
    }
}

fn loopback(port: u16) -> String {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port)).to_string()
}

/// The SSH forward transport.
///
/// [`Transport::connect`] reads the peer's connection record over SSH (port, token, instance
/// ID), reuses the published tunnel of that record or starts a new `ssh -L`, and opens a
/// loopback TCP connection through it (`TCP_NODELAY` on). The tunnel lives as long as the
/// channels through it: every channel holds a reference and the last one reaps the `ssh`
/// child. A new tunnel belongs to the attempt that started it until that attempt's first
/// handshake succeeds; only then is it shared. When to connect again is the consumer's
/// decision ([`tasty_net_ssh::Backoff`], [`crate::HandshakeError::is_retryable`],
/// [`crate::Redialer`]); each new attempt discovers the record again.
///
/// Each attempt chooses its SSH backend once ([`SshConnector::select`]); its port discovery and
/// its tunnel use that choice, and the next attempt chooses again.
///
/// With a [`ConnectionTable`] ([`SshTransport::with_connections`]) every tunnel is one entry
/// (`ssh_forward` or `ssh_role_reversed`), from port discovery until its last channel ends. Its
/// `ssh` field shows the backend, its reason, the embedded backend's resolution and the
/// session.
pub struct SshTransport {
    connector: SshConnector,
    discovery: PortDiscoveryConfig,
    mode: PortMode,
    published: Published,
    connections: Option<ConnectionTable>,
    /// `ssh_transport.local_connect_timeout` when given.
    local_connect_timeout: Option<Duration>,
    /// `ssh_transport.tunnel_exit_grace` when given.
    exit_grace: Option<Duration>,
    /// `ssh_transport.tunnel_exit_poll` when given.
    exit_poll: Option<Duration>,
}

impl fmt::Debug for SshTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshTransport")
            .field("connector", &self.connector)
            .field("mode", &self.mode)
            .field("published", &lock(&self.published).len())
            .finish_non_exhaustive()
    }
}

impl SshTransport {
    /// A transport whose attempts connect through `connector` and read the record as
    /// `discovery` and `mode` say.
    pub fn from_connector(
        connector: SshConnector,
        discovery: PortDiscoveryConfig,
        mode: PortMode,
    ) -> Self {
        Self {
            connector,
            discovery,
            mode,
            published: Arc::new(Mutex::new(HashMap::new())),
            connections: None,
            local_connect_timeout: None,
            exit_grace: None,
            exit_poll: None,
        }
    }

    /// A transport that starts `ssh` with `launcher`: [`Self::from_connector`] with a
    /// connector of the launcher's settings, program, child creation hook and host key
    /// checking. With the embedded backend built too, `auto` falls back to it when the
    /// launcher's program file is not found.
    #[cfg(feature = "system-ssh")]
    pub fn new(launcher: SshLauncher, discovery: PortDiscoveryConfig, mode: PortMode) -> Self {
        let connector = SshConnector::new(launcher.settings().clone()).with_launcher(launcher);
        Self::from_connector(connector, discovery, mode)
    }

    /// The connector: its settings, its backend choice and its settings query
    /// ([`SshConnector::inspect`]).
    pub fn connector(&self) -> &SshConnector {
        &self.connector
    }

    /// Reports the tunnels of this transport in `table`.
    pub fn with_connections(mut self, table: ConnectionTable) -> Self {
        self.connections = Some(table);
        self
    }

    /// The table this transport reports in.
    pub fn connections(&self) -> Option<&ConnectionTable> {
        self.connections.as_ref()
    }

    /// `ssh_transport.local_connect_timeout`: the bound of one loopback connect to a tunnel's
    /// local port. A tunnel keeps the value of the transport that opened it.
    pub fn with_local_connect_timeout(mut self, timeout: Duration) -> Self {
        self.local_connect_timeout = Some(timeout);
        self
    }

    /// `ssh_transport.tunnel_exit_grace`: once the last link of a connected tunnel ended with
    /// a loss (`lost`, `peer_closed`) while the tunnel child still runs, how long letting the
    /// tunnel go waits for the child to exit, so the entry ends `tunnel_exited` when the
    /// tunnel died. Zero does not wait.
    pub fn with_tunnel_exit_grace(mut self, grace: Duration) -> Self {
        self.exit_grace = Some(grace);
        self
    }

    /// `ssh_transport.tunnel_exit_poll`: how often that wait looks at the child.
    pub fn with_tunnel_exit_poll(mut self, poll: Duration) -> Self {
        self.exit_poll = Some(poll);
        self
    }

    /// The `ssh_transport.tunnel_exit_grace` in use (at most 10 s).
    pub fn tunnel_exit_grace(&self) -> Duration {
        tunnel_exit_grace_in_use(
            self.exit_grace
                .unwrap_or_else(|| default_duration(SSH_TRANSPORT_TUNNEL_EXIT_GRACE)),
        )
    }

    /// The `ssh_transport.tunnel_exit_poll` in use (a zero one is 1 ms).
    pub fn tunnel_exit_poll(&self) -> Duration {
        tunnel_exit_poll_in_use(
            self.exit_poll
                .unwrap_or_else(|| default_duration(SSH_TRANSPORT_TUNNEL_EXIT_POLL)),
        )
    }

    /// The `ssh_transport.local_connect_timeout` in use (a zero one is 1 ms, as the socket
    /// takes it).
    pub fn local_connect_timeout(&self) -> Duration {
        crate::settings::socket_timeout(
            self.local_connect_timeout
                .unwrap_or_else(|| default_duration(SSH_TRANSPORT_LOCAL_CONNECT_TIMEOUT)),
        )
    }

    /// This transport's own values with their sources, in the order of the design table
    /// (docs/design/transport.md "전송 설정값"). The settings of its connector are
    /// [`SshConnector::settings`]. An entry's `applied` shows these and, of the connector's,
    /// only the numeric and time values of [`tasty_net_ssh::SshSettings::entries`]: not the
    /// text and list settings (`ssh.backend`, `ssh.overrides` and the like), not the embedded
    /// backend's (`embedded.*`), and not a `ConnectTimeout` row whose winning value does not
    /// read as a time.
    pub fn settings(&self) -> Vec<Setting> {
        vec![
            shown_duration(
                SSH_TRANSPORT_LOCAL_CONNECT_TIMEOUT,
                self.local_connect_timeout.map(socket_timeout),
            ),
            shown_duration(
                SSH_TRANSPORT_TUNNEL_EXIT_GRACE,
                self.exit_grace.map(tunnel_exit_grace_in_use),
            ),
            shown_duration(
                SSH_TRANSPORT_TUNNEL_EXIT_POLL,
                self.exit_poll.map(tunnel_exit_poll_in_use),
            ),
        ]
    }

    /// How many shared tunnels are alive now.
    pub fn live_tunnels(&self) -> usize {
        let held: Vec<Arc<TunnelHold>> = lock(&self.published)
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        // Let go after the lock: another thread can drop its hold meanwhile, which makes one
        // of these the last, and the last hold's drop may wait for the tunnel to exit.
        held.iter().filter(|t| t.tunnel.is_alive()).count()
    }

    /// What an entry of this transport to `target` shows in `applied` besides its links'
    /// values: this transport's own settings and the numeric settings of its connector
    /// ([`tasty_net_ssh::SshSettings::entries`], with the SSH crate's sources) but the embedded
    /// backend's (`embedded.*`, seen in [`tasty_net_ssh::SshConnector::inspect`]). A setting an
    /// ssh option wins over (the target's, then one in `ssh.overrides`) shows the value that
    /// wins with the source `target` or `override`
    /// ([`tasty_net_ssh::SshConnector::applied_options`]); one whose value the SSH crate does
    /// not read is left out, since ssh does not use the setting and the value is text.
    fn applied(&self, target: &SshTarget) -> Vec<Setting> {
        let mut applied = self.settings();
        let mut ssh: Vec<Setting> = self
            .connector
            .settings()
            .entries()
            .into_iter()
            .filter(|entry| !entry.key.starts_with(EMBEDDED_KEYS))
            .map(|entry| Setting {
                key: entry.key,
                value: SettingValue::Ssh(entry.value),
                source: SettingSource::Ssh(entry.source),
            })
            .collect();
        for option in self.connector.applied_options(target) {
            // A setting's own value is already its row; a target's option or an override
            // that wins replaces it.
            if let tasty_net_ssh::OptionSource::Setting(_) = option.source {
                continue;
            }
            let time = option.time();
            ssh.retain_mut(|setting| {
                if setting.key != option.key {
                    return true;
                }
                let Some(time) = time else {
                    return false;
                };
                setting.value = SettingValue::Ssh(tasty_net_ssh::settings::Value::Duration(time));
                setting.source = SettingSource::SshOption(option.source);
                true
            });
        }
        applied.extend(ssh);
        applied
    }

    /// Chooses the attempt's backend and, for the embedded backend, resolves the target
    /// before anything connects. The entry's `ssh` field is filled with the choice (also a
    /// failed one) and the resolution.
    fn choose(
        &self,
        target: &SshTarget,
        entry: Option<&EntryRef>,
    ) -> Result<SelectedBackend, ConnectError> {
        // A refused target still shows the backend and program the settings chose.
        let (chosen, shown) = self.connector.select_shown(target);
        if let (Some(entry), Some(backend)) = (entry, shown) {
            entry.update(|info| {
                info.ssh = Some(SshEntryInfo {
                    backend,
                    resolved: None,
                    config_notes: Vec::new(),
                    session_id: None,
                });
            });
        }
        let selected = chosen.map_err(ConnectError::Backend)?;
        let resolved = self
            .connector
            .resolve(&selected, target, &SshPurpose::Tunnel);
        let (resolved, notes) = match resolved {
            Ok(Some((resolved, notes))) => (Some(resolved), notes),
            Ok(None) => (None, Vec::new()),
            Err(error) => {
                if let (Some(entry), SshBackendError::ConfigRefused { notes, .. }) = (entry, &error)
                {
                    let notes = notes.clone();
                    entry.update(|info| {
                        if let Some(ssh) = &mut info.ssh {
                            ssh.config_notes = notes;
                        }
                    });
                }
                return Err(ConnectError::Backend(error));
            }
        };
        if let Some(entry) = entry {
            entry.update(|info| {
                if let Some(ssh) = &mut info.ssh {
                    ssh.resolved = resolved;
                    ssh.config_notes = notes;
                }
            });
        }
        Ok(selected)
    }

    /// Discovers the record over the attempt's backend. A configuration refusal of the
    /// discovery purpose only (`Match command`, `Match sessiontype`) ends like the tunnel
    /// purpose's refusal in [`Self::choose`]: [`ConnectError::Backend`] with the entry's notes,
    /// not a retried discovery failure. A cancel comes before it ([`discovery_error`]).
    fn discover(
        &self,
        selected: &SelectedBackend,
        target: &SshTarget,
        cancel: &AttemptCancel,
        entry: Option<&EntryRef>,
    ) -> Result<(ConnectionRecord, Discovered<ParsedRecord>), ConnectError> {
        let _scope = cancel.ssh_cancel().scope();
        let discovered = self
            .connector
            .discover_remote_port(
                selected,
                target,
                self.mode,
                &self.discovery,
                ConnectionRecord::parse,
            )
            .map_err(|e| discovery_error(e, cancel.is_cancelled(), entry))?;
        match &discovered.value {
            ParsedRecord::Record(record) => Ok((record.clone(), discovered)),
            // No token: none of the v2 purposes can be opened, so nothing is connected.
            ParsedRecord::LegacyPort(_) => Err(ConnectError::PeerTooOld {
                evidence: TooOldEvidence::PortOnlyDiscovery,
            }),
        }
    }

    /// Starts the tunnel over the attempt's backend to the target the port discovery reached:
    /// a tunnel that would reach another target ends with [`ConnectError::TargetMismatch`]
    /// before it starts.
    fn establish(
        &self,
        selected: &SelectedBackend,
        target: &SshTarget,
        discovered: &Discovered<ParsedRecord>,
        remote_port: u16,
        cancel: &AttemptCancel,
    ) -> Result<SshTunnel, ConnectError> {
        let expected = self
            .connector
            .discovery_target(selected, target, discovered)
            .map_err(|e| ConnectError::Tunnel(TunnelError::Backend(e)))?;
        self.open_tunnel(selected, target, remote_port, expected.as_ref(), cancel)
    }

    /// Opens the tunnel under the attempt's cancel: it reaches the tunnel's session open, also
    /// while the local network check is waited for (docs/design/mobile.md "직접 LAN 연결").
    fn open_tunnel(
        &self,
        selected: &SelectedBackend,
        target: &SshTarget,
        remote_port: u16,
        expected: Option<&tasty_net_ssh::EffectiveTarget>,
        cancel: &AttemptCancel,
    ) -> Result<SshTunnel, ConnectError> {
        let _scope = cancel.ssh_cancel().scope();
        self.connector
            .tunnel(selected, target, remote_port, expected)
            .map_err(|e| match e {
                TunnelError::TargetMismatch { discovery, tunnel } => {
                    ConnectError::TargetMismatch { discovery, tunnel }
                }
                // A local network error is not a tunnel that failed: it is not retried.
                TunnelError::Backend(
                    error @ (SshBackendError::LocalNetworkDenied { .. }
                    | SshBackendError::LocalNetworkBlocked { .. }),
                ) => ConnectError::Backend(error),
                other => ConnectError::Tunnel(other),
            })
    }

    /// Compares the target the port discovery reached with the one the shared tunnel `hold`
    /// was opened to (its resolution when it opened), before the tunnel is reused and the
    /// record's token is sent through it: the same shared key can be resolved to another
    /// target later (a configuration that changed, `Match exec`). A different one ends with
    /// [`ConnectError::TargetMismatch`] (docs/design/ssh-backends.md "포트 발견과 터널의 대상
    /// 일치").
    fn check_reuse(
        &self,
        selected: &SelectedBackend,
        target: &SshTarget,
        discovered: &Discovered<ParsedRecord>,
        hold: &TunnelHold,
    ) -> Result<(), ConnectError> {
        let expected = self
            .connector
            .discovery_target(selected, target, discovered)
            .map_err(|e| ConnectError::Tunnel(TunnelError::Backend(e)))?;
        // A tunnel of the same key was opened with a discovery target of the same backend, so
        // both sides have one when a backend is built.
        match (expected, hold.tunnel.effective_target()) {
            (Some(discovery), Some(tunnel)) if discovery != *tunnel => {
                Err(ConnectError::TargetMismatch {
                    discovery: Box::new(discovery),
                    tunnel: Box::new(tunnel.clone()),
                })
            }
            _ => Ok(()),
        }
    }

    /// The published tunnel for `key`, if it still runs.
    fn shared_tunnel(&self, key: &TunnelKey) -> Option<Arc<TunnelHold>> {
        let found = {
            let mut published = lock(&self.published);
            published.retain(|_, t| t.strong_count() > 0);
            published.get(key).and_then(Weak::upgrade)
        };
        // A dead tunnel's hold is let go after the lock, as in `live_tunnels`.
        #[cfg(feature = "p2p")]
        let found = found.filter(|hold| !hold.retired());
        found.filter(|t| t.tunnel.is_alive())
    }

    /// The entry of a new attempt: the redialer's, or a new one (`reconnecting` when
    /// `options` names the previous entry).
    fn start_entry(&self, target: &SshTarget, options: &ConnectOptions) -> Option<EntryRef> {
        let segments = vec![Segment {
            name: "ssh",
            local: None,
            remote: Some(ssh_target_text(target)),
        }];
        let via = Via::Ssh {
            target: ssh_target_text(target),
            remote_port: None,
        };
        let applied = self.applied(target);
        if let Some(pending) = &options.pending {
            pending.update(|info| {
                info.home = options.home;
                // The redialer's entry may show another transport's path (a P2P attempt's
                // before this one): an SSH attempt is on an SSH path, the forward one until
                // a holder or its first link says.
                if !matches!(info.path, PathKind::SshForward | PathKind::SshRoleReversed) {
                    info.path = PathKind::SshForward;
                }
                info.local_side = Side::Dialer;
                info.segments = segments;
                info.via = via;
                put_applied(&mut info.applied, applied);
            });
            if let Some(holder) = options.holder {
                pending.choose_path(holder);
            }
            pending.phase(Phase::PortDiscovery);
            return Some(pending.clone());
        }
        let table = self.connections.as_ref()?;
        let path = match options.holder {
            Some(Holder::Acceptor) => PathKind::SshRoleReversed,
            _ => PathKind::SshForward,
        };
        let state = match options.previous {
            Some(_) => ConnectionState::Reconnecting,
            None => ConnectionState::Connecting,
        };
        Some(table.open(NewEntry {
            home: options.home,
            previous: options.previous,
            parent: None,
            peer: ConnectionPeer {
                name: options.name.clone(),
                ..ConnectionPeer::default()
            },
            path,
            local_side: Side::Dialer,
            segments,
            via,
            state,
            phase: Some(Phase::PortDiscovery),
            held: false,
            path_fixed: options.holder.is_some(),
        }))
        .inspect(|entry| entry.update(|info| put_applied(&mut info.applied, applied)))
    }

    /// Discovers the record, reuses or starts the tunnel, and opens the channel.
    fn connect_on(
        &self,
        target: &SshTarget,
        cancel: &AttemptCancel,
        options: &ConnectOptions,
        entry: Option<&EntryRef>,
    ) -> Result<Connection, ConnectError> {
        let selected = self.choose(target, entry)?;
        let (record, discovered) = self.discover(&selected, target, cancel, entry)?;
        if let Some(entry) = entry {
            note_record(entry, &record);
        }
        let key = TunnelKey::new(target, &record, &selected);
        let mut joined = None;
        let (hold, owned) = match self.shared_tunnel(&key) {
            Some(hold) => {
                self.check_reuse(&selected, target, &discovered, &hold)?;
                if let Some(shared) = &hold.entry
                    && options.home
                {
                    shared.update(|i| i.home = true);
                }
                if let Some(entry) = entry {
                    match (
                        &hold.entry,
                        options.previous.is_some() || options.pending.is_some(),
                    ) {
                        // A reconnection stays visible: once its handshake on the shared
                        // tunnel succeeds it ends naming the entry it joined; until then it
                        // stays `reconnecting`.
                        (Some(shared), true) => {
                            let ssh = hold.ssh.clone();
                            let applied = hold.applied.clone();
                            entry.update(|info| {
                                info.ssh = Some(ssh);
                                put_applied(&mut info.applied, applied);
                            });
                            joined = Some(Joined::new(entry.clone(), shared.id()));
                        }
                        _ => entry.remove(),
                    }
                }
                (hold, None)
            }
            None => {
                if cancel.is_cancelled() {
                    return Err(ConnectError::Cancelled);
                }
                if let Some(entry) = entry {
                    entry.phase(Phase::Tunnel);
                }
                let established =
                    self.establish(&selected, target, &discovered, record.port, cancel);
                if cancel.is_cancelled() {
                    if let Ok(tunnel) = established {
                        OwnedTunnel(Arc::new(tunnel)).cancel();
                    }
                    return Err(ConnectError::Cancelled);
                }
                let tunnel = Arc::new(established?);
                if let Some(entry) = entry {
                    entry.update(|info| {
                        if let Some(ssh) = &mut info.ssh {
                            ssh.session_id = tunnel.session_id();
                            if let Some(resolved) = tunnel.resolved() {
                                ssh.resolved = Some(resolved.clone());
                                ssh.config_notes = tunnel.config_notes().to_vec();
                            }
                        }
                        info.segments.insert(
                            0,
                            Segment {
                                name: LOCAL_FORWARD,
                                local: Some(loopback(tunnel.local_port())),
                                remote: None,
                            },
                        );
                    });
                    entry.phase(Phase::Handshake);
                }
                let hold = Arc::new(TunnelHold {
                    #[cfg(feature = "p2p")]
                    retired: AtomicBool::new(false),
                    #[cfg(feature = "p2p")]
                    published: self.published.clone(),
                    applied: self.applied(target),
                    ssh: tunnel_info(&selected, &tunnel),
                    tunnel: Arc::clone(&tunnel),
                    entry: entry.cloned(),
                    local_connect_timeout: self.local_connect_timeout(),
                    exit_grace: self.tunnel_exit_grace(),
                    exit_poll: self.tunnel_exit_poll(),
                });
                #[cfg(feature = "p2p")]
                if let Some(entry) = entry {
                    entry.register_tunnel(&hold);
                }
                // A cancel from here on finds the tunnel registered, or is refused by the
                // registration, which reaps it.
                let registration = cancel
                    .register(Arc::new(OwnedTunnel(tunnel)))
                    .map_err(|_| ConnectError::Cancelled)?;
                (hold, Some(registration))
            }
        };
        let channel = open_through(&hold, cancel).inspect_err(|error| {
            // Noted before the hold drops and ends the entry with it.
            if let Some(entry) = entry {
                entry.note_cause(Cause::of_connect(error));
            }
        })?;
        let channel = match &joined {
            Some(joined) => {
                // The channel on the shared tunnel is open: the reconnection is in its
                // handshake now, as a new tunnel's is.
                joined.pending.phase(Phase::Handshake);
                channel.with_joined(joined.clone())
            }
            None => channel,
        };
        Ok(Connection {
            channel,
            endpoint: Endpoint::new(Arc::new(SshEndpoint {
                hold,
                key,
                token: record.token,
                published: Arc::clone(&self.published),
                owned: Mutex::new(owned),
                _joined: joined.map(JoinGuard),
            })),
        })
    }
}

/// Puts what port discovery found on the attempt's entry: the remote port and the record's
/// instance ID, not yet verified (the handshake confirms it). The instance ID is shown with
/// the record's token masked (docs/design/transport.md "상대 글의 비밀 가림"): the list keeps
/// it when the handshake fails. The tunnel key keeps the record as it is.
fn note_record(entry: &EntryRef, record: &ConnectionRecord) {
    let instance_id =
        Secrets::of_auth(&DialAuth::Token(record.token.clone())).text(&record.instance_id);
    entry.update(|info| {
        if let Via::Ssh { remote_port, .. } = &mut info.via {
            *remote_port = Some(record.port);
        }
        info.peer.instance_id = Some(instance_id);
        info.peer.instance_verified = false;
        info.segments.push(Segment {
            name: "remote_listener",
            local: None,
            remote: Some(loopback(record.port)),
        });
    });
}

/// A tunnel the attempt owns until it is published: cancelling the attempt reaps it.
struct OwnedTunnel(Arc<SshTunnel>);

impl Cancellable for OwnedTunnel {
    fn cancel(&self) {
        if let Err(error) = self.0.terminate_and_reap() {
            tracing::debug!(error = %crate::secrets::logged_io(&error), "reaping a cancelled SSH tunnel failed");
        }
    }
}

/// The error of a channel to a tunnel that ended.
fn tunnel_gone() -> ConnectError {
    ConnectError::Io(io::Error::new(
        io::ErrorKind::NotConnected,
        "the SSH tunnel is gone",
    ))
}

/// Opens one loopback TCP channel through `tunnel`. The listener verdict is taken right
/// before connecting, so it judges only this channel, and names the connection before it is
/// made: the socket is bound to a loopback port first and the verdict names that address
/// (docs/design/ssh-backends.md "리스너 판정"). A cancel that arrived by the time the connect
/// returns wins over its result: the socket is closed and `Cancelled` returned. A cancel after
/// that reaches the channel when the handshake registers it.
fn open_through(
    hold: &Arc<TunnelHold>,
    cancel: &AttemptCancel,
) -> Result<RawChannel, ConnectError> {
    let tunnel = &hold.tunnel;
    let verdict = tunnel.listener_verdict();
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, tunnel.local_port()));
    let (socket, bound) = bind_loopback().map_err(ConnectError::Io)?;
    // The verdict names this connection before the tunnel can accept it, so a refusal code is
    // only of this channel.
    let named = bound.map(|bound| (bound, verdict.clone().for_local(bound)));
    // A zero timeout is refused by the socket API: the smallest one is used instead.
    let connected = socket.connect_timeout(
        &addr.into(),
        hold.local_connect_timeout.max(SMALLEST_TIMEOUT),
    );
    if cancel.is_cancelled() {
        return Err(ConnectError::Cancelled);
    }
    connected
        .or_else(|error| made_anyway(&socket, error))
        .map_err(ConnectError::Io)?;
    // A tunnel that ended no longer holds its local port, and another process may have taken
    // it and accepted this connection. Nothing is sent before this check; the socket closes
    // with the error. The check stops most connections to an ended tunnel, not all: ssh closes
    // its listener before it exits (and the embedded backend's accept task drops its listener
    // before it counts as finished), so in the short time between the freed port and the end
    // being visible, another user of the same OS that binds the port right then gets a
    // connection that passes this check.
    if !tunnel.is_alive() {
        return Err(tunnel_gone());
    }
    let stream = TcpStream::from(socket);
    let local = stream.local_addr();
    // Connected from another address than the one bound (not expected on any OS): the named
    // verdict would wait for a connection that never comes, so the channel keeps the verdict
    // that names none.
    let verdict = match (named, &local) {
        (Some((bound, named)), Ok(local)) if bound == *local => named,
        _ => {
            tracing::debug!(?bound, ?local, "the channel's verdict names no connection");
            verdict
        }
    };
    let channel = RawChannel::from_tcp_as(stream, TransportKind::Ssh).map_err(ConnectError::Io)?;
    let channel = channel.with_verdict(verdict);
    let channel = match &hold.entry {
        Some(entry) => {
            let channel = match local {
                Ok(local) => {
                    let listed = ForwardedChannel::open(entry, local);
                    channel.wrap_control(|inner| Arc::new(ForwardedControl { inner, listed }))
                }
                Err(error) => {
                    tracing::debug!(error = %crate::secrets::logged_io(&error), "no local address for a channel through the tunnel");
                    channel
                }
            };
            entry.channel_opened(&channel.control());
            channel.with_entry(entry.clone())
        }
        None => channel,
    };
    let held = ChannelOnTunnel {
        hold: Arc::clone(hold),
        control: Arc::downgrade(&channel.control()),
    };
    Ok(channel.keep_alive(Arc::new(held) as Arc<dyn std::any::Any + Send + Sync>))
}

/// Takes a connect that returned `error` as made when the socket has a peer anyway, so the
/// channel goes on and its end reaches the handshake like any other closed channel (and with it
/// the listener verdict, docs/design/ssh-backends.md "리스너 판정"). This happens on macOS when
/// the tunnel accepts the connection and closes it before the connect's wait looks: the poll
/// reports a hang-up with no socket error, which socket2 0.6.5 (`sys/unix.rs` `poll_connect`)
/// returns as an error ("no error set after POLLHUP"). A socket with no peer keeps the error.
/// What this covers is the observed close (a FIN the socket reads as its end): a reset that
/// cleared the peer before the check leaves no peer, so the connect's error goes out as it was.
/// A timed-out connect that was made right after its wait also goes on: the timeout bounds the
/// wait, and a connection made by then is used.
fn made_anyway(socket: &socket2::Socket, error: io::Error) -> io::Result<()> {
    match socket.peer_addr() {
        Ok(_) => {
            tracing::debug!(error = %crate::secrets::logged_io(&error), "the connect reported an error, but the channel's socket has a peer");
            Ok(())
        }
        Err(_) => Err(error),
    }
}

/// A TCP socket bound to a loopback port the OS picks, and the address it got (`None` if the OS
/// does not tell it).
fn bind_loopback() -> io::Result<(socket2::Socket, Option<SocketAddr>)> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, u16::MIN)).into())?;
    let bound = socket.local_addr()?.as_socket();
    Ok((socket, bound))
}

/// One channel's hold on its tunnel, dropped with the channel's last half: the tunnel's entry
/// learns which channel gave the tunnel up last ([`EntryRef::channel_released`]), so a live
/// tunnel's entry takes the cause of that channel's link.
struct ChannelOnTunnel {
    hold: Arc<TunnelHold>,
    control: Weak<dyn ChannelControl>,
}

impl Drop for ChannelOnTunnel {
    fn drop(&mut self) {
        if let Some(entry) = &self.hold.entry {
            entry.channel_released(&self.control);
        }
    }
}

/// The name of the segment between the local forwarding end and the channels opened on it.
const LOCAL_FORWARD: &str = "local_forward";

/// A channel open on the tunnel's forwarding end: its local address is listed on the
/// entry's `local_forward` segment until its socket is closed both ways or the channel goes.
struct ForwardedChannel {
    entry: EntryRef,
    addr: Mutex<Option<String>>,
}

impl ForwardedChannel {
    fn open(entry: &EntryRef, local: SocketAddr) -> Self {
        let addr = local.to_string();
        entry.update(|info| forwarded(info, |list| list.push(addr.clone())));
        Self {
            entry: entry.clone(),
            addr: Mutex::new(Some(addr)),
        }
    }

    /// Takes the address off the list (once).
    fn unlist(&self) {
        let Some(addr) = lock(&self.addr).take() else {
            return;
        };
        self.entry.update(|info| {
            forwarded(info, |list| {
                if let Some(at) = list.iter().position(|a| *a == addr) {
                    list.remove(at);
                }
            });
        });
    }
}

impl Drop for ForwardedChannel {
    fn drop(&mut self) {
        self.unlist();
    }
}

/// The control of a channel through the forwarding end. Closing the socket both ways (a
/// forced close, the parent link's end, a drain cap that ran out) takes the channel off the
/// `local_forward` list at once, though the consumer may still hold its halves.
struct ForwardedControl {
    inner: Arc<dyn ChannelControl>,
    listed: ForwardedChannel,
}

impl ChannelControl for ForwardedControl {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.inner.shutdown_write()
    }

    fn shutdown_and_wake(&self) -> io::Result<()> {
        self.listed.unlist();
        self.inner.shutdown_and_wake()
    }
    #[cfg(feature = "p2p")]
    fn close_reason(&self) -> Option<crate::reject::P2pCloseReason> {
        self.inner.close_reason()
    }
}

/// Changes the channel addresses on the `local_forward` segment of `info`: its remote side
/// lists them, joined with [`FORWARDED_SEPARATOR`], or is empty without channels.
fn forwarded(info: &mut ConnectionInfo, change: impl FnOnce(&mut Vec<String>)) {
    let Some(segment) = info.segments.iter_mut().find(|s| s.name == LOCAL_FORWARD) else {
        return;
    };
    let mut list: Vec<String> = segment
        .remote
        .as_deref()
        .map(|r| r.split(FORWARDED_SEPARATOR).map(String::from).collect())
        .unwrap_or_default();
    change(&mut list);
    segment.remote = (!list.is_empty()).then(|| list.join(FORWARDED_SEPARATOR));
}

/// Between two channel addresses on the `local_forward` segment.
pub const FORWARDED_SEPARATOR: &str = ", ";

impl Transport for SshTransport {
    type Target = SshTarget;

    /// Discovers the record, reuses or starts the tunnel, and opens the channel. Discovery
    /// stops on cancellation at once; starting a new tunnel blocks until it is ready or fails
    /// (a few seconds). A cancel that arrived meanwhile then wins whichever way the start
    /// went: a started tunnel is reaped and the call returns `Cancelled`.
    fn connect(
        &self,
        target: &SshTarget,
        cancel: &AttemptCancel,
    ) -> Result<Connection, ConnectError> {
        self.connect_with(target, cancel, &ConnectOptions::new())
    }

    /// [`Transport::connect`] whose table entry follows `options`: it reconnects
    /// `options`' previous entry, carries its display name, and takes its path from its
    /// holder (`ssh_role_reversed` for [`Holder::Acceptor`], else `ssh_forward`).
    fn connect_with(
        &self,
        target: &SshTarget,
        cancel: &AttemptCancel,
        options: &ConnectOptions,
    ) -> Result<Connection, ConnectError> {
        if cancel.is_cancelled() {
            return Err(ConnectError::Cancelled);
        }
        let entry = self.start_entry(target, options);
        let connected = self.connect_on(target, cancel, options, entry.as_ref());
        if let (Err(error), Some(entry)) = (&connected, &entry) {
            entry.end(Cause::of_connect(error));
        }
        connected
    }
}

/// The selection and session a tunnel was opened with, as the attempt that opened it records
/// them ([`SshTransport::connect_on`]).
fn tunnel_info(selected: &SelectedBackend, tunnel: &SshTunnel) -> SshEntryInfo {
    SshEntryInfo {
        backend: selected.clone(),
        resolved: tunnel.resolved().cloned(),
        config_notes: tunnel.config_notes().to_vec(),
        session_id: tunnel.session_id(),
    }
}

/// The error of a failed port discovery. A cancel comes first, even when the lookup ended on a
/// configuration refusal while the cancel was being set: the attempt was stopped, and a stopped
/// attempt is not shown as refused. A refusal of the discovery purpose only (`Match command`,
/// `Match sessiontype`) ends like the tunnel purpose's refusal in [`SshTransport::choose`]:
/// [`ConnectError::Backend`] with the entry's notes, not a retried discovery failure. So does a
/// local network error (`SshBackendError::LocalNetworkDenied`, `LocalNetworkBlocked`).
fn discovery_error(
    e: PortDiscoveryError,
    cancelled: bool,
    entry: Option<&EntryRef>,
) -> ConnectError {
    if e.kind() == PortDiscoveryFailureKind::Cancelled || cancelled {
        return ConnectError::Cancelled;
    }
    // The application's local network check refused the connection, or Android blocked it:
    // not a retried discovery failure either.
    if let Some(error) = e.local_network() {
        return ConnectError::Backend(error.clone());
    }
    let Some(refusal) = e.config_refused() else {
        return ConnectError::Discovery(e);
    };
    if let (Some(entry), SshBackendError::ConfigRefused { notes, .. }) = (entry, refusal) {
        let notes = notes.clone();
        entry.update(|info| {
            if let Some(ssh) = &mut info.ssh {
                ssh.config_notes = notes;
            }
        });
    }
    ConnectError::Backend(refusal.clone())
}

/// The endpoint one discovery and tunnel reached.
struct SshEndpoint {
    hold: Arc<TunnelHold>,
    key: TunnelKey,
    token: tasty_net_identity::ConnectionToken,
    published: Published,
    /// The attempt's hold on a new tunnel, released when the tunnel is published.
    owned: Mutex<Option<Registration>>,
    /// A reconnection waiting on a shared tunnel, ended if the attempt is dropped unfinished.
    _joined: Option<JoinGuard>,
}

impl EndpointHandle for SshEndpoint {
    fn connect_more(&self, cancel: &AttemptCancel) -> Result<RawChannel, ConnectError> {
        if cancel.is_cancelled() {
            return Err(ConnectError::Cancelled);
        }
        if !self.hold.tunnel.is_alive() {
            return Err(tunnel_gone());
        }
        open_through(&self.hold, cancel)
    }

    fn auth(&self) -> Option<DialAuth> {
        Some(DialAuth::Token(self.token.clone()))
    }

    fn publish(&self) -> Result<(), HandshakeError> {
        // Only a new tunnel needs publishing. A cancel that came first wins
        // over retirement, which also applies to joins on a shared tunnel.
        let published = if let Some(owned) = lock(&self.owned).take() {
            owned.release().map_err(|_| HandshakeError::Cancelled)?;
            Some(lock(&self.published))
        } else {
            None
        };
        #[cfg(feature = "p2p")]
        if self.hold.retired() {
            return Err(HandshakeError::Connect(tunnel_gone()));
        }
        if let Some(mut published) = published {
            published.insert(self.key.clone(), Arc::downgrade(&self.hold));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tasty_net_identity::DeviceKey;

    use super::*;
    use crate::connection_table::ConnectionEvent;
    use crate::end::{EndReason, LinkCloser};
    use crate::link::{LinkTimeouts, PeerInfo};
    use crate::link_id::LinkId;
    use crate::memory::memory_channel_pair;
    use crate::role::Holder;
    use crate::transport::TransportKind;

    /// A record that names its instance with its token (in hex, any letter case) does not
    /// get the token into the list: the entry and its events show it masked, also after the
    /// handshake was refused and the entry kept the record's instance ID.
    #[test]
    fn a_record_that_names_its_instance_with_its_token_is_shown_masked() {
        let table = ConnectionTable::default();
        let entry = tunnel_entry(&table);
        let token = tasty_net_identity::ConnectionToken::issue().expect("token");
        let hex = token.expose_hex().to_ascii_lowercase();
        let record = ConnectionRecord {
            port: 4100,
            token,
            instance_id: format!("peer {}", hex.to_uppercase()),
        };
        note_record(&entry, &record);
        entry.end(Cause::of_handshake(
            &crate::reject::HandshakeError::Rejected {
                reason: crate::reject::RejectReason::Busy,
                error: "busy".into(),
                ext: None,
            },
        ));
        let info = table
            .connection(entry.id())
            .expect("the ended entry is kept");
        assert_eq!(info.state, ConnectionState::Disconnected);
        assert_eq!(info.peer.instance_id.as_deref(), Some("peer [token]"));
        assert!(!info.peer.instance_verified);
        let texts = format!("{info:?} {:?}", table.events());
        assert!(!texts.to_ascii_lowercase().contains(&hex), "{texts}");
    }

    /// A tunnel's entry, as [`SshTransport`] opens it.
    fn tunnel_entry(table: &ConnectionTable) -> EntryRef {
        table.open(NewEntry {
            home: false,
            previous: None,
            parent: None,
            peer: ConnectionPeer::default(),
            path: PathKind::SshForward,
            local_side: Side::Dialer,
            segments: Vec::new(),
            via: Via::Ssh {
                target: "peer".into(),
                remote_port: Some(1),
            },
            state: ConnectionState::Connecting,
            phase: Some(Phase::PortDiscovery),
            held: false,
            path_fixed: true,
        })
    }

    /// A link numbered `n` stands on the tunnel's `entry` through a channel of the tunnel, as
    /// [`open_through`] and the dialing handshake leave it: its closer and its channel's
    /// control, whose hold on the tunnel the test gives up ([`release`]).
    fn link(entry: &EntryRef, n: u8) -> (LinkCloser, Arc<dyn ChannelControl>) {
        let (channel, _peer) = memory_channel_pair();
        let control = channel.control();
        entry.channel_opened(&control);
        let closer = LinkCloser::new(Arc::clone(&control));
        let peer = PeerInfo {
            device_id: DeviceKey::from_seed([1; 32]).id(),
            instance_id: "peer".into(),
            holder: Some(Holder::Dialer),
            caps: Vec::new(),
            transport: TransportKind::Ssh,
            local_side: Side::Dialer,
            shown: None,
        };
        let link_id = LinkId::of_credential(&[n; 32]);
        entry.link_up(&peer, link_id, &closer, &LinkTimeouts::default());
        entry.note_end_of(&closer, link_id);
        (closer, control)
    }

    /// The channel of `control` gives up its hold on the tunnel ([`ChannelOnTunnel`]).
    fn release(entry: &EntryRef, control: &Arc<dyn ChannelControl>) {
        entry.channel_released(&Arc::downgrade(control));
    }

    /// The entry's last cause, the cause of the transition that ended it and the event of
    /// that transition (exactly one).
    fn ended(table: &ConnectionTable, entry: &EntryRef) -> [Option<Cause>; 3] {
        let info = table
            .connection(entry.id())
            .expect("the ended entry is kept");
        assert_eq!(info.state, ConnectionState::Disconnected, "{info:#?}");
        let history = info.history.last().and_then(|h| h.cause.clone());
        let events: Vec<_> = table
            .events()
            .into_iter()
            .filter_map(|event| match event {
                ConnectionEvent::Transition { entry: at, .. }
                    if at.state == ConnectionState::Disconnected =>
                {
                    Some(at.cause)
                }
                _ => None,
            })
            .collect();
        assert_eq!(events.len(), 1, "{events:?}");
        [
            info.last_cause,
            history,
            events.into_iter().next().flatten(),
        ]
    }

    /// The last hold of the tunnel goes ([`TunnelHold`]'s drop), `alive` if it still runs.
    fn tunnel_gone(entry: &EntryRef, alive: bool) {
        entry.end_by(|state, recorded| tunnel_end(alive, state, recorded));
    }

    #[cfg(all(unix, feature = "system-ssh", feature = "p2p"))]
    mod redial {
        use super::*;
        use crate::AppEvent;
        use crate::ssh::ended_tunnel_tests::fake_hold;

        fn pending(table: &ConnectionTable) -> EntryRef {
            let entry = tunnel_entry(table);
            entry.hold(true, None);
            entry.transition(ConnectionState::Reconnecting, Some(Phase::Handshake), None);
            entry
        }

        fn attempt(entry: &EntryRef, cancel: &AttemptCancel) -> SshEndpoint {
            let hold = fake_hold(Some(entry.clone()));
            entry.register_tunnel(&hold);
            let owned = cancel
                .register(Arc::new(OwnedTunnel(hold.tunnel.clone())))
                .expect("register tunnel");
            let record = ConnectionRecord {
                port: 4100,
                token: tasty_net_identity::ConnectionToken::issue().expect("token"),
                instance_id: "peer".into(),
            };
            SshEndpoint {
                key: TunnelKey::new(
                    &SshTarget::parse("fake-host"),
                    &record,
                    hold.tunnel.backend(),
                ),
                token: record.token,
                published: hold.published.clone(),
                hold,
                owned: Mutex::new(Some(owned)),
                _joined: None,
            }
        }

        #[test]
        fn retirement_after_publish_ends_the_pending_entry_at_link_up() {
            let table = ConnectionTable::default();
            let entry = pending(&table);
            let cancel = AttemptCancel::new();
            let endpoint = attempt(&entry, &cancel);
            endpoint.publish().expect("publish");
            table.app_event(AppEvent::NetworkChanged);
            let (closer, control) = link(&entry, 1);
            assert_eq!(
                entry.status(),
                Some((ConnectionState::Disconnected, Some(Cause::NetworkChanged)))
            );
            closer.force_close(EndReason::Lost);
            release(&entry, &control);
            drop(endpoint);
            assert_eq!(
                ended(&table, &entry),
                [const { Some(Cause::NetworkChanged) }; 3]
            );
        }

        #[test]
        fn a_replacement_tunnel_connects_on_the_same_pending_entry() {
            let table = ConnectionTable::default();
            let entry = pending(&table);
            let cancel = AttemptCancel::new();
            let old = attempt(&entry, &cancel);
            table.app_event(AppEvent::NetworkChanged);
            assert!(old.publish().is_err());
            let new = attempt(&entry, &cancel);
            new.publish().expect("publish replacement");
            let (_closer, _control) = link(&entry, 1);
            drop(old);
            assert_eq!(entry.status(), Some((ConnectionState::Connected, None)));
        }
    }

    /// Two links one after another on one shared tunnel: the first is closed here, then the
    /// second is lost on another thread (a cloned closer) while its channel gives up the last
    /// hold of the tunnel (`alive` if the tunnel still runs), the second link's end hook
    /// before the tunnel's end or after it (`hook_first`).
    fn after_two_links(alive: bool, hook_first: bool) -> [Option<Cause>; 3] {
        let table = ConnectionTable::default();
        let entry = tunnel_entry(&table);
        let (first, first_channel) = link(&entry, 7);
        first.force_close(EndReason::Forced);
        release(&entry, &first_channel);
        let (second, second_channel) = link(&entry, 8);
        if hook_first {
            second.force_close(EndReason::Lost);
            release(&entry, &second_channel);
            tunnel_gone(&entry, alive);
        } else {
            release(&entry, &second_channel);
            tunnel_gone(&entry, alive);
            second.force_close(EndReason::Lost);
        }
        ended(&table, &entry)
    }

    /// A live tunnel's entry ends with the cause of the link whose channel gave up the last
    /// hold (`lost`), not the first link's (`closed_here`) it still showed; a tunnel that
    /// exited names the end (`tunnel_exited`). Both whichever of that link's end hook and the
    /// tunnel's end comes first, in the entry, its history and its events alike.
    #[test]
    fn a_shared_tunnel_ends_with_its_last_link_cause_whichever_comes_first() {
        for (alive, want) in [(true, Cause::Lost), (false, Cause::TunnelExited)] {
            for hook_first in [true, false] {
                let want = Some(want.clone());
                assert_eq!(
                    after_two_links(alive, hook_first),
                    [want.clone(), want.clone(), want],
                    "alive {alive}, hook first {hook_first}"
                );
            }
        }
    }

    /// Two links open at once on one live tunnel: the first ends normally while the consumer
    /// keeps its channel, the second is then lost and its channel goes, and the first link's
    /// channel gives up the last hold. The entry ends with the first link's `ended`, the link
    /// that gave the tunnel up last, not the second one that ended last.
    #[test]
    fn the_link_that_gives_up_the_tunnel_last_names_the_end() {
        let table = ConnectionTable::default();
        let entry = tunnel_entry(&table);
        let (first, first_channel) = link(&entry, 7);
        let (second, second_channel) = link(&entry, 8);
        first.end_normally();
        second.force_close(EndReason::Lost);
        release(&entry, &second_channel);
        assert_eq!(
            table.connection(entry.id()).expect("the entry").state,
            ConnectionState::Connected
        );
        release(&entry, &first_channel);
        tunnel_gone(&entry, true);
        let want = Some(Cause::Ended);
        assert_eq!(ended(&table, &entry), [want.clone(), want.clone(), want]);
    }

    /// A consumer's bulk guard whose drop waits for the test, telling it when the drop began.
    struct HeldGuard {
        began: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }

    impl Drop for HeldGuard {
        fn drop(&mut self) {
            // A test that went no longer waits for either.
            let _began = self.began.send(());
            let _released = self.release.recv();
        }
    }

    /// Two links and a request channel of no link on one live tunnel, a bulk guard under the
    /// first link. The first is closed here and its channel goes while its end hooks wait
    /// behind the guard; the second is lost (its end noted) and its channel goes; the request
    /// channel gives up the last hold and the tunnel's end comes. A request channel is no
    /// link: the entry ends with the cause of the link whose channel gave up its hold last,
    /// the second's `lost`.
    #[test]
    fn a_request_channel_that_gives_up_the_tunnel_last_leaves_the_last_link_cause() {
        let table = ConnectionTable::default();
        let entry = tunnel_entry(&table);
        let (first, first_channel) = link(&entry, 7);
        let (second, second_channel) = link(&entry, 8);
        let (request, _peer) = memory_channel_pair();
        let request = request.control();
        entry.channel_opened(&request);
        let (began, began_rx) = std::sync::mpsc::channel();
        let (let_go, release_rx) = std::sync::mpsc::channel();
        let guard: Arc<crate::end::GuardSlot> = Arc::new(Mutex::new(Some(Box::new(HeldGuard {
            began,
            release: release_rx,
        }))));
        first.adopt_guard(&guard);
        let closing = {
            let first = first.clone();
            std::thread::spawn(move || {
                let _guard = guard;
                first.force_close(EndReason::Forced);
            })
        };
        began_rx.recv().expect("the guard's drop began");
        release(&entry, &first_channel);
        second.force_close(EndReason::Lost);
        release(&entry, &second_channel);
        release(&entry, &request);
        tunnel_gone(&entry, true);
        let_go.send(()).expect("the guard waits");
        closing.join().expect("the first link's close");
        let want = Some(Cause::Lost);
        assert_eq!(ended(&table, &entry), [want.clone(), want.clone(), want]);
    }

    /// A zero `ssh_transport.tunnel_exit_poll` looks every millisecond, not without a pause:
    /// over a 50 ms grace the child is asked about 50 times, not thousands.
    #[test]
    fn a_zero_exit_poll_does_not_spin() {
        let mut asked = 0_u32;
        let started = Instant::now();
        let dead = seen_dead_within(
            || {
                asked += 1;
                false
            },
            Duration::from_millis(50),
            Duration::ZERO,
        );
        assert!(!dead);
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(asked <= 60, "asked {asked} times in 50 ms");
    }

    /// A grace too long to wait out is cut to the longest one: the wait for a child that does
    /// not exit ends after it.
    #[test]
    fn an_endless_exit_grace_waits_the_longest_one() {
        let started = Instant::now();
        let dead = seen_dead_within(|| false, Duration::MAX, Duration::from_millis(100));
        let waited = started.elapsed();
        assert!(!dead);
        let longest = crate::settings::LONGEST_TUNNEL_EXIT_GRACE;
        assert!(waited >= longest, "{waited:?}");
        assert!(waited < longest * 2, "{waited:?}");
    }
}

/// Needs the system backend: it is the choice whose executable can differ.
#[cfg(all(test, feature = "system-ssh"))]
mod tunnel_key_tests {
    use tasty_net_identity::ConnectionToken;
    use tasty_net_ssh::SshSettings;

    use super::*;

    fn record() -> ConnectionRecord {
        ConnectionRecord {
            port: 4100,
            token: ConnectionToken::issue().expect("token"),
            instance_id: "instance".into(),
        }
    }

    fn key(connector: &SshConnector) -> TunnelKey {
        let target = SshTarget::parse("h.example");
        let selected = connector.select(&target).expect("a backend");
        TunnelKey::new(&target, &record(), &selected)
    }

    /// The system backend running the file `program`.
    fn system(program: &Path) -> SshConnector {
        let mut settings = SshSettings::new();
        settings.set_text("ssh.backend", "system").expect("backend");
        SshConnector::new(settings).with_launcher(SshLauncher::new(program))
    }

    /// A file the system backend can choose.
    fn program(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, "").expect("program");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("mode");
        }
        path
    }

    /// Two targets that differ only in their memory keys do not share a tunnel; the same key,
    /// made again from the same bytes, does.
    #[cfg(feature = "embedded-ssh")]
    #[test]
    fn targets_with_other_memory_keys_get_other_tunnels() {
        use russh::keys::ssh_key::LineEnding;
        use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
        let mut settings = SshSettings::new();
        settings
            .set_text("ssh.backend", "embedded")
            .expect("backend");
        let connector = SshConnector::new(settings);
        let key = |seed: Option<u8>| {
            let mut target = SshTarget::parse("h.example");
            if let Some(seed) = seed {
                let pair = Ed25519Keypair::from_seed(&[seed; 32]);
                let text = russh::keys::PrivateKey::new(KeypairData::Ed25519(pair), "test")
                    .expect("key")
                    .to_openssh(LineEnding::LF)
                    .expect("encode");
                let memory = tasty_net_ssh::MemoryKey::new(text.as_bytes().to_vec(), None);
                target.memory_keys.push(memory.expect("memory key"));
            }
            let selected = connector.select(&target).expect("embedded");
            TunnelKey::new(&target, &record(), &selected)
        };
        assert_ne!(key(Some(1)), key(Some(2)));
        assert_ne!(key(Some(1)), key(None));
        assert_eq!(key(Some(1)), key(Some(1)));
    }

    /// The address a channel's socket is bound to before it connects is the one the tunnel
    /// accepts the connection from, so the verdict named with it meets that connection
    /// (docs/design/ssh-backends.md "리스너 판정"). This runs on every OS of the CI.
    #[test]
    fn a_channel_socket_connects_from_the_address_it_was_bound_to() {
        let listener =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, u16::MIN)).expect("listener");
        let addr = listener.local_addr().expect("listener address");
        for _ in 0..20 {
            let (socket, bound) = bind_loopback().expect("bind");
            let bound = bound.expect("the bound address");
            assert_eq!(bound.ip(), Ipv4Addr::LOCALHOST);
            assert_ne!(bound.port(), u16::MIN, "a port is picked at the bind");
            socket
                .connect_timeout(&addr.into(), crate::LOCAL_CONNECT_TIMEOUT)
                .expect("connect");
            let (_accepted, peer) = listener.accept().expect("accept");
            assert_eq!(peer, bound);
            assert_eq!(TcpStream::from(socket).local_addr().expect("local"), bound);
        }
    }

    /// A connect that returned an error made the channel when its socket has a peer: the
    /// tunnel accepted the connection and closed it (macOS tells the connect's wait so as a
    /// hang-up with no socket error). A socket that never connected keeps the error it is given.
    #[test]
    fn a_connect_error_on_a_socket_with_a_peer_goes_on_as_a_closed_channel() {
        use std::io::Read;

        let listener =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, u16::MIN)).expect("listener");
        let addr = listener.local_addr().expect("listener address");
        let (socket, _) = bind_loopback().expect("bind");
        socket
            .connect_timeout(&addr.into(), crate::LOCAL_CONNECT_TIMEOUT)
            .expect("connect");
        let (accepted, _) = listener.accept().expect("accept");
        drop(accepted);
        socket
            .set_read_timeout(Some(crate::LOCAL_CONNECT_TIMEOUT))
            .expect("read timeout");
        let mut byte = [0u8; 1];
        assert_eq!((&socket).read(&mut byte).expect("the end"), 0);
        made_anyway(&socket, io::Error::other("no error set after POLLHUP"))
            .expect("the channel was made");

        // A socket that never connected has no peer: the error it is given goes out as it was.
        let (unmade, _) = bind_loopback().expect("bind");
        let given = io::Error::new(io::ErrorKind::TimedOut, "the connect this test gave up on");
        let (kind, text) = (given.kind(), given.to_string());
        let kept = made_anyway(&unmade, given).expect_err("no peer");
        assert_eq!((kept.kind(), kept.to_string()), (kind, text));
    }

    #[test]
    fn a_tunnel_is_shared_only_under_the_same_system_program() {
        let dir = crate::ssh::test_dir::TestDir::new("tunnel-key");
        let first = program(&dir, "ssh-one");
        let second = program(&dir, "ssh-two");
        assert_eq!(key(&system(&first)), key(&system(&first)));
        assert_ne!(key(&system(&first)), key(&system(&second)));
        #[cfg(feature = "embedded-ssh")]
        {
            let mut settings = SshSettings::new();
            settings
                .set_text("ssh.backend", "embedded")
                .expect("backend");
            assert_ne!(key(&system(&first)), key(&SshConnector::new(settings)));
        }
    }

    /// The redialer's entry after a P2P attempt shows that attempt's path and side: an SSH
    /// attempt that takes it over puts it on the forward SSH path, with this side dialing.
    #[test]
    fn an_ssh_attempt_takes_the_redialers_entry_off_a_p2p_path() {
        let table = ConnectionTable::default();
        let pending = table.open(NewEntry {
            home: false,
            previous: None,
            parent: None,
            peer: ConnectionPeer::default(),
            path: PathKind::P2pUdp,
            local_side: Side::Acceptor,
            segments: Vec::new(),
            via: Via::Loopback,
            state: ConnectionState::Reconnecting,
            phase: Some(Phase::RetryWait),
            held: true,
            path_fixed: false,
        });
        let transport = SshTransport::new(
            SshLauncher::new("ssh"),
            PortDiscoveryConfig {
                remote_program: "netprog".into(),
                remote_args: Vec::new(),
                data_dir: ".netprog".into(),
                port_file: "record".into(),
                explicit_port_file: None,
            },
            PortMode::FileUnix,
        );
        let options = ConnectOptions {
            pending: Some(pending.clone()),
            ..ConnectOptions::default()
        };
        transport.start_entry(&SshTarget::parse("h.example"), &options);
        let entry = table.connection(pending.id()).expect("listed");
        assert_eq!(
            (entry.path, entry.local_side),
            (PathKind::SshForward, Side::Dialer)
        );
        assert!(matches!(entry.via, Via::Ssh { .. }), "{:?}", entry.via);
    }
}

#[cfg(all(test, feature = "embedded-ssh"))]
mod discovery_error_tests {
    use super::*;
    use tasty_net_ssh::SshSettings;

    /// A port discovery that the embedded resolution refuses for the discovery purpose only.
    fn refused_discovery(dir: &Path) -> PortDiscoveryError {
        let file = dir.join("config");
        std::fs::write(
            &file,
            "Host *\n  HostName 127.0.0.1\n  Port 9\nMatch sessiontype exec\n  ProxyCommand nc %h %p\n",
        )
        .expect("config");
        let mut settings = SshSettings::new();
        for (key, value) in [
            ("ssh.backend", "embedded".to_string()),
            ("embedded.config_file", file.to_string_lossy().into_owned()),
            ("embedded.system_config_file", "none".to_string()),
            ("embedded.home", dir.to_string_lossy().into_owned()),
            ("embedded.local_user", "u".to_string()),
        ] {
            settings.set_text(key, &value).expect(key);
        }
        let connector = SshConnector::new(settings);
        let target = SshTarget::parse("h.example");
        let selected = connector.select(&target).expect("embedded");
        connector
            .discover_remote_port(
                &selected,
                &target,
                PortMode::Auto,
                &PortDiscoveryConfig {
                    remote_program: "tasty".into(),
                    remote_args: vec!["port".into()],
                    data_dir: ".tasty".into(),
                    port_file: "port".into(),
                    explicit_port_file: None,
                },
                ConnectionRecord::parse,
            )
            .expect_err("refused")
    }

    #[test]
    fn a_cancel_comes_before_a_refusal_of_the_discovery_purpose() {
        let dir = crate::ssh::test_dir::TestDir::new("discovery-error");
        let error = refused_discovery(&dir);
        assert!(error.config_refused().is_some(), "{error:?}");
        assert!(matches!(
            discovery_error(error, false, None),
            ConnectError::Backend(SshBackendError::ConfigRefused { .. })
        ));
        assert!(matches!(
            discovery_error(refused_discovery(&dir), true, None),
            ConnectError::Cancelled
        ));
    }

    /// A local network check that refuses every connection.
    struct Refuse;

    impl tasty_net_ssh::LocalNetworkCheck for Refuse {
        fn allow(&self, _host: &str, _addr: Option<std::net::IpAddr>) -> bool {
            false
        }
    }

    #[test]
    fn a_local_network_error_is_a_backend_error_with_its_own_cause_and_no_retry() {
        let dir = crate::ssh::test_dir::TestDir::new("local-network");
        let file = dir.join("config");
        // A private address: the check is asked, refuses, and no socket is opened.
        std::fs::write(
            &file,
            "Host *\n  HostName 10.255.255.1\n  Port 9\n  ConnectTimeout 1\n",
        )
        .expect("config");
        let mut settings = SshSettings::new();
        for (key, value) in [
            ("ssh.backend", "embedded".to_string()),
            ("embedded.config_file", file.to_string_lossy().into_owned()),
            ("embedded.system_config_file", "none".to_string()),
            ("embedded.home", dir.to_string_lossy().into_owned()),
            ("embedded.local_user", "u".to_string()),
        ] {
            settings.set_text(key, &value).expect(key);
        }
        let connector = SshConnector::new(settings).with_local_network_check(Arc::new(Refuse));
        let transport = SshTransport::from_connector(
            connector,
            PortDiscoveryConfig {
                remote_program: "tasty".into(),
                remote_args: vec!["port".into()],
                data_dir: ".tasty".into(),
                port_file: "port".into(),
                explicit_port_file: None,
            },
            PortMode::FileUnix,
        );
        let denied = SshBackendError::LocalNetworkDenied {
            host: "10.255.255.1".into(),
        };
        let error = match transport.connect(&SshTarget::parse("h.example"), &AttemptCancel::new()) {
            Err(error) => error,
            Ok(_) => panic!("connected"),
        };
        match &error {
            ConnectError::Backend(e) => assert_eq!(*e, denied),
            other => panic!("{other:?}"),
        }
        assert!(!error.is_retryable());
        let cause = Cause::of_connect(&error);
        assert_eq!(
            (cause.as_str(), cause.is_retryable()),
            ("local_network_denied", false)
        );
        let blocked = ConnectError::Backend(SshBackendError::LocalNetworkBlocked {
            host: "h".into(),
            addr: std::net::IpAddr::from([192, 168, 0, 2]),
        });
        assert!(!blocked.is_retryable());
        let cause = Cause::of_connect(&blocked);
        assert_eq!(
            (cause.as_str(), cause.is_retryable()),
            ("local_network_blocked", false)
        );
        // A refused resolution keeps its own cause.
        let refused = ConnectError::Backend(SshBackendError::UserRequired { host: "h".into() });
        assert_eq!(Cause::of_connect(&refused).as_str(), "ssh_config_refused");
    }

    /// A local network check that allows after a while and counts the answers.
    struct SlowAllow(std::sync::atomic::AtomicUsize);

    impl tasty_net_ssh::LocalNetworkCheck for SlowAllow {
        fn allow(&self, _host: &str, _addr: Option<std::net::IpAddr>) -> bool {
            std::thread::sleep(Duration::from_millis(1500));
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            true
        }
    }

    #[test]
    fn the_tunnel_open_sees_the_attempt_cancel_while_the_local_network_check_is_waited_for() {
        let dir = crate::ssh::test_dir::TestDir::new("local-network-cancel");
        let file = dir.join("config");
        std::fs::write(
            &file,
            "Host *\n  HostName 10.255.255.1\n  Port 9\n  ConnectTimeout 1\n",
        )
        .expect("config");
        let mut settings = SshSettings::new();
        for (key, value) in [
            ("ssh.backend", "embedded".to_string()),
            ("embedded.config_file", file.to_string_lossy().into_owned()),
            ("embedded.system_config_file", "none".to_string()),
            ("embedded.home", dir.to_string_lossy().into_owned()),
            ("embedded.local_user", "u".to_string()),
        ] {
            settings.set_text(key, &value).expect(key);
        }
        let check = Arc::new(SlowAllow(std::sync::atomic::AtomicUsize::new(0)));
        let connector = SshConnector::new(settings).with_local_network_check(
            Arc::clone(&check) as Arc<dyn tasty_net_ssh::LocalNetworkCheck>
        );
        let transport = SshTransport::from_connector(
            connector,
            PortDiscoveryConfig {
                remote_program: "tasty".into(),
                remote_args: vec!["port".into()],
                data_dir: ".tasty".into(),
                port_file: "port".into(),
                explicit_port_file: None,
            },
            PortMode::FileUnix,
        );
        let target = SshTarget::parse("h.example");
        let selected = transport.connector.select(&target).expect("embedded");
        let cancel = AttemptCancel::new();
        let canceller = {
            let cancel = cancel.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                cancel.cancel();
            })
        };
        let started = Instant::now();
        let opened = transport.open_tunnel(&selected, &target, 1, None, &cancel);
        assert!(opened.is_err());
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "{:?}",
            started.elapsed()
        );
        canceller.join().expect("the canceller");
        // The check was asked and its answer came after the open ended.
        let limit = Instant::now() + Duration::from_secs(20);
        while check.0.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            assert!(Instant::now() < limit, "the check did not return");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// A channel to a tunnel that ended between the check before the channel and its connect
/// (docs/design/threat-model.md T2).
#[cfg(all(test, unix, feature = "system-ssh"))]
mod ended_tunnel_tests {
    use std::io::Read;
    use std::net::TcpListener;
    use std::time::Instant;

    use super::*;

    const FAKE_ARGS_ENV: &str = "TASTY_NET_TRANSPORT_FAKE_SSH_ARGS";
    const FAKE_ENTRY: &str = "ssh::ended_tunnel_tests::fake_ssh_entry";

    /// In fake mode (the env var is set) this acts as an `ssh -N -L` that listens and writes
    /// ssh's listening and ready lines but accepts nothing, until it is killed. In a normal test run it
    /// returns at once.
    #[test]
    fn fake_ssh_entry() {
        let Ok(args) = std::env::var(FAKE_ARGS_ENV) else {
            return;
        };
        let words: Vec<&str> = args.split_whitespace().collect();
        let spec = words
            .iter()
            .position(|w| *w == "-L")
            .and_then(|i| words.get(i + 1))
            .expect("-L spec");
        let local: u16 = spec
            .split(':')
            .nth(1)
            .and_then(|p| p.parse().ok())
            .expect("local port");
        eprintln!("debug1: Local forwarding listening on 127.0.0.1 port {local}.");
        let _listener = TcpListener::bind(("127.0.0.1", local)).expect("bind");
        eprintln!("debug1: Entering interactive session.");
        std::thread::sleep(Duration::from_secs(60));
    }

    /// Writes the fake ssh script with a separate `sh`, so this process never holds a write
    /// fd a child of another test thread could inherit (running it would fail with ETXTBSY).
    fn fake_ssh(path: &Path) {
        let exe = std::env::current_exe().expect("test binary path");
        let script = format!(
            "#!/bin/sh\n{FAKE_ARGS_ENV}=\"$*\"\nexport {FAKE_ARGS_ENV}\n\
             exec '{}' {FAKE_ENTRY} --exact --nocapture --test-threads=1 >/dev/null\n",
            exe.display()
        );
        let status = std::process::Command::new("sh")
            .args([
                "-c",
                "printf '%s' \"$1\" > \"$2\" && chmod 700 \"$2\"",
                "sh",
            ])
            .arg(script)
            .arg(path)
            .status()
            .expect("sh");
        assert!(status.success(), "writing {} failed", path.display());
    }

    pub(super) fn fake_hold(entry: Option<EntryRef>) -> Arc<TunnelHold> {
        // The fake goes in a folder of this run, which goes when the test ends, a failed one
        // too.
        let dir = crate::ssh::test_dir::TestDir::new("ended-tunnel");
        let script = dir.join("ssh");
        fake_ssh(&script);
        let launcher = SshLauncher::new(&script);
        let tunnel = SshTunnel::establish(&launcher, &SshTarget::parse("fake-host"), 4100)
            .expect("the fake ssh says it listens");
        let tunnel = Arc::new(tunnel);
        Arc::new(TunnelHold {
            #[cfg(feature = "p2p")]
            retired: AtomicBool::new(false),
            #[cfg(feature = "p2p")]
            published: Arc::default(),
            applied: Vec::new(),
            ssh: tunnel_info(tunnel.backend(), &tunnel),
            tunnel,
            entry,
            local_connect_timeout: crate::LOCAL_CONNECT_TIMEOUT,
            exit_grace: default_duration(SSH_TRANSPORT_TUNNEL_EXIT_GRACE),
            exit_poll: default_duration(SSH_TRANSPORT_TUNNEL_EXIT_POLL),
        })
    }

    /// The tunnel's ssh ends after the check a channel makes before it opens, and another
    /// process takes the local port: the channel's connect reaches that process. The channel
    /// fails as one to an ended tunnel, and the other process reads nothing from it (the
    /// handshake, with the token, never starts).
    #[test]
    fn a_channel_to_a_tunnel_that_ended_meanwhile_sends_nothing() {
        let hold = fake_hold(None);
        let port = hold.tunnel.local_port();
        // The check before the channel passed while ssh ran; now it ends and the port is free.
        assert!(hold.tunnel.is_alive());
        hold.tunnel.terminate_and_reap().expect("reaped");
        let other = TcpListener::bind(("127.0.0.1", port)).expect("take the freed port");

        let opened = open_through(&hold, &AttemptCancel::new());
        match opened {
            Err(ConnectError::Io(e)) if e.kind() == io::ErrorKind::NotConnected => {}
            Err(e) => panic!("unexpected error: {e}"),
            Ok(_) => panic!("a channel opened on a tunnel that ended"),
        }
        other.set_nonblocking(true).expect("nonblocking");
        let until = Instant::now() + Duration::from_secs(5);
        let mut conn = loop {
            match other.accept() {
                Ok((conn, _)) => break conn,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("the connect did not reach the other listener: {e}"),
            }
        };
        conn.set_nonblocking(false).expect("blocking");
        conn.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let mut got = Vec::new();
        match conn.read_to_end(&mut got) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
            Err(e) => panic!("reading what the channel sent: {e}"),
        }
        assert!(got.is_empty(), "the channel sent {} bytes", got.len());
    }
}

/// Temporary test folders that go when the test ends, also when it fails or panics.
#[cfg(all(test, any(feature = "system-ssh", feature = "embedded-ssh")))]
mod test_dir {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Number in the next folder name.
    static NEXT: AtomicUsize = AtomicUsize::new(0);

    /// Names tried before giving up when every one is already taken.
    const TRIES: usize = 1000;

    /// A new empty folder under the system temporary folder, made by this run.
    ///
    /// Its name is `tasty-net-transport-<name>-<pid>-<n>`. A name that is already there is left
    /// alone (it may belong to another run) and the next number is tried. The folder goes on
    /// drop.
    pub(crate) struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        pub(crate) fn new(name: &str) -> TestDir {
            let mut last = None;
            for _ in 0..TRIES {
                let path = std::env::temp_dir().join(format!(
                    "tasty-net-transport-{name}-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match std::fs::create_dir(&path) {
                    Ok(()) => return TestDir { path },
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        last = Some((path, e));
                    }
                    Err(e) => panic!("make the test folder {}: {e}", path.display()),
                }
            }
            match last {
                Some((path, e)) => panic!("make the test folder {}: {e}", path.display()),
                None => panic!("no test folder name was tried"),
            }
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }
    }

    impl std::ops::Deref for TestDir {
        type Target = Path;

        fn deref(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        /// A removal that fails fails the test; while the test is already panicking it is only
        /// written to stderr (a second panic would abort).
        fn drop(&mut self) {
            match std::fs::remove_dir_all(&self.path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) if std::thread::panicking() => {
                    eprintln!(
                        "could not remove the test folder {}: {e}",
                        self.path.display()
                    );
                }
                Err(e) => panic!(
                    "could not remove the test folder {}: {e}",
                    self.path.display()
                ),
            }
        }
    }

    #[test]
    fn a_test_dir_goes_when_the_test_panics() {
        let mut seen = None;
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let dir = TestDir::new("panic");
            std::fs::write(dir.join("file"), "x").expect("write in the test folder");
            seen = Some(dir.path().to_path_buf());
            panic!("on purpose");
        }));
        assert!(caught.is_err());
        let path = seen.expect("the folder was made");
        assert!(!path.exists(), "{} is left", path.display());
    }
}
