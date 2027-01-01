//! The bindings' entry object [`TastyNet`] and its event stream (android #8, #9, #7, #7+).

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tasty_net_identity::{DeviceId, DeviceKey, PeerRef};
use tasty_net_p2p::{P2pConfig, P2pEndpoint, PairingList, RendezvousServer, ServerCredential};
use tasty_net_pairing::settings::PairingSettings;
use tasty_net_ssh::{ExecOptions, SshSessionEvent, SshSessionEvents};
use tasty_net_transport::{
    AttemptCancel, ConnectOptions, ConnectionTable, ConnectionTableConfig, DialConfig, Holder,
    P2pTransport, Transport, dial_handshake, dial_request,
};

use crate::channel::{AttachLink, CancelHandle, RequestChannel};
use crate::error::{HandshakeFailure, SetupFailure};
use crate::exec::{ExecChannel, ExecFailure, ExecOptionsInput, deadline_of};
use crate::inspect::{SshInspectionRecord, SshPurposeInput};
use crate::local_network::LocalNetworkCheck;
use crate::pairing::{PairedPeerRecord, PairingCodeListener, PairingFailure, pair};
use crate::prompt::SshPrompt;
use crate::records::{ConnectionRecord, LinkHolder, NetEvent, SettingEntry};
use crate::sessions::{SshSessionEventRecord, SshSessionRecord};
use crate::settings::{FfiSettings, show};
use crate::sftp::{SftpFailure, SftpSession};
use crate::ssh::{
    KeyFingerprintRecord, SshSetup, SshState, SshTargetFailure, SshTargetInput, SshTargetRecord,
    TargetEntry, settings_of,
};
use crate::store::{AppStore, PeerKeyStore, PeerStoreError, reregister_with};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The P2P path: the one rendezvous server and the paired devices.
/// Its `Debug` form tells only whether there is a credential. It is also what the generated
/// code shows for the record (Kotlin `toString()`).
#[uniffi::export(Debug)]
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct P2pSetup {
    /// The server's `ip:port`.
    pub server_addr: String,
    /// The server's public key in device ID form.
    pub server_key: String,
    /// The device IDs of the devices paired with this one.
    pub paired_devices: Vec<String>,
    /// This device's access credential for the server; none for a server that asks for none.
    #[uniffi(default = None)]
    pub server_credential: Option<String>,
}

impl std::fmt::Debug for P2pSetup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P2pSetup")
            .field("server_addr", &self.server_addr)
            .field("server_key", &self.server_key)
            .field("paired_devices", &self.paired_devices)
            .field(
                "server_credential",
                &self.server_credential.as_ref().map(|_| "<hidden>"),
            )
            .finish()
    }
}

fn checked_credential(text: Option<String>) -> Result<Option<ServerCredential>, SetupFailure> {
    text.map(ServerCredential::new)
        .transpose()
        .map_err(|_| SetupFailure::InvalidCredential)
}

/// One time setting of this crate (docs/design/mobile.md "FFI 설정값").
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DurationSetting {
    /// The key.
    pub key: String,
    /// The value.
    pub value: Duration,
}

/// What [`TastyNet::new`] takes.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct TastyNetConfig {
    /// The directory of the device key, in the app's private storage. The key is made there on
    /// first use and read afterwards.
    pub key_dir: String,
    /// The app's opaque instance ID, sent in handshakes. Must not be empty.
    pub instance_id: String,
    /// The capability names this end offers in handshakes.
    pub caps: Vec<String>,
    /// The P2P path; none for no P2P.
    pub p2p: Option<P2pSetup>,
    /// Settings of this crate; keys not given take their default.
    pub settings: Vec<DurationSetting>,
}

/// An app visibility or network change reported by the app to [`TastyNet::app_event`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum AppEvent {
    /// The app returned to the foreground.
    Foreground,
    /// The app entered the background.
    Background,
    /// A network is available. Each report retires the old path, even on repeated calls.
    NetworkChanged,
    /// No network is available.
    NetworkLost,
}

impl From<AppEvent> for tasty_net_transport::AppEvent {
    fn from(event: AppEvent) -> Self {
        match event {
            AppEvent::Foreground => Self::Foreground,
            AppEvent::Background => Self::Background,
            AppEvent::NetworkChanged => Self::NetworkChanged,
            AppEvent::NetworkLost => Self::NetworkLost,
        }
    }
}

/// How an attach link is opened.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AttachOptions {
    /// Which end holds the workspace: `Dialer` is the forward direction.
    pub holder: LinkHolder,
    /// The domain `ext` (JSON text) for the accepting end's domain check.
    pub ext: Option<String>,
    /// The display name of the peer in the connection list.
    pub name: Option<String>,
    /// The peer's name in the app's [`PeerKeyStore`]; the device ID when none.
    pub peer_name: Option<String>,
}

/// How a request channel is opened.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RequestOptions {
    /// The display name of the peer in the connection list.
    pub name: Option<String>,
    /// The peer's name in the app's [`PeerKeyStore`]; the device ID when none.
    pub peer_name: Option<String>,
}

/// The events of the connection table and, with SSH, of the SSH session list, pulled by the
/// app on its own thread.
#[derive(uniffi::Object)]
pub struct EventStream {
    table: ConnectionTable,
    sessions: Option<Sessions>,
    queue: Mutex<VecDeque<NetEvent>>,
    poll: Duration,
}

impl std::fmt::Debug for EventStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventStream")
            .field("ssh_sessions", &self.sessions.is_some())
            .field("poll", &self.poll)
            .finish_non_exhaustive()
    }
}

/// The SSH session events a stream reads, and the most it reads in one fill.
struct Sessions {
    source: Box<dyn SessionSource>,
    per_fill: usize,
}

/// Where a stream reads SSH session events from: the connector's queue, or the tests' events.
pub(crate) trait SessionSource: Send + Sync {
    /// The next queued event, without waiting.
    fn next_now(&self) -> Option<SshSessionEvent>;
}

impl SessionSource for SshSessionEvents {
    fn next_now(&self) -> Option<SshSessionEvent> {
        self.next(Some(Duration::ZERO))
    }
}

impl EventStream {
    pub(crate) fn new(table: ConnectionTable, poll: Duration) -> Self {
        Self {
            table,
            sessions: None,
            queue: Mutex::new(VecDeque::new()),
            poll,
        }
    }

    /// The stream that also reads `source`, up to `queue_limit` events and one `Lagged` in a
    /// fill (`sessions.event_queue_limit`): a list that keeps changing does not hold the fill.
    pub(crate) fn with_sessions(
        mut self,
        source: Box<dyn SessionSource>,
        queue_limit: usize,
    ) -> Self {
        self.sessions = Some(Sessions {
            source,
            per_fill: queue_limit.saturating_add(1),
        });
        self
    }

    /// Fills the empty queue: the connection table's events first, then the session events.
    fn fill(&self, queue: &mut VecDeque<NetEvent>) {
        queue.extend(self.table.events().iter().map(NetEvent::from));
        if let Some(sessions) = &self.sessions {
            for _ in 0..sessions.per_fill {
                let Some(event) = sessions.source.next_now() else {
                    break;
                };
                queue.push_back(NetEvent::SshSession {
                    event: SshSessionEventRecord::from(&event),
                });
            }
        }
    }
}

#[uniffi::export]
impl EventStream {
    /// Waits up to `timeout` for the next event; none when none came. Blocks the calling
    /// thread. After [`NetEvent::Lagged`] read the connection list again, and after a session
    /// `Lagged` ([`NetEvent::SshSession`]) the session list. The wait is counted from the start
    /// of the call, so any `timeout` keeps its bound, even one too large for a point in time.
    /// Within each list the events keep their order; between the two lists there is no order.
    pub fn next(&self, timeout: Duration) -> Option<NetEvent> {
        self.next_with(timeout, &mut SystemClock(Instant::now()))
    }
}

impl EventStream {
    /// [`EventStream::next`] on `clock`: the time left is `timeout` less the time `clock`
    /// says has passed since the call started. Both lists are read only when the queue is
    /// empty, and looked at again every `events.poll_interval` while both are empty.
    pub(crate) fn next_with(&self, timeout: Duration, clock: &mut dyn Clock) -> Option<NetEvent> {
        loop {
            {
                let mut queue = lock(&self.queue);
                if queue.is_empty() {
                    self.fill(&mut queue);
                }
                if let Some(event) = queue.pop_front() {
                    return Some(event);
                }
            }
            let left = timeout.saturating_sub(clock.elapsed());
            if left.is_zero() {
                return None;
            }
            clock.sleep(left.min(self.poll));
        }
    }
}

/// The time source of [`EventStream::next`]; the tests give one that does not wait.
pub(crate) trait Clock {
    /// The time since the call started.
    fn elapsed(&self) -> Duration;
    /// Waits `duration`.
    fn sleep(&mut self, duration: Duration);
}

/// The system's clock, from the start of one call.
struct SystemClock(Instant);

impl Clock for SystemClock {
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }

    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// What dials: the device key, the handshake settings and the app's trust store.
pub(crate) struct Dialer {
    pub(crate) config: DialConfig,
    pub(crate) store: Option<Arc<dyn PeerKeyStore>>,
}

impl Dialer {
    fn config_for(&self, peer_name: &str) -> DialConfig {
        match &self.store {
            Some(store) => self.config.clone().with_peer_store(
                Arc::new(AppStore(Arc::clone(store))),
                PeerRef::new(peer_name),
            ),
            None => self.config.clone(),
        }
    }

    /// Opens a channel to `target` and runs handshake v2 for an attach link.
    pub(crate) fn attach<T: Transport + ?Sized>(
        &self,
        transport: &T,
        target: &T::Target,
        peer_name: &str,
        options: &AttachOptions,
        cancel: &AttemptCancel,
    ) -> Result<AttachLink, HandshakeFailure> {
        let holder = Holder::from(options.holder);
        let mut connect = ConnectOptions::new().with_holder(holder);
        if let Some(name) = &options.name {
            connect = connect.with_name(name.clone());
        }
        let conn = transport
            .connect_with(target, cancel, &connect)
            .map_err(|e| HandshakeFailure::from(&e))?;
        let config = self.config_for(peer_name);
        let link = dial_handshake(conn, &config, holder, options.ext.as_deref(), cancel)
            .map_err(HandshakeFailure::from)?;
        AttachLink::new(link)
    }

    /// Opens a channel to `target` and runs handshake v2 for a request channel.
    pub(crate) fn request<T: Transport + ?Sized>(
        &self,
        transport: &T,
        target: &T::Target,
        peer_name: &str,
        options: &RequestOptions,
        cancel: &AttemptCancel,
    ) -> Result<RequestChannel, HandshakeFailure> {
        let mut connect = ConnectOptions::new();
        if let Some(name) = &options.name {
            connect = connect.with_name(name.clone());
        }
        let conn = transport
            .connect_with(target, cancel, &connect)
            .map_err(|e| HandshakeFailure::from(&e))?;
        let config = self.config_for(peer_name);
        let client = dial_request(conn, &config, cancel).map_err(HandshakeFailure::from)?;
        Ok(RequestChannel::new(client))
    }
}

/// The bindings' entry: one per app process. It owns the device key, the connection table,
/// the P2P endpoint (when set up) and its runtime; it sets up no process-wide state.
#[derive(uniffi::Object)]
pub struct TastyNet {
    device_id: DeviceId,
    dialer: Dialer,
    table: ConnectionTable,
    /// Keep concurrent reports in the same order at the endpoint and the table.
    app_events: Mutex<()>,
    p2p: Option<P2pTransport>,
    /// The server the P2P endpoint registers on.
    p2p_server: Option<DeviceId>,
    /// The allow list of the P2P endpoint; without one nothing reads it.
    pairing: Arc<PairingList>,
    events: Arc<EventStream>,
    settings: FfiSettings,
    ssh: Option<SshState>,
}

impl std::fmt::Debug for TastyNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TastyNet")
            .field("device_id", &self.device_id)
            .field("p2p", &self.p2p.is_some())
            .field("ssh", &self.ssh.is_some())
            .finish_non_exhaustive()
    }
}

fn device_id(text: &str) -> Result<DeviceId, String> {
    DeviceId::from_str(text).map_err(|e| e.to_string())
}

fn parsed_id(text: &str) -> Result<DeviceId, SetupFailure> {
    device_id(text).map_err(|detail| SetupFailure::InvalidDeviceId { detail })
}

fn bind_p2p(
    key: &DeviceKey,
    key_dir: PathBuf,
    setup: &P2pSetup,
    pairing: &Arc<PairingList>,
) -> Result<(P2pEndpoint, DeviceId), SetupFailure> {
    let addr =
        SocketAddr::from_str(&setup.server_addr).map_err(|e| SetupFailure::InvalidAddress {
            detail: e.to_string(),
        })?;
    let public_key = parsed_id(&setup.server_key)?;
    for paired in &setup.paired_devices {
        pairing.add(parsed_id(paired)?);
    }
    let mut config = P2pConfig::new(key.clone(), pairing.clone());
    config.enabled = true;
    config.key_dir = Some(key_dir);
    config.server = Some(RendezvousServer { addr, public_key });
    config.server_credential = checked_credential(setup.server_credential.clone())?;
    let endpoint = P2pEndpoint::bind(config).map_err(|e| SetupFailure::from(&e))?;
    Ok((endpoint, public_key))
}

impl TastyNet {
    /// [`TastyNet::new`] with an SSH side when `ssh` is given. Every setting is checked before
    /// the device key is made, so a refused setup makes no key.
    fn build(
        config: TastyNetConfig,
        peer_store: Option<Arc<dyn PeerKeyStore>>,
        ssh: Option<SshState>,
    ) -> Result<Arc<Self>, SetupFailure> {
        let mut settings = FfiSettings::default();
        for s in &config.settings {
            settings
                .set_duration(&s.key, s.value)
                .map_err(|e| SetupFailure::InvalidSetting {
                    detail: e.to_string(),
                })?;
        }
        // `DialConfig::new` below refuses an instance ID the wire format does not take (an
        // empty one); its rule is checked here first only so that a refused setup makes no
        // device key, as a refused setting does not.
        if config.instance_id.is_empty() {
            return Err(SetupFailure::InvalidInstanceId);
        }
        let key_dir = PathBuf::from(&config.key_dir);
        let key = DeviceKey::load_or_create(&key_dir).map_err(|e| SetupFailure::from(&e))?;
        let dial = DialConfig::new(key.clone(), config.instance_id.clone())
            .map_err(SetupFailure::from)?
            .with_caps(config.caps.clone())
            .map_err(|_| SetupFailure::InvalidCapabilities)?;
        let table = ConnectionTable::new(ConnectionTableConfig::new());
        let pairing = Arc::new(PairingList::new());
        let (p2p, p2p_server) = match &config.p2p {
            Some(setup) => {
                let (endpoint, server) = bind_p2p(&key, key_dir, setup, &pairing)?;
                let transport = P2pTransport::new(endpoint).with_connections(table.clone());
                (Some(transport), Some(server))
            }
            None => (None, None),
        };
        let mut events = EventStream::new(table.clone(), settings.poll_interval());
        if let Some(ssh) = &ssh {
            let limit = ssh.connector.settings().sessions_event_queue_limit();
            events = events.with_sessions(Box::new(ssh.connector.session_events()), limit);
        }
        let events = Arc::new(events);
        Ok(Arc::new(Self {
            device_id: key.id(),
            dialer: Dialer {
                config: dial,
                store: peer_store,
            },
            table,
            app_events: Mutex::new(()),
            p2p,
            p2p_server,
            pairing,
            events,
            settings,
            ssh,
        }))
    }

    #[cfg(test)]
    pub(crate) fn p2p_endpoint(&self) -> Option<&P2pEndpoint> {
        self.p2p.as_ref().map(P2pTransport::endpoint)
    }

    /// The SSH side and the registered entry of `alias`.
    fn ssh_entry(&self, alias: &str) -> Result<(&SshState, Arc<TargetEntry>), HandshakeFailure> {
        let ssh = self.ssh.as_ref().ok_or(HandshakeFailure::NoSshSetup)?;
        let entry = ssh
            .entry(alias)
            .ok_or_else(|| HandshakeFailure::UnknownSshTarget {
                alias: alias.to_string(),
            })?;
        Ok((ssh, entry))
    }

    fn p2p_target(&self, peer: &str) -> Result<(&P2pTransport, DeviceId), HandshakeFailure> {
        let transport = self.p2p.as_ref().ok_or(HandshakeFailure::NoPath)?;
        let id = device_id(peer).map_err(|detail| HandshakeFailure::InvalidDeviceId { detail })?;
        Ok((transport, id))
    }
}

#[uniffi::export]
impl TastyNet {
    /// Makes or reads the device key in `config.key_dir`, opens the P2P endpoint when
    /// `config.p2p` is given, and takes the app's trust store (none: no TOFU check). Blocks.
    #[uniffi::constructor]
    pub fn new(
        config: TastyNetConfig,
        peer_store: Option<Arc<dyn PeerKeyStore>>,
    ) -> Result<Arc<Self>, SetupFailure> {
        Self::build(config, peer_store, None)
    }

    /// [`TastyNet::new`] with the embedded SSH backend set up in the app's folder `ssh.home`.
    /// The app answers SSH questions (passphrases, passwords, keyboard-interactive rounds,
    /// unknown host keys) through `ssh_prompt`; with none, every question gets no answer.
    /// It says whether a new session may connect to the local network through
    /// `local_network_check`; with none (the default), the backend connects without asking.
    /// Opens no SSH connection and starts no runtime. Blocks like [`TastyNet::new`].
    #[uniffi::constructor(default(local_network_check = None))]
    pub fn new_with_ssh(
        config: TastyNetConfig,
        ssh: SshSetup,
        peer_store: Option<Arc<dyn PeerKeyStore>>,
        ssh_prompt: Option<Arc<dyn SshPrompt>>,
        local_network_check: Option<Arc<dyn LocalNetworkCheck>>,
    ) -> Result<Arc<Self>, SetupFailure> {
        let settings = settings_of(&ssh)?;
        Self::build(
            config,
            peer_store,
            Some(SshState::new(settings, ssh_prompt, local_network_check)),
        )
    }

    /// This device's ID. The secret key never leaves the library.
    pub fn device_id(&self) -> String {
        self.device_id.to_string()
    }

    /// Queues the event on the P2P endpoint, if present, then updates the connection table.
    /// Without P2P only the table receives it. Apps that never call this keep the default
    /// behavior. Call off the UI thread as this can block until SSH tunnels close.
    pub fn app_event(&self, event: AppEvent) {
        let _guard = lock(&self.app_events);
        let core = event.into();
        if let Some(p2p) = &self.p2p {
            p2p.endpoint().app_event(core);
        }
        self.table.app_event(core);
    }

    /// A snapshot of every connection, oldest first.
    pub fn connections(&self) -> Vec<ConnectionRecord> {
        self.table
            .connections()
            .iter()
            .map(ConnectionRecord::from)
            .collect()
    }

    /// A snapshot of connection `id`, if the table still has it.
    pub fn connection(&self, id: u64) -> Option<ConnectionRecord> {
        self.table
            .connections()
            .iter()
            .find(|info| info.id.get() == id)
            .map(ConnectionRecord::from)
    }

    /// The event stream of the connection table and, with SSH, of the SSH session list. Every
    /// call returns the same stream; events read through it are gone for every caller.
    pub fn events(&self) -> Arc<EventStream> {
        Arc::clone(&self.events)
    }

    /// Every setting in effect with its source: this crate's, the connection table's, the
    /// P2P endpoint's, the pairing's and the SSH side's (with [`TastyNet::new_with_ssh`]).
    pub fn settings(&self) -> Vec<SettingEntry> {
        let own = self
            .settings
            .entries()
            .into_iter()
            .map(|(key, value, source)| SettingEntry {
                key: key.to_string(),
                value: show(value),
                source: source.to_string(),
            });
        let table = self.table.settings();
        let p2p = self
            .p2p
            .iter()
            .flat_map(|t| t.endpoint().settings())
            .map(|entry| SettingEntry {
                key: entry.key.to_string(),
                value: entry.value.to_string(),
                source: entry.source.to_string(),
            });
        let pairing = PairingSettings::new()
            .entries()
            .into_iter()
            .map(|entry| SettingEntry {
                key: entry.key.to_string(),
                value: entry.value.to_string(),
                source: entry.source.to_string(),
            });
        let ssh = self.ssh.iter().flat_map(SshState::settings);
        own.chain(table.iter().map(SettingEntry::from))
            .chain(p2p)
            .chain(pairing)
            .chain(ssh)
            .collect()
    }

    /// Pairs with the device whose invitation, the text of its QR code, the app scanned: checks
    /// it, connects to that device over P2P, shows the confirmation code through `listener` and
    /// waits until the person at that device approved. `device_name` is what that device shows.
    /// On success the peer is on this `TastyNet`'s allow list, and
    /// [`TastyNet::open_attach`] with its device ID opens a link; the app keeps the record.
    /// Blocks for as long as the person takes; `cancel` ends it from another thread.
    pub fn pair(
        &self,
        invitation_text: String,
        device_name: String,
        listener: Arc<dyn PairingCodeListener>,
        cancel: Option<Arc<CancelHandle>>,
    ) -> Result<PairedPeerRecord, PairingFailure> {
        let own = AttemptCancel::new();
        let cancel = cancel.as_ref().map_or(&own, |c| &c.inner);
        pair(
            self.p2p
                .as_ref()
                .map(P2pTransport::endpoint)
                .zip(self.p2p_server),
            self.device_id,
            &invitation_text,
            &device_name,
            &*listener,
            cancel,
            |peer| self.pairing.add(peer),
        )
    }

    /// Puts a device on the allow list, as `P2pSetup::paired_devices` does at the start.
    pub fn add_paired_device(&self, device_id: String) -> Result<(), SetupFailure> {
        self.pairing.add(parsed_id(&device_id)?);
        Ok(())
    }

    /// Takes a device off the allow list; whether it was there. Its open links stay.
    pub fn remove_paired_device(&self, device_id: String) -> Result<bool, SetupFailure> {
        Ok(self.pairing.remove(&parsed_id(&device_id)?))
    }

    /// The devices on the allow list, in no order.
    pub fn paired_devices(&self) -> Vec<String> {
        self.pairing
            .devices()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Sends `credential` to the server from the next registration on. An endpoint the server
    /// stopped with `CredentialRejected` does not start again: make a new `TastyNet`.
    pub fn set_server_credential(&self, credential: Option<String>) -> Result<(), SetupFailure> {
        let new = checked_credential(credential)?;
        if let Some(p2p) = &self.p2p {
            p2p.endpoint().set_server_credential(new);
        }
        Ok(())
    }

    /// Opens an attach link to the device `peer_device_id` over P2P and runs handshake v2.
    /// Blocks until the link is up or the attempt failed; `cancel` ends it from another thread.
    pub fn open_attach(
        &self,
        peer_device_id: String,
        options: AttachOptions,
        cancel: Option<Arc<CancelHandle>>,
    ) -> Result<Arc<AttachLink>, HandshakeFailure> {
        let (transport, target) = self.p2p_target(&peer_device_id)?;
        let peer_name = options.peer_name.clone().unwrap_or(peer_device_id);
        let own = AttemptCancel::new();
        let cancel = cancel.as_ref().map_or(&own, |c| &c.inner);
        self.dialer
            .attach(transport, &target, &peer_name, &options, cancel)
            .map(Arc::new)
    }

    /// Opens a request channel to the device `peer_device_id` over P2P. Blocks like
    /// [`TastyNet::open_attach`].
    pub fn open_request(
        &self,
        peer_device_id: String,
        options: RequestOptions,
        cancel: Option<Arc<CancelHandle>>,
    ) -> Result<Arc<RequestChannel>, HandshakeFailure> {
        let (transport, target) = self.p2p_target(&peer_device_id)?;
        let peer_name = options.peer_name.clone().unwrap_or(peer_device_id);
        let own = AttemptCancel::new();
        let cancel = cancel.as_ref().map_or(&own, |c| &c.inner);
        self.dialer
            .request(transport, &target, &peer_name, &options, cancel)
            .map(Arc::new)
    }

    /// Opens an attach link to the SSH target registered as `alias`: reads the peer's
    /// connection record by the target's port discovery, opens or reuses the SSH tunnel and
    /// runs the handshake. Without `options.peer_name` the alias is the name in the trust
    /// store. Blocks through authentication; the app's [`SshPrompt`] is asked on a library
    /// thread meanwhile. Call it off the UI thread.
    pub fn open_ssh_attach(
        &self,
        alias: String,
        options: AttachOptions,
        cancel: Option<Arc<CancelHandle>>,
    ) -> Result<Arc<AttachLink>, HandshakeFailure> {
        let (ssh, entry) = self.ssh_entry(&alias)?;
        let transport = entry
            .transport(&ssh.connector, &self.table)
            .ok_or_else(|| HandshakeFailure::NoPortDiscovery {
                alias: alias.clone(),
            })?;
        let peer_name = options.peer_name.clone().unwrap_or(alias);
        let own = AttemptCancel::new();
        let cancel = cancel.as_ref().map_or(&own, |c| &c.inner);
        self.dialer
            .attach(transport, &entry.target, &peer_name, &options, cancel)
            .map(Arc::new)
    }

    /// Opens a request channel to the SSH target registered as `alias`. Blocks like
    /// [`TastyNet::open_ssh_attach`].
    pub fn open_ssh_request(
        &self,
        alias: String,
        options: RequestOptions,
        cancel: Option<Arc<CancelHandle>>,
    ) -> Result<Arc<RequestChannel>, HandshakeFailure> {
        let (ssh, entry) = self.ssh_entry(&alias)?;
        let transport = entry
            .transport(&ssh.connector, &self.table)
            .ok_or_else(|| HandshakeFailure::NoPortDiscovery {
                alias: alias.clone(),
            })?;
        let peer_name = options.peer_name.clone().unwrap_or(alias);
        let own = AttemptCancel::new();
        let cancel = cancel.as_ref().map_or(&own, |c| &c.inner);
        self.dialer
            .request(transport, &entry.target, &peer_name, &options, cancel)
            .map(Arc::new)
    }

    /// Opens an interactive shell. The dimensions are terminal cells.
    pub fn ssh_shell(
        &self,
        alias: String,
        cols: u32,
        rows: u32,
        cancel: Option<Arc<CancelHandle>>,
    ) -> Result<Arc<ExecChannel>, ExecFailure> {
        let ssh = self.ssh.as_ref().ok_or(ExecFailure::NoSshSetup)?;
        let entry = ssh
            .entry(&alias)
            .ok_or(ExecFailure::UnknownSshTarget { alias })?;
        let options = ExecOptions {
            cancel: cancel.map(|c| c.inner.ssh_cancel().clone()),
            ..ExecOptions::default()
        };
        let shell = ssh
            .connector
            .shell(&entry.target, cols, rows, options)
            .map_err(|e| ExecFailure::from(&e))?;
        Ok(Arc::new(ExecChannel::new(shell)))
    }

    /// Runs `command` on the SSH target registered as `alias` (no port discovery needed).
    /// Blocks until the command started: through resolution, connection, authentication and
    /// the channel; the app's [`SshPrompt`] is asked on a library thread meanwhile. `cancel`
    /// ends the opening and, later, the command.
    pub fn ssh_exec(
        &self,
        alias: String,
        command: String,
        options: ExecOptionsInput,
        cancel: Option<Arc<CancelHandle>>,
    ) -> Result<Arc<ExecChannel>, ExecFailure> {
        let ssh = self.ssh.as_ref().ok_or(ExecFailure::NoSshSetup)?;
        let entry = ssh
            .entry(&alias)
            .ok_or(ExecFailure::UnknownSshTarget { alias })?;
        let own = AttemptCancel::new();
        let cancel = cancel.as_ref().map_or(&own, |c| &c.inner);
        let core = ExecOptions {
            env: options
                .env
                .into_iter()
                .map(|var| (var.name, var.value))
                .collect(),
            close_stdin: options.close_stdin,
            deadline: deadline_of(options.deadline),
            cancel: Some(cancel.ssh_cancel().clone()),
        };
        let exec = ssh
            .connector
            .exec(&entry.target, &command, core)
            .map_err(|e| ExecFailure::from(&e))?;
        Ok(Arc::new(ExecChannel::new(exec)))
    }

    /// Opens an SFTP session to the SSH target registered as `alias` (no port discovery
    /// needed). Blocks through resolution, connection, authentication and the SFTP version
    /// exchange; the app's [`SshPrompt`] is asked on a library thread meanwhile. `cancel`
    /// stops the opening only.
    pub fn sftp(
        &self,
        alias: String,
        cancel: Option<Arc<CancelHandle>>,
    ) -> Result<Arc<SftpSession>, SftpFailure> {
        let ssh = self.ssh.as_ref().ok_or(SftpFailure::NoSshSetup)?;
        let entry = ssh
            .entry(&alias)
            .ok_or(SftpFailure::UnknownSshTarget { alias })?;
        let own = AttemptCancel::new();
        let cancel = cancel.as_ref().map_or(&own, |c| &c.inner);
        let opened = {
            // The SFTP open reads the calling thread's cancel.
            let _scope = cancel.ssh_cancel().scope();
            ssh.connector.sftp(&entry.target)
        };
        let client = opened.map_err(|e| SftpFailure::from(&e))?;
        Ok(Arc::new(SftpSession::new(client)))
    }

    /// The user's re-registration of `peer` with `device_id` after a key change
    /// (`HandshakeFailure::PeerKeyMismatch`), through the store's `replace`.
    pub fn reregister_peer(&self, peer: String, device_id: String) -> Result<(), PeerStoreError> {
        let store = self
            .dialer
            .store
            .as_ref()
            .ok_or_else(|| PeerStoreError::Failed {
                reason: "no peer key store was given".to_string(),
            })?;
        reregister_with(store, &peer, &device_id)
    }

    /// Registers an SSH target under `alias`, in place of a target of the same alias. Links
    /// already open to the old target stay. Returns the fingerprints of the target's private
    /// keys in memory.
    pub fn set_ssh_target(
        &self,
        alias: String,
        target: SshTargetInput,
    ) -> Result<Vec<KeyFingerprintRecord>, SshTargetFailure> {
        let ssh = self.ssh.as_ref().ok_or(SshTargetFailure::NoSshSetup)?;
        ssh.set_target(alias, target)
    }

    /// The registered SSH targets, by alias. None without SSH.
    pub fn ssh_targets(&self) -> Vec<SshTargetRecord> {
        self.ssh.as_ref().map_or_else(Vec::new, SshState::targets)
    }

    /// The SSH sessions this object opened, oldest first: every open one and the last
    /// `sessions.keep_closed` closed ones. A connection's `ssh.session_id` is the `id` of its
    /// session. Empty without SSH.
    pub fn ssh_sessions(&self) -> Vec<SshSessionRecord> {
        let Some(ssh) = &self.ssh else {
            return Vec::new();
        };
        ssh.connector
            .sessions()
            .iter()
            .map(SshSessionRecord::from)
            .collect()
    }

    /// The SSH settings query: every SSH setting with its source, the backend choice, and the
    /// embedded resolver's reading of the target registered as `alias` (none: no target) for
    /// `purpose`: the files read, their notes, the resolution and why it was refused. It does
    /// not connect and runs no other program; it reads the configuration files, so it blocks.
    /// For `Discovery` it resolves an empty remote command, so `Match command` and
    /// `Match sessiontype` lines can differ from a real discovery.
    pub fn ssh_inspect(
        &self,
        alias: Option<String>,
        purpose: SshPurposeInput,
    ) -> Result<SshInspectionRecord, SshTargetFailure> {
        let ssh = self.ssh.as_ref().ok_or(SshTargetFailure::NoSshSetup)?;
        let entry = match alias {
            Some(alias) => Some(
                ssh.entry(&alias)
                    .ok_or(SshTargetFailure::UnknownSshTarget { alias })?,
            ),
            None => None,
        };
        let target = entry.as_ref().map(|e| &e.target);
        let inspection = ssh.connector.inspect(target, purpose.into());
        Ok(SshInspectionRecord::from(&inspection))
    }

    /// Removes the SSH target of `alias`; `true` when there was one. Links already open to it
    /// stay.
    pub fn remove_ssh_target(&self, alias: String) -> bool {
        self.ssh
            .as_ref()
            .is_some_and(|ssh| ssh.remove_target(&alias))
    }

    /// Closes the P2P endpoint; links over it end, and a P2P link needs a new [`TastyNet`]
    /// after it. Drops the registered SSH targets; open SSH links stay, and a target
    /// registered again with [`TastyNet::set_ssh_target`] opens as before.
    pub fn shutdown(&self) {
        if let Some(p2p) = &self.p2p {
            p2p.endpoint().close();
        }
        if let Some(ssh) = &self.ssh {
            ssh.clear_targets();
        }
    }
}
