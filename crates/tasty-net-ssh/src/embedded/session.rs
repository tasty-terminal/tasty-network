//! Embedded SSH sessions: the TCP connection (or the jump host's `direct-tcpip` channel), the
//! handshake with the host key check, authentication, and the pool of open sessions
//! (docs/design/ssh-backends.md "내장 백엔드: 세션 하나에 채널 여럿", "지시어 분류").

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::client::{Config, GexParams, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PrivateKeyWithHashAlg};
use russh::{Disconnect, Limits, MethodKind};
use tasty_net_ssh_config::options::{AddressFamily, Flag, KeepAlives, PubkeyAuth};
use tasty_net_ssh_config::{Origin, Resolution};

use crate::MemoryKey;
use crate::backend::SshBackendError;
use crate::cancel::SshCancel;
use crate::inspect::{ConfigNote, NoteClass};
use crate::prompt::{KeyboardInteractiveRequest, SshPrompt};
use crate::sessions::{NewSession, Record};
use crate::settings::SshSettings;
use crate::{SshBackendKind, SshSessionCause};

use super::algorithms::{Proposal, proposal};
use super::hostkey::{Client, GivenUp, HostCheck};
use super::resolve::{Chain, RSA_MINIMUM_BITS, backend_note, refused};
use super::{
    Bounded, Ctx, LOG_TARGET, Paused, Runtime, SessionControl, ask, blocking, bounded,
    run_blocking, within,
};

/// How long `ssh` waits between two `ConnectionAttempts` (`sleep(1)`, `sshconnect.c:503`).
const ATTEMPT_PAUSE: Duration = Duration::from_secs(1);
/// `ConnectionAttempts` when the resolution has none (`readconf.c` `fill_default_options`).
const CONNECTION_ATTEMPTS: i32 = 1;
/// `NumberOfPasswordPrompts` when the resolution has none (`readconf.c:2924`).
const PASSWORD_PROMPTS: i32 = 3;
/// `PreferredAuthentications` when the resolution has none (`sshconnect2.c` `authlist`).
const DEFAULT_METHODS: &str = "gssapi-with-mic,hostbased,publickey,keyboard-interactive,password";
/// The originator of the `direct-tcpip` channels of jump hosts (`ssh -W` sends these).
pub(crate) const ORIGINATOR: &str = "127.0.0.1";
/// The start of a PuTTY key file, which OpenSSH does not read.
pub(crate) const PPK_HEADER: &str = "PuTTY-User-Key-File-";
/// The PEM line of an encrypted PKCS#8 key. russh decodes such a file without a passphrase as
/// a plain one and gives a DER error, not `KeyIsEncrypted` (`keys/format/pkcs8.rs`).
pub(crate) const PKCS8_ENCRYPTED_HEADER: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----";

/// One SSH connection: a russh handle and the jump host connection it runs over.
pub(crate) struct Conn {
    pub(crate) handle: Arc<Handle<Client>>,
    rt: tokio::runtime::Handle,
    _jump: Option<Arc<Conn>>,
    /// The end of the connection's session loop, for the session list.
    end: Arc<ConnEnd>,
}

/// The end of one connection's session loop (its russh handler goes when the loop ends, with
/// the reason [`Client`] heard last), as the session list needs it: the entry of the session
/// over the connection closes as lost at that end ([`ConnEnd::attach`]).
#[derive(Default)]
pub(crate) struct ConnEnd {
    state: Mutex<EndState>,
}

#[derive(Default)]
struct EndState {
    ended: bool,
    detail: Option<String>,
    record: Option<std::sync::Weak<Record>>,
}

impl ConnEnd {
    fn state(&self) -> std::sync::MutexGuard<'_, EndState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Why the connection is ending, as the session loop told its handler; the first one is
    /// kept.
    pub(crate) fn reason(&self, detail: String) {
        let mut state = self.state();
        if state.detail.is_none() {
            state.detail = Some(detail);
        }
    }

    /// The loss of the connection, with its reason.
    fn lost(&self) -> SshSessionCause {
        SshSessionCause::Lost {
            detail: self
                .state()
                .detail
                .clone()
                .unwrap_or_else(|| "the SSH connection ended".into()),
        }
    }

    /// The session loop ended: the attached entry closes as lost (an entry let go here first
    /// keeps its close).
    fn ended(&self) {
        let record = {
            let mut state = self.state();
            state.ended = true;
            state.record.take()
        };
        if let Some(record) = record.and_then(|r| r.upgrade()) {
            record.close(self.lost());
        }
    }

    /// Closes `record` as lost when the loop ends, or now when it already ended.
    fn attach(&self, record: &Arc<Record>) {
        let ended = {
            let mut state = self.state();
            if !state.ended {
                state.record = Some(Arc::downgrade(record));
            }
            state.ended
        };
        if ended {
            record.close(self.lost());
        }
    }
}

/// Held by the russh handler of a connection: its drop is the end of the session loop.
pub(crate) struct EndGuard(pub(crate) Arc<ConnEnd>);

impl Drop for EndGuard {
    fn drop(&mut self) {
        self.0.ended();
    }
}

impl Conn {
    /// Sends `SSH_MSG_DISCONNECT` without waiting.
    pub(crate) fn disconnect(&self) {
        let handle = Arc::clone(&self.handle);
        drop(self.rt.spawn(async move {
            // A session that already ended has nobody to tell.
            handle
                .disconnect(Disconnect::ByApplication, "", "")
                .await
                .unwrap_or_default();
        }));
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.disconnect();
    }
}

/// An open embedded session: one number of the connector, its connection and the notes of
/// its connection (key files, algorithms, the agent, `@cert-authority` lines).
pub(crate) struct Session {
    pub(crate) id: u64,
    pub(crate) conn: Arc<Conn>,
    pub(crate) notes: Vec<ConfigNote>,
    pub(crate) runtime: Arc<Runtime>,
    /// When a channel of this session (exec, port discovery, tunnel) last carried something
    /// (the `global` timer of `ChannelTimeout`, [`ChannelTimer`]).
    pub(crate) used: Arc<LastUsed>,
    /// The session's entry in the connector's session list.
    pub(crate) record: Arc<Record>,
}

impl Drop for Session {
    /// The last handle on the session went: it is let go here, unless its connection had
    /// already ended.
    fn drop(&mut self) {
        let cause = if self.conn.is_closed() {
            self.conn.end.lost()
        } else {
            SshSessionCause::Released
        };
        self.record.close(cause);
    }
}

/// The pool key of a chain: the resolutions as `ssh -G` prints them, without the values that
/// are per channel (docs/design/ssh-backends.md "용도마다 해석하고, 같을 때만 세션을
/// 나눈다"), with the key files and known_hosts files, and the public keys of the target's
/// memory keys: two targets that differ only in those get two sessions, so a call never runs
/// on a session another key got in with.
fn session_key(chain: &Chain) -> String {
    const PER_CHANNEL: [&str; 5] = [
        "sessiontype",
        "sendenv",
        "setenv",
        "remotecommand",
        "requesttty",
    ];
    let mut key = String::new();
    for res in chain.hops.iter().chain(std::iter::once(&chain.dest)) {
        let dump = res.dump_client_config().unwrap_or_default();
        for line in dump.lines() {
            let keyword = line.split(' ').next().unwrap_or_default();
            if !PER_CHANNEL.contains(&keyword) {
                key.push_str(line);
                key.push('\n');
            }
        }
        for k in &res.identity_files {
            key.push_str(k.path.as_deref().unwrap_or_default());
            key.push('\n');
        }
        for f in &res.known_hosts_files {
            key.push_str(&f.to_string_lossy());
            key.push('\n');
        }
        key.push('\0');
    }
    for k in &chain.memory_keys {
        key.push_str(&k.fingerprint().to_string());
        key.push('\n');
    }
    key
}

/// The session for `chain`: an open one with the same key, or a new one. It has no deadline;
/// the cancel of the current thread's [`crate::SshCancelScope`], when there is one, stops it
/// (the transport's attempt cancel, also while the local network check is waited for).
pub(crate) fn open(ctx: Ctx<'_>, chain: &Chain) -> Result<Arc<Session>, SshBackendError> {
    let bound = crate::cancel::current_cancel().map(|cancel| OpenBound {
        deadline: None,
        cancel: Some(cancel),
        poll: ctx.settings.poll_max(),
        local_wait: None,
    });
    open_within(ctx, chain, bound).map_err(|stop| match stop {
        OpenStop::Failed(e) => e,
        // Without a deadline the open is not out of time here.
        OpenStop::Expired => SshBackendError::Session {
            detail: "the session open stopped".into(),
        },
        OpenStop::Cancelled => SshBackendError::Session {
            detail: "the session open was cancelled".into(),
        },
    })
}

/// A bound on opening a new session: its deadline (prompt time and the local network check's
/// wait not counted), and the cancel looked at every `poll`. `local_wait`, when given, gets the
/// time the local network check was waited for, for a caller whose own budget does not count
/// it either (port discovery).
pub(crate) struct OpenBound {
    pub(crate) deadline: Option<Instant>,
    pub(crate) cancel: Option<SshCancel>,
    pub(crate) poll: Duration,
    pub(crate) local_wait: Option<Arc<Paused>>,
}

/// Why [`open_within`] gave no session.
pub(crate) enum OpenStop {
    Failed(SshBackendError),
    Expired,
    Cancelled,
}

/// [`open`] within `bound`: connecting, the host key check and authentication (agent answers
/// included) stop at its deadline or cancel.
pub(crate) fn open_within(
    ctx: Ctx<'_>,
    chain: &Chain,
    bound: Option<OpenBound>,
) -> Result<Arc<Session>, OpenStop> {
    let key = session_key(chain);
    if let Some(found) = ctx
        .shared
        .pool()
        .get(&key)
        .and_then(std::sync::Weak::upgrade)
        .filter(|s| !s.conn.is_closed())
    {
        return Ok(found);
    }
    let runtime = ctx.shared.runtime(ctx.settings).map_err(OpenStop::Failed)?;
    let Some(rt) = runtime.handle().cloned() else {
        return Err(OpenStop::Failed(SshBackendError::Session {
            detail: "the embedded SSH runtime stopped".into(),
        }));
    };
    let notes = Arc::new(Mutex::new(chain.notes.clone()));
    let paused = Arc::new(Paused::default());
    // The plans read the known_hosts and `RevokedHostKeys` files: on a blocking thread, under
    // the bound with the connection.
    let hosts: Vec<Resolution> = chain
        .hops
        .iter()
        .chain(std::iter::once(&chain.dest))
        .cloned()
        .collect();
    let (settings, prompt) = (ctx.settings.clone(), ctx.prompt.cloned());
    // The memory keys stay out of the blocking thread, which keeps what it holds after a
    // cancel drops this future: they join the destination's plan once the files are read.
    let memory_keys = chain.memory_keys.clone();
    let local = ctx.local_network.cloned().map(|check| LocalCheck {
        check,
        timeout: ctx.settings.local_network_check_timeout(),
        paused: Arc::clone(&paused),
        cancel: bound.as_ref().and_then(|b| b.cancel.clone()),
        waited: bound.as_ref().and_then(|b| b.local_wait.clone()),
        waiting: Arc::clone(&ctx.shared.local_checks),
        gone: Arc::clone(&ctx.shared.gone),
        deadline: bound.as_ref().and_then(|b| b.deadline),
    });
    // A key recorded by `accept-new` follows the bound's cancel too (and the wait on each
    // handshake, [`GivenUp`]).
    let cancel = bound.as_ref().and_then(|b| b.cancel.clone());
    let opening = {
        let (notes, paused) = (Arc::clone(&notes), Arc::clone(&paused));
        async move {
            let mut plans = blocking(move || {
                hosts
                    .iter()
                    .map(|res| {
                        plan(
                            &settings,
                            prompt.as_ref(),
                            cancel.as_ref(),
                            res,
                            &notes,
                            &paused,
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|refusal| {
                        refused(
                            refusal,
                            notes
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .clone(),
                        )
                    })
            })
            .await??;
            // The memory keys go to the destination only (its `-i` place).
            if let Some(dest) = plans.last_mut() {
                dest.auth.memory = memory_keys;
            }
            connect_chain(plans, local, rt).await
        }
    };
    let conn = match bound {
        None => run_blocking(&runtime, opening).map_err(OpenStop::Failed)?,
        Some(bound) => {
            let (deadline, cancel) = (bound.deadline, bound.cancel.clone());
            let out = run_blocking(&runtime, {
                let paused = Arc::clone(&paused);
                async move {
                    Ok(within(
                        opening,
                        bound.deadline,
                        &paused,
                        bound.cancel.as_ref(),
                        bound.poll,
                    )
                    .await)
                }
            })
            .map_err(OpenStop::Failed)?;
            let conn = match out {
                Bounded::Done(conn) => conn,
                Bounded::Expired => return Err(OpenStop::Expired),
                Bounded::Cancelled => return Err(OpenStop::Cancelled),
            };
            // The open may have ended between two looks of the wait at the cancel and the
            // deadline (pushed back by the prompt time, as the wait sees it): a stopped open is
            // not put in the pool or shown to the hook, and its connection is closed.
            if cancel.as_ref().is_some_and(SshCancel::is_cancelled) {
                return Err(OpenStop::Cancelled);
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline + paused.total()) {
                return Err(OpenStop::Expired);
            }
            conn.map_err(OpenStop::Failed)?
        }
    };
    let id = ctx.next_session.fetch_add(1, Ordering::Relaxed);
    let notes = notes
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let effective = chain.effective();
    let record = ctx.sessions.open(NewSession {
        id,
        backend: SshBackendKind::Embedded,
        host: effective.hostname,
        port: Some(effective.port),
        user: Some(effective.user),
    });
    let session = Arc::new(Session {
        id,
        conn,
        notes,
        runtime,
        used: Arc::new(LastUsed::now()),
        record,
    });
    session.conn.end.attach(&session.record);
    {
        let mut pool = ctx.shared.pool();
        pool.retain(|_, s| s.strong_count() > 0);
        pool.insert(key, Arc::downgrade(&session));
    }
    if let Some(hook) = ctx.hook {
        hook.call(SessionControl {
            id,
            session: Arc::downgrade(&session.conn),
        });
    }
    Ok(session)
}

/// Where the agent is (`IdentityAgent`, else `SSH_AUTH_SOCK`).
enum AgentSource {
    None,
    Env,
    Path(String),
}

/// What authenticating one host needs.
struct AuthPlan {
    user: String,
    host: String,
    methods: Vec<MethodKind>,
    /// The target's memory keys, before the key files (the destination's plan only, put in
    /// outside the blocking thread that makes the plans).
    memory: Vec<MemoryKey>,
    identities: Vec<(PathBuf, Origin)>,
    certificates: Vec<PathBuf>,
    try_cert_files: bool,
    identities_only: bool,
    agent: AgentSource,
    kbd_devices: Option<String>,
    prompts: u32,
    pubkey_accepted: Vec<String>,
    required_rsa: u32,
    prompt: Option<Arc<dyn SshPrompt>>,
    prompt_timeout: Duration,
    paused: Arc<Paused>,
    notes: Arc<Mutex<Vec<ConfigNote>>>,
}

impl AuthPlan {
    fn note(&self, keyword: &str, origin: &Origin, class: NoteClass) {
        let note = backend_note(keyword, origin, class);
        let mut notes = self
            .notes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !notes.contains(&note) {
            notes.push(note);
        }
    }
}

/// How to connect to one host of a chain.
struct HostPlan {
    host: String,
    port: u16,
    config: Arc<Config>,
    check: Arc<HostCheck>,
    connect_timeout: Duration,
    /// `embedded.auth_timeout`: the key exchange and the authentication, from the banner.
    auth_timeout: Duration,
    attempts: u32,
    family: Option<AddressFamily>,
    bind: Option<String>,
    tcp_keepalive: bool,
    channel_open_timeout: Duration,
    /// `ChannelTimeout` of this host, for the channel it opens to the next hop.
    channel_timeouts: Vec<String>,
    paused: Arc<Paused>,
    auth: AuthPlan,
}

/// The russh configuration of a resolution: the settings, and the directives where they win.
fn config(
    settings: &SshSettings,
    res: &Resolution,
    proposal: Proposal,
    notes: &Mutex<Vec<ConfigNote>>,
) -> Result<Config, String> {
    let o = &res.options;
    let mut rekey_bytes = settings.rekey_bytes();
    if let Some(limit) = o.rekey_limit.and_then(|l| usize::try_from(l).ok())
        && limit > usize::MIN
    {
        // `Limits::new` asserts the bound of the setting's range.
        let max = SshSettings::default().rekey_bytes();
        if limit > max {
            let note = backend_note(
                "rekeylimit",
                &res.source_of("rekeylimit"),
                NoteClass::Clamped,
            );
            let mut notes = notes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !notes.contains(&note) {
                notes.push(note);
            }
        }
        rekey_bytes = limit.min(max);
    }
    let rekey_time = o
        .rekey_interval
        .and_then(|s| u64::try_from(s).ok())
        .filter(|s| *s > u64::MIN)
        .map_or(settings.rekey_time(), Duration::from_secs);
    let (min, preferred, max) = settings.gex_bits();
    let keepalive = o
        .server_alive_interval
        .and_then(|s| u64::try_from(s).ok())
        .filter(|s| *s > u64::MIN)
        .map(Duration::from_secs);
    Ok(Config {
        limits: Limits::new(rekey_bytes, rekey_bytes, rekey_time),
        window_size: settings.window_size(),
        maximum_packet_size: settings.max_packet_size(),
        channel_buffer_size: settings.channel_buffer(),
        preferred: proposal.preferred,
        inactivity_timeout: None,
        keepalive_interval: keepalive,
        keepalive_max: o
            .server_alive_count_max
            .and_then(|c| usize::try_from(c).ok())
            .unwrap_or(usize::try_from(settings.server_alive_count_max()).unwrap_or(usize::MAX)),
        gex: GexParams::for_client_config(min, preferred, max).map_err(|e| e.to_string())?,
        nodelay: true,
        ..Config::default()
    })
}

fn plan(
    settings: &SshSettings,
    prompt: Option<&Arc<dyn SshPrompt>>,
    cancel: Option<&SshCancel>,
    res: &Resolution,
    notes: &Arc<Mutex<Vec<ConfigNote>>>,
    paused: &Arc<Paused>,
) -> Result<HostPlan, crate::inspect::RefusalNote> {
    let o = &res.options;
    let check = HostCheck::prepare(
        res,
        prompt.cloned(),
        settings.prompt_timeout(),
        Arc::clone(paused),
        Arc::clone(notes),
    )?
    .with_cancel(cancel.cloned());
    let proposal = {
        let mut n = notes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        proposal(res, &check.known_types(), &mut n)?
    };
    let pubkey_accepted = proposal.pubkey_accepted.clone();
    let config =
        config(settings, res, proposal, notes).map_err(|message| crate::inspect::RefusalNote {
            kind: "config_error",
            keyword: None,
            origin: None,
            message,
        })?;
    let batch = o.batch_mode.is_some_and(Flag::is_yes);
    let methods = o
        .preferred_authentications
        .as_deref()
        .unwrap_or(DEFAULT_METHODS)
        .split(',')
        .filter_map(|m| m.parse::<MethodKind>().ok())
        .filter(|m| match m {
            MethodKind::PublicKey => !matches!(o.pubkey_authentication, Some(PubkeyAuth::No)),
            MethodKind::Password => !matches!(o.password_authentication, Some(Flag::No)),
            MethodKind::KeyboardInteractive => {
                !matches!(o.kbd_interactive_authentication, Some(Flag::No))
            }
            // GSSAPI and hostbased are shown by the resolution and not tried.
            _ => false,
        })
        .collect();
    let agent = match o.identity_agent.as_deref() {
        Some(a) if a.eq_ignore_ascii_case("none") => AgentSource::None,
        Some("SSH_AUTH_SOCK") | None => AgentSource::Env,
        Some(path) => AgentSource::Path(path.to_string()),
    };
    let to_u32 =
        |v: Option<i32>, default: i32| u32::try_from(v.unwrap_or(default)).unwrap_or_default();
    Ok(HostPlan {
        host: res.host.clone(),
        port: Chain::port(res),
        config: Arc::new(config),
        check: Arc::new(check),
        connect_timeout: o
            .connection_timeout
            .and_then(|s| u64::try_from(s).ok())
            .map_or(settings.connect_timeout(), Duration::from_secs),
        auth_timeout: settings.auth_timeout(),
        attempts: to_u32(o.connection_attempts, CONNECTION_ATTEMPTS).max(1),
        family: o.address_family,
        bind: o.bind_address.clone(),
        tcp_keepalive: !matches!(o.tcp_keep_alive, Some(KeepAlives::Off)),
        channel_open_timeout: settings.channel_open_timeout(),
        channel_timeouts: o.channel_timeouts.clone(),
        paused: Arc::clone(paused),
        auth: AuthPlan {
            user: Chain::user(res).to_string(),
            host: res.host.clone(),
            methods,
            // The destination's are put in after the plans are made (`open_within`).
            memory: Vec::new(),
            identities: res
                .identity_files
                .iter()
                .filter_map(|k| Some((PathBuf::from(k.path.as_ref()?), k.origin.clone())))
                .collect(),
            certificates: res
                .certificate_files
                .iter()
                .filter_map(|k| k.path.as_ref().map(PathBuf::from))
                .collect(),
            try_cert_files: res.certificate_files.is_empty(),
            identities_only: o.identities_only.is_some_and(Flag::is_yes),
            agent,
            kbd_devices: o.kbd_interactive_devices.clone(),
            prompts: to_u32(o.number_of_password_prompts, PASSWORD_PROMPTS),
            pubkey_accepted,
            required_rsa: to_u32(o.required_rsa_size, RSA_MINIMUM_BITS),
            prompt: if batch { None } else { prompt.cloned() },
            prompt_timeout: settings.prompt_timeout(),
            paused: Arc::clone(paused),
            notes: Arc::clone(notes),
        },
    })
}

/// The application's direct LAN check of a new session (docs/design/mobile.md "직접 LAN
/// 연결"): asked only for the first hop, whose socket is the device's.
pub(crate) struct LocalCheck {
    check: Arc<dyn crate::LocalNetworkCheck>,
    /// `embedded.local_network_check_timeout`.
    timeout: Duration,
    /// The session's question time: the wait for the answer does not count against the
    /// connection's deadlines, as an [`SshPrompt`] answer does not.
    paused: Arc<Paused>,
    /// The cancel of the open's bound: an answer that comes after it is dropped.
    cancel: Option<SshCancel>,
    /// The caller's own record of the wait ([`OpenBound::local_wait`]).
    waited: Option<Arc<Paused>>,
    /// The checks the connector waits for now ([`crate::settings::LOCAL_NETWORK_CHECKS_MAX`]).
    waiting: Arc<std::sync::atomic::AtomicUsize>,
    /// [`super::Embedded::gone`]: the connector was dropped.
    gone: Arc<std::sync::atomic::AtomicBool>,
    /// The open's deadline ([`OpenBound::deadline`]), pushed back by `paused`.
    deadline: Option<Instant>,
}

/// Whether the attempt a local network check belongs to is still going (docs/design/mobile.md
/// "직접 LAN 연결"): it ends with the attempt's cancel, the check's deadline or the
/// connector's drop, whichever comes first, and once ended it stays ended. An answer is
/// valid only if its callback started and returned while the attempt was going.
struct AttemptLife {
    ended: std::sync::atomic::AtomicBool,
    cancel: Option<SshCancel>,
    /// `embedded.local_network_check_timeout` after the check started.
    check_deadline: Instant,
    gone: Arc<std::sync::atomic::AtomicBool>,
}

impl AttemptLife {
    fn ended(&self) -> bool {
        if self.ended.load(Ordering::Acquire) {
            return true;
        }
        let ended = self.cancel.as_ref().is_some_and(SshCancel::is_cancelled)
            || Instant::now() >= self.check_deadline
            || self.gone.load(Ordering::Acquire);
        if ended {
            self.ended.store(true, Ordering::Release);
        }
        ended
    }
}

/// A check's place among those a connector waits for, until its callback returns or its job
/// is dropped before it started.
struct CheckSlot(Arc<std::sync::atomic::AtomicUsize>);

impl CheckSlot {
    fn take(waiting: &Arc<std::sync::atomic::AtomicUsize>) -> Option<Self> {
        waiting
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < crate::settings::LOCAL_NETWORK_CHECKS_MAX).then(|| n.saturating_add(1))
            })
            .ok()
            .map(|_| Self(Arc::clone(waiting)))
    }
}

impl Drop for CheckSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A blocking job that is aborted when it is dropped: a job that has not started then never
/// runs (one that runs goes on, and its answer is not read).
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl LocalCheck {
    /// Whether the application allows the connection to `host` (at `addr`, when it is known).
    /// The one place the callback is called (docs/design/mobile.md "직접 LAN 연결"). An answer
    /// is valid only if its callback started and returned while the attempt was going
    /// ([`AttemptLife`]); the life is looked at in three places:
    /// - Here, before a place is taken: an attempt already cancelled or past the open's
    ///   deadline calls no callback, takes no place, and stays pending for the bound around the
    ///   open to end it as cancelled or out of time.
    /// - In the blocking job, right before the callback: a job taken from the queue after the
    ///   attempt ended calls no callback.
    /// - In the blocking job, when the callback returned: an allow that came after the end is
    ///   no allow, whatever the order in which the wait then sees the answer and its deadline.
    ///
    /// Besides: no answer in `embedded.local_network_check_timeout` is a refusal, and so is a
    /// check past [`crate::settings::LOCAL_NETWORK_CHECKS_MAX`] waiting in the connector; a job
    /// that has not started is aborted when this future is dropped; an attempt cancelled when
    /// the answer is read opens no socket (pending, as above); and the wait does not count
    /// against the connection's deadlines (`paused`) or the caller's budget (`waited`).
    async fn allows(&self, host: &str, addr: Option<std::net::IpAddr>) -> bool {
        let past_deadline = self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline + self.paused.mark());
        if past_deadline || self.cancel.as_ref().is_some_and(SshCancel::is_cancelled) {
            std::future::pending::<()>().await;
        }
        let life = Arc::new(AttemptLife {
            ended: std::sync::atomic::AtomicBool::new(false),
            cancel: self.cancel.clone(),
            check_deadline: Instant::now() + self.timeout,
            gone: Arc::clone(&self.gone),
        });
        let Some(slot) = CheckSlot::take(&self.waiting) else {
            tracing::debug!(
                target: LOG_TARGET,
                %host,
                "too many local network checks are waited for; refused"
            );
            return false;
        };
        let started = Instant::now();
        let question = self.paused.open();
        let (check, name, job_life) =
            (Arc::clone(&self.check), host.to_string(), Arc::clone(&life));
        let mut job = AbortOnDrop(tokio::task::spawn_blocking(move || {
            let _slot = slot;
            if job_life.ended() {
                return None;
            }
            let allowed = check.allow(&name, addr);
            Some(allowed && !job_life.ended())
        }));
        let answer = tokio::time::timeout(self.timeout, &mut job.0).await;
        drop(question);
        if let Some(waited) = &self.waited {
            waited.add(started.elapsed());
        }
        let allowed = matches!(answer, Ok(Ok(Some(true))));
        tracing::debug!(
            target: LOG_TARGET,
            %host,
            ?addr,
            allowed,
            "local network check"
        );
        if self.cancel.as_ref().is_some_and(SshCancel::is_cancelled) {
            std::future::pending::<()>().await;
        }
        allowed
    }
}

/// Connects the hosts of a chain in order, each over the one before it. `local` is asked
/// before the first hop's socket.
async fn connect_chain(
    plans: Vec<HostPlan>,
    local: Option<LocalCheck>,
    rt: tokio::runtime::Handle,
) -> Result<Arc<Conn>, SshBackendError> {
    let mut parent: Option<(Arc<Conn>, Vec<String>)> = None;
    for plan in plans {
        let end = Arc::new(ConnEnd::default());
        let (mut handle, login) = match &parent {
            None => connect_direct(&plan, local.as_ref(), &end).await?,
            Some((jump, jump_timeouts)) => {
                let started = Instant::now();
                let opened = open_channel(
                    Arc::clone(&jump.handle),
                    ChannelKind::DirectTcpip {
                        host: plan.host.clone(),
                        port: u32::from(plan.port),
                        originator_port: u32::from(u16::MIN),
                    },
                    plan.channel_open_timeout,
                    None,
                )
                .await;
                let channel = match opened {
                    Opened::Channel(channel) => channel,
                    Opened::Failed(e) => {
                        return Err(SshBackendError::Connect {
                            host: plan.host.clone(),
                            port: plan.port,
                            detail: format!("the jump host could not open the channel: {e}"),
                        });
                    }
                    Opened::TimedOut | Opened::Expired | Opened::Cancelled => {
                        return Err(SshBackendError::TimedOut {
                            host: plan.host.clone(),
                            waited: started.elapsed(),
                        });
                    }
                };
                // The hop's channel has the jump host's `ChannelTimeout` limits of the type
                // `ssh -W` gives it, and the jump connection carries nothing else: its
                // `global` limit is this channel's too.
                let timer = ChannelTimer::new(
                    jump_timeouts,
                    STDIO_FORWARD_CHANNEL,
                    Arc::new(LastUsed::now()),
                );
                // A proxy's banner gets the whole `ConnectTimeout` (`ssh_proxy_connect`).
                handshake(
                    &plan,
                    Watched::closing(channel.into_stream(), timer),
                    None,
                    Instant::now() + plan.connect_timeout,
                    &end,
                )
                .await?
            }
        };
        // The authentication of the host shares `embedded.auth_timeout` with the key exchange
        // (prompt time does not count), so a server that keeps changing its list of methods or
        // keeps answering partial success cannot hold the session open forever.
        match bounded(
            authenticate(&mut handle, &plan.auth),
            login.deadline(&plan),
            &plan.paused,
            None,
            plan.auth_timeout,
        )
        .await
        {
            Bounded::Done(done) => done?,
            Bounded::Expired | Bounded::Cancelled => {
                return Err(SshBackendError::TimedOut {
                    host: plan.host.clone(),
                    waited: login.banner.elapsed(),
                });
            }
        }
        let conn = Arc::new(Conn {
            handle: Arc::new(handle),
            rt: rt.clone(),
            _jump: parent.take().map(|(jump, _)| jump),
            end,
        });
        parent = Some((conn, plan.channel_timeouts));
    }
    parent
        .map(|(conn, _)| conn)
        .ok_or_else(|| SshBackendError::Session {
            detail: "no host to connect".into(),
        })
}

/// The TCP connection to the first host: its addresses in order, `ConnectionAttempts` rounds.
/// `local` is asked first for a `.local` name (before it is looked up) or for a host with a
/// local network address (after the lookup); a refusal opens no socket. A socket Android
/// blocked for the local network permission ends the connection with no further address or
/// round.
async fn connect_direct(
    plan: &HostPlan,
    local: Option<&LocalCheck>,
    end: &Arc<ConnEnd>,
) -> Result<(Handle<Client>, Login), SshBackendError> {
    let fail = |detail: String| SshBackendError::Connect {
        host: plan.host.clone(),
        port: plan.port,
        detail,
    };
    let denied = || SshBackendError::LocalNetworkDenied {
        host: plan.host.clone(),
    };
    let mdns = crate::local_network::is_mdns_name(&plan.host);
    if let Some(local) = local
        && mdns
        && !local.allows(&plan.host, None).await
    {
        return Err(denied());
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((plan.host.as_str(), plan.port))
        .await
        .map_err(|e| fail(format!("name lookup failed: {e}")))?
        .filter(|a| match plan.family {
            Some(AddressFamily::Inet) => a.is_ipv4(),
            Some(AddressFamily::Inet6) => a.is_ipv6(),
            _ => true,
        })
        .collect();
    if addrs.is_empty() {
        return Err(fail("no address of the allowed family".into()));
    }
    // A name asked about before its lookup is not asked again for its addresses.
    let first_local = addrs
        .iter()
        .map(SocketAddr::ip)
        .find(|ip| crate::local_network::is_local_address(*ip));
    // A test server on loopback stands for a local network host where a test marks its port
    // or its connector's check.
    #[cfg(test)]
    let first_local = first_local.or_else(|| {
        let marked = local.is_some_and(|l| local_for_test::has_check(&l.check));
        addrs
            .iter()
            .find(|a| marked || local_for_test::has(a.port()))
            .map(SocketAddr::ip)
    });
    if let (Some(local), Some(ip), false) = (local, first_local, mdns)
        && !local.allows(&plan.host, Some(ip)).await
    {
        return Err(denied());
    }
    let bind = match &plan.bind {
        Some(b) => Some(
            tokio::net::lookup_host((b.as_str(), u16::MIN))
                .await
                .map_err(|e| fail(format!("BindAddress {b}: {e}")))?
                .collect::<Vec<_>>(),
        ),
        None => None,
    };
    let mut last = String::new();
    for round in 0..plan.attempts {
        if round > u32::MIN {
            tokio::time::sleep(ATTEMPT_PAUSE).await;
        }
        for addr in &addrs {
            let socket = match socket_for(addr, bind.as_deref(), plan.tcp_keepalive) {
                Ok(s) => s,
                Err(e) => {
                    last = e.to_string();
                    continue;
                }
            };
            // The banner exchange gets what the TCP connection left of `ConnectTimeout`
            // (`ssh_connect_direct`, "timeout: %d ms remain after connect").
            let tried = Instant::now();
            // The block reason is read before the attempt's descriptor goes (Android only).
            let probe = crate::local_network::BlockProbe::of(&socket);
            #[cfg(test)]
            opened_sockets::record(*addr);
            match tokio::time::timeout(plan.connect_timeout, socket.connect(*addr)).await {
                Ok(Ok(stream)) => {
                    // russh sets `TCP_NODELAY` only for its own connect.
                    stream.set_nodelay(true).unwrap_or_default();
                    let banner = tried + plan.connect_timeout;
                    return handshake(plan, stream, Some(addr.ip().to_string()), banner, end).await;
                }
                Ok(Err(e)) => last = format!("{addr}: {e}"),
                Err(_) => last = format!("{addr}: timed out after {:?}", plan.connect_timeout),
            }
            if probe.blocked() {
                return Err(SshBackendError::LocalNetworkBlocked {
                    host: plan.host.clone(),
                    addr: addr.ip(),
                });
            }
        }
    }
    Err(fail(last))
}

/// Ports whose loopback addresses the local network check is asked about, as a local network
/// address would be (a test server stands for a host on the local network). A port is marked
/// while the [`local_for_test::Marked`] guard lives, so an OS port given to another test
/// afterwards is loopback again. A check can be marked instead: then every loopback address of
/// the connector that asks it is asked about, and no other connector's.
#[cfg(test)]
pub(crate) mod local_for_test {
    use std::sync::{Arc, Mutex};

    static PORTS: Mutex<Vec<u16>> = Mutex::new(Vec::new());
    static CHECKS: Mutex<Vec<usize>> = Mutex::new(Vec::new());

    /// The mark of one check (its address), taken away when it is dropped: the guard goes
    /// before the check, so no later check at that address is marked.
    pub(crate) struct MarkedCheck(usize);

    impl Drop for MarkedCheck {
        fn drop(&mut self) {
            let mut checks = CHECKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(at) = checks.iter().position(|c| *c == self.0) {
                checks.swap_remove(at);
            }
        }
    }

    fn address<T: ?Sized>(check: &Arc<T>) -> usize {
        Arc::as_ptr(check).cast::<()>().addr()
    }

    #[must_use = "the check is marked while the guard lives"]
    pub(crate) fn mark_check<T: ?Sized>(check: &Arc<T>) -> MarkedCheck {
        let at = address(check);
        CHECKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(at);
        MarkedCheck(at)
    }

    pub(crate) fn has_check(check: &Arc<dyn crate::LocalNetworkCheck>) -> bool {
        CHECKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&address(check))
    }

    /// The mark of one port, taken away when it is dropped.
    pub(crate) struct Marked(u16);

    impl Drop for Marked {
        fn drop(&mut self) {
            let mut ports = PORTS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(at) = ports.iter().position(|p| *p == self.0) {
                ports.swap_remove(at);
            }
        }
    }

    #[must_use = "the port is marked while the guard lives"]
    pub(crate) fn mark(port: u16) -> Marked {
        PORTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(port);
        Marked(port)
    }

    pub(crate) fn has(port: u16) -> bool {
        PORTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&port)
    }
}

/// The sockets the embedded backend opened in this test process, by destination: a test that
/// refuses a connection sees that none was opened to its port.
#[cfg(test)]
pub(crate) mod opened_sockets {
    use std::net::SocketAddr;
    use std::sync::Mutex;

    static OPENED: Mutex<Vec<SocketAddr>> = Mutex::new(Vec::new());

    pub(crate) fn record(addr: SocketAddr) {
        OPENED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(addr);
    }

    /// How many sockets were opened so far to `port` on an address that is not loopback (the
    /// other tests connect to their servers on loopback, and an earlier test may have had a
    /// server on the same port number).
    pub(crate) fn to(port: u16) -> usize {
        OPENED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|a| a.port() == port && !a.ip().is_loopback())
            .count()
    }
}

fn socket_for(
    addr: &SocketAddr,
    bind: Option<&[SocketAddr]>,
    keepalive: bool,
) -> std::io::Result<tokio::net::TcpSocket> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    socket.set_keepalive(keepalive)?;
    if let Some(bind) = bind {
        let Some(local) = bind.iter().find(|b| b.is_ipv4() == addr.is_ipv4()) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "BindAddress has no address of the destination's family",
            ));
        };
        socket.bind(*local)?;
    }
    Ok(socket)
}

/// The end of the banner exchange of one host: the key exchange and the authentication after
/// it share `embedded.auth_timeout`.
struct Login {
    banner: Instant,
    /// The prompt time of the session when the banner exchange ended.
    paused: Duration,
}

impl Login {
    /// The deadline of the rest of the login as a new wait sees it: the prompt time since the
    /// banner is added, as a single [`bounded`] wait would have added it.
    fn deadline(&self, plan: &HostPlan) -> Instant {
        self.banner + plan.auth_timeout + plan.paused.since(self.paused)
    }
}

/// `stream` that tells `seen` when the server's identification line (`SSH-…` up to its line
/// end) has been read: the end of the banner exchange `ConnectTimeout` bounds in OpenSSH
/// (`kex_exchange_identification`). Lines before it are skipped, as the server may send them.
struct BannerWatch<S> {
    inner: S,
    /// The start of the line being read, up to the length of [`IDENT_PREFIX`].
    line: Vec<u8>,
    seen: Option<tokio::sync::oneshot::Sender<()>>,
}

/// The start of the SSH identification line (RFC 4253 §4.2).
const IDENT_PREFIX: &[u8] = b"SSH-";

impl<S> BannerWatch<S> {
    fn new(inner: S, seen: tokio::sync::oneshot::Sender<()>) -> Self {
        Self {
            inner,
            line: Vec::with_capacity(IDENT_PREFIX.len()),
            seen: Some(seen),
        }
    }

    fn look(&mut self, read: &[u8]) {
        for &b in read {
            if self.seen.is_none() {
                return;
            }
            if b == b'\n' {
                if self.line == IDENT_PREFIX
                    && let Some(seen) = self.seen.take()
                {
                    // The handshake that waits for it may have ended already.
                    seen.send(()).unwrap_or_default();
                }
                self.line.clear();
            } else if self.line.len() < IDENT_PREFIX.len() {
                self.line.push(b);
            }
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for BannerWatch<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if self.seen.is_some() {
            let read = buf.filled()[before..].to_vec();
            self.look(&read);
        }
        polled
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for BannerWatch<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// The SSH handshake over `stream`, with the host key check. The banner exchange is bounded
/// by `banner_deadline` (from `ConnectTimeout`), as in OpenSSH; the key exchange after it starts the
/// `embedded.auth_timeout` the authentication then shares ([`Login`]). Prompt time does not
/// count in either.
async fn handshake<S>(
    plan: &HostPlan,
    stream: S,
    address: Option<String>,
    banner_deadline: Instant,
    end: &Arc<ConnEnd>,
) -> Result<(Handle<Client>, Login), SshBackendError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let refusal = Arc::new(Mutex::new(None));
    // The session runs on its own task: once this wait stops without the connection (any
    // deadline, or this future dropped), its host key check records nothing.
    let given_up = GivenUp::default();
    let waiting = given_up.waiting();
    let client = Client {
        check: Arc::clone(&plan.check),
        address,
        refusal: Arc::clone(&refusal),
        given_up,
        end: EndGuard(Arc::clone(end)),
    };
    let (seen, banner) = tokio::sync::oneshot::channel();
    let stream = BannerWatch::new(stream, seen);
    let started = Instant::now();
    let mut connect = std::pin::pin!(russh::client::connect_stream(
        Arc::clone(&plan.config),
        stream,
        client
    ));
    let first = bounded(
        async {
            tokio::select! {
                biased;
                out = &mut connect => Some(out),
                Ok(()) = banner => None,
            }
        },
        banner_deadline,
        &plan.paused,
        None,
        plan.connect_timeout,
    )
    .await;
    // The banner exchange ended (or the handshake did, together with it).
    let login = Login {
        banner: Instant::now(),
        paused: plan.paused.mark(),
    };
    let done = match first {
        Bounded::Done(Some(out)) => Bounded::Done(out),
        Bounded::Done(None) => {
            bounded(
                &mut connect,
                login.deadline(plan),
                &plan.paused,
                None,
                plan.auth_timeout,
            )
            .await
        }
        Bounded::Expired => Bounded::Expired,
        Bounded::Cancelled => Bounded::Cancelled,
    };
    match &done {
        Bounded::Done(Ok(_)) => waiting.done(),
        Bounded::Done(Err(_)) | Bounded::Expired | Bounded::Cancelled => drop(waiting),
    }
    let refused = refusal
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    match (done, refused) {
        (_, Some(refusal)) => Err(SshBackendError::HostKey(Box::new(refusal))),
        (Bounded::Done(Ok(handle)), None) => Ok((handle, login)),
        (Bounded::Done(Err(e)), None) => Err(SshBackendError::Connect {
            host: plan.host.clone(),
            port: plan.port,
            detail: format!("the SSH handshake failed: {e}"),
        }),
        (Bounded::Expired | Bounded::Cancelled, None) => Err(SshBackendError::TimedOut {
            host: plan.host.clone(),
            waited: started.elapsed(),
        }),
    }
}

fn name(method: MethodKind) -> String {
    String::from(&method)
}

/// `none`, then the methods of `PreferredAuthentications` the server allows, as `ssh` does.
/// When the server answers with another list of methods (a partial success that asks for one
/// more method gives one), the order starts over from the first preferred method with the new
/// list, as `authmethod_get` (`sshconnect2.c:2457`) does, so a method that comes earlier in the
/// order can still follow the one the server accepted. A partial success with the same list
/// tries the same method again. What a method has used up is kept in [`AuthState`] across
/// these changes, as in the `Authctxt` of `ssh`.
async fn authenticate(handle: &mut Handle<Client>, plan: &AuthPlan) -> Result<(), SshBackendError> {
    let session_failed = |e: russh::Error| SshBackendError::Session {
        detail: format!("authentication: {e}"),
    };
    let mut tried = vec![name(MethodKind::None)];
    let mut remaining = match handle
        .authenticate_none(plan.user.clone())
        .await
        .map_err(session_failed)?
    {
        russh::client::AuthResult::Success => return Ok(()),
        russh::client::AuthResult::Failure {
            remaining_methods, ..
        } => remaining_methods,
    };
    let mut order = plan.methods.iter();
    let mut again = None;
    let mut state = AuthState::default();
    while let Some(method) = again.take().or_else(|| order.next()) {
        if !remaining.contains(method) {
            continue;
        }
        tried.push(name(*method));
        let outcome = match method {
            MethodKind::PublicKey => publickey(handle, plan, &remaining, &mut state).await?,
            MethodKind::KeyboardInteractive => keyboard_interactive(handle, plan).await?,
            MethodKind::Password => password(handle, plan, &remaining, &mut state).await?,
            _ => Step::FAILED,
        };
        match outcome {
            Step::Done => return Ok(()),
            Step::Failed {
                next: Some(next),
                partial,
            } => {
                if partial && let Some(keys) = &mut state.keys {
                    // A partial success starts the keys over (`pubkey_reset` in
                    // `input_userauth_failure`, `sshconnect2.c:636`); a plain failure keeps
                    // which were tried.
                    for (_, tried) in &mut keys.list {
                        *tried = false;
                    }
                }
                if next != remaining {
                    order = plan.methods.iter();
                } else if partial {
                    again = Some(method);
                }
                remaining = next;
            }
            Step::Failed { next: None, .. } => {}
        }
    }
    Err(SshBackendError::AuthFailed {
        user: plan.user.clone(),
        host: plan.host.clone(),
        tried,
        notes: plan
            .notes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
    })
}

/// What the methods used up in one authentication, kept when the server changes its list of
/// methods (the `Authctxt` of `sshconnect2.c`).
#[derive(Default)]
struct AuthState {
    /// The public key candidates, made on the first entry of the method (`pubkey_prepare`).
    keys: Option<KeyList>,
    /// The password questions asked (`attempt_passwd`, `sshconnect2.c:1050`), never more than
    /// `NumberOfPasswordPrompts` in one authentication.
    passwords: u32,
}

/// The agent connection of a client.
type Agent = AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>;

/// The public key candidates of one authentication, made once as `pubkey_prepare` does, with
/// the agent connection and identities they were made from. Each candidate has whether it was
/// tried (`Identity.tried`); only a partial success clears them. So a key the agent drops or
/// adds meanwhile, or a certificate file that appears, does not move which key comes next.
struct KeyList {
    agent: Option<Agent>,
    agent_ids: Vec<AgentIdentity>,
    list: Vec<(Candidate, bool)>,
}

/// How one method ended: success, or failure with the methods the server allows next and
/// whether the server accepted the method as one of several it asks for (partial success).
enum Step {
    Done,
    Failed {
        next: Option<russh::MethodSet>,
        partial: bool,
    },
}

impl Step {
    /// A failure without an answer of the server.
    const FAILED: Self = Self::Failed {
        next: None,
        partial: false,
    };

    /// Whether the method is over: success, a partial success, or a failure whose list of
    /// methods is not `remaining`. After the last two the order goes on with the server's
    /// answer, as `ssh` picks the method again on every failure (`input_userauth_failure`).
    fn ends(&self, remaining: &russh::MethodSet) -> bool {
        match self {
            Self::Done => true,
            Self::Failed { partial, next } => {
                *partial || next.as_ref().is_some_and(|next| next != remaining)
            }
        }
    }
}

fn step(result: russh::client::AuthResult) -> Step {
    match result {
        russh::client::AuthResult::Success => Step::Done,
        russh::client::AuthResult::Failure {
            remaining_methods,
            partial_success,
        } => Step::Failed {
            next: Some(remaining_methods),
            partial: partial_success,
        },
    }
}

/// The signature algorithm name of a user key with `hash` (`rsa-sha2-512` for RSA, ...).
fn signature_name(alg: &Algorithm, hash: Option<HashAlg>) -> String {
    match alg {
        Algorithm::Rsa { .. } => Algorithm::Rsa { hash }.as_str().to_string(),
        other => other.as_str().to_string(),
    }
}

/// A key file as `ssh` reads it: PuTTY files and security keys are skipped with a note.
enum LoadedKey {
    Key(Arc<PrivateKey>),
    Skipped,
}

/// A private key file as read ([`read_key_text`]).
enum KeyText {
    Text(String),
    BadPermissions,
    Unreadable,
}

/// Reads a private key file. The permissions are judged on the file that is read, through one
/// open handle, as `sshkey_load_private_type` (`authfile.c`) does with `fstat` on its
/// descriptor: a file swapped in between cannot be read unjudged.
fn read_key_text(path: &Path) -> KeyText {
    let Ok(mut file) = std::fs::File::open(path) else {
        return KeyText::Unreadable;
    };
    if !key_permissions_ok(&file) {
        return KeyText::BadPermissions;
    }
    let mut text = String::new();
    if std::io::Read::read_to_string(&mut file, &mut text).is_err() {
        return KeyText::Unreadable;
    }
    KeyText::Text(text)
}

async fn load_key(plan: &AuthPlan, path: &Path, origin: &Origin) -> LoadedKey {
    let file = path.to_path_buf();
    let text = match blocking(move || read_key_text(&file)).await {
        Ok(KeyText::Text(text)) => text,
        Ok(KeyText::BadPermissions) => {
            plan.note("identityfile", origin, NoteClass::KeyPermissions);
            return LoadedKey::Skipped;
        }
        Ok(KeyText::Unreadable) | Err(_) => return LoadedKey::Skipped,
    };
    if text.trim_start().starts_with(PPK_HEADER) {
        plan.note("identityfile", origin, NoteClass::UnsupportedKeyFormat);
        return LoadedKey::Skipped;
    }
    let mut key = russh::keys::decode_secret_key(&text, None);
    let encrypted = match &key {
        Err(russh::keys::Error::KeyIsEncrypted) => true,
        Err(_) => text.lines().any(|l| l.trim() == PKCS8_ENCRYPTED_HEADER),
        Ok(_) => false,
    };
    if encrypted && let Some(prompt) = &plan.prompt {
        for _ in 0..plan.prompts {
            let file = path.to_path_buf();
            let Some(Some(passphrase)) = ask(
                Arc::clone(prompt),
                plan.prompt_timeout,
                &plan.paused,
                move |p| p.passphrase(&file),
            )
            .await
            else {
                break;
            };
            if passphrase.is_empty() {
                break;
            }
            key = russh::keys::decode_secret_key(&text, Some(&passphrase));
            if key.is_ok() {
                break;
            }
        }
    }
    match key {
        Ok(key)
            if matches!(
                key.algorithm(),
                Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256
            ) =>
        {
            plan.note("identityfile", origin, NoteClass::UnsupportedKeyFormat);
            LoadedKey::Skipped
        }
        Ok(key) => LoadedKey::Key(Arc::new(key)),
        Err(e) => {
            tracing::debug!(target: LOG_TARGET, "key file {} not used: {e}", path.display());
            LoadedKey::Skipped
        }
    }
}

/// Whether an open private key file may be used, as OpenSSH `sshkey_perm_ok` (`authfile.c`)
/// judges it on desktop Unix: a file the user owns that the group or others can read or write
/// (`mode & 077`) is not used. A file of another owner is not judged, as in OpenSSH. Where the
/// local user ID is not known (macOS here), every file is judged, which refuses more and never
/// less. A file whose metadata cannot be read is not used either, as `fstat` failing stops
/// OpenSSH. Android and iOS app storage has no such bits to judge.
#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
pub(crate) fn key_permissions_ok(file: &std::fs::File) -> bool {
    use std::os::unix::fs::MetadataExt;
    const GROUP_OTHER_BITS: u32 = 0o077;
    let Ok(meta) = file.metadata() else {
        return false;
    };
    let owned = super::resolve::local_uid().is_none_or(|uid| uid == meta.uid());
    !(owned && meta.mode() & GROUP_OTHER_BITS != 0)
}

/// Windows, Android and iOS: no Unix permission bits to judge.
#[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
pub(crate) fn key_permissions_ok(_file: &std::fs::File) -> bool {
    true
}

/// The agent's identities, or `None` (noted) when there is no agent to ask.
async fn agent(
    plan: &AuthPlan,
) -> Option<(
    AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>,
    Vec<AgentIdentity>,
)> {
    let connected = match &plan.agent {
        AgentSource::None => return None,
        AgentSource::Env => match std::env::var_os("SSH_AUTH_SOCK") {
            Some(path) => connect_agent(Path::new(&path)).await,
            None => default_agent().await,
        },
        AgentSource::Path(path) => connect_agent(Path::new(path)).await,
    };
    let Some(mut client) = connected else {
        plan.note(
            "identityagent",
            &Origin::Default,
            NoteClass::AgentUnavailable,
        );
        return None;
    };
    match client.request_identities().await {
        Ok(ids) => Some((client, ids)),
        Err(_) => {
            plan.note(
                "identityagent",
                &Origin::Default,
                NoteClass::AgentUnavailable,
            );
            None
        }
    }
}

#[cfg(unix)]
async fn connect_agent(
    path: &Path,
) -> Option<AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>> {
    AgentClient::connect_uds(path)
        .await
        .ok()
        .map(AgentClient::dynamic)
}

#[cfg(windows)]
async fn connect_agent(
    path: &Path,
) -> Option<AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>> {
    AgentClient::connect_named_pipe(path)
        .await
        .ok()
        .map(AgentClient::dynamic)
}

/// Without `SSH_AUTH_SOCK`: Windows has the OpenSSH agent pipe and Pageant; elsewhere there is
/// no agent.
#[cfg(windows)]
async fn default_agent()
-> Option<AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>> {
    const OPENSSH_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";
    if let Some(client) = connect_agent(Path::new(OPENSSH_AGENT_PIPE)).await {
        return Some(client);
    }
    AgentClient::connect_pageant()
        .await
        .ok()
        .map(AgentClient::dynamic)
}

#[cfg(not(windows))]
async fn default_agent()
-> Option<AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>> {
    None
}

/// One public key attempt of the list `ssh` makes (`pubkey_prepare`, `sshconnect2.c`).
enum Candidate {
    /// A user certificate: a `CertificateFile`, the `<file>-cert` of a key file (`file`), or
    /// one the agent holds. The agent signs it when it holds the key, else the key file does.
    Cert {
        cert: Box<Certificate>,
        file: Option<(PathBuf, Origin)>,
    },
    /// A key the agent holds, signed by the agent: a key file's, a memory key's, or one of
    /// its own. A memory key with the same public key signs when the agent refuses.
    Agent(russh::keys::PublicKey, Option<MemoryKey>),
    /// A memory key of the target the agent does not hold, signed with itself.
    Memory(MemoryKey),
    /// A key file the agent does not hold. It is read (with a passphrase when it asks for one)
    /// when it is tried. `public` is its public key when it can be read without that.
    File {
        path: PathBuf,
        origin: Origin,
        public: Option<russh::keys::PublicKey>,
    },
}

/// The public key of a key file without its passphrase: the file itself when it is a public
/// key (an `IdentityFile` may name the `.pub` file of a key the agent holds), else
/// `<file>.pub`, else the public part of the file, which the OpenSSH format keeps readable when
/// the key is encrypted (`sshkey_load_public`, `authfile.c`).
fn file_public(path: &Path) -> Option<russh::keys::PublicKey> {
    // `sshkey_load_public` (`authfile.c`): the file itself as a public key, then `<file>.pub`,
    // then the public part of the private key file.
    let text = std::fs::read_to_string(path).ok();
    if let Some(public) = text
        .as_deref()
        .and_then(|t| russh::keys::PublicKey::from_openssh(t.trim()).ok())
    {
        return Some(public);
    }
    if let Some(public) = read_public(path) {
        return Some(public);
    }
    let text = text?;
    match PrivateKey::from_openssh(text.trim()) {
        Ok(key) => Some(key.public_key().clone()),
        Err(_) => russh::keys::decode_secret_key(&text, None)
            .ok()
            .map(|key| key.public_key().clone()),
    }
}

/// Whether two public keys are the same key (the comment is not part of it).
fn same_key(a: &russh::keys::PublicKey, b: &russh::keys::PublicKey) -> bool {
    a.key_data() == b.key_data()
}

/// Whether an RSA key is smaller than `RequiredRSASize` (`sshkey_check_rsa_length`).
fn too_small(key: &russh::keys::PublicKey, required: u32) -> bool {
    data_too_small(key.key_data(), required)
}

/// [`too_small`] for the key data of a key or a certificate.
fn data_too_small(data: &russh::keys::ssh_key::public::KeyData, required: u32) -> bool {
    data.rsa().is_some_and(|rsa| rsa.key_size() < required)
}

/// What [`candidates`] reads from the files of a plan, read on a blocking thread
/// ([`KeyFiles::read`]): for each key file its public key ([`file_public`]) and, when no
/// `CertificateFile` is given, its `<file>-cert` ([`read_certificate`]); and the
/// `CertificateFile` certificates.
#[derive(Default)]
struct KeyFiles {
    identities: Vec<(Option<russh::keys::PublicKey>, Option<Certificate>)>,
    certificates: Vec<Certificate>,
}

impl KeyFiles {
    async fn read(plan: &AuthPlan) -> Self {
        let paths: Vec<PathBuf> = plan.identities.iter().map(|(p, _)| p.clone()).collect();
        let (certificates, try_cert_files) = (plan.certificates.clone(), plan.try_cert_files);
        blocking(move || Self {
            identities: paths
                .iter()
                .map(|path| {
                    let cert = if try_cert_files {
                        read_certificate(path)
                    } else {
                        None
                    };
                    (file_public(path), cert)
                })
                .collect(),
            certificates: certificates
                .iter()
                .filter_map(|p| std::fs::read_to_string(p).ok())
                .filter_map(|text| Certificate::from_openssh(text.trim()).ok())
                .collect(),
        })
        .await
        .unwrap_or_default()
    }
}

/// The list of `ssh` (`pubkey_prepare`): the `CertificateFile` certificates, the agent's keys
/// that are key files or memory keys (in the agent's order), the agent's other keys unless
/// `IdentitiesOnly`, then the memory keys and the key files the agent does not hold, in that
/// order (the memory keys are at the place of `-i`), each key file followed by its
/// `<file>-cert` when no `CertificateFile` is given. `IdentitiesOnly` leaves out agent keys
/// only, so the memory keys are offered with it too (`sshconnect2.c:1866`, `:1901`). Agent keys and certificates (of every source) smaller than
/// `RequiredRSASize` are left out, as `pubkey_prepare` checks each with
/// `sshkey_check_rsa_length`.
fn candidates(plan: &AuthPlan, agent_ids: &[AgentIdentity], read: KeyFiles) -> Vec<Candidate> {
    use russh::keys::ssh_key::certificate::CertType;
    let user_cert = |cert: &Certificate| {
        cert.cert_type() == CertType::User && !data_too_small(cert.public_key(), plan.required_rsa)
    };
    let mut files: Vec<Candidate> = plan
        .memory
        .iter()
        .filter(|k| !too_small(k.public_key(), plan.required_rsa))
        .map(|k| Candidate::Memory(k.clone()))
        .collect();
    for ((path, origin), (public, cert)) in plan.identities.iter().zip(read.identities) {
        files.push(Candidate::File {
            path: path.clone(),
            origin: origin.clone(),
            public,
        });
        if let Some(cert) = cert.filter(user_cert) {
            files.push(Candidate::Cert {
                cert: Box::new(cert),
                file: Some((path.clone(), origin.clone())),
            });
        }
    }
    let mut list: Vec<Candidate> = read
        .certificates
        .into_iter()
        .filter(user_cert)
        .map(|cert| Candidate::Cert {
            cert: Box::new(cert),
            file: None,
        })
        .collect();
    let mut matched = Vec::new();
    let mut others = Vec::new();
    for id in agent_ids {
        let candidate = match id {
            AgentIdentity::PublicKey { key, .. } => {
                if too_small(key, plan.required_rsa) {
                    continue;
                }
                let held = files.iter().position(|f| match f {
                    Candidate::File {
                        public: Some(p), ..
                    } => same_key(p, key),
                    Candidate::Memory(m) => same_key(m.public_key(), key),
                    _ => false,
                });
                if let Some(at) = held {
                    let memory = match files.remove(at) {
                        Candidate::Memory(memory) => Some(memory),
                        _ => None,
                    };
                    matched.push(Candidate::Agent(key.clone(), memory));
                    continue;
                }
                Candidate::Agent(key.clone(), None)
            }
            AgentIdentity::Certificate { certificate, .. } => {
                if !user_cert(certificate) {
                    continue;
                }
                Candidate::Cert {
                    cert: Box::new(certificate.clone()),
                    file: None,
                }
            }
        };
        if !plan.identities_only {
            others.push(candidate);
        }
    }
    list.extend(matched);
    list.extend(others);
    list.extend(files);
    list
}

/// Public key authentication in the order of `ssh` ([`candidates`]). A key is tried only when
/// `PubkeyAcceptedAlgorithms` has its signature algorithm (a certificate: its certificate
/// type), as `pubkey_prepare` filters the list; a key file whose public key cannot be read
/// without its passphrase is judged once it is read. A key file is read when it is tried, so
/// its passphrase is asked only if no agent key or earlier key got in.
async fn publickey(
    handle: &mut Handle<Client>,
    plan: &AuthPlan,
    remaining: &russh::MethodSet,
    state: &mut AuthState,
) -> Result<Step, SshBackendError> {
    let session_failed = |e: russh::Error| SshBackendError::Session {
        detail: format!("public key authentication: {e}"),
    };
    let rsa_hash = handle
        .best_supported_rsa_hash()
        .await
        .map_err(session_failed)?
        .flatten();
    let accepted = |alg: &Algorithm| {
        plan.pubkey_accepted
            .contains(&signature_name(alg, rsa_hash))
    };
    let cert_accepted = |cert: &Certificate| {
        let alg = match cert.algorithm() {
            Algorithm::Rsa { .. } => Algorithm::Rsa { hash: rsa_hash },
            other => other,
        };
        plan.pubkey_accepted.contains(&alg.to_certificate_type())
    };
    if state.keys.is_none() {
        let (agent, agent_ids) = match agent(plan).await {
            Some((client, ids)) => (Some(client), ids),
            None => (None, Vec::new()),
        };
        let read = KeyFiles::read(plan).await;
        let list = candidates(plan, &agent_ids, read)
            .into_iter()
            .map(|c| (c, false))
            .collect();
        state.keys = Some(KeyList {
            agent,
            agent_ids,
            list,
        });
    }
    let Some(KeyList {
        agent,
        agent_ids,
        list,
    }) = state.keys.as_mut()
    else {
        return Ok(Step::FAILED);
    };
    // Key files read in this round, so one passphrase serves the key and its certificate.
    let mut loaded: Vec<(PathBuf, Option<Arc<PrivateKey>>)> = Vec::new();
    let mut last = Step::FAILED;
    for (candidate, tried) in list.iter_mut() {
        if *tried {
            continue;
        }
        // A candidate is used up when it is reached, sent or not (`id->tried++`).
        *tried = true;
        let result = match &*candidate {
            Candidate::Agent(key, memory) => {
                let Some(client) = agent.as_mut() else {
                    continue;
                };
                if !accepted(&key.algorithm()) {
                    continue;
                }
                match handle
                    .authenticate_publickey_with(plan.user.clone(), key.clone(), rsa_hash, client)
                    .await
                {
                    Ok(res) => res,
                    Err(e) => {
                        tracing::debug!(target: LOG_TARGET, "agent signing failed: {e}");
                        // The memory key of the same public key signs instead: the target
                        // gave it, so a refusing agent does not take it away.
                        let Some(memory) = memory else {
                            continue;
                        };
                        handle
                            .authenticate_publickey(
                                plan.user.clone(),
                                PrivateKeyWithHashAlg::new(memory.private_key(), rsa_hash),
                            )
                            .await
                            .map_err(session_failed)?
                    }
                }
            }
            Candidate::Cert { cert, file } => {
                if !cert_accepted(cert) {
                    continue;
                }
                // The agent signs when it holds the certificate, or only its plain key: then the
                // plain key is the signing identity (`sshconnect2.c` `sign_and_send_pubkey`),
                // since an agent holding only the plain key refuses a request that names the
                // certificate. A refused agent signature goes on to the key file.
                let agent_identity = agent_ids
                    .iter()
                    .find(|id| {
                        matches!(id, AgentIdentity::Certificate { certificate, .. }
                            if certificate == &**cert)
                    })
                    .or_else(|| {
                        agent_ids.iter().find(|id| {
                            matches!(id, AgentIdentity::PublicKey { key, .. }
                                if key.key_data() == cert.public_key())
                        })
                    });
                let mut signed = None;
                if let (Some(identity), Some(client)) = (agent_identity, agent.as_mut()) {
                    let mut signer = AgentSigner {
                        client,
                        identity: identity.clone(),
                    };
                    match handle
                        .authenticate_certificate_with(
                            plan.user.clone(),
                            Certificate::clone(cert),
                            rsa_hash,
                            &mut signer,
                        )
                        .await
                    {
                        Ok(res) => signed = Some(res),
                        Err(e) => tracing::debug!(target: LOG_TARGET, "agent signing failed: {e}"),
                    }
                }
                if let Some(res) = signed {
                    res
                } else {
                    // The key of the certificate: its own file, or a memory key or a key file
                    // with the same public key, in the order of the identities
                    // (`sign_and_send_pubkey`). The plan's keys are searched, not the list, as
                    // the list holds a key the agent also holds as the agent's key, and the
                    // agent may have refused to sign.
                    let memory = if file.is_none() {
                        plan.memory
                            .iter()
                            .find(|m| m.public_key().key_data() == cert.public_key())
                            .map(MemoryKey::private_key)
                    } else {
                        None
                    };
                    let key = if let Some(key) = memory {
                        key
                    } else {
                        let file = match file.clone() {
                            Some(file) => Some(file),
                            None => {
                                let (identities, want) =
                                    (plan.identities.clone(), cert.public_key().clone());
                                blocking(move || {
                                    identities.into_iter().find(|(path, _)| {
                                        file_public(path).is_some_and(|p| p.key_data() == &want)
                                    })
                                })
                                .await
                                .ok()
                                .flatten()
                            }
                        };
                        let Some((path, origin)) = file else {
                            continue;
                        };
                        let Some(key) = read_key(plan, &mut loaded, &path, &origin).await else {
                            continue;
                        };
                        key
                    };
                    if key.public_key().key_data() != cert.public_key() {
                        continue;
                    }
                    // Signed here with the SHA-2 hash the name was judged with, so the name
                    // sent (`rsa-sha2-*-cert-v01@openssh.com`) is the one `cert_accepted` saw.
                    match handle
                        .authenticate_certificate_with(
                            plan.user.clone(),
                            Certificate::clone(cert),
                            rsa_hash,
                            &mut KeySigner(key),
                        )
                        .await
                    {
                        Ok(res) => res,
                        Err(russh::AgentAuthError::Send(_)) => {
                            return Err(session_failed(russh::Error::SendError));
                        }
                        Err(e) => {
                            tracing::debug!(target: LOG_TARGET, "key file signing failed: {e}");
                            continue;
                        }
                    }
                }
            }
            Candidate::Memory(memory) => {
                let key = memory.private_key();
                if !accepted(&key.algorithm()) {
                    continue;
                }
                handle
                    .authenticate_publickey(
                        plan.user.clone(),
                        PrivateKeyWithHashAlg::new(key, rsa_hash),
                    )
                    .await
                    .map_err(session_failed)?
            }
            Candidate::File {
                path,
                origin,
                public,
            } => {
                if public.as_ref().is_some_and(|p| !accepted(&p.algorithm())) {
                    continue;
                }
                let Some(key) = read_key(plan, &mut loaded, path, origin).await else {
                    continue;
                };
                if !accepted(&key.algorithm()) {
                    continue;
                }
                handle
                    .authenticate_publickey(
                        plan.user.clone(),
                        PrivateKeyWithHashAlg::new(key, rsa_hash),
                    )
                    .await
                    .map_err(session_failed)?
            }
        };
        last = step(result);
        if last.ends(remaining) {
            return Ok(last);
        }
    }
    Ok(last)
}

/// Signs an authentication request with one identity of the agent, whatever identity the
/// request names: the plain key of a certificate the agent does not hold itself.
struct AgentSigner<'a> {
    client: &'a mut AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>,
    identity: AgentIdentity,
}

impl russh::Signer for AgentSigner<'_> {
    type Error = russh::AgentAuthError;

    async fn auth_sign(
        &mut self,
        _key: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        self.client
            .sign_request(&self.identity, hash_alg, to_sign)
            .await
            .map_err(Into::into)
    }
}

/// Signs an authentication request with a key file's private key, with the RSA hash of the
/// request, and appends the signature as the agent client does.
pub(crate) struct KeySigner(pub(crate) Arc<PrivateKey>);

impl russh::Signer for KeySigner {
    type Error = russh::AgentAuthError;

    fn auth_sign(
        &mut self,
        _key: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        mut to_sign: Vec<u8>,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, Self::Error>> + Send {
        use russh::keys::signature::Signer as _;
        use russh::keys::ssh_encoding::Encode as _;
        use russh::keys::ssh_key::private::KeypairData;
        let signed = match self.0.key_data() {
            KeypairData::Rsa(pair) => (pair, hash_alg).try_sign(&to_sign),
            other => other.try_sign(&to_sign),
        }
        .map_err(russh::keys::ssh_key::Error::from)
        .and_then(|signature| Ok(signature.encode_vec()?))
        .and_then(|blob| Ok(blob.encode(&mut to_sign)?));
        async move {
            signed.map_err(russh::keys::Error::from)?;
            Ok(to_sign)
        }
    }
}

/// A key file read once per round ([`load_key`]); a key smaller than `RequiredRSASize` is not
/// used (`sshconnect2.c` `load_identity_file`).
async fn read_key(
    plan: &AuthPlan,
    loaded: &mut Vec<(PathBuf, Option<Arc<PrivateKey>>)>,
    path: &Path,
    origin: &Origin,
) -> Option<Arc<PrivateKey>> {
    if let Some((_, key)) = loaded.iter().find(|(p, _)| p == path) {
        return key.clone();
    }
    let key = match load_key(plan, path, origin).await {
        LoadedKey::Key(key) if !too_small(key.public_key(), plan.required_rsa) => Some(key),
        LoadedKey::Key(_) | LoadedKey::Skipped => None,
    };
    loaded.push((path.to_path_buf(), key.clone()));
    key
}

/// The public key next to a key file (`<file>.pub`).
fn read_public(path: &Path) -> Option<russh::keys::PublicKey> {
    let mut pub_path = path.as_os_str().to_owned();
    pub_path.push(".pub");
    let text = std::fs::read_to_string(PathBuf::from(pub_path)).ok()?;
    russh::keys::PublicKey::from_openssh(text.trim()).ok()
}

/// The certificate `ssh` offers after a key file when no `CertificateFile` is given
/// (`<file>-cert`, then `<file>-cert.pub`, `ssh.c:2425`-`:2451`).
fn read_certificate(path: &Path) -> Option<Certificate> {
    let mut cert = path.as_os_str().to_owned();
    cert.push("-cert");
    let mut with_pub = cert.clone();
    with_pub.push(".pub");
    [PathBuf::from(cert), PathBuf::from(with_pub)]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok())
        .and_then(|text| Certificate::from_openssh(text.trim()).ok())
}

async fn keyboard_interactive(
    handle: &mut Handle<Client>,
    plan: &AuthPlan,
) -> Result<Step, SshBackendError> {
    let session_failed = |e: russh::Error| SshBackendError::Session {
        detail: format!("keyboard-interactive authentication: {e}"),
    };
    let mut response = handle
        .authenticate_keyboard_interactive_start(plan.user.clone(), plan.kbd_devices.clone())
        .await
        .map_err(session_failed)?;
    let mut rounds = u32::MIN;
    loop {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(Step::Done),
            KeyboardInteractiveAuthResponse::Failure {
                remaining_methods,
                partial_success,
            } => {
                return Ok(Step::Failed {
                    next: Some(remaining_methods),
                    partial: partial_success,
                });
            }
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                let answers = if prompts.is_empty() {
                    Vec::new()
                } else {
                    rounds += 1;
                    if rounds > plan.prompts {
                        return Ok(Step::FAILED);
                    }
                    let Some(prompt) = &plan.prompt else {
                        return Ok(Step::FAILED);
                    };
                    let request = KeyboardInteractiveRequest {
                        name,
                        instructions,
                        prompts: prompts.into_iter().map(|p| (p.prompt, p.echo)).collect(),
                    };
                    match ask(
                        Arc::clone(prompt),
                        plan.prompt_timeout,
                        &plan.paused,
                        move |p| p.keyboard_interactive(&request),
                    )
                    .await
                    {
                        Some(Some(answers)) => answers,
                        _ => return Ok(Step::FAILED),
                    }
                };
                response = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(session_failed)?;
            }
        }
    }
}

async fn password(
    handle: &mut Handle<Client>,
    plan: &AuthPlan,
    remaining: &russh::MethodSet,
    state: &mut AuthState,
) -> Result<Step, SshBackendError> {
    let Some(prompt) = &plan.prompt else {
        return Ok(Step::FAILED);
    };
    let mut last = Step::FAILED;
    while state.passwords < plan.prompts {
        state.passwords += 1;
        let (user, host) = (plan.user.clone(), plan.host.clone());
        let Some(Some(password)) = ask(
            Arc::clone(prompt),
            plan.prompt_timeout,
            &plan.paused,
            move |p| p.password(&user, &host),
        )
        .await
        else {
            return Ok(last);
        };
        last = step(
            handle
                .authenticate_password(plan.user.clone(), password)
                .await
                .map_err(|e| SshBackendError::Session {
                    detail: format!("password authentication: {e}"),
                })?,
        );
        if last.ends(remaining) {
            return Ok(last);
        }
    }
    Ok(last)
}

/// When something last used a channel or a session (OpenSSH `lastused`).
#[derive(Debug)]
pub(crate) struct LastUsed(Mutex<Instant>);

impl LastUsed {
    pub(crate) fn now() -> Self {
        Self(Mutex::new(Instant::now()))
    }

    fn touch(&self) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
    }

    fn get(&self) -> Instant {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// The `ChannelTimeout` timer of a channel this backend opens (docs/design/ssh-backends.md
/// "지시어 분류" `ChannelTimeout`): the channel ends when it carried nothing for the own limit
/// of its type, or when no channel of its session carried anything for the `global` limit.
/// Bytes that moved either way count ([`ChannelTimer::touch`], [`moves_bytes`]), as OpenSSH's
/// `lastused`; so does the open. Control messages (a window adjust, a request's answer, an
/// exit status) do not.
#[derive(Clone, Debug)]
pub(crate) struct ChannelTimer {
    own: Option<Duration>,
    global: Option<Duration>,
    channel: Arc<LastUsed>,
    session: Arc<LastUsed>,
}

impl ChannelTimer {
    /// The timer of a new exec channel (a command or a port discovery) of `session` under the
    /// `ChannelTimeout` values of `res`, its target's resolution (the session key holds those
    /// values, so every channel of a session has the same ones): [`command_timeouts`].
    pub(crate) fn command(res: &Resolution, session: &Session) -> Self {
        let (own, global) = command_timeouts(&res.options.channel_timeouts);
        Self::with_limits(own, global, Arc::clone(&session.used))
    }

    /// The channel type after a successful interactive shell request.
    pub(crate) fn shell(res: &Resolution, session: &Session) -> Self {
        let (own, global) = relabelled_timeouts(&res.options.channel_timeouts, "session:shell");
        Self::with_limits(own, global, Arc::clone(&session.used))
    }

    /// The timer of a new `subsystem` channel named `name` (SFTP) of `session`, as
    /// [`Self::command`] with the type OpenSSH relabels it to: [`subsystem_timeouts`].
    pub(crate) fn subsystem(res: &Resolution, session: &Session, name: &str) -> Self {
        let (own, global) = subsystem_timeouts(&res.options.channel_timeouts, name);
        Self::with_limits(own, global, Arc::clone(&session.used))
    }

    /// The timer of a new channel of type `kind` under the `ChannelTimeout` list `list`,
    /// whose session last carried something at `session`.
    pub(crate) fn new(list: &[String], kind: &str, session: Arc<LastUsed>) -> Self {
        let (own, global) = channel_timeouts(list, kind);
        Self::with_limits(own, global, session)
    }

    fn with_limits(
        own: Option<Duration>,
        global: Option<Duration>,
        session: Arc<LastUsed>,
    ) -> Self {
        let timer = Self {
            own,
            global,
            channel: Arc::new(LastUsed::now()),
            session,
        };
        timer.touch();
        timer
    }

    /// The limit that passed, or else when the next one passes (`None`: no limit).
    fn next(&self) -> Result<Option<Instant>, Duration> {
        let now = Instant::now();
        let mut next: Option<Instant> = None;
        for (limit, used) in [(self.own, &self.channel), (self.global, &self.session)] {
            let Some(limit) = limit else { continue };
            // A limit too long to add to the clock never passes.
            let Some(at) = used.get().checked_add(limit) else {
                continue;
            };
            if at <= now {
                return Err(limit);
            }
            next = Some(next.map_or(at, |n| n.min(at)));
        }
        Ok(next)
    }

    /// The channel moved bytes.
    pub(crate) fn touch(&self) {
        self.channel.touch();
        self.session.touch();
    }

    /// Waits until a limit passed and gives it; never ends without one.
    pub(crate) async fn passed(&self) -> Duration {
        loop {
            match self.next() {
                Err(limit) => return limit,
                Ok(Some(at)) => tokio::time::sleep_until(at.into()).await,
                Ok(None) => std::future::pending::<()>().await,
            }
        }
    }

    /// The next message of `channel` (`Channel::wait`), or `None` when the channel ends or a
    /// limit passed first.
    pub(crate) async fn wait(
        &self,
        channel: &mut russh::Channel<russh::client::Msg>,
    ) -> Option<russh::ChannelMsg> {
        let mut message = std::pin::pin!(channel.wait());
        let mut passed = std::pin::pin!(self.passed());
        let next = std::future::poll_fn(|cx| {
            if let std::task::Poll::Ready(msg) = message.as_mut().poll(cx) {
                return std::task::Poll::Ready(msg);
            }
            passed.as_mut().poll(cx).map(|_| None)
        })
        .await;
        if next.as_ref().is_some_and(moves_bytes) {
            self.touch();
        }
        next
    }
}

/// Whether a message of a channel moved bytes (its data or its stderr), the only messages
/// that count as its use: OpenSSH sets `lastused` where a read or a write moved bytes and at
/// the open, not for control messages (`channels.c` `channel_set_used_time`).
pub(crate) fn moves_bytes(msg: &russh::ChannelMsg) -> bool {
    match msg {
        russh::ChannelMsg::Data { data } | russh::ChannelMsg::ExtendedData { data, .. } => {
            !data.is_empty()
        }
        _ => false,
    }
}

/// A stream whose bytes count as the use of a channel ([`ChannelTimer::touch`]), each read
/// and each write that moved something. A closing one also ends its reads with
/// [`std::io::ErrorKind::TimedOut`] once a limit of the timer passed, for a stream whose reader
/// never stops reading (a jump host's hop under its next session).
pub(crate) struct Watched<S> {
    inner: S,
    timer: ChannelTimer,
    closing: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<S> Watched<S> {
    /// Counts the bytes of `inner` only; the owner waits for [`ChannelTimer::passed`].
    pub(crate) fn counting(inner: S, timer: ChannelTimer) -> Self {
        Self {
            inner,
            timer,
            closing: None,
        }
    }

    /// Counts the bytes of `inner` and ends its reads when a limit passed.
    pub(crate) fn closing(inner: S, timer: ChannelTimer) -> Self {
        Self {
            inner,
            timer,
            closing: Some(Box::pin(tokio::time::sleep_until(
                tokio::time::Instant::now(),
            ))),
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Watched<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let before = buf.filled().len();
        let this = &mut *self;
        match std::pin::Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(read) => {
                if buf.filled().len() > before {
                    this.timer.touch();
                }
                return Poll::Ready(read);
            }
            Poll::Pending => {}
        }
        let Some(sleep) = this.closing.as_mut() else {
            return Poll::Pending;
        };
        loop {
            match this.timer.next() {
                Err(limit) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("the channel carried nothing for {limit:?} (ChannelTimeout)"),
                    )));
                }
                Ok(None) => return Poll::Pending,
                Ok(Some(at)) => {
                    sleep.as_mut().reset(at.into());
                    if sleep.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                }
            }
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = &mut *self;
        let written = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = written
            && n > usize::MIN
        {
            this.timer.touch();
        }
        written
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The channel type of a `session` channel, as `ChannelTimeout` patterns name it.
pub(crate) const SESSION_CHANNEL: &str = "session";
/// The type OpenSSH relabels a `session` channel to once it sent the `exec` request
/// (`clientloop.c` `client_session2_setup`).
pub(crate) const SESSION_COMMAND_CHANNEL: &str = "session:command";
/// The start of the type OpenSSH relabels a `session` channel to once it sent a `subsystem`
/// request, followed by the subsystem's name (`session:subsystem:sftp`).
pub(crate) const SESSION_SUBSYSTEM_CHANNEL: &str = "session:subsystem:";
/// The `ChannelTimeout` type of the whole connection's timer (`channel_add_timeout`).
const GLOBAL_TIMEOUT: &str = "global";
/// The channel type of a tunnel's forwarded connection (`ssh -L`).
pub(crate) const DIRECT_TCPIP_CHANNEL: &str = "direct-tcpip";
/// The channel type of a jump host's next hop: the `direct-tcpip` channel `ssh -W` opens,
/// which OpenSSH gives this type (`ssh -vvv -W` names the channel `stdio-forward`).
pub(crate) const STDIO_FORWARD_CHANNEL: &str = "stdio-forward";

/// The limits `ChannelTimeout` gives a channel of type `kind`, as OpenSSH reads the list
/// (`ssh.c` `channel_add_timeout` calls, `channels.c` `lookup_timeout`): the first entry whose
/// type pattern matches `kind` is its own limit (`0`: none, later matches do not count), and
/// the last `global=` entry is the connection's limit (`0`: none). `none` is no entry.
pub(crate) fn channel_timeouts(
    list: &[String],
    kind: &str,
) -> (Option<Duration>, Option<Duration>) {
    let global = entries(list)
        .filter(|(pattern, _)| *pattern == GLOBAL_TIMEOUT)
        .last()
        .and_then(|(_, time)| limit(time));
    (first_match(list, kind).flatten(), global)
}

/// The limits of an exec channel: those of type `session`, then, as OpenSSH relabels the
/// channel `session:command` once it sent the `exec` request (`channels.c`
/// `channel_set_xtype`), the limit of the first entry matching that type when it is not `0`
/// takes the place of the `session` one.
pub(crate) fn command_timeouts(list: &[String]) -> (Option<Duration>, Option<Duration>) {
    relabelled_timeouts(list, SESSION_COMMAND_CHANNEL)
}

/// The limits of a `subsystem` channel named `name`: as [`command_timeouts`] with the type
/// `session:subsystem:<name>` OpenSSH relabels the channel to once it sent the `subsystem`
/// request (`clientloop.c` `client_session2_setup`).
pub(crate) fn subsystem_timeouts(
    list: &[String],
    name: &str,
) -> (Option<Duration>, Option<Duration>) {
    relabelled_timeouts(list, &format!("{SESSION_SUBSYSTEM_CHANNEL}{name}"))
}

/// The limits of a `session` channel OpenSSH relabels to `relabel`: the `session` ones, with
/// the first entry matching `relabel` in the place of the own one when it is not `0`.
fn relabelled_timeouts(list: &[String], relabel: &str) -> (Option<Duration>, Option<Duration>) {
    let (own, global) = channel_timeouts(list, SESSION_CHANNEL);
    match first_match(list, relabel) {
        Some(Some(relabelled)) => (Some(relabelled), global),
        _ => (own, global),
    }
}

/// The `type=time` entries of a `ChannelTimeout` list.
fn entries(list: &[String]) -> impl Iterator<Item = (&str, &str)> {
    list.iter().filter_map(|entry| entry.split_once('='))
}

/// The limit of the first entry other than `global=` whose pattern matches `kind`
/// (`lookup_timeout`): `None` when none matches, `Some(None)` when it is `0`.
fn first_match(list: &[String], kind: &str) -> Option<Option<Duration>> {
    entries(list)
        .filter(|(pattern, _)| *pattern != GLOBAL_TIMEOUT)
        .find(|(pattern, _)| tasty_net_ssh_config::match_pattern(kind, pattern))
        .map(|(_, time)| limit(time))
}

/// One interval, in seconds with their fraction as `ssh` reads them
/// (`parse_pattern_interval`); `0` is no limit and an interval too long for a `Duration` is
/// the longest one.
fn limit(time: &str) -> Option<Duration> {
    tasty_net_ssh_config::convtime_double(time)
        .map(|secs| Duration::try_from_secs_f64(secs).unwrap_or(Duration::MAX))
        .filter(|d| !d.is_zero())
}

/// A `session` channel [`open_session_channel`] opened, with its timer.
pub(crate) struct SessionChannel {
    pub(crate) channel: russh::Channel<russh::client::Msg>,
    pub(crate) timer: ChannelTimer,
}

/// The kind of channel [`open_channel`] opens.
pub(crate) enum ChannelKind {
    /// A `session` channel (exec, port discovery).
    Session,
    /// A `direct-tcpip` channel to `host:port` (a tunnel's forwarded connection, a jump host's
    /// next hop), from [`ORIGINATOR`] on `originator_port`.
    DirectTcpip {
        host: String,
        port: u32,
        originator_port: u32,
    },
}

/// How [`open_channel`] ended.
pub(crate) enum Opened {
    Channel(russh::Channel<russh::client::Msg>),
    /// The server refused the open, or the session ended first.
    Failed(russh::Error),
    /// No answer within the open timeout.
    TimedOut,
    /// The caller's deadline passed.
    Expired,
    /// The caller's cancel came.
    Cancelled,
}

/// The caller's bound on a channel open besides the open timeout: its `deadline` (prompt time
/// in `paused` not counted, `None` for none) and `cancel` (looked at every `poll`).
pub(crate) struct OpenBy<'a> {
    pub(crate) deadline: Option<Instant>,
    pub(crate) paused: &'a Paused,
    pub(crate) cancel: Option<&'a SshCancel>,
    pub(crate) poll: Duration,
}

type OpenAnswer = Result<russh::Channel<russh::client::Msg>, russh::Error>;

/// The record of one waiting channel open (docs/design/ssh-backends.md
/// `embedded.channel_open_timeout`). The open runs as its own task that keeps waiting for the
/// server's answer until the session ends, and hands the channel over through this record. A
/// caller that stops waiting (the open timeout, its deadline or cancel, or its future dropped)
/// closes the record: from then on the task closes a channel the server confirms, and one
/// confirmed just before is closed here. russh 0.65.4 cannot close it from the confirmation
/// callback, whose caller it cannot tell; the open task is the one place that receives it.
struct WaitingOpen {
    answer: tokio::sync::oneshot::Receiver<OpenAnswer>,
    open_timeout: Duration,
}

impl Drop for WaitingOpen {
    fn drop(&mut self) {
        // After `close` the task can hand nothing over; a channel it handed over already is
        // still here and closed.
        self.answer.close();
        if let Ok(Ok(channel)) = self.answer.try_recv()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let open_timeout = self.open_timeout;
            drop(rt.spawn(async move { close_channel(&channel, open_timeout).await }));
        }
    }
}

/// Opens a channel of `kind` on `handle`, within `open_timeout` and the caller's bound `by`.
/// Every channel this backend opens goes through here, so a confirmation that comes after
/// the wait gave up gets its channel closed ([`WaitingOpen`]). The task of an open the server
/// never answers ends with the session.
pub(crate) async fn open_channel(
    handle: Arc<Handle<Client>>,
    kind: ChannelKind,
    open_timeout: Duration,
    by: Option<OpenBy<'_>>,
) -> Opened {
    let (tell, answer) = tokio::sync::oneshot::channel::<OpenAnswer>();
    let mut waiting = WaitingOpen {
        answer,
        open_timeout,
    };
    drop(tokio::spawn(async move {
        let opened = match kind {
            ChannelKind::Session => handle.channel_open_session().await,
            ChannelKind::DirectTcpip {
                host,
                port,
                originator_port,
            } => {
                handle
                    .channel_open_direct_tcpip(host, port, ORIGINATOR, originator_port)
                    .await
            }
        };
        drop(handle);
        // Nobody waits any more: the channel is closed rather than left open on a session
        // that may stay open for a tunnel (russh sends no close when a channel drops).
        if let Err(Ok(channel)) = tell.send(opened) {
            close_channel(&channel, open_timeout).await;
        }
    }));
    let wait = tokio::time::timeout(open_timeout, &mut waiting.answer);
    let waited = match by {
        None => Bounded::Done(wait.await),
        Some(by) => within(wait, by.deadline, by.paused, by.cancel, by.poll).await,
    };
    match waited {
        Bounded::Done(Ok(Ok(Ok(channel)))) => Opened::Channel(channel),
        Bounded::Done(Ok(Ok(Err(e)))) => Opened::Failed(e),
        // The task ended without an answer: only a runtime that stops does that.
        Bounded::Done(Ok(Err(_))) => Opened::Failed(russh::Error::Disconnect),
        Bounded::Done(Err(_)) => Opened::TimedOut,
        Bounded::Expired => Opened::Expired,
        Bounded::Cancelled => Opened::Cancelled,
    }
}

/// Opens a `session` channel on `handle` with [`open_channel`], within `open_timeout` and the
/// caller's bound `by`, and gives it with its `timer`.
pub(crate) async fn open_session_channel(
    handle: Arc<Handle<Client>>,
    timer: ChannelTimer,
    open_timeout: Duration,
    by: OpenBy<'_>,
) -> Result<Bounded<SessionChannel>, SshBackendError> {
    match open_channel(handle, ChannelKind::Session, open_timeout, Some(by)).await {
        Opened::Channel(channel) => {
            // The open counts as the channel's use (OpenSSH sets `lastused` on a new channel).
            timer.touch();
            Ok(Bounded::Done(SessionChannel { channel, timer }))
        }
        Opened::Failed(e) => Err(SshBackendError::Session {
            detail: format!("the exec channel did not open: {e}"),
        }),
        Opened::TimedOut => Err(SshBackendError::Session {
            detail: format!("the exec channel did not open in {open_timeout:?}"),
        }),
        Opened::Expired => Ok(Bounded::Expired),
        Opened::Cancelled => Ok(Bounded::Cancelled),
    }
}

/// Asks the server to close `channel`: a russh `Channel` sends no close when it drops, and the
/// session may stay open for a tunnel. The request only queues a message; it is bounded by
/// `open_timeout` in case the session is stuck.
pub(crate) async fn close_channel(
    channel: &russh::Channel<russh::client::Msg>,
    open_timeout: Duration,
) {
    let _closed = tokio::time::timeout(open_timeout, channel.close())
        .await
        .is_ok_and(|sent| sent.is_ok());
}

/// The validity rule of a local network answer ([`LocalCheck::allows`]): its four cases.
#[cfg(test)]
mod attempt_life_tests {
    use std::future::Future;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::mpsc;
    use std::task::Poll;

    use super::*;

    /// A check that answers `allow` after `delay` and counts its calls.
    struct Counting {
        allow: bool,
        delay: Duration,
        calls: AtomicUsize,
    }

    impl crate::LocalNetworkCheck for Counting {
        fn allow(&self, _host: &str, _addr: Option<IpAddr>) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(self.delay);
            self.allow
        }
    }

    fn counting(allow: bool, delay: Duration) -> Arc<Counting> {
        Arc::new(Counting {
            allow,
            delay,
            calls: AtomicUsize::new(0),
        })
    }

    fn calls(check: &Counting) -> usize {
        check.calls.load(Ordering::SeqCst)
    }

    /// A check of `check` with `timeout`, `cancel`, and the connector's places `waiting`.
    fn local<C: crate::LocalNetworkCheck + 'static>(
        check: &Arc<C>,
        timeout: Duration,
        cancel: Option<SshCancel>,
        waiting: &Arc<AtomicUsize>,
    ) -> LocalCheck {
        LocalCheck {
            check: Arc::clone(check) as Arc<dyn crate::LocalNetworkCheck>,
            timeout,
            paused: Arc::new(Paused::default()),
            cancel,
            waited: None,
            waiting: Arc::clone(waiting),
            gone: Arc::new(AtomicBool::new(false)),
            deadline: None,
        }
    }

    fn places(waiting: &AtomicUsize) -> usize {
        waiting.load(Ordering::SeqCst)
    }

    /// Waits until `done` holds (at most 20 s).
    fn wait_until(done: impl Fn() -> bool) {
        let limit = Instant::now() + Duration::from_secs(20);
        while !done() {
            assert!(Instant::now() < limit, "the state did not come");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A runtime with one blocking worker, and that worker held until the sender is dropped.
    fn one_held_worker() -> (tokio::runtime::Runtime, mpsc::Sender<()>) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_time()
            .build()
            .expect("runtime");
        let (release, held) = mpsc::channel::<()>();
        let (started, running) = mpsc::channel::<()>();
        drop(rt.spawn_blocking(move || {
            started.send(()).expect("started");
            // Held until the sender goes (a receive error then).
            while held.recv().is_ok() {}
        }));
        running.recv().expect("the worker is held");
        (rt, release)
    }

    #[test]
    fn an_attempt_that_already_ended_calls_no_callback_and_takes_no_place() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        let waiting = Arc::new(AtomicUsize::new(0));
        let check = counting(true, Duration::ZERO);
        let cancel = SshCancel::new();
        cancel.cancel();
        let cancelled = local(&check, Duration::from_secs(5), Some(cancel), &waiting);
        let mut past = local(&check, Duration::from_secs(5), None, &waiting);
        past.deadline = Some(Instant::now());
        // Cancelled while every place of the connector is taken: still no denial for the
        // full places, and the places stay as they were.
        let full = crate::settings::LOCAL_NETWORK_CHECKS_MAX;
        for (ended, taken) in [(cancelled, full), (past, 0)] {
            waiting.store(taken, Ordering::SeqCst);
            let answer = rt.block_on(async {
                tokio::time::timeout(Duration::from_millis(200), ended.allows("h", None)).await
            });
            // Pending: the bound around the open ends it as cancelled or out of time.
            assert!(answer.is_err(), "{answer:?}");
            assert_eq!((calls(&check), places(&waiting)), (0, taken));
        }
    }

    #[test]
    fn a_job_taken_from_the_queue_after_the_attempt_ended_calls_no_callback() {
        let waiting = Arc::new(AtomicUsize::new(0));
        let check = counting(true, Duration::ZERO);
        // Cancelled while its job waits in the queue, the wait still going.
        let (rt, release) = one_held_worker();
        let cancel = SshCancel::new();
        let queued = local(
            &check,
            Duration::from_secs(5),
            Some(cancel.clone()),
            &waiting,
        );
        let asking = rt.spawn(async move { queued.allows("h", None).await });
        wait_until(|| places(&waiting) == 1);
        cancel.cancel();
        drop(release);
        wait_until(|| places(&waiting) == 0);
        assert_eq!(calls(&check), 0);
        asking.abort();
        // Dropped (the open given up) while its job waits in the queue: the job is aborted.
        let (rt2, release) = one_held_worker();
        let queued = local(&check, Duration::from_secs(5), None, &waiting);
        let asking = rt2.spawn(async move { queued.allows("h", None).await });
        wait_until(|| places(&waiting) == 1);
        asking.abort();
        // The wait is dropped before the worker is let go.
        assert!(rt2.block_on(asking).is_err_and(|e| e.is_cancelled()));
        drop(release);
        wait_until(|| places(&waiting) == 0);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(calls(&check), 0);
        // The place is free again: a live attempt is asked and allowed.
        let live = local(&check, Duration::from_secs(5), None, &waiting);
        assert!(rt2.block_on(live.allows("h", None)));
        assert_eq!((calls(&check), places(&waiting)), (1, 0));
        drop(rt);
        drop(rt2);
    }

    /// A check that tells when its callback started, allows once the gate opens, and counts
    /// its calls.
    struct Gated {
        started: Mutex<mpsc::Sender<()>>,
        gate: Mutex<mpsc::Receiver<()>>,
        calls: AtomicUsize,
    }

    impl crate::LocalNetworkCheck for Gated {
        fn allow(&self, _host: &str, _addr: Option<IpAddr>) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let _told = self.started.lock().expect("started").send(()).is_ok();
            // Opened by a send or by the drop of the sender.
            let _opened = self.gate.lock().expect("gate").recv().is_ok();
            true
        }
    }

    /// A waker that records that it was woken.
    struct Woken(AtomicBool);

    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[test]
    fn an_allow_that_returns_after_the_check_deadline_is_no_allow_when_both_are_ready() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        let _entered = rt.enter();
        let waiting = Arc::new(AtomicUsize::new(0));
        let (started, start) = mpsc::channel();
        let (open, gate) = mpsc::channel();
        let check = Arc::new(Gated {
            started: Mutex::new(started),
            gate: Mutex::new(gate),
            calls: AtomicUsize::new(0),
        });
        let timeout = Duration::from_secs(5);
        let late = local(&check, timeout, None, &waiting);
        // Polled by hand and never by the runtime, which does not run its timers meanwhile:
        // only the end of the job wakes the waker.
        let woken = Arc::new(Woken(AtomicBool::new(false)));
        let waker = std::task::Waker::from(Arc::clone(&woken));
        let mut cx = std::task::Context::from_waker(&waker);
        let mut asking = std::pin::pin!(late.allows("h", None));
        assert!(asking.as_mut().poll(&mut cx).is_pending());
        let polled = Instant::now();
        start
            .recv_timeout(Duration::from_secs(20))
            .expect("the callback started");
        // The check's deadline passes while the callback runs; it allows after it.
        wait_until(|| Instant::now() > polled + timeout);
        open.send(()).expect("the gate");
        // The job's answer is ready (its end woke the wait) when the wait is polled again.
        wait_until(|| woken.0.load(Ordering::SeqCst) && places(&waiting) == 0);
        assert_eq!(asking.as_mut().poll(&mut cx), Poll::Ready(false));
        assert_eq!(check.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn an_allow_that_comes_with_the_cancel_is_no_allow() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime");
        let waiting = Arc::new(AtomicUsize::new(0));
        let check = counting(true, Duration::from_millis(300));
        let cancel = SshCancel::new();
        let asked = local(
            &check,
            Duration::from_secs(5),
            Some(cancel.clone()),
            &waiting,
        );
        let answer = rt.block_on(async {
            let mut asking = std::pin::pin!(asked.allows("h", None));
            let first = std::future::poll_fn(|cx| Poll::Ready(asking.as_mut().poll(cx))).await;
            assert!(first.is_pending());
            // The cancel comes while the callback runs; it allows after it.
            wait_until(|| calls(&check) == 1);
            cancel.cancel();
            tokio::time::timeout(Duration::from_secs(2), asking).await
        });
        assert!(answer.is_err(), "pending: the bound ends it as cancelled");
        assert_eq!((calls(&check), places(&waiting)), (1, 0));
    }
}
