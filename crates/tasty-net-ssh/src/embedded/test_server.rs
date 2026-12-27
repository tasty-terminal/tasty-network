//! A russh server inside the test process for the embedded backend's tests. It listens on a
//! free loopback port, lets in one client key and records what the client sent, so a test can
//! see the channel requests of the embedded backend from the other end.

use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config, Handler, Msg, PublicKeyOffer, RunningServerHandle, Server,
    Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, ChannelOpenFailure};

/// How the server answers an `exec` request.
#[derive(Clone, Copy)]
pub(crate) enum ExecReply {
    /// Accepts it and never writes or closes.
    Silent,
    /// Accepts it and writes this many bytes of stdout, then nothing more.
    Flood(usize),
    /// Confirms the `session` channel open only after this long, then stays silent.
    LateOpen(Duration),
    /// Never answers the `session` channel open (neither confirms nor refuses it).
    NeverOpen,
    /// Accepts it, writes this as stdout, exits with status 0 and closes the channel.
    Answer(&'static str),
    /// Opens the `session` channel and never answers the `exec` request (neither success nor
    /// failure).
    NoAnswer,
    /// Holds the first `env` request of each channel until the next [`TestServer::release`],
    /// reading nothing more from the client meanwhile; accepts the `exec` request as
    /// [`Self::Silent`].
    StallAtEnv,
    /// Accepts it as [`Self::Silent`] and reads the client slowly: a small channel window
    /// ([`SLOW_WINDOW`] bytes, packets of at most [`SLOW_PACKET`]) and this long after each
    /// data packet before the server reads anything more.
    SlowReader(Duration),
}

/// The channel window of [`ExecReply::SlowReader`]: russh opens it again once half is used.
pub(crate) const SLOW_WINDOW: u32 = 4096;
/// The largest packet of [`ExecReply::SlowReader`].
pub(crate) const SLOW_PACKET: u32 = 1024;

/// How the server answers a `direct-tcpip` open.
#[derive(Clone, Copy)]
pub(crate) enum DirectReply {
    /// Refuses it with this reason code (RFC 4254 5.1: 1 to 4).
    Refuse(u32),
    /// Answers by the originator port (the client's local connection) modulo 4: 0 opens the
    /// channel and closes it at once, 1 refuses with code 1, 2 with code 3, 3 with code 4.
    ByPort,
    /// Opens the channel and closes it at once.
    Open,
    /// Confirms the open only after this long, then keeps the channel open and silent.
    LateOpen(Duration),
}

impl DirectReply {
    /// The refusal code for the originator port `port` ([`Self::ByPort`]); `None` opens.
    pub(crate) fn by_port(port: u32) -> Option<u32> {
        [None, Some(1), Some(3), Some(4)][usize::try_from(port % 4).unwrap_or_default()]
    }
}

/// Which authentication lets the client in.
#[derive(Clone, Copy)]
pub(crate) enum AuthRule {
    /// The client key.
    Key,
    /// This password first (a partial success that asks for `publickey` next), then the
    /// client key. A key offered before the password is refused.
    PasswordThenKey(&'static str),
    /// A certificate of the client key only: the plain client key is refused. russh asks
    /// [`Handler::auth_publickey_offered`] with the plain key of a certificate too, so the offer
    /// of the client key passes and the plain key is refused once signed.
    Cert,
    /// Every key is refused with `password` as the only method left, and this password gets
    /// in.
    PasswordAfterAKey(&'static str),
    /// Every key is a partial success that asks for `publickey` again, without end.
    EndlessPartial,
    /// [`AuthRule::Key`], with the answer to the signed key held back this long (a server
    /// that waits for a second factor, for example).
    SlowKey(Duration),
    /// The client key gets in; every other key fails with a list of methods that keeps
    /// changing and keeps `publickey` (no partial success).
    KeyAmidChangingLists,
    /// Every password fails with a list of methods that keeps changing and keeps `password`.
    PasswordAmidChangingLists,
    /// [`AuthRule::Key`], and also the key of [`second_key`].
    TwoKeys,
}

/// What the server saw, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Exec(ChannelId),
    Close(ChannelId),
    /// The client ended the channel's input.
    Eof(ChannelId),
    /// A public key offered or signed with, by its algorithm name.
    Key(String),
    /// A certificate offered.
    Cert,
    /// The signature algorithm a request of [`AuthRule::Cert`] named (`rsa-sha2-512` for
    /// `rsa-sha2-512-cert-v01@openssh.com`).
    Requested(String),
    /// A password.
    Password,
    /// A subsystem asked for, by its name. The server does not answer it.
    Subsystem(String),
}

/// What [`TestServer::on_first_refusal`] runs before the server answers.
type RefusalHook = Box<dyn FnOnce() -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

pub(crate) struct TestServer {
    runtime: Option<tokio::runtime::Runtime>,
    handle: RunningServerHandle,
    port: u16,
    events: Arc<Mutex<Vec<Event>>>,
    opened: Arc<Mutex<Vec<ChannelId>>>,
    host_key: PublicKey,
    refusal_hook: Arc<Mutex<Option<RefusalHook>>>,
    /// How many times [`Self::release`] was called.
    released: Arc<tokio::sync::watch::Sender<u64>>,
    /// The loopback port lock of both backends' tests, shared while the server lives. The last
    /// field, so it goes after the listener.
    _ports: crate::test_ports::Shared<'static>,
}

/// The client key the server lets in.
pub(crate) fn client_key() -> PrivateKey {
    key(7)
}

/// The other key [`AuthRule::TwoKeys`] lets in.
pub(crate) fn second_key() -> PrivateKey {
    key(9)
}

fn key(seed: u8) -> PrivateKey {
    let pair = Ed25519Keypair::from_seed(&[seed; 32]);
    PrivateKey::new(KeypairData::Ed25519(pair), "tasty-net-ssh-test").expect("test key")
}

impl TestServer {
    /// Starts the server and writes the client key it lets in to `client_key` (mode 0600).
    pub(crate) fn start(client_key: &Path, exec: ExecReply, direct: DirectReply) -> Self {
        Self::start_with(client_key, exec, direct, AuthRule::Key)
    }

    /// [`Self::start`] with the authentication `rule`.
    pub(crate) fn start_with(
        client_key: &Path,
        exec: ExecReply,
        direct: DirectReply,
        rule: AuthRule,
    ) -> Self {
        Self::start_for(client_key, self::client_key(), exec, direct, rule)
    }

    /// [`Self::start_with`] with `client` as the client key the server lets in.
    pub(crate) fn start_for(
        client_key: &Path,
        client: PrivateKey,
        exec: ExecReply,
        direct: DirectReply,
        rule: AuthRule,
    ) -> Self {
        let ports = crate::test_ports::shared();
        let text = client.to_openssh(LineEnding::LF).expect("encode");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        std::io::Write::write_all(
            &mut options.open(client_key).expect("key file"),
            text.as_bytes(),
        )
        .expect("write key");
        let host = key(9);
        let host_key = host.public_key().clone();
        let config = Arc::new(Config {
            keys: vec![host],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: None,
            ..match exec {
                ExecReply::SlowReader(_) => Config {
                    window_size: SLOW_WINDOW,
                    maximum_packet_size: SLOW_PACKET,
                    ..Config::default()
                },
                _ => Config::default(),
            }
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let events = Arc::new(Mutex::new(Vec::new()));
        let opened = Arc::new(Mutex::new(Vec::new()));
        let refusal_hook = Arc::new(Mutex::new(None));
        let released = Arc::new(tokio::sync::watch::Sender::new(0));
        let mut server = Handle {
            released: Arc::clone(&released),
            held: Vec::new(),
            refusal_hook: Arc::clone(&refusal_hook),
            opened: Arc::clone(&opened),
            allowed: Arc::new(client.public_key().clone()),
            exec,
            direct,
            rule,
            password_ok: false,
            flip: false,
            events: Arc::clone(&events),
        };
        let (tx, rx) = mpsc::channel();
        runtime.spawn(async move {
            let socket = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .expect("bind");
            let port = socket.local_addr().expect("addr").port();
            let running = server.run_on_socket(config, &socket);
            let _sent = tx.send((running.handle(), port)).is_ok();
            let _ended = running.await.is_ok();
        });
        let (handle, port) = rx.recv_timeout(Duration::from_secs(10)).expect("started");
        Self {
            runtime: Some(runtime),
            handle,
            port,
            events,
            opened,
            host_key,
            refusal_hook,
            released,
            _ports: ports,
        }
    }

    /// Lets every `env` request [`ExecReply::StallAtEnv`] holds go on.
    pub(crate) fn release(&self) {
        self.released.send_modify(|n| *n += 1);
    }

    /// [`Self::release`], and nothing is held any more: also not a request the server reads
    /// only after this call, which no later release would let go on.
    pub(crate) fn release_for_good(&self) {
        self.released.send_replace(u64::MAX);
    }

    /// Runs `hook` once, at the first key [`AuthRule::KeyAmidChangingLists`] refuses, before
    /// the server answers it: something that changes between two entries of the client's
    /// public key method.
    pub(crate) fn on_first_refusal<F>(&self, hook: impl FnOnce() -> F + Send + 'static)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        *self.refusal_hook.lock().expect("hook") = Some(Box::new(move || Box::pin(hook())));
    }

    /// The `known_hosts` line of the server for `127.0.0.1` on its port.
    pub(crate) fn known_hosts_line(&self) -> String {
        format!(
            "[127.0.0.1]:{} {}",
            self.port,
            self.host_key.to_openssh().expect("public key")
        )
    }

    /// The loopback port the server listens on.
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// The configuration that points `h.example` at this server with only `key` and the
    /// known_hosts file `known`.
    pub(crate) fn config(&self, key: &Path, known: &Path) -> String {
        format!(
            "Host *\n  HostName 127.0.0.1\n  Port {}\n  User u\n  IdentityFile \"{}\"\n  \
             IdentitiesOnly yes\n  IdentityAgent none\n  UserKnownHostsFile \"{}\"\n  \
             StrictHostKeyChecking yes\n  ConnectTimeout 10\n",
            self.port,
            key.display(),
            known.display()
        )
    }

    /// Starts an SSH agent on the Unix socket `socket` that holds `keys`.
    #[cfg(unix)]
    pub(crate) fn agent(&self, socket: &Path, keys: &[PrivateKey]) {
        self.serve_agent(socket, keys, AgentAnswer::default());
    }

    /// An agent that lists `keys` but refuses every signature (a confirmation said no), and
    /// the number of signatures it refused.
    #[cfg(unix)]
    pub(crate) fn refusing_agent(
        &self,
        socket: &Path,
        keys: &[PrivateKey],
    ) -> Arc<std::sync::atomic::AtomicUsize> {
        let answer = AgentAnswer {
            sign: false,
            ..AgentAnswer::default()
        };
        let refused = Arc::clone(&answer.refused);
        self.serve_agent(socket, keys, answer);
        refused
    }

    #[cfg(unix)]
    fn serve_agent(&self, socket: &Path, keys: &[PrivateKey], answer: AgentAnswer) {
        use russh::keys::agent::{Constraint, client::AgentClient};
        let runtime = self.runtime.as_ref().expect("runtime");
        let listener = runtime
            .block_on(async { tokio::net::UnixListener::bind(socket) })
            .expect("agent socket");
        let connections = futures::stream::unfold(listener, |listener| async move {
            let next = listener.accept().await.map(|(stream, _)| stream);
            Some((next, listener))
        });
        let constraints = if answer.sign {
            Vec::new()
        } else {
            vec![Constraint::Confirm]
        };
        runtime.spawn(async move {
            let _served = russh::keys::agent::server::serve(Box::pin(connections), answer)
                .await
                .is_ok();
        });
        runtime.block_on(async {
            let mut client = AgentClient::connect_uds(socket).await.expect("agent");
            for key in keys {
                client
                    .add_identity(key, &constraints)
                    .await
                    .expect("add key");
            }
        });
    }

    /// The channels (`session` and late `direct-tcpip`) the server confirmed.
    pub(crate) fn opened(&self) -> Vec<ChannelId> {
        self.opened.lock().expect("opened").clone()
    }

    /// Whether the server confirmed a channel and the client closed every channel it
    /// confirmed: no channel stays open on the session.
    pub(crate) fn all_confirmed_closed(&self) -> bool {
        let opened = self.opened();
        let events = self.events();
        !opened.is_empty() && opened.iter().all(|c| events.contains(&Event::Close(*c)))
    }

    pub(crate) fn events(&self) -> Vec<Event> {
        self.events.lock().expect("events").clone()
    }

    /// Waits up to `limit` for `want` to hold on the events.
    pub(crate) fn wait_for(&self, limit: Duration, want: impl Fn(&[Event]) -> bool) -> bool {
        let end = Instant::now() + limit;
        loop {
            if want(&self.events()) {
                return true;
            }
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.shutdown("test over".into());
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(5));
        }
    }
}

#[derive(Clone)]
struct Handle {
    allowed: Arc<PublicKey>,
    exec: ExecReply,
    direct: DirectReply,
    rule: AuthRule,
    /// The password of [`AuthRule::PasswordThenKey`] came on this connection.
    password_ok: bool,
    /// Which of two lists the next failure of the changing-list rules sends.
    flip: bool,
    refusal_hook: Arc<Mutex<Option<RefusalHook>>>,
    events: Arc<Mutex<Vec<Event>>>,
    /// The channels the server confirmed, in order.
    opened: Arc<Mutex<Vec<ChannelId>>>,
    /// [`TestServer::release`] calls so far.
    released: Arc<tokio::sync::watch::Sender<u64>>,
    /// The channels of this connection whose first `env` request [`ExecReply::StallAtEnv`]
    /// held (each connection has its own: channel numbers repeat across connections).
    held: Vec<ChannelId>,
}

impl Handle {
    /// A failure whose list holds `kept` and, in turn, one of two other methods.
    fn changing_list(&mut self, kept: russh::MethodKind) -> Auth {
        self.flip = !self.flip;
        let other = if self.flip {
            russh::MethodKind::KeyboardInteractive
        } else {
            russh::MethodKind::HostBased
        };
        Auth::Reject {
            proceed_with_methods: Some(russh::MethodSet::from(&[kept, other][..])),
            partial_success: false,
        }
    }

    fn judge(&mut self, key: &PublicKey) -> Auth {
        let only = |method| Some(russh::MethodSet::from(&[method][..]));
        let in_order = match self.rule {
            AuthRule::Key | AuthRule::SlowKey(_) | AuthRule::PasswordAmidChangingLists => true,
            AuthRule::TwoKeys => {
                if key.key_data() == second_key().public_key().key_data() {
                    return Auth::Accept;
                }
                true
            }
            AuthRule::KeyAmidChangingLists => {
                if key.key_data() == self.allowed.key_data() {
                    return Auth::Accept;
                }
                return self.changing_list(russh::MethodKind::PublicKey);
            }
            AuthRule::PasswordThenKey(_) => self.password_ok,
            AuthRule::Cert => false,
            AuthRule::PasswordAfterAKey(_) => {
                return Auth::Reject {
                    proceed_with_methods: only(russh::MethodKind::Password),
                    partial_success: false,
                };
            }
            AuthRule::EndlessPartial => {
                return Auth::Reject {
                    proceed_with_methods: only(russh::MethodKind::PublicKey),
                    partial_success: true,
                };
            }
        };
        if in_order && key.key_data() == self.allowed.key_data() {
            Auth::Accept
        } else {
            Auth::reject()
        }
    }

    fn note(&self, event: Event) {
        self.events.lock().expect("events").push(event);
    }
}

impl Server for Handle {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

impl Handler for Handle {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.note(Event::Key(
            offer.public_key.algorithm().as_str().to_string(),
        ));
        if matches!(self.rule, AuthRule::KeyAmidChangingLists)
            && offer.public_key.key_data() != self.allowed.key_data()
        {
            let hook = self.refusal_hook.lock().expect("hook").take();
            if let Some(hook) = hook {
                hook().await;
            }
        }
        if matches!(self.rule, AuthRule::Cert) {
            // The plain key of a certificate is offered here too (russh
            // `server/encrypted.rs`); `auth_publickey` refuses the plain key itself. A request
            // that names RSA with SHA-1 (`ssh-rsa`, `ssh-rsa-cert-v01@openssh.com`) is refused,
            // so the SHA-2 name is part of getting in.
            self.note(Event::Requested(offer.algorithm.as_str().to_string()));
            let sha1 = matches!(offer.algorithm, russh::keys::Algorithm::Rsa { hash: None });
            return Ok(
                if !sha1 && offer.public_key.key_data() == self.allowed.key_data() {
                    Auth::Accept
                } else {
                    Auth::reject()
                },
            );
        }
        Ok(self.judge(offer.public_key))
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        self.note(Event::Key(key.public_key.algorithm().as_str().to_string()));
        if let AuthRule::SlowKey(wait) = self.rule {
            tokio::time::sleep(wait).await;
        }
        Ok(self.judge(key.public_key))
    }

    async fn auth_openssh_certificate(
        &mut self,
        _user: &str,
        certificate: &russh::keys::Certificate,
    ) -> Result<Auth, Self::Error> {
        self.note(Event::Cert);
        if matches!(self.rule, AuthRule::Cert)
            && certificate.public_key() == self.allowed.key_data()
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.note(Event::Password);
        match self.rule {
            AuthRule::PasswordThenKey(want) if password == want => {
                self.password_ok = true;
                Ok(Auth::Reject {
                    proceed_with_methods: Some(russh::MethodSet::from(
                        &[russh::MethodKind::PublicKey][..],
                    )),
                    partial_success: true,
                })
            }
            AuthRule::PasswordAfterAKey(want) if password == want => Ok(Auth::Accept),
            AuthRule::PasswordAmidChangingLists => {
                Ok(self.changing_list(russh::MethodKind::Password))
            }
            _ => Ok(Auth::reject()),
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let id = channel.id();
        let opened = Arc::clone(&self.opened);
        let late = match self.exec {
            ExecReply::LateOpen(after) => after,
            ExecReply::Silent
            | ExecReply::Flood(_)
            | ExecReply::Answer(_)
            | ExecReply::NoAnswer
            | ExecReply::StallAtEnv
            | ExecReply::SlowReader(_) => Duration::ZERO,
            ExecReply::NeverOpen => {
                // The answer is held, not dropped, so russh sends no refusal either.
                tokio::spawn(async move {
                    let _held = (reply, channel);
                    std::future::pending::<()>().await;
                });
                return Ok(());
            }
        };
        // The confirmation goes from its own task, so the server reads the client meanwhile.
        tokio::spawn(async move {
            tokio::time::sleep(late).await;
            reply.accept().await;
            opened.lock().expect("opened").push(id);
            drop(channel);
        });
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        _channel: ChannelId,
        name: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Noted only: like russh's own handler, no answer goes back.
        self.note(Event::Subsystem(name.to_string()));
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note(Event::Exec(channel));
        if let ExecReply::NoAnswer = self.exec {
            return Ok(());
        }
        session.channel_success(channel)?;
        if let ExecReply::Flood(n) = self.exec {
            let handle = session.handle();
            tokio::spawn(async move {
                let _sent = handle.data(channel, vec![b'x'; n]).await.is_ok();
            });
        }
        if let ExecReply::Answer(text) = self.exec {
            let handle = session.handle();
            tokio::spawn(async move {
                let _sent = handle.data(channel, text.as_bytes().to_vec()).await.is_ok();
                let _status = handle.exit_status_request(channel, 0).await.is_ok();
                let _eof = handle.eof(channel).await.is_ok();
                let _closed = handle.close(channel).await.is_ok();
            });
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _variable_name: &str,
        _variable_value: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let first = !self.held.contains(&channel);
        if first {
            self.held.push(channel);
        }
        if let (ExecReply::StallAtEnv, true) = (self.exec, first) {
            // The session reads nothing from the client until the test releases it.
            let mut released = self.released.subscribe();
            let seen = *released.borrow_and_update();
            let _released = released
                .wait_for(|n| *n > seen || *n == u64::MAX)
                .await
                .is_ok();
        }
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        _data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let ExecReply::SlowReader(each) = self.exec {
            // The session reads nothing more from the client meanwhile.
            tokio::time::sleep(each).await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note(Event::Eof(channel));
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note(Event::Close(channel));
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let code = match self.direct {
            DirectReply::Refuse(code) => code,
            DirectReply::LateOpen(after) => {
                let (id, opened) = (channel.id(), Arc::clone(&self.opened));
                tokio::spawn(async move {
                    tokio::time::sleep(after).await;
                    reply.accept().await;
                    opened.lock().expect("opened").push(id);
                    drop(channel);
                });
                return Ok(());
            }
            DirectReply::Open => {
                reply.accept().await;
                let _closed = channel.close().await.is_ok();
                return Ok(());
            }
            DirectReply::ByPort => match DirectReply::by_port(originator_port) {
                Some(code) => code,
                None => {
                    reply.accept().await;
                    let _closed = channel.close().await.is_ok();
                    return Ok(());
                }
            },
        };
        let reason = match code {
            1 => ChannelOpenFailure::AdministrativelyProhibited,
            2 => ChannelOpenFailure::ConnectFailed,
            3 => ChannelOpenFailure::UnknownChannelType,
            _ => ChannelOpenFailure::ResourceShortage,
        };
        reply.reject(reason).await;
        Ok(())
    }
}

/// How the test agent answers a signature request of a key added with a confirmation, and
/// how many it refused.
#[cfg(unix)]
#[derive(Clone)]
struct AgentAnswer {
    sign: bool,
    refused: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(unix)]
impl Default for AgentAnswer {
    fn default() -> Self {
        Self {
            sign: true,
            refused: Arc::default(),
        }
    }
}

#[cfg(unix)]
impl russh::keys::agent::server::Agent for AgentAnswer {
    fn confirm(
        self,
        _pk: Arc<PrivateKey>,
    ) -> Box<dyn std::future::Future<Output = (Self, bool)> + Unpin + Send> {
        let yes = self.sign;
        if !yes {
            self.refused
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Box::new(futures::future::ready((self, yes)))
    }
}
