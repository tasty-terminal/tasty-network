//! The test-only Rust SSH server, the fallback when OpenSSH sshd cannot serve
//! (docs/design/testing.md "Windows" 2).
//!
//! It runs on a tokio runtime inside the test process and listens on a free loopback port. It
//! lets in one public key (written as an OpenSSH private key file for the system `ssh`), and
//! takes two requests:
//! - `exec`: runs the command with the OS shell (`sh -c`, Windows `cmd /C`) as the test user,
//!   as sshd does: channel data goes to its stdin (`EOF` ends it), its stdout and stderr come
//!   back as they are written, then its `exit-status`, or on Unix its `exit-signal` when a
//!   signal ended it. `env` requests are taken for names starting with [`ACCEPT_ENV`] only
//!   (as sshd `AcceptEnv TASTY_EXEC_*`) and others are dropped. Port discovery reads the
//!   record this way.
//! - `direct-tcpip` (`ssh -L`): connects to the requested address and carries bytes both
//!   ways. A refused connect is answered with the SSH "connect failed" open failure, as
//!   OpenSSH does.
//!
//! [`RusshServer::start_with`] also lets in a password and a keyboard-interactive login of
//! several rounds ([`Secrets`]), and the server counts its connections.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::Handle;
use russh::server::{
    Auth, ChannelOpenHandle, Config, Handler, Msg, PublicKeyOffer, Response, RunningServerHandle,
    Server, Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, ChannelOpenFailure};
use tasty_net_identity::DeviceKey;

pub struct RusshServer {
    runtime: tokio::runtime::Runtime,
    handle: RunningServerHandle,
    port: u16,
    connections: Arc<AtomicUsize>,
}

/// The logins besides the client key: a password, and keyboard-interactive rounds of one
/// prompt each, `(prompt, answer)` in order.
#[derive(Clone, Default)]
pub struct Secrets {
    pub password: Option<String>,
    pub rounds: Vec<(String, String)>,
}

/// 32 random bytes, from the identity crate's OS randomness.
fn seed() -> Result<[u8; 32], String> {
    DeviceKey::generate()
        .map(|k| k.to_seed())
        .map_err(|e| format!("random: {e}"))
}

fn ed25519_key() -> Result<PrivateKey, String> {
    let pair = Ed25519Keypair::from_seed(&seed()?);
    PrivateKey::new(KeypairData::Ed25519(pair), "tasty-net-test").map_err(|e| e.to_string())
}

/// Writes `key` as an OpenSSH private key file only this user can read (ssh refuses a key
/// file others can read).
fn write_private_key(key: &PrivateKey, path: &Path) -> Result<(), String> {
    let text = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| format!("encoding the client key: {e}"))?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .map_err(|e| format!("creating {}: {e}", path.display()))?;
    std::io::Write::write_all(&mut file, text.as_bytes())
        .map_err(|e| format!("writing {}: {e}", path.display()))
}

impl RusshServer {
    /// Starts the server and writes the one client key it lets in to `client_key`.
    pub fn start(client_key: &Path) -> Result<Self, String> {
        Self::start_with(client_key, Secrets::default())
    }

    /// [`Self::start`] that also lets in `secrets`.
    pub fn start_with(client_key: &Path, secrets: Secrets) -> Result<Self, String> {
        let client = ed25519_key()?;
        write_private_key(&client, client_key)?;
        let config = Arc::new(Config {
            keys: vec![ed25519_key()?],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::ZERO),
            inactivity_timeout: None,
            ..Config::default()
        });
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("russh-test-server")
            .build()
            .map_err(|e| format!("tokio runtime: {e}"))?;
        let (tx, rx) = mpsc::channel();
        let connections = Arc::new(AtomicUsize::new(0));
        let mut server = TestServer {
            allowed: Arc::new(client.public_key().clone()),
            channels: HashMap::new(),
            secrets: Arc::new(secrets),
            round: 0,
            connections: Arc::clone(&connections),
        };
        runtime.spawn(async move {
            let socket = match tokio::net::TcpListener::bind(("127.0.0.1", 0)).await {
                Ok(socket) => socket,
                Err(e) => {
                    let _sent = tx.send(Err(format!("bind: {e}"))).is_ok();
                    return;
                }
            };
            let port = match socket.local_addr() {
                Ok(addr) => addr.port(),
                Err(e) => {
                    let _sent = tx.send(Err(format!("local_addr: {e}"))).is_ok();
                    return;
                }
            };
            let running = server.run_on_socket(config, &socket);
            let _sent = tx.send(Ok((running.handle(), port))).is_ok();
            if let Err(e) = running.await {
                super::process::log(&format!("the russh test server ended: {e}"));
            }
        });
        let (handle, port) = rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|e| format!("the russh test server did not start: {e}"))??;
        Ok(Self {
            runtime,
            handle,
            port,
            connections,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The SSH connections the server took so far.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Ends the server and its runtime.
    pub fn stop(self) {
        self.handle.shutdown("test over".into());
        self.runtime.shutdown_timeout(Duration::from_secs(5));
    }
}

/// The prefix of the `env` names the server takes (sshd `AcceptEnv TASTY_EXEC_*`).
pub const ACCEPT_ENV: &str = "TASTY_EXEC_";

#[derive(Clone)]
struct TestServer {
    allowed: Arc<PublicKey>,
    /// The `session` channels of one connection.
    channels: HashMap<ChannelId, SessionIo>,
    secrets: Arc<Secrets>,
    /// The keyboard-interactive round of this connection's login.
    round: usize,
    connections: Arc<AtomicUsize>,
}

/// One `session` channel: the `env` it was given, then its command's stdin.
#[derive(Clone, Default)]
struct SessionIo {
    env: Vec<(String, String)>,
    stdin: Option<mpsc::Sender<Vec<u8>>>,
}

impl Server for TestServer {
    type Handler = Self;

    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> Self {
        self.connections.fetch_add(1, Ordering::SeqCst);
        self.clone()
    }
}

impl TestServer {
    fn judge(&self, key: &PublicKey) -> Auth {
        if key.key_data() == self.allowed.key_data() {
            Auth::Accept
        } else {
            Auth::reject()
        }
    }
}

/// `command` with the OS shell.
fn shell(command: &str) -> Command {
    #[cfg(windows)]
    {
        // The command line goes to cmd as the client sent it, as Windows OpenSSH runs
        // `cmd.exe /c <command>`; quoting it as one argument would change its quotes.
        let mut c = Command::new("cmd");
        std::os::windows::process::CommandExt::raw_arg(c.arg("/C"), command);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = Command::new("sh");
        c.arg("-c").arg(command);
        c
    }
}

/// Copies `from` to the channel with `send` as it comes, until it ends or the channel is gone.
fn pump(mut from: impl Read, send: impl Fn(Vec<u8>) -> bool) {
    let mut buf = [0u8; 8192];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if !send(buf[..n].to_vec()) {
                    return;
                }
            }
        }
    }
}

/// The `exit-signal` name of a Unix signal number.
#[cfg(unix)]
fn signal_of(number: i32) -> russh::Sig {
    use russh::Sig;
    match number {
        1 => Sig::HUP,
        2 => Sig::INT,
        3 => Sig::QUIT,
        6 => Sig::ABRT,
        9 => Sig::KILL,
        13 => Sig::PIPE,
        15 => Sig::TERM,
        other => Sig::Custom(other.to_string()),
    }
}

/// Runs `command` on its own thread as the session child of `channel`: stdin from `input`,
/// stdout and stderr to the channel as they come, then the end and `EOF` and `close`.
fn run_child(
    command: String,
    env: Vec<(String, String)>,
    input: mpsc::Receiver<Vec<u8>>,
    handle: Handle,
    channel: ChannelId,
    rt: tokio::runtime::Handle,
) {
    let mut child = match shell(&command)
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => {
            rt.block_on(async {
                let _err = handle
                    .extended_data(channel, 1, format!("{e}\n").into_bytes())
                    .await
                    .is_ok();
                let _status = handle.exit_status_request(channel, 127).await.is_ok();
                let _eof = handle.eof(channel).await.is_ok();
                let _closed = handle.close(channel).await.is_ok();
            });
            return;
        }
    };
    // stdin: written until the client's `EOF` or `close` drops the sender. Not joined: a
    // command that does not read its input ends without it.
    if let Some(mut stdin) = child.stdin.take() {
        std::thread::spawn(move || {
            while let Ok(chunk) = input.recv() {
                if stdin
                    .write_all(&chunk)
                    .and_then(|()| stdin.flush())
                    .is_err()
                {
                    return;
                }
            }
        });
    }
    let stdout = child.stdout.take().map(|out| {
        let (handle, rt) = (handle.clone(), rt.clone());
        std::thread::spawn(move || {
            pump(out, |data| rt.block_on(handle.data(channel, data)).is_ok());
        })
    });
    let stderr = child.stderr.take().map(|err| {
        let (handle, rt) = (handle.clone(), rt.clone());
        std::thread::spawn(move || {
            pump(err, |data| {
                rt.block_on(handle.extended_data(channel, 1, data)).is_ok()
            });
        })
    });
    for pumping in [stdout, stderr].into_iter().flatten() {
        let _joined = pumping.join().is_ok();
    }
    let status = child.wait();
    rt.block_on(async {
        match status {
            #[cfg(unix)]
            Ok(status) if std::os::unix::process::ExitStatusExt::signal(&status).is_some() => {
                let number = std::os::unix::process::ExitStatusExt::signal(&status).unwrap_or(0);
                let core = std::os::unix::process::ExitStatusExt::core_dumped(&status);
                let _signal = handle
                    .exit_signal_request(
                        channel,
                        signal_of(number),
                        core,
                        String::new(),
                        String::new(),
                    )
                    .await
                    .is_ok();
            }
            Ok(status) => {
                let code = status
                    .code()
                    .and_then(|c| u32::try_from(c).ok())
                    .unwrap_or(255);
                let _status = handle.exit_status_request(channel, code).await.is_ok();
            }
            Err(_) => {
                let _status = handle.exit_status_request(channel, 255).await.is_ok();
            }
        }
        let _eof = handle.eof(channel).await.is_ok();
        let _closed = handle.close(channel).await.is_ok();
    });
}

impl Handler for TestServer {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(self.judge(offer.public_key))
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(self.judge(key.public_key))
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(match &self.secrets.password {
            Some(want) if want == password => Auth::Accept,
            _ => Auth::reject(),
        })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if self.secrets.rounds.is_empty() {
            return Ok(Auth::reject());
        }
        match response {
            None => self.round = 0,
            Some(mut answers) => {
                let answer = answers.next().map(|a| a.to_vec()).unwrap_or_default();
                let want = self.secrets.rounds[self.round].1.as_bytes();
                if answer != want {
                    self.round = 0;
                    return Ok(Auth::reject());
                }
                self.round += 1;
                if self.round == self.secrets.rounds.len() {
                    self.round = 0;
                    return Ok(Auth::Accept);
                }
            }
        }
        let prompt = self.secrets.rounds[self.round].0.clone();
        let prompts: Vec<(Cow<'static, str>, bool)> = vec![(Cow::Owned(prompt), false)];
        Ok(Auth::Partial {
            name: Cow::Owned(format!("round {}", self.round + 1)),
            instructions: Cow::Borrowed(""),
            prompts: Cow::Owned(prompts),
        })
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        value: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name.starts_with(ACCEPT_ENV) {
            self.channels
                .entry(channel)
                .or_default()
                .env
                .push((name.to_string(), value.to_string()));
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        let io = self.channels.entry(channel).or_default();
        let env = std::mem::take(&mut io.env);
        let (tx, rx) = mpsc::channel();
        io.stdin = Some(tx);
        session.channel_success(channel)?;
        let (handle, rt) = (session.handle(), tokio::runtime::Handle::current());
        std::thread::spawn(move || run_child(command, env, rx, handle, channel, rt));
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(stdin) = self.channels.get(&channel).and_then(|io| io.stdin.as_ref()) {
            let _sent = stdin.send(data.to_vec()).is_ok();
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(io) = self.channels.get_mut(&channel) {
            io.stdin = None;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Ok(port) = u16::try_from(port_to_connect) else {
            reply.reject(ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        match tokio::net::TcpStream::connect((host_to_connect, port)).await {
            Ok(mut tcp) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _copied = tokio::io::copy_bidirectional(&mut stream, &mut tcp)
                        .await
                        .is_ok();
                });
            }
            Err(_) => reply.reject(ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }
}
