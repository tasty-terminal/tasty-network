//! `p2p-pair`: one pairing of two devices (docs/design/pairing.md, docs/design/crates.md
//! "tasty-net-demo").
//!
//! - `--host`: the inviting device. It registers on the rendezvous server (`--server <addr>`,
//!   pinned by its public key `--server-key <id>`), opens one invitation and prints its text,
//!   which is what a QR code of it holds. `--server-name <name>` puts a DNS name in the
//!   invitation instead of the address of `--server`. For every request it prints the
//!   confirmation code; the stdin line `yes` approves it and any other line refuses it. Lines
//!   typed before the request came are dropped. After an approval it ends with exit code 0.
//!   A refused request leaves the invitation open. `quit` or the end of stdin ends it with 0,
//!   the end of the invitation with 4. `--invite-ttl-s <seconds>` replaces the lifetime of the
//!   invitation, `pairing.invite_ttl` (default 5 minutes); the tests use it to reach the end.
//!   At that end no new candidate is taken, even while a request is being answered. That
//!   exchange is not cut off: it is usually refused with `expired`, with `rejected` when the
//!   person refuses it first, and ends without an answer when the request line does not come
//!   within the read limit. Then the host ends.
//! - `--join <invitation>`: the device that scanned. It meets the host on the invitation's
//!   server; `--server <addr>` replaces the address its name resolves to. While the host or
//!   the server is not reached yet it asks again, up to `--patience-ms` (default 30000). It
//!   prints the same code, waits for the approval and ends with exit code 0, 3 when it was
//!   refused, 4 for any other failure.
//!
//! Both keep the device key in `--key-dir` (made when missing), show themselves as `--name`
//! (default `p2p-pair`), send the first line of `--credential-file` as their access credential
//! when it is given (1 to 4096 bytes of visible ASCII; it is never printed), and write the
//! record of the peer to `<state>/<peer device ID>.json` (`--state`). `p2p-link` with the same
//! `--key-dir` and `--peer <peer device ID>` connects the two afterwards.
//!
//! ```text
//! p2p-pair --host --key-dir <dir> --state <dir> --server <addr> --server-key <id>
//!          [--server-name <name>] [--credential-file <file>] [--name <name>]
//!          [--invite-ttl-s <seconds>]
//! p2p-pair --join <invitation> --key-dir <dir> --state <dir>
//!          [--server <addr>] [--credential-file <file>] [--name <name>] [--patience-ms <ms>]
//! ```
//!
//! Events on stdout (one per line; values that may hold any text are encoded as in
//! `tasty_net_demo::table`):
//!
//! | Line | When |
//! |------|------|
//! | `<who> ready pid=<pid> device=<id>` | the P2P endpoint is bound; `<who>` is `host` or `joiner` |
//! | `host invitation text=<invitation> expires=<Unix seconds>` | registered; the invitation is open |
//! | `host request code=<6 digits> device=<first 12 letters> name=<name>` | a device asks; the host waits for a stdin line |
//! | `host request-ended reason=<refusal name>` | the request was refused |
//! | `host request-failed error=<text>` | the request ended without an answer |
//! | `joiner retry error=<text>` | the host or the server is not reached yet; asked again |
//! | `joiner code=<6 digits> name=<name>` | the code to compare with the host's |
//! | `<who> paired peer=<id>` | the record is written |
//! | `joiner refused reason=<refusal name>` | the host refused; exit code 3 |
//! | `joiner declined error=<text>` | the host has no invitation open, or the server refused this device or its credential; exit code 3 |
//! | `<who> failed error=<text>` | any other failure; exit code 4 |
//! | `host expired` | the invitation ran out; exit code 4 |
//! | `host bye` | `quit` or the end of stdin ended the host |
#![forbid(unsafe_code)]

use std::io::{self, BufRead};
use std::net::{SocketAddr, ToSocketAddrs};
use std::num::ParseIntError;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tasty_net_demo::table::encode_value;
use tasty_net_demo::{Args, UsageError, emit, error_chain};
use tasty_net_identity::{DeviceId, DeviceKey};
use tasty_net_p2p::{
    EndpointPhase, P2pCloseReason, P2pConfig, P2pConnectError, P2pConnection, P2pEndpoint,
    P2pError, P2pStream, PairingList, RendezvousServer, ServerCredential,
};
use tasty_net_pairing::settings::{PairingSettings, Value};
use tasty_net_pairing::{
    Challenge, Decision, Invitation, Joiner, PairError, PairedPeer, PairingHost, PairingServer,
    run_host, run_joiner,
};

const USAGE: &str = "usage: p2p-pair --host --key-dir <dir> --state <dir> --server <addr> \
--server-key <id> [--server-name <name>] [--credential-file <file>] [--name <name>] \
[--invite-ttl-s <seconds>]
       p2p-pair --join <invitation> --key-dir <dir> --state <dir> [--server <addr>] \
[--credential-file <file>] [--name <name>] [--patience-ms <ms>]";

const DEFAULT_NAME: &str = "p2p-pair";
/// The default of `--patience-ms`, and how long the host waits for its registration.
const DEFAULT_PATIENCE: Duration = Duration::from_secs(30);
/// The wait between two connects, and between two looks at stdin and the invitation.
const LOOK: Duration = Duration::from_millis(200);
/// How many letters of a device ID a person sees.
const SHORT_ID: usize = 12;
/// The peer refused.
const EXIT_REFUSED: u8 = 3;
/// Any other failure.
const EXIT_FAILED: u8 = 4;

type Failure = Box<dyn std::error::Error>;

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("p2p-pair: {}", error_chain(error.as_ref()));
            eprintln!("{USAGE}");
            ExitCode::FAILURE
        }
    }
}

fn usage(text: impl Into<String>) -> Failure {
    Box::new(UsageError(text.into()))
}

fn socket_addr(text: &str) -> Result<SocketAddr, Failure> {
    text.parse()
        .map_err(|e| usage(format!("--server {text:?} is no socket address: {e}")))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The time left until `unix` (Unix seconds); zero when it passed.
fn time_until(unix: u64) -> Duration {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    Duration::from_secs(unix).saturating_sub(now)
}

/// What both sides have.
struct Side {
    who: &'static str,
    endpoint: P2pEndpoint,
    list: Arc<PairingList>,
    state: PathBuf,
    name: String,
}

impl Side {
    fn open(who: &'static str, args: &Args, server: RendezvousServer) -> Result<Self, Failure> {
        let key_dir = PathBuf::from(args.required("key-dir")?);
        let state = PathBuf::from(args.required("state")?);
        std::fs::create_dir_all(&state)?;
        let list = Arc::new(PairingList::new());
        let mut config = P2pConfig::new(DeviceKey::load_or_create(&key_dir)?, list.clone());
        config.enabled = true;
        config.key_dir = Some(key_dir);
        config.server = Some(server);
        config.server_credential = args
            .value("credential-file")
            .map(|path| credential(Path::new(path)))
            .transpose()?;
        let endpoint = P2pEndpoint::bind(config)?;
        emit(&format!(
            "{who} ready pid={} device={}",
            std::process::id(),
            endpoint.id()
        ));
        Ok(Self {
            who,
            endpoint,
            list,
            state,
            name: args.value("name").unwrap_or(DEFAULT_NAME).to_string(),
        })
    }

    /// Puts `peer` on the allow list and writes its record.
    fn store(&self, peer: &PairedPeer) -> io::Result<()> {
        let path = self.state.join(format!("{}.json", peer.device_id));
        std::fs::write(path, peer.to_json())?;
        self.list.add(peer.device_id);
        Ok(())
    }

    fn end(&self, line: &str, code: ExitCode) -> ExitCode {
        self.endpoint.close();
        emit(&format!("{} {line}", self.who));
        code
    }

    fn failed(&self, error: &dyn std::error::Error) -> ExitCode {
        self.end(
            &format!("failed error={}", encode_value(&error_chain(error))),
            ExitCode::from(EXIT_FAILED),
        )
    }
}

fn credential(path: &Path) -> Result<ServerCredential, Failure> {
    let text = std::fs::read_to_string(path)?;
    Ok(ServerCredential::new(
        text.lines().next().unwrap_or_default().trim(),
    )?)
}

fn run() -> Result<ExitCode, Failure> {
    let args = Args::parse(std::env::args_os().skip(1), &["host"])?;
    args.check_known(&[
        "host",
        "join",
        "key-dir",
        "state",
        "server",
        "server-key",
        "server-name",
        "credential-file",
        "name",
        "patience-ms",
        "invite-ttl-s",
    ])?;
    match (args.flag("host"), args.value("join")) {
        (true, None) => host(&args),
        (false, Some(text)) => join(&args, text),
        _ => Err(usage("give one of --host or --join <invitation>")),
    }
}

fn set_limit(stream: &mut P2pStream, limit: Duration) -> io::Result<()> {
    stream.set_read_timeout(Some(limit));
    stream.set_write_timeout(Some(limit));
    Ok(())
}

/// The settings of the host: the defaults, with the lifetime of `--invite-ttl-s`.
fn host_settings(args: &Args) -> Result<PairingSettings, Failure> {
    let mut settings = PairingSettings::new();
    if let Some(text) = args.value("invite-ttl-s") {
        let refused = |e: &dyn std::error::Error| usage(format!("--invite-ttl-s {text:?}: {e}"));
        let seconds = text.parse().map_err(|e: ParseIntError| refused(&e))?;
        let ttl = Value::Duration(Duration::from_secs(seconds));
        settings
            .set("pairing.invite_ttl", ttl)
            .map_err(|e| refused(&e))?;
    }
    Ok(settings)
}

fn host(args: &Args) -> Result<ExitCode, Failure> {
    let settings = host_settings(args)?;
    let addr = socket_addr(args.required("server")?)?;
    let public_key: DeviceId = args.required("server-key")?.parse()?;
    let named = PairingServer::new(
        args.value("server-name")
            .map_or_else(|| addr.ip().to_string(), str::to_string),
        addr.port(),
        public_key,
        args.value("credential-file").is_some(),
    )?;
    let side = Side::open("host", args, RendezvousServer { addr, public_key })?;
    let started = Instant::now();
    loop {
        let status = side.endpoint.status();
        match status.state {
            EndpointPhase::Registered => break,
            EndpointPhase::Stopped => {
                return Ok(side.failed(&P2pConnectError::RendezvousUnavailable {
                    stopped: status.stopped,
                }));
            }
            _ if started.elapsed() > DEFAULT_PATIENCE => {
                return Ok(side.failed(&P2pConnectError::RendezvousUnavailable { stopped: None }));
            }
            _ => std::thread::sleep(LOOK),
        }
    }
    let pairing = PairingHost::new(side.endpoint.id(), &side.name, named, settings);
    let stdin = stdin_lines()?;
    let invitation = pairing.open_invitation(unix_now())?;
    side.list.set_candidates_open(true);
    close_candidates_at(side.list.clone(), invitation.expires_unix())?;
    emit(&format!(
        "host invitation text={} expires={}",
        invitation.encode(),
        invitation.expires_unix()
    ));
    let mut quit = false;
    while !quit {
        if !pairing.is_open(unix_now()) {
            return Ok(side.end("expired", ExitCode::from(EXIT_FAILED)));
        }
        let candidate = match side.endpoint.accept_pairing(Some(LOOK)) {
            Ok(conn) => conn,
            Err(P2pError::TimedOut) => {
                quit = waits_no_more(&stdin);
                continue;
            }
            Err(e) => return Ok(side.failed(&e)),
        };
        let expires = invitation.expires_unix();
        match answer(&side, &pairing, expires, &candidate, &stdin, &mut quit) {
            Ok(peer) => {
                return Ok(side.end(
                    &format!("paired peer={}", peer.device_id),
                    ExitCode::SUCCESS,
                ));
            }
            Err(PairError::Refused(reason)) => {
                emit(&format!("host request-ended reason={}", reason.name()));
            }
            Err(e) => emit(&format!(
                "host request-failed error={}",
                encode_value(&e.to_string())
            )),
        }
    }
    Ok(side.end("bye", ExitCode::SUCCESS))
}

/// The lines of stdin, read on a thread of their own.
fn stdin_lines() -> io::Result<Receiver<String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("stdin".into())
        .spawn(move || {
            for line in io::stdin().lock().lines().map_while(Result::ok) {
                if tx.send(line.trim().to_string()).is_err() {
                    return;
                }
            }
        })?;
    Ok(rx)
}

/// Drops the lines that came so far; whether one was `quit` or stdin ended.
fn waits_no_more(stdin: &Receiver<String>) -> bool {
    loop {
        match stdin.try_recv() {
            Ok(line) if line == "quit" => return true,
            Ok(_) => {}
            Err(TryRecvError::Empty) => return false,
            Err(TryRecvError::Disconnected) => return true,
        }
    }
}

/// Stops taking candidates at `expires` (Unix seconds), on a thread of its own: the thread that
/// answers a request may be waiting for its peer then. It only ever closes, so an admission
/// that an approval closed before stays closed.
fn close_candidates_at(list: Arc<PairingList>, expires: u64) -> io::Result<()> {
    std::thread::Builder::new()
        .name("invitation-end".into())
        .spawn(move || {
            loop {
                let left = time_until(expires);
                if left.is_zero() {
                    break;
                }
                // In short steps, since the wall clock may be set in between.
                std::thread::sleep(left.min(LOOK));
            }
            list.set_candidates_open(false);
        })?;
    Ok(())
}

/// Answer the request of `conn` with the person at stdin. `expires` is the end of the open
/// invitation in Unix seconds.
///
/// An approval stops the admission of candidates before it is sent. The end of the invitation
/// does so too, but not here: [`close_candidates_at`] closes at that time however far this
/// exchange is. The exchange itself goes on within its own limits, as [`run_host`] describes:
/// usually the request is refused with `expired`, but with `rejected` when the person refuses
/// it first, and it gets no answer when its line does not come within the read limit.
fn answer(
    side: &Side,
    pairing: &PairingHost,
    expires: u64,
    conn: &P2pConnection,
    stdin: &Receiver<String>,
    quit: &mut bool,
) -> Result<PairedPeer, PairError> {
    let limit = pairing.settings().message_timeout();
    let ask = |c: &Challenge, left: Duration| {
        // A line typed before the code was on the screen approves nothing.
        *quit = waits_no_more(stdin);
        if *quit {
            return Decision::Rejected;
        }
        let device = c.joiner_id().to_string();
        emit(&format!(
            "host request code={} device={} name={}",
            c.code(),
            device.get(..SHORT_ID).unwrap_or(&device),
            encode_value(c.joiner_name())
        ));
        match stdin.recv_timeout(left).as_deref() {
            Ok("yes") => Decision::Approved,
            Ok(line) => {
                *quit = line == "quit";
                Decision::Rejected
            }
            Err(RecvTimeoutError::Timeout) => Decision::NoAnswer,
            Err(RecvTimeoutError::Disconnected) => {
                *quit = true;
                Decision::Rejected
            }
        }
    };
    let done = conn
        .accept_bi(Some(limit.min(time_until(expires))))
        .map_err(PairError::from)
        .and_then(|mut stream| {
            let done = run_host(
                &mut stream,
                pairing,
                conn.remote_device_id(),
                |s: &mut &mut P2pStream, l| set_limit(s, l),
                unix_now,
                ask,
                |peer| {
                    side.list.set_candidates_open(false);
                    side.store(peer)
                },
            );
            if !pairing.is_open(unix_now()) {
                side.list.set_candidates_open(false);
            }
            // The peer closes once it read the answer; a close here would drop it.
            if stream.finish().is_ok() {
                let _closed = conn.wait_closed(limit).is_ok();
            }
            done
        });
    conn.close(P2pCloseReason::Closed);
    done
}

fn join(args: &Args, text: &str) -> Result<ExitCode, Failure> {
    if args.value("invite-ttl-s").is_some() {
        return Err(usage("--invite-ttl-s goes with --host"));
    }
    let settings = PairingSettings::new();
    let invitation = Invitation::parse(text)?;
    invitation.check_fresh(unix_now(), settings.clock_skew())?;
    let named = invitation.server();
    let addr = match args.value("server") {
        Some(text) => socket_addr(text)?,
        None => (named.host(), named.port())
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| usage(format!("{} has no address", named.host())))?,
    };
    let public_key = named.key();
    let patience = args.millis("patience-ms", DEFAULT_PATIENCE)?;
    let side = Side::open("joiner", args, RendezvousServer { addr, public_key })?;
    let target = invitation.host_id();
    let joiner = match Joiner::new(invitation, side.endpoint.id(), &side.name) {
        Ok(joiner) => joiner,
        Err(e) => return Ok(side.failed(&e)),
    };
    let started = Instant::now();
    let conn = loop {
        match side.endpoint.connect(target) {
            Ok(conn) => break conn,
            Err(P2pError::Connect(e)) if e.is_retryable() && started.elapsed() < patience => {
                emit(&format!(
                    "joiner retry error={}",
                    encode_value(&e.to_string())
                ));
                std::thread::sleep(LOOK);
            }
            Err(P2pError::Connect(
                e @ (P2pConnectError::Declined
                | P2pConnectError::RendezvousUnavailable { stopped: Some(_) }),
            )) => return Ok(declined(&side, &e.to_string())),
            Err(e) => return Ok(side.failed(&e)),
        }
    };
    let paired = conn
        .open_bi()
        .map_err(PairError::from)
        .and_then(|stream| {
            run_joiner(
                stream,
                joiner,
                &settings,
                set_limit,
                unix_now,
                |code, name| {
                    emit(&format!("joiner code={code} name={}", encode_value(name)));
                    Ok(())
                },
            )
        })
        .and_then(|peer| {
            side.store(&peer)?;
            Ok(peer)
        });
    let closed = conn.close_reason();
    conn.close(P2pCloseReason::Closed);
    Ok(match paired {
        Ok(peer) => side.end(
            &format!("paired peer={}", peer.device_id),
            ExitCode::SUCCESS,
        ),
        Err(PairError::Refused(reason)) => side.end(
            &format!("refused reason={}", reason.name()),
            ExitCode::from(EXIT_REFUSED),
        ),
        // The invitation closed between the punch and the first line.
        Err(_) if closed == Some(P2pCloseReason::NotPaired) => {
            declined(&side, &P2pConnectError::Declined.to_string())
        }
        Err(e) => side.failed(&e),
    })
}

fn declined(side: &Side, error: &str) -> ExitCode {
    side.end(
        &format!("declined error={}", encode_value(error)),
        ExitCode::from(EXIT_REFUSED),
    )
}
