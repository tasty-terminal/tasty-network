//! The embedded backend's tunnel: a loopback listener whose connections each open a
//! `direct-tcpip` channel to the remote port (docs/design/ssh-backends.md "내장 백엔드: 세션
//! 하나에 채널 여럿", "리스너 판정").

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use russh::ChannelOpenFailure;
use tokio::io::AsyncWriteExt as _;
use tokio::task::{AbortHandle, JoinSet};

use crate::backend::SshBackendError;
use crate::listener::{ChannelRefusal, ChannelSlot, ListenerVerdict, StderrMarks, VerdictTiming};
use crate::settings::SshSettings;

use super::session::{
    ChannelKind, ChannelTimer, DIRECT_TCPIP_CHANNEL, LastUsed, ORIGINATOR, Opened, Session,
    Watched, open_channel,
};
use super::{LOG_TARGET, run_blocking};

/// A local loopback port forwarded over an embedded session.
pub(crate) struct Tunnel {
    local_port: u16,
    remote_port: u16,
    session: Arc<Session>,
    accept: AbortHandle,
    marks: Arc<StderrMarks>,
    timing: VerdictTiming,
}

impl Tunnel {
    /// Listens on `127.0.0.1:0` and forwards each connection to `127.0.0.1:<remote_port>` of
    /// the session's host. The listener accepts before this returns. `channel_timeouts` is
    /// the `ChannelTimeout` list of the session's target, timing each forwarded channel.
    pub(crate) fn open(
        session: Arc<Session>,
        remote_port: u16,
        settings: &SshSettings,
        channel_timeouts: &[String],
    ) -> Result<Self, std::io::Error> {
        let marks = Arc::new(StderrMarks::per_connection());
        let handle = Arc::clone(&session.conn.handle);
        let limits = Arc::new(Limits {
            open_timeout: settings.channel_open_timeout(),
            list: channel_timeouts.to_vec(),
            used: Arc::clone(&session.used),
        });
        let task_marks = Arc::clone(&marks);
        let opened = run_blocking(&session.runtime, async move {
            let listener =
                tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, u16::MIN)))
                    .await
                    .map_err(|e| SshBackendError::Session {
                        detail: e.to_string(),
                    })?;
            let local_port = listener
                .local_addr()
                .map_err(|e| SshBackendError::Session {
                    detail: e.to_string(),
                })?
                .port();
            let accept = tokio::spawn(accept_loop(
                listener,
                handle,
                remote_port,
                task_marks,
                limits,
            ));
            Ok((local_port, accept.abort_handle()))
        });
        let (local_port, accept) = opened.map_err(std::io::Error::other)?;
        Ok(Self {
            local_port,
            remote_port,
            session,
            accept,
            marks,
            timing: VerdictTiming::new(settings),
        })
    }

    pub(crate) fn local_port(&self) -> u16 {
        self.local_port
    }

    pub(crate) fn remote_port(&self) -> u16 {
        self.remote_port
    }

    pub(crate) fn session_id(&self) -> u64 {
        self.session.id
    }

    pub(crate) fn notes(&self) -> &[crate::inspect::ConfigNote] {
        &self.session.notes
    }

    /// Stops accepting and ends the forwarded connections. The session ends when its last
    /// handle drops.
    pub(crate) fn terminate(&self) {
        self.accept.abort();
    }

    pub(crate) fn is_alive(&self) -> bool {
        !self.accept.is_finished() && !self.session.conn.is_closed()
    }

    pub(crate) fn listener_verdict(&self) -> ListenerVerdict {
        ListenerVerdict::new(self.remote_port, Arc::clone(&self.marks), self.timing)
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

/// How long a forwarded channel's open is waited for (`embedded.channel_open_timeout`), and
/// the `ChannelTimeout` list of a tunnel's target with its session's last use: the timer of
/// each forwarded channel, a `direct-tcpip` one as `ssh -L` opens.
struct Limits {
    open_timeout: Duration,
    list: Vec<String>,
    used: Arc<LastUsed>,
}

impl Limits {
    fn timer(&self) -> ChannelTimer {
        ChannelTimer::new(&self.list, DIRECT_TCPIP_CHANNEL, Arc::clone(&self.used))
    }
}

/// Accepts local connections until aborted; aborting it ends every forwarded connection.
async fn accept_loop(
    listener: tokio::net::TcpListener,
    handle: Arc<russh::client::Handle<super::hostkey::Client>>,
    remote_port: u16,
    marks: Arc<StderrMarks>,
    limits: Arc<Limits>,
) {
    let mut forwards = JoinSet::new();
    loop {
        let accepted = listener.accept().await;
        // Reap the forwards that ended so the set does not grow.
        while let Some(done) = forwards.try_join_next() {
            if let Err(e) = done {
                tracing::debug!(target: LOG_TARGET, "a forwarded connection ended: {e}");
            }
        }
        let (stream, peer) = match accepted {
            Ok(a) => a,
            Err(e) => {
                tracing::debug!(target: LOG_TARGET, "accept failed: {e}");
                continue;
            }
        };
        if handle.is_closed() {
            break;
        }
        forwards.spawn(forward(
            stream,
            peer,
            Arc::clone(&handle),
            remote_port,
            Arc::clone(&marks),
            Arc::clone(&limits),
        ));
    }
}

/// One forwarded connection. A refused channel closes the local connection after it is marked:
/// reason 2 (`SSH_OPEN_CONNECT_FAILED`) as an absent remote listener, any other reason as a
/// refused channel with its code ([`crate::ChannelOpenRefused`]). The connection's slot is
/// the one of the verdict that named its address before connecting, if any. The connection
/// is released once the local side has closed too: a verdict still waiting for the address
/// named it while this connection was open and is dropped then. A forward whose open channel
/// was closed for its `ChannelTimeout` ends the local connection in both directions and
/// releases it at once. A forward that is aborted (the tunnel terminated or dropped) releases
/// its connection as it is dropped.
async fn forward(
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
    handle: Arc<russh::client::Handle<super::hostkey::Client>>,
    remote_port: u16,
    marks: Arc<StderrMarks>,
    limits: Arc<Limits>,
) {
    // This connection's own slot: an earlier or later connection from the same address has
    // another one.
    let held = Held {
        slot: marks.accept(peer),
        marks: &marks,
        peer,
    };
    let idle = relay(
        &mut stream,
        peer,
        handle,
        remote_port,
        &marks,
        &held.slot,
        &limits,
    )
    .await;
    if idle {
        // The local side gets no more bytes either way: the socket is closed whole.
        drop(stream);
        drop(held);
        return;
    }
    // The end of this side, then the wait for the local side to close: until then the
    // connection is open.
    let _shut = stream.shutdown().await.is_ok();
    let _drained = tokio::io::copy(&mut stream, &mut tokio::io::sink())
        .await
        .is_ok();
    drop(held);
}

/// The slot of one forwarded connection, whose end is told to the marks when the forward ends
/// or is aborted.
struct Held<'a> {
    slot: Arc<ChannelSlot>,
    marks: &'a StderrMarks,
    peer: SocketAddr,
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.marks.release(self.peer);
    }
}

/// The channel of one forwarded connection, opened and copied to its end or until a
/// `ChannelTimeout` limit passed (then the channel is closed as it is dropped), or its refusal
/// written in `slot`. Its bytes count as the use of the session (`global`). Gives whether a
/// limit passed.
async fn relay(
    stream: &mut tokio::net::TcpStream,
    peer: SocketAddr,
    handle: Arc<russh::client::Handle<super::hostkey::Client>>,
    remote_port: u16,
    marks: &StderrMarks,
    slot: &ChannelSlot,
    limits: &Limits,
) -> bool {
    let open_timeout = limits.open_timeout;
    // Through the session's channel open helper, so a confirmation that comes after this
    // wait gave up still gets its channel closed.
    let opened = open_channel(
        handle,
        ChannelKind::DirectTcpip {
            host: ORIGINATOR.to_string(),
            port: u32::from(remote_port),
            originator_port: u32::from(peer.port()),
        },
        open_timeout,
        None,
    )
    .await;
    let channel = match opened {
        Opened::Channel(channel) => channel,
        Opened::Failed(russh::Error::ChannelOpenFailure(ChannelOpenFailure::ConnectFailed)) => {
            slot.refuse(ChannelRefusal::ConnectFailed);
            marks.record_connect_failure();
            return false;
        }
        Opened::Failed(russh::Error::ChannelOpenFailure(reason)) => {
            slot.refuse(ChannelRefusal::Other(reason.code()));
            return false;
        }
        Opened::Failed(e) => {
            tracing::debug!(target: LOG_TARGET, "the tunnel channel did not open: {e}");
            return false;
        }
        Opened::TimedOut | Opened::Expired | Opened::Cancelled => {
            tracing::debug!(target: LOG_TARGET, "the tunnel channel did not open in {open_timeout:?}");
            return false;
        }
    };
    let timer = limits.timer();
    let mut remote = channel.into_stream();
    let mut local = Watched::counting(stream, timer.clone());
    tokio::select! {
        copied = tokio::io::copy_bidirectional(&mut local, &mut remote) => {
            if let Err(e) = copied {
                tracing::debug!(target: LOG_TARGET, "a forwarded connection ended: {e}");
            }
            false
        }
        limit = timer.passed() => {
            tracing::debug!(
                target: LOG_TARGET,
                "a forwarded connection carried nothing for {limit:?} (ChannelTimeout)"
            );
            true
        }
    }
}
