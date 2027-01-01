//! The accepting side of the P2P adapter: the connections the endpoint accepts and the streams
//! their dialers open (docs/design/transport.md "받는 쪽 진입").

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tasty_net_identity::DeviceId;
use tasty_net_p2p::{P2pCancel, P2pEndpoint, P2pError, P2pStream};

use crate::cancel::AttemptCancel;
use crate::channel::RawChannel;
use crate::connection_table::ConnectionPeer;
use crate::handshake::{AcceptConfig, Accepted, accept_p2p_handshake};
use crate::lock::lock;
use crate::reject::HandshakeError;
use crate::role::Side;
use crate::settings::{
    P2P_ACCEPT_QUEUE_LIMIT, Setting, SettingValue, as_bound, check_accept_queue_limit,
    default_count, shown,
};
use crate::transport::AcceptError;

use super::conn::{ConnSide, ConnState, watch};
use super::poll_interval;
use super::stream;
use super::table::{Followed, open_entry};

/// The streams the connections' threads took, waiting for [`P2pListener::accept`]: at most
/// `limit` (`p2p.accept_queue_limit`).
pub(crate) struct Queue {
    items: Mutex<QueueState>,
    changed: Condvar,
    limit: usize,
}

#[derive(Default)]
struct QueueState {
    waiting: VecDeque<(Arc<ConnState>, RawChannel)>,
    /// The endpoint stopped taking connections, or the listener is dropped.
    ended: bool,
    /// The calls of the accept thread for the endpoint's next connection that began
    /// ([`P2pListener::wait_accepting`]).
    #[cfg(test)]
    accepts: u64,
}

impl Queue {
    /// Takes `stream`, which the dialer of `conn` opened, as a waiting channel. It is refused
    /// (docs/design/transport.md "P2P 받는 쪽 대기 상한") when the queue holds its limit already,
    /// the listener is gone, or the connection takes no more channel. The place in the queue
    /// and on the connection is taken in one step, so two connections' threads never take more
    /// than the limit between them.
    pub(crate) fn take(&self, conn: &Arc<ConnState>, stream: P2pStream) {
        let mut items = lock(&self.items);
        let full = items.waiting.len() >= self.limit;
        let slot = if items.ended || full {
            None
        } else {
            conn.acquire()
        };
        let Some(slot) = slot else {
            drop(items);
            if full {
                tracing::debug!(limit = self.limit, "the P2P listener's queue is full");
            }
            stream::refuse(stream);
            return;
        };
        let channel = stream::channel(stream, &conn.conn, conn.side, conn.drain_cap, slot);
        items
            .waiting
            .push_back((Arc::clone(conn), conn.entered(channel)));
        drop(items);
        self.changed.notify_all();
    }

    fn end(&self) {
        lock(&self.items).ended = true;
        self.changed.notify_all();
    }

    /// Takes out the waiting channels of `conn`, which ended.
    pub(crate) fn remove(&self, conn: &Arc<ConnState>) {
        let removed: VecDeque<_> = {
            let mut items = lock(&self.items);
            let (gone, kept) = std::mem::take(&mut items.waiting)
                .into_iter()
                .partition(|(c, _)| Arc::ptr_eq(c, conn));
            items.waiting = kept;
            gone
        };
        // Dropped outside the lock: a channel's drop releases its place on the connection.
        drop(removed);
    }
}

/// The accepting side of P2P channels on one endpoint.
///
/// It takes every connection the endpoint accepts, and every stream the connection's dialer
/// opens on it, as a channel. [`P2pListener::accept`] hands the next one out;
/// [`P2pInbound::handshake`] runs the accepting handshake on it with the listener's
/// [`AcceptConfig`]. Dropping the listener stops taking new connections; channels already
/// handed out keep working, and the connections close by the rules of
/// docs/design/transport.md "P2P의 닫기 범위".
pub struct P2pListener {
    queue: Arc<Queue>,
    config: AcceptConfig,
    settings: P2pListenerConfig,
    /// Ends the accept thread's wait for a connection.
    stop: P2pCancel,
    accepting: Option<JoinHandle<()>>,
}

impl fmt::Debug for P2pListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P2pListener")
            .field("waiting", &lock(&self.queue.items).waiting.len())
            .finish_non_exhaustive()
    }
}

/// One channel the dialer of an accepted P2P connection opened.
pub struct P2pInbound {
    channel: RawChannel,
    conn: Arc<ConnState>,
    config: AcceptConfig,
}

impl fmt::Debug for P2pInbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P2pInbound")
            .field("remote_id", &self.remote_id())
            .field("connection", &self.conn.conn.id())
            .finish_non_exhaustive()
    }
}

impl P2pInbound {
    /// The device ID the QUIC connection proved.
    pub fn remote_id(&self) -> DeviceId {
        self.conn.conn.remote_device_id()
    }

    /// Runs the accepting handshake on the channel with the listener's configuration
    /// ([`accept_p2p_handshake`]). The channel is registered with `cancel` until it ends.
    pub fn handshake(self, cancel: &AttemptCancel) -> Result<Accepted, HandshakeError> {
        accept_p2p_handshake(
            self.channel,
            self.conn.conn.remote_device_id(),
            self.conn.scope,
            &self.config,
            cancel,
        )
    }

    /// The channel without the handshake, for a test that plays the accepting side by hand.
    #[cfg(test)]
    pub(crate) fn into_channel(self) -> RawChannel {
        self.channel
    }
}

/// The settings of a [`P2pListener`] (docs/design/transport.md "P2P 받는 쪽 대기 상한"): what is
/// not given is the default of [`crate::settings::DEFAULTS`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct P2pListenerConfig {
    queue_limit: Option<u64>,
}

impl P2pListenerConfig {
    /// Every value at its default.
    pub fn new() -> Self {
        Self::default()
    }

    /// `p2p.accept_queue_limit`: the channels kept waiting for `accept`; a stream past them
    /// is refused. At least 1.
    pub fn with_queue_limit(mut self, limit: u64) -> Self {
        self.queue_limit = Some(limit);
        self
    }

    /// The `p2p.accept_queue_limit` in use.
    pub fn queue_limit(&self) -> u64 {
        self.queue_limit
            .unwrap_or_else(|| default_count(P2P_ACCEPT_QUEUE_LIMIT))
    }

    /// Every value with its source.
    pub fn settings(&self) -> Vec<Setting> {
        vec![shown(
            P2P_ACCEPT_QUEUE_LIMIT,
            self.queue_limit.map(SettingValue::Count),
        )]
    }
}

impl P2pListener {
    /// Starts taking the connections `endpoint` accepts. `config` is the accepting end of
    /// every handshake on them; its drain cap is also how long an idle accepted connection
    /// waits for its dialer's close. With a table
    /// ([`AcceptConfig::with_connections`]) every accepted QUIC connection is one `p2p_udp`
    /// entry in it, and its channels are on that entry. The listener's own settings are the
    /// defaults ([`P2pListener::with_config`]).
    pub fn new(endpoint: P2pEndpoint, config: AcceptConfig) -> io::Result<Self> {
        Self::with_config(endpoint, config, P2pListenerConfig::new())
    }

    /// [`P2pListener::new`] with `settings`. A value out of its range is refused with
    /// `InvalidInput` (the error's source is the [`crate::settings::InvalidSetting`]).
    pub fn with_config(
        endpoint: P2pEndpoint,
        config: AcceptConfig,
        settings: P2pListenerConfig,
    ) -> io::Result<Self> {
        let limit = settings.queue_limit();
        check_accept_queue_limit(limit)
            .map_err(|invalid| io::Error::new(io::ErrorKind::InvalidInput, invalid))?;
        let queue = Arc::new(Queue {
            items: Mutex::new(QueueState::default()),
            changed: Condvar::new(),
            limit: as_bound(limit),
        });
        let stop = P2pCancel::new();
        let accepting = {
            let queue = Arc::clone(&queue);
            let stop = stop.clone();
            let config = config.clone();
            std::thread::Builder::new()
                .name("p2p-listener".into())
                .spawn(move || accept_connections(&endpoint, &config, &queue, &stop))?
        };
        Ok(Self {
            queue,
            config,
            settings,
            stop,
            accepting: Some(accepting),
        })
    }

    /// The listener's settings with their sources.
    pub fn settings(&self) -> Vec<Setting> {
        self.settings.settings()
    }

    /// Waits for the next channel. Fails once the endpoint is closed or off.
    pub fn accept(&self) -> Result<P2pInbound, AcceptError> {
        self.accept_timeout(None)
    }

    /// [`P2pListener::accept`] waiting at most `limit`; past it the error's kind is
    /// `TimedOut`. Called in an async task it hands out no channel and does not wait: a waiting
    /// one stays, and the error is [`P2pError::InAsyncContext`], judged before anything as
    /// `tasty-net-p2p` judges its blocking calls ([`tasty_net_p2p::in_async_context`]).
    ///
    /// [`P2pError::InAsyncContext`]: tasty_net_p2p::P2pError::InAsyncContext
    pub fn accept_timeout(&self, limit: Option<Duration>) -> Result<P2pInbound, AcceptError> {
        if tasty_net_p2p::in_async_context() {
            // Refused as `tasty-net-p2p` refuses its blocking calls in an async task
            // (docs/design/transport.md "동기·비동기 경계").
            return Err(AcceptError::new(io::Error::other(P2pError::InAsyncContext)));
        }
        let started = Instant::now();
        let mut items = lock(&self.queue.items);
        loop {
            if let Some((conn, channel)) = items.waiting.pop_front() {
                if conn.is_closed() {
                    // Its connection ended before its thread took it out.
                    drop(items);
                    drop((conn, channel));
                    items = lock(&self.queue.items);
                    continue;
                }
                return Ok(P2pInbound {
                    channel,
                    conn,
                    config: self.config.clone(),
                });
            }
            if items.ended {
                return Err(AcceptError::new(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "the P2P endpoint takes no more connections",
                )));
            }
            items = match limit {
                None => self
                    .queue
                    .changed
                    .wait(items)
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                Some(limit) => {
                    let Some(left) = limit
                        .checked_sub(started.elapsed())
                        .filter(|d| !d.is_zero())
                    else {
                        return Err(AcceptError::new(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "no P2P channel came in time",
                        )));
                    };
                    self.queue
                        .changed
                        .wait_timeout(items, left)
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .0
                }
            };
        }
    }
}

impl Drop for P2pListener {
    /// Wakes the accept thread from its wait for a connection and joins it: the drop takes no
    /// longer than the thread's step at hand, not a whole `path.poll_interval`.
    fn drop(&mut self) {
        self.stop.cancel();
        self.queue.end();
        if let Some(accepting) = self.accepting.take()
            && accepting.join().is_err()
        {
            tracing::debug!("the P2P listener thread panicked");
        }
    }
}

/// Test hooks that let a test act only once the accept thread waits for a connection.
#[cfg(test)]
impl Queue {
    /// The accept thread is about to wait for the endpoint's next connection.
    fn accepting(&self) {
        lock(&self.items).accepts += 1;
        self.changed.notify_all();
    }
}

#[cfg(test)]
impl P2pListener {
    /// Waits up to `limit` until the accept thread began its call for a connection, after the
    /// listener's signal was checked last; whether it did.
    pub(crate) fn wait_accepting(&self, limit: Duration) -> bool {
        let items = lock(&self.queue.items);
        let (items, _) = self
            .queue
            .changed
            .wait_timeout_while(items, limit, |items| items.accepts == 0)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        items.accepts > 0
    }
}

/// Takes the endpoint's connections until the endpoint ends or the listener is dropped. Each
/// connection gets the thread that takes its streams.
fn accept_connections(
    endpoint: &P2pEndpoint,
    config: &AcceptConfig,
    queue: &Arc<Queue>,
    stop: &P2pCancel,
) {
    let poll = poll_interval(endpoint);
    let drain_cap = config.timeouts().drain_cap();
    loop {
        #[cfg(test)]
        queue.accepting();
        match endpoint.accept_with_cancel(None, stop) {
            // The listener is dropped.
            Ok(None) => break,
            Ok(Some(conn)) => {
                let entry = config.connections().map(|table| {
                    let peer = ConnectionPeer {
                        device_id: Some(conn.remote_device_id()),
                        ..ConnectionPeer::default()
                    };
                    let entry = open_entry(table, Side::Acceptor, None, peer, false);
                    let applied = config.settings();
                    entry.update(|info| info.applied.extend(applied));
                    entry
                });
                let state = ConnState::new(
                    conn,
                    ConnSide::Acceptor,
                    drain_cap,
                    entry,
                    Followed::default(),
                );
                watch(state, Some(Arc::downgrade(queue)), poll);
            }
            Err(error) => {
                let error = crate::secrets::logged_p2p(&error);
                tracing::debug!(%error, "the P2P endpoint stopped taking connections");
                break;
            }
        }
    }
    queue.end();
}
