//! Connections and streams with blocking I/O (docs/design/p2p.md "스트림과 연결 (어댑터와의
//! 경계)", docs/design/transport.md "동기·비동기 경계").
//!
//! This crate does not know the transport contract: it gives byte streams and the life of a
//! connection. Reads and writes block the calling thread on the endpoint's runtime, with an
//! optional time limit; a [`P2pCancel`] wakes a blocked call. QUIC errors become
//! [`std::io::ErrorKind`]s: the peer closing is `ConnectionReset`, this side closing is
//! `ConnectionAborted`, the idle timeout and a read or write time limit are `TimedOut`, a
//! stopped send is `BrokenPipe`.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use quinn::{ConnectionError, ReadError, VarInt, WriteError};
use tasty_net_identity::DeviceId;
use tokio::sync::Notify;

use crate::close::P2pCloseReason;
use crate::endpoint::{Blocked, Life};
use crate::error::P2pError;
use crate::info::P2pConnectionInfo;

/// A signal that cancels a connection attempt or wakes the blocked calls of a stream. Clones
/// share the signal.
#[derive(Clone, Debug, Default)]
pub struct P2pCancel(Arc<CancelState>);

#[derive(Debug, Default)]
struct CancelState {
    set: AtomicBool,
    notify: Notify,
    /// The number of the latest connection attempt started with this signal.
    attempt: Mutex<Option<u64>>,
    /// The waits with this signal that began (their first poll was pending).
    #[cfg(test)]
    waits: (Mutex<u64>, std::sync::Condvar),
}

impl P2pCancel {
    /// A new signal, not set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the signal. Blocked calls return.
    pub fn cancel(&self) {
        self.0.set.store(true, Ordering::SeqCst);
        self.0.notify.notify_waiters();
    }

    /// Whether the signal is set.
    pub fn is_cancelled(&self) -> bool {
        self.0.set.load(Ordering::SeqCst)
    }

    /// The number ([`P2pConnectionInfo::id`], the [`crate::Subject::Connection`] of its events)
    /// of the latest connection attempt [`crate::P2pEndpoint::connect_with_cancel`] started
    /// with this signal: `None` until the attempt starts (it may show in
    /// [`crate::P2pEndpoint::connections`] a moment before). A connect that ends before it starts
    /// an attempt (P2P off, this device's own ID, the endpoint not registered) leaves no number.
    pub fn attempt(&self) -> Option<u64> {
        *self
            .0
            .attempt
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The attempt `id` was started with this signal.
    pub(crate) fn started(&self, id: u64) {
        *self
            .0
            .attempt
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(id);
    }

    /// Ends when the signal is set.
    pub(crate) async fn cancelled(&self) {
        loop {
            let notified = self.0.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Test hooks that let a test set a signal only once a call waits with it.
#[cfg(test)]
impl P2pCancel {
    /// `fut`, which waits with this signal: its first pending poll counts a wait.
    pub(crate) fn noting_wait<'a, F>(
        &'a self,
        fut: F,
    ) -> impl std::future::Future<Output = F::Output> + 'a
    where
        F: std::future::Future + 'a,
    {
        let mut fut = Box::pin(fut);
        let mut noted = false;
        std::future::poll_fn(move |cx| {
            let polled = fut.as_mut().poll(cx);
            if polled.is_pending() && !noted {
                noted = true;
                let (waits, changed) = &self.0.waits;
                *waits.lock().unwrap_or_else(PoisonError::into_inner) += 1;
                changed.notify_all();
            }
            polled
        })
    }

    /// Waits up to `limit` until `n` waits with this signal began; whether they did.
    pub(crate) fn wait_for_waits(&self, n: u64, limit: Duration) -> bool {
        let (waits, changed) = &self.0.waits;
        let waits = waits.lock().unwrap_or_else(PoisonError::into_inner);
        let (waits, _) = changed
            .wait_timeout_while(waits, limit, |waits| *waits < n)
            .unwrap_or_else(PoisonError::into_inner);
        *waits >= n
    }
}

/// The I/O error of a blocking call the endpoint did not run.
fn blocked(b: Blocked) -> io::Error {
    match b {
        Blocked::InAsyncContext => io::Error::other(P2pError::InAsyncContext),
        Blocked::Closed => io::Error::new(io::ErrorKind::ConnectionAborted, P2pError::Closed),
    }
}

fn aborted() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "the stream was aborted")
}

/// The I/O class of a lost connection.
pub(crate) fn connection_error_kind(e: &ConnectionError) -> io::ErrorKind {
    match e {
        ConnectionError::TimedOut => io::ErrorKind::TimedOut,
        ConnectionError::LocallyClosed => io::ErrorKind::ConnectionAborted,
        ConnectionError::ApplicationClosed(_)
        | ConnectionError::ConnectionClosed(_)
        | ConnectionError::Reset => io::ErrorKind::ConnectionReset,
        ConnectionError::VersionMismatch
        | ConnectionError::TransportError(_)
        | ConnectionError::CidsExhausted => io::ErrorKind::Other,
    }
}

fn read_error(e: ReadError) -> io::Error {
    let kind = match &e {
        ReadError::Reset(_) => io::ErrorKind::ConnectionReset,
        ReadError::ConnectionLost(c) => connection_error_kind(c),
        ReadError::ClosedStream => io::ErrorKind::NotConnected,
        ReadError::IllegalOrderedRead => io::ErrorKind::InvalidInput,
        ReadError::ZeroRttRejected => io::ErrorKind::ConnectionRefused,
    };
    io::Error::new(kind, e)
}

fn write_error(e: WriteError) -> io::Error {
    let kind = match &e {
        WriteError::Stopped(_) => io::ErrorKind::BrokenPipe,
        WriteError::ConnectionLost(c) => connection_error_kind(c),
        WriteError::ClosedStream => io::ErrorKind::NotConnected,
        WriteError::ZeroRttRejected => io::ErrorKind::ConnectionRefused,
    };
    io::Error::new(kind, e)
}

fn connection_io(e: ConnectionError) -> io::Error {
    io::Error::new(connection_error_kind(&e), e)
}

/// Run `fut` with an optional time limit, ended early by `cancel`.
async fn bounded<T>(
    fut: impl std::future::Future<Output = io::Result<T>>,
    limit: Option<Duration>,
    cancel: &P2pCancel,
) -> io::Result<T> {
    let limited = async {
        match limit {
            Some(t) => tokio::time::timeout(t, fut)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the time limit passed"))?,
            None => fut.await,
        }
    };
    let raced = async {
        tokio::select! {
            r = limited => r,
            () = cancel.cancelled() => Err(aborted()),
        }
    };
    #[cfg(test)]
    let raced = cancel.noting_wait(raced);
    raced.await
}

/// A device-to-device QUIC connection. Clones share the connection. It and its streams keep
/// the endpoint running: the endpoint ends when its last clone and the last connection and
/// stream are dropped, or at [`crate::P2pEndpoint::close`].
#[derive(Clone)]
pub struct P2pConnection {
    life: Arc<Life>,
    inner: Arc<ConnInner>,
}

/// The connection without the endpoint's life: what the endpoint's own queue and watcher hold,
/// so that they do not keep the endpoint running.
pub(crate) struct ConnInner {
    pub(crate) conn: quinn::Connection,
    id: u64,
    peer: DeviceId,
    local_close: Mutex<Option<P2pCloseReason>>,
}

impl ConnInner {
    pub(crate) fn new(conn: quinn::Connection, id: u64, peer: DeviceId) -> Arc<Self> {
        Arc::new(ConnInner {
            conn,
            id,
            peer,
            local_close: Mutex::new(None),
        })
    }

    /// Close with `reason` unless the connection is already closed: quinn sends the first
    /// close only, so the first reason is the one kept (docs/design/handshake.md "QUIC 종료
    /// 코드").
    pub(crate) fn close(&self, reason: P2pCloseReason) {
        let mut local = self
            .local_close
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if local.is_some() || self.conn.close_reason().is_some() {
            return;
        }
        *local = Some(reason);
        self.conn.close(reason.var_int(), reason.reason());
    }

    /// Why the connection closed ([`P2pConnection::close_reason`]). Closed here by the
    /// endpoint's shutdown, it is `closed`, the code the shutdown sends.
    pub(crate) fn close_reason(&self) -> Option<P2pCloseReason> {
        match self.conn.close_reason()? {
            ConnectionError::ApplicationClosed(c) => {
                Some(P2pCloseReason::from_code(c.error_code.into_inner()))
            }
            ConnectionError::LocallyClosed => Some(
                self.local_close
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .unwrap_or(P2pCloseReason::Closed),
            ),
            _ => None,
        }
    }
}

impl fmt::Debug for P2pConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P2pConnection")
            .field("id", &self.inner.id)
            .field("peer", &self.inner.peer)
            .field("remote", &self.inner.conn.remote_address())
            .finish()
    }
}

impl P2pConnection {
    pub(crate) fn new(life: Arc<Life>, inner: Arc<ConnInner>) -> Self {
        P2pConnection { life, inner }
    }

    fn block<T>(&self, fut: impl std::future::Future<Output = io::Result<T>>) -> io::Result<T> {
        self.life.core.block(fut).map_err(blocked)?
    }

    /// The connection number ([`P2pConnectionInfo::id`]).
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    /// The peer's device ID, checked by TLS.
    pub fn remote_device_id(&self) -> DeviceId {
        self.inner.peer
    }

    /// The peer address quinn uses now.
    pub fn remote_address(&self) -> SocketAddr {
        crate::socket::canonical(self.inner.conn.remote_address())
    }

    /// quinn's RTT estimate.
    pub fn rtt(&self) -> Duration {
        self.inner.conn.rtt()
    }

    /// The connection's information, while the endpoint tracks it.
    pub fn info(&self) -> Option<P2pConnectionInfo> {
        self.life
            .core
            .tracker
            .snapshot()
            .into_iter()
            .find(|i| i.id == self.inner.id)
    }

    /// Open a bidirectional stream. Only the side that opened the connection opens streams
    /// (docs/design/transport.md "P2P의 닫기 범위"). While the peer allows no more streams
    /// (`quic.max_bidi_streams`) it waits until it does or the connection ends;
    /// [`P2pConnection::open_bi_with_cancel`] bounds that wait.
    pub fn open_bi(&self) -> io::Result<P2pStream> {
        self.open_bi_with_cancel(None, &P2pCancel::new())
    }

    /// [`P2pConnection::open_bi`] waiting at most `limit` (past it the error's kind is
    /// `TimedOut`), and ended early by `cancel` (`ConnectionAborted`, also when the signal is
    /// set before the call). A wait that ends opens no stream. A stream that opens as the signal
    /// is set may still be returned: a caller that no longer takes it checks the signal after
    /// the call.
    pub fn open_bi_with_cancel(
        &self,
        limit: Option<Duration>,
        cancel: &P2pCancel,
    ) -> io::Result<P2pStream> {
        if cancel.is_cancelled() {
            return Err(aborted());
        }
        let (send, recv) = self.block(bounded(
            async {
                self.inner
                    .conn
                    .open_bi()
                    .await
                    .map_err(|e| io::Error::new(connection_error_kind(&e), e))
            },
            limit,
            cancel,
        ))?;
        Ok(self.stream(send, recv))
    }

    /// Wait for the peer's next bidirectional stream, with an optional time limit.
    pub fn accept_bi(&self, limit: Option<Duration>) -> io::Result<P2pStream> {
        let cancel = P2pCancel::new();
        let (send, recv) = self.block(bounded(
            async {
                self.inner
                    .conn
                    .accept_bi()
                    .await
                    .map_err(|e| io::Error::new(connection_error_kind(&e), e))
            },
            limit,
            &cancel,
        ))?;
        Ok(self.stream(send, recv))
    }

    fn stream(&self, send: quinn::SendStream, recv: quinn::RecvStream) -> P2pStream {
        let cancel = P2pCancel::new();
        P2pStream {
            send: P2pSendStream {
                life: self.life.clone(),
                stream: send,
                limit: None,
                cancel: cancel.clone(),
            },
            recv: P2pRecvStream {
                life: self.life.clone(),
                stream: recv,
                limit: None,
                cancel,
            },
        }
    }

    /// Close the whole connection with `reason` (QUIC CONNECTION_CLOSE with the code of
    /// docs/design/handshake.md "QUIC 종료 코드"). Only the first close of a connection is
    /// sent; a later call does not change the reason.
    pub fn close(&self, reason: P2pCloseReason) {
        self.inner.close(reason);
    }

    /// Why the connection closed: the reason this side sent, or the code the peer sent.
    /// `None` while it is open, and when it ended without a CONNECTION_CLOSE (idle timeout).
    pub fn close_reason(&self) -> Option<P2pCloseReason> {
        self.inner.close_reason()
    }

    /// Wait until the connection is closed, up to `limit`; the I/O class of the end
    /// (`TimedOut` for the idle timeout). `None` when it is still open at `limit`. A
    /// connection already closed answers without waiting, also after the endpoint closed.
    pub fn wait_closed(&self, limit: Duration) -> io::Result<Option<io::Error>> {
        if let Some(e) = self.inner.conn.close_reason() {
            return Ok(Some(connection_io(e)));
        }
        self.block(async {
            match tokio::time::timeout(limit, self.inner.conn.closed()).await {
                Ok(e) => Ok(Some(connection_io(e))),
                Err(_) => Ok(None),
            }
        })
    }
}

/// A bidirectional stream with blocking reads and writes. [`P2pStream::split`] gives the two
/// halves to two threads.
#[derive(Debug)]
pub struct P2pStream {
    send: P2pSendStream,
    recv: P2pRecvStream,
}

impl P2pStream {
    /// The two halves.
    pub fn split(self) -> (P2pSendStream, P2pRecvStream) {
        (self.send, self.recv)
    }

    /// The signal that wakes this stream's blocked calls (both halves).
    pub fn canceller(&self) -> P2pCancel {
        self.recv.cancel.clone()
    }

    /// A time limit for each read; `None` waits without limit.
    pub fn set_read_timeout(&mut self, limit: Option<Duration>) {
        self.recv.limit = limit;
    }

    /// A time limit for each write; `None` waits without limit.
    pub fn set_write_timeout(&mut self, limit: Option<Duration>) {
        self.send.limit = limit;
    }

    /// Finish the sending side ([`P2pSendStream::finish`]).
    pub fn finish(&mut self) -> io::Result<()> {
        self.send.finish()
    }
}

impl io::Read for P2pStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv.read(buf)
    }
}

impl io::Write for P2pStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.send.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.send.flush()
    }
}

/// The sending half.
pub struct P2pSendStream {
    life: Arc<Life>,
    stream: quinn::SendStream,
    limit: Option<Duration>,
    cancel: P2pCancel,
}

impl fmt::Debug for P2pSendStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P2pSendStream")
            .field("id", &self.stream.id())
            .finish()
    }
}

impl P2pSendStream {
    /// A time limit for each write; `None` waits without limit.
    pub fn set_write_timeout(&mut self, limit: Option<Duration>) {
        self.limit = limit;
    }

    /// The signal that wakes this half's blocked calls.
    pub fn canceller(&self) -> P2pCancel {
        self.cancel.clone()
    }

    /// No more data: the peer reads the end after the data sent.
    pub fn finish(&mut self) -> io::Result<()> {
        self.stream
            .finish()
            .map_err(|e| io::Error::new(io::ErrorKind::NotConnected, e))
    }

    /// Abandon the sending side with an application code.
    pub fn reset(&mut self, code: u32) -> io::Result<()> {
        self.stream
            .reset(VarInt::from_u32(code))
            .map_err(|e| io::Error::new(io::ErrorKind::NotConnected, e))
    }
}

impl io::Write for P2pSendStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(aborted());
        }
        let stream = &mut self.stream;
        let fut = bounded(
            async { stream.write(buf).await.map_err(write_error) },
            self.limit,
            &self.cancel,
        );
        self.life.core.block(fut).map_err(blocked)?
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The receiving half.
pub struct P2pRecvStream {
    life: Arc<Life>,
    stream: quinn::RecvStream,
    limit: Option<Duration>,
    cancel: P2pCancel,
}

impl fmt::Debug for P2pRecvStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P2pRecvStream")
            .field("id", &self.stream.id())
            .finish()
    }
}

impl P2pRecvStream {
    /// A time limit for each read; `None` waits without limit.
    pub fn set_read_timeout(&mut self, limit: Option<Duration>) {
        self.limit = limit;
    }

    /// The signal that wakes this half's blocked calls.
    pub fn canceller(&self) -> P2pCancel {
        self.cancel.clone()
    }

    /// Tell the peer to stop sending, with an application code.
    pub fn stop(&mut self, code: u32) -> io::Result<()> {
        self.stream
            .stop(VarInt::from_u32(code))
            .map_err(|e| io::Error::new(io::ErrorKind::NotConnected, e))
    }
}

impl io::Read for P2pRecvStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(aborted());
        }
        let stream = &mut self.stream;
        let fut = bounded(
            async {
                stream
                    .read(buf)
                    .await
                    .map(Option::unwrap_or_default)
                    .map_err(read_error)
            },
            self.limit,
            &self.cancel,
        );
        self.life.core.block(fut).map_err(blocked)?
    }
}
