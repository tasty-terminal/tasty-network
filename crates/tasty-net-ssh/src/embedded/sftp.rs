//! SFTP over the embedded backend (docs/design/ssh-backends.md "공개 API"): a `session`
//! channel of the session pool with the `subsystem sftp` request, and one task per channel
//! that hands what the server sent to russh-sftp ([`Link`]) and records why the channel
//! ended ([`LinkState`]).

use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use russh::client::Msg;
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::sync::{Notify, oneshot};

use crate::SshTarget;
use crate::backend::{SelectedBackend, SshBackendError};
use crate::cancel::{SshCancel, current_cancel};
use crate::exec::ExitStatus;
use crate::sessions::{HandleKind, Listed};
use crate::sftp::{
    Backside, Cut, Feed, Keep, Link, LinkEnd, LinkLimits, LinkState, Negotiation, Refused,
    SftpClient, SftpError, Stream, Tail, ended_before, start,
};

use super::discovery::channel_env;
use super::exec::{SSH_EXTENDED_DATA_STDERR, signal_text};
use super::resolve::{Keyless, Purpose, SFTP_SUBSYSTEM, load, resolve_keyless};
use super::session::{
    ChannelTimer, OpenBound, OpenBy, OpenStop, Session, SessionChannel, Watched, moves_bytes,
    open_session_channel, open_within,
};
use super::{Bounded, Ctx, Paused, blocking, run_blocking, within};

/// Opens an SFTP session to `target` on a `subsystem sftp` channel of the session for it (an
/// open one with the same key, or a new one). The resolution, the connection, the channel
/// open and the version exchange stop at the calling thread's cancel; there is no deadline
/// besides the connect timeout, `embedded.channel_open_timeout` for the channel and its
/// request, and `sftp.request_timeout` for the version exchange.
pub(crate) fn sftp(
    ctx: Ctx<'_>,
    target: &SshTarget,
    backend: SelectedBackend,
) -> Result<SftpClient, SftpError> {
    let cancel = current_cancel();
    if cancel.as_ref().is_some_and(SshCancel::is_cancelled) {
        return Err(SftpError::Cancelled);
    }
    let poll = ctx.settings.poll_max();
    // The configuration files are read on a blocking thread under the cancel, as for exec.
    // The memory keys stay here: the blocking read gets their number only.
    let (dest, keys) = Keyless::split(target);
    let runtime = ctx.shared.runtime(ctx.settings)?;
    let (settings, verify) = (ctx.settings.clone(), ctx.verify);
    let watch = cancel.clone();
    let resolved = run_blocking(&runtime, async move {
        Ok(within(
            blocking(move || {
                let set = load(&settings)?;
                resolve_keyless(&set, &settings, &dest, Purpose::Sftp, verify)
            }),
            None,
            &Paused::default(),
            watch.as_ref(),
            poll,
        )
        .await)
    })?;
    let chain = ended(resolved)?.and_then(|chain| chain)?.with_keys(keys);
    let bound = OpenBound {
        deadline: None,
        cancel: cancel.clone(),
        poll,
        local_wait: None,
    };
    let session = open_within(ctx, &chain, Some(bound)).map_err(|stop| match stop {
        OpenStop::Failed(e) => SftpError::Backend(e),
        OpenStop::Expired => SftpError::Timeout,
        OpenStop::Cancelled => SftpError::Cancelled,
    })?;
    let state = Arc::new(LinkState::default());
    let opening = Opening {
        session: Arc::clone(&session),
        env: channel_env(&chain.dest),
        timer: ChannelTimer::subsystem(&chain.dest, &session, SFTP_SUBSYSTEM),
        cancel: cancel.clone(),
        poll,
        open_timeout: ctx.settings.channel_open_timeout(),
        tail_limit: ctx.settings.stderr_detail_limit(),
        limits: LinkLimits::of(ctx.settings),
        state: Arc::clone(&state),
    };
    let opened = run_blocking(&session.runtime, opening.run())?;
    let (link, stop) = ended(opened)??;
    let keep: Keep = Box::new(Holder {
        stop,
        _session: Arc::clone(&session),
    });
    let record = Arc::clone(&session.record);
    start(
        Arc::clone(&session.runtime),
        Stream { link, state, keep },
        ctx.settings,
        backend,
        cancel,
        Negotiation::WithinRequestTimeout,
    )
    .map(|client| client.listed(Listed::on(&record, HandleKind::Sftp)))
}

/// A bounded wait's value, or the open's end for a cancel.
fn ended<T>(bounded: Bounded<T>) -> Result<T, SftpError> {
    match bounded {
        Bounded::Done(out) => Ok(out),
        Bounded::Expired => Err(SftpError::Timeout),
        Bounded::Cancelled => Err(SftpError::Cancelled),
    }
}

/// What keeps the channel open for the client: dropping it asks the channel task to close
/// the channel, and lets the session go.
struct Holder {
    stop: Arc<Notify>,
    _session: Arc<Session>,
}

impl Backside for Holder {
    fn end_now(&self) {
        // A stored permit: the task stops at its next wait, records the end and closes the
        // channel.
        self.stop.notify_one();
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        self.end_now();
    }
}

/// The open of one SFTP channel on the runtime.
struct Opening {
    session: Arc<Session>,
    env: Vec<(String, String)>,
    timer: ChannelTimer,
    cancel: Option<SshCancel>,
    poll: Duration,
    open_timeout: Duration,
    tail_limit: usize,
    /// The `sftp.*` settings of the stream's bounds ([`Feed`]).
    limits: LinkLimits,
    state: Arc<LinkState>,
}

type Opened = Result<(Link, Arc<Notify>), SftpError>;

impl Opening {
    /// Opens the channel, sends the `env` and `subsystem` requests, starts the channel task,
    /// and waits for the server's answer to `subsystem` (under the cancel and
    /// `embedded.channel_open_timeout`).
    async fn run(self) -> Result<Bounded<Opened>, SshBackendError> {
        let paused = Paused::default();
        let opened = open_session_channel(
            Arc::clone(&self.session.conn.handle),
            self.timer,
            self.open_timeout,
            OpenBy {
                deadline: None,
                paused: &paused,
                cancel: self.cancel.as_ref(),
                poll: self.poll,
            },
        )
        .await?;
        let SessionChannel { channel, timer } = match opened {
            Bounded::Done(opened) => opened,
            Bounded::Expired => return Ok(Bounded::Expired),
            Bounded::Cancelled => return Ok(Bounded::Cancelled),
        };
        let (read, write) = channel.split();
        let write = Arc::new(write);
        // As for exec: a refused `env` is not an error, and a request not queued within
        // `embedded.channel_open_timeout` is dropped, never sent later.
        let requests = async {
            for (k, v) in self.env {
                write.set_env(false, k, v).await?;
            }
            write.request_subsystem(true, SFTP_SUBSYSTEM).await?;
            Ok::<(), russh::Error>(())
        };
        let sent = within(
            tokio::time::timeout(self.open_timeout, requests),
            None,
            &paused,
            self.cancel.as_ref(),
            self.poll,
        )
        .await;
        let stopped = match sent {
            Bounded::Done(Ok(Ok(()))) => None,
            Bounded::Done(Ok(Err(e))) => Some(Err(SshBackendError::Session {
                detail: format!("subsystem request: {e}"),
            })),
            Bounded::Done(Err(_)) => Some(Err(SshBackendError::Session {
                detail: format!(
                    "the subsystem request could not be sent in {:?}",
                    self.open_timeout
                ),
            })),
            Bounded::Expired => Some(Ok(Bounded::Expired)),
            Bounded::Cancelled => Some(Ok(Bounded::Cancelled)),
        };
        if let Some(stopped) = stopped {
            let (write, open_timeout) = (Arc::clone(&write), self.open_timeout);
            drop(tokio::spawn(
                async move { close(&write, open_timeout).await },
            ));
            return stopped;
        }
        let stop = Arc::new(Notify::new());
        // An end out of bounds that the stream finds stops the task, which closes the channel
        // (dropping the writer does not).
        let cut: Cut = {
            let stop = Arc::clone(&stop);
            Box::new(move || stop.notify_one())
        };
        let (to_link, incoming) = crate::sftp::feed(Arc::clone(&self.state), self.limits, cut);
        let (replied, reply) = oneshot::channel();
        let task = Pump {
            read,
            write: Arc::clone(&write),
            to_link,
            stop: Arc::clone(&stop),
            timer: timer.clone(),
            state: Arc::clone(&self.state),
            tail: Tail::new(self.tail_limit),
            exit: None,
            open_timeout: self.open_timeout,
            session: self.session,
        };
        drop(tokio::spawn(task.run(replied)));
        // The task answers once the server answered `subsystem`; its end without an answer
        // drops the sender, and the stream's end tells why.
        let answer = within(
            tokio::time::timeout(self.open_timeout, reply),
            None,
            &paused,
            self.cancel.as_ref(),
            self.poll,
        )
        .await;
        let outgoing = Box::pin(Watched::counting(Box::pin(write.make_writer()), timer));
        let link = Link::new(incoming, outgoing);
        Ok(match answer {
            Bounded::Done(Ok(Ok(()))) => Bounded::Done(Ok((link, stop))),
            Bounded::Done(Ok(Err(_))) => Bounded::Done(Err(ended_before(&self.state))),
            Bounded::Done(Err(_)) => {
                stop.notify_one();
                Bounded::Done(Err(SftpError::Backend(SshBackendError::Session {
                    detail: format!(
                        "the server did not answer the subsystem request in {:?}",
                        self.open_timeout
                    ),
                })))
            }
            Bounded::Expired => {
                stop.notify_one();
                Bounded::Expired
            }
            Bounded::Cancelled => {
                stop.notify_one();
                Bounded::Cancelled
            }
        })
    }
}

/// The channel task of one SFTP session.
struct Pump {
    read: ChannelReadHalf,
    write: Arc<ChannelWriteHalf<Msg>>,
    to_link: Feed,
    stop: Arc<Notify>,
    timer: ChannelTimer,
    state: Arc<LinkState>,
    tail: Tail,
    exit: Option<ExitStatus>,
    open_timeout: Duration,
    /// The session stays open while the channel is read.
    session: Arc<Session>,
}

/// The answer to the `subsystem` request: sent once the server accepted it.
type Reply = oneshot::Sender<()>;

impl Pump {
    async fn run(mut self, replied: Reply) {
        let mut replied = Some(replied);
        let end = self.read_all(&mut replied).await;
        // The end is recorded before the stream gives its end to russh-sftp, so a failure
        // seen after it can tell why.
        self.state.end(end);
        self.to_link.end();
        drop(replied);
        close(&self.write, self.open_timeout).await;
        drop(self.session);
    }

    /// Reads the channel until it ends, and tells how.
    async fn read_all(&mut self, replied: &mut Option<Reply>) -> LinkEnd {
        loop {
            let msg = match next(&mut self.read, &self.stop, &self.timer).await {
                Next::Msg(msg) => msg,
                Next::Ended | Next::Stopped => return LinkEnd::Lost,
                Next::Idle(idle) => return LinkEnd::Idle(idle),
            };
            match msg {
                // Taken at once whether russh-sftp reads or not, so the session's receiving goes
                // on; what no request asked for ends this channel only.
                ChannelMsg::Data { data } => match self.to_link.data(&data) {
                    Ok(()) => {}
                    // Output that is not SFTP is dropped: the channel's own end (its close,
                    // with the exit) tells why.
                    Err(Refused::NotSftp) => {}
                    // The client is gone.
                    Err(Refused::Gone) => return LinkEnd::Lost,
                    // Its end is recorded already.
                    Err(Refused::OutOfBounds) => return LinkEnd::Lost,
                },
                ChannelMsg::ExtendedData { data, ext } if ext == SSH_EXTENDED_DATA_STDERR => {
                    self.tail.push(&data);
                }
                // Nothing more comes for russh-sftp: its waits end now (the session is lost)
                // rather than at their timeout. The close, with the exit, may still come.
                ChannelMsg::Eof => {
                    self.state.end(LinkEnd::OutputEnded {
                        stderr_tail: self.tail.text(),
                    });
                    self.to_link.end();
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    self.exit = Some(ExitStatus::Code(exit_status));
                }
                ChannelMsg::ExitSignal {
                    signal_name,
                    core_dumped,
                    error_message,
                    ..
                } => {
                    self.exit = Some(ExitStatus::Signal {
                        name: signal_text(signal_name),
                        core_dumped,
                        message: error_message,
                    });
                }
                ChannelMsg::Success => {
                    if let Some(replied) = replied.take() {
                        let _unheard = replied.send(());
                    }
                }
                // The only request that asks for a reply is `subsystem`
                // (`SSH_MSG_CHANNEL_FAILURE`).
                ChannelMsg::Failure if replied.is_some() => return LinkEnd::SubsystemRefused,
                ChannelMsg::Close => {
                    return LinkEnd::Ended {
                        exit: self.exit.take(),
                        stderr_tail: self.tail.text(),
                    };
                }
                _ => {}
            }
        }
    }
}

/// What the next wait on the channel gave.
enum Next {
    Msg(ChannelMsg),
    /// The channel's queue ended without `Close`: the session ended.
    Ended,
    /// The client ended the session.
    Stopped,
    /// A `ChannelTimeout` limit passed.
    Idle(Duration),
}

/// The next message of `read`, unless `stop` comes first or a limit of the timer passes (as
/// the exec channel's wait).
async fn next(read: &mut ChannelReadHalf, stop: &Notify, timer: &ChannelTimer) -> Next {
    let mut wait = pin!(read.wait());
    let mut stopped = pin!(stop.notified());
    let mut passed = pin!(timer.passed());
    let next = poll_fn(|cx| {
        if stopped.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Next::Stopped);
        }
        if let Poll::Ready(msg) = wait.as_mut().poll(cx) {
            return Poll::Ready(msg.map_or(Next::Ended, Next::Msg));
        }
        passed.as_mut().poll(cx).map(Next::Idle)
    })
    .await;
    if let Next::Msg(msg) = &next
        && moves_bytes(msg)
    {
        timer.touch();
    }
    next
}

/// Asks the server to close the channel, bounded by `open_timeout`.
async fn close(write: &ChannelWriteHalf<Msg>, open_timeout: Duration) {
    let _closed = tokio::time::timeout(open_timeout, write.close())
        .await
        .is_ok_and(|sent| sent.is_ok());
}
