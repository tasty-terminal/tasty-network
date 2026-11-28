//! Remote commands over the embedded backend (docs/design/ssh-backends.md "출력 상한과 세션
//! 수신 루프"): a `session` channel with `exec`, and one task per channel that always empties
//! russh's queue into the exec's buffer, whether the app reads or not.

use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use russh::client::Msg;
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Sig};
use tokio::sync::{Notify, oneshot, watch};

use crate::SshTarget;
use crate::backend::{SshBackendError, SshBackendKind};
use crate::cancel::{SshCancel, current_cancel};
use crate::exec::{
    ExecControl, ExecError, ExecOptions, ExecState, ExecStream, ExitStatus, SshExec,
};

use super::discovery::channel_env;
use super::resolve::{Purpose, load, resolve_chain};
use super::session::{
    ChannelTimer, OpenBound, OpenBy, OpenStop, Session, SessionChannel, open_session_channel,
    open_within,
};
use super::{Bounded, Ctx, Paused, Runtime, blocking, run_blocking, within};

/// The data type code of stderr in `SSH_MSG_CHANNEL_EXTENDED_DATA` (RFC 4254 5.2).
const SSH_EXTENDED_DATA_STDERR: u32 = 1;

/// Starts `command` on a `session` channel of the session for `target` (an open one with the
/// same key, or a new one). The resolution, the connection and the channel open stop at the
/// options' deadline and cancel; so does the command once started.
pub(crate) fn exec(
    ctx: Ctx<'_>,
    target: &SshTarget,
    command: &str,
    options: ExecOptions,
) -> Result<SshExec, ExecError> {
    let ExecOptions {
        env: extra,
        close_stdin,
        deadline,
        cancel,
    } = options;
    let cancel = cancel.or_else(current_cancel);
    if cancel.as_ref().is_some_and(SshCancel::is_cancelled) {
        return Err(ExecError::Cancelled);
    }
    let poll = ctx.settings.poll_max();
    // The configuration files are read on a blocking thread under the deadline and the
    // cancel: a file that does not answer stops neither, and holds no runtime worker.
    let runtime = ctx.shared.runtime(ctx.settings)?;
    let (settings, dest, verify, line) = (
        ctx.settings.clone(),
        target.clone(),
        ctx.verify,
        command.to_string(),
    );
    let watch = cancel.clone();
    let resolved = run_blocking(&runtime, async move {
        Ok(within(
            blocking(move || {
                let set = load(&settings)?;
                resolve_chain(&set, &settings, &dest, Purpose::Exec(&line), verify)
            }),
            deadline,
            &Paused::default(),
            watch.as_ref(),
            poll,
        )
        .await)
    })?;
    let chain = ended(resolved)?.and_then(|chain| chain)?;
    let bound = OpenBound {
        deadline,
        cancel: cancel.clone(),
        poll,
    };
    let session = open_within(ctx, &chain, Some(bound)).map_err(|stop| match stop {
        OpenStop::Failed(e) => ExecError::Backend(e),
        OpenStop::Expired => ExecError::TimedOut,
        OpenStop::Cancelled => ExecError::Cancelled,
    })?;
    let mut env = channel_env(&chain.dest);
    env.extend(extra);
    let state = ExecState::new(ctx.settings.exec_output_buffer());
    let start = Start {
        session: Arc::clone(&session),
        command: command.to_string(),
        env,
        close_stdin,
        deadline,
        cancel,
        poll,
        open_timeout: ctx.settings.channel_open_timeout(),
        state: Arc::clone(&state),
    };
    let started = run_blocking(&session.runtime, start.run())?;
    let (write, signals) = ended(started)??;
    let control = EmbeddedControl {
        write,
        signals,
        stdin_closed: AtomicBool::new(close_stdin),
        runtime: Arc::clone(&session.runtime),
        open_timeout: ctx.settings.channel_open_timeout(),
        _session: session,
    };
    Ok(SshExec::new(
        state,
        Arc::new(control),
        SshBackendKind::Embedded,
    ))
}

/// A bounded wait's value, or the exec's end for a deadline or a cancel.
fn ended<T>(bounded: Bounded<T>) -> Result<T, ExecError> {
    match bounded {
        Bounded::Done(out) => Ok(out),
        Bounded::Expired => Err(ExecError::TimedOut),
        Bounded::Cancelled => Err(ExecError::Cancelled),
    }
}

/// What the channel task and the [`EmbeddedControl`] share.
struct Signals {
    /// Asks the channel task to stop (the exec ended on the app's side) and close the channel.
    stop: Notify,
    /// `true` once the channel task ended: writes stop waiting.
    done: watch::Sender<bool>,
}

/// The start of one exec on the runtime.
struct Start {
    session: Arc<Session>,
    command: String,
    env: Vec<(String, String)>,
    close_stdin: bool,
    deadline: Option<Instant>,
    cancel: Option<SshCancel>,
    poll: Duration,
    open_timeout: Duration,
    state: Arc<ExecState>,
}

type Started = Result<(Arc<ChannelWriteHalf<Msg>>, Arc<Signals>), ExecError>;

impl Start {
    /// Opens the channel, sends the `env` and `exec` requests, starts the channel task, and
    /// waits for the server's answer to `exec` (under the deadline and the cancel).
    async fn run(self) -> Result<Bounded<Started>, SshBackendError> {
        let paused = Paused::default();
        // `ChannelTimeout` is not applied yet (shown as `not_supported` by the resolution).
        let opened = open_session_channel(
            Arc::clone(&self.session.conn.handle),
            ChannelTimer::NONE,
            self.open_timeout,
            OpenBy {
                deadline: self.deadline,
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
        // The requests only queue messages; a refused `env` is not an error (as with `ssh`).
        // Queueing waits while the session's outgoing queue is full; that wait stops at the
        // deadline, the cancel and `embedded.channel_open_timeout`, and a request not queued
        // by then is dropped, never sent later.
        let requests = async {
            for (k, v) in self.env {
                write.set_env(false, k, v).await?;
            }
            write.exec(true, self.command).await?;
            if self.close_stdin {
                write.eof().await?;
            }
            Ok::<(), russh::Error>(())
        };
        let sent = within(
            tokio::time::timeout(self.open_timeout, requests),
            self.deadline,
            &paused,
            self.cancel.as_ref(),
            self.poll,
        )
        .await;
        let stopped = match sent {
            Bounded::Done(Ok(Ok(()))) => None,
            Bounded::Done(Ok(Err(e))) => Some(Err(SshBackendError::Session {
                detail: format!("exec request: {e}"),
            })),
            Bounded::Done(Err(_)) => Some(Err(SshBackendError::Session {
                detail: format!(
                    "the exec request could not be sent in {:?}",
                    self.open_timeout
                ),
            })),
            Bounded::Expired => Some(Ok(Bounded::Expired)),
            Bounded::Cancelled => Some(Ok(Bounded::Cancelled)),
        };
        if let Some(stopped) = stopped {
            // The close waits for the same queue, so it does not hold the caller.
            let (write, open_timeout) = (Arc::clone(&write), self.open_timeout);
            drop(tokio::spawn(
                async move { close(&write, open_timeout).await },
            ));
            return stopped;
        }
        let (done, _) = watch::channel(false);
        let signals = Arc::new(Signals {
            stop: Notify::new(),
            done,
        });
        let (replied, reply) = oneshot::channel();
        let task = Channel {
            read,
            write: Arc::clone(&write),
            state: Arc::clone(&self.state),
            signals: Arc::clone(&signals),
            timer,
            deadline: self.deadline,
            cancel: self.cancel.clone(),
            poll: self.poll,
            open_timeout: self.open_timeout,
            session: self.session,
        };
        drop(tokio::spawn(task.run(replied)));
        // The task answers once the server answered `exec`, or when the exec ended first
        // (the deadline and the cancel are the task's too). A server that never answers is
        // waited for as long as a channel open (`embedded.channel_open_timeout`); then the
        // channel is closed, as a channel that did not open in time.
        let answer = match tokio::time::timeout(self.open_timeout, reply).await {
            Ok(answer) => answer.unwrap_or_else(|_| {
                Some(ExecError::Backend(SshBackendError::Session {
                    detail: "the exec channel task stopped".into(),
                }))
            }),
            Err(_) => {
                let unanswered = ExecError::Backend(SshBackendError::Session {
                    detail: format!(
                        "the server did not answer the exec request in {:?}",
                        self.open_timeout
                    ),
                });
                // The first end wins: an answer that came at the same time keeps its own.
                if self.state.fail(unanswered.clone()) {
                    signals.stop.notify_one();
                    Some(unanswered)
                } else {
                    self.state.error()
                }
            }
        };
        Ok(Bounded::Done(match answer {
            None => Ok((write, signals)),
            Some(e) => Err(e),
        }))
    }
}

/// The channel task of one exec.
struct Channel {
    read: ChannelReadHalf,
    write: Arc<ChannelWriteHalf<Msg>>,
    state: Arc<ExecState>,
    signals: Arc<Signals>,
    timer: ChannelTimer,
    deadline: Option<Instant>,
    cancel: Option<SshCancel>,
    poll: Duration,
    open_timeout: Duration,
    /// The session stays open while the channel is read.
    session: Arc<Session>,
}

/// The answer to the `exec` request: `None` when the server accepted it.
type Reply = oneshot::Sender<Option<ExecError>>;

impl Channel {
    async fn run(mut self, replied: Reply) {
        let mut replied = Some(replied);
        let paused = Paused::default();
        let body = read_all(
            &mut self.read,
            &self.state,
            &self.signals.stop,
            self.timer,
            &mut replied,
        );
        match within(
            body,
            self.deadline,
            &paused,
            self.cancel.as_ref(),
            self.poll,
        )
        .await
        {
            Bounded::Done(()) => {}
            Bounded::Expired => {
                self.state.fail(ExecError::TimedOut);
            }
            Bounded::Cancelled => {
                self.state.fail(ExecError::Cancelled);
            }
        }
        if let Some(replied) = replied {
            let _unheard = replied.send(self.state.error());
        }
        self.signals.done.send_replace(true);
        // Every end (the command's end, the output limit, the deadline, a cancel, the app's
        // close) asks the server to close the channel.
        close(&self.write, self.open_timeout).await;
        drop(self.session);
    }
}

/// Reads the channel to its end into `state`.
async fn read_all(
    read: &mut ChannelReadHalf,
    state: &ExecState,
    stop: &Notify,
    timer: ChannelTimer,
    replied: &mut Option<Reply>,
) {
    loop {
        if state.ended() {
            return;
        }
        let msg = match next(read, stop, timer).await {
            Next::Msg(msg) => msg,
            Next::Ended => {
                state.lost();
                return;
            }
            Next::Stopped => return,
            Next::Idle(idle) => {
                state.fail(ExecError::ChannelTimeout { idle });
                return;
            }
        };
        match msg {
            ChannelMsg::Data { data } => {
                if !state.push(ExecStream::Stdout, &data) {
                    return;
                }
            }
            ChannelMsg::ExtendedData { data, ext } if ext == SSH_EXTENDED_DATA_STDERR => {
                if !state.push(ExecStream::Stderr, &data) {
                    return;
                }
            }
            ChannelMsg::ExitStatus { exit_status } => state.status(ExitStatus::Code(exit_status)),
            ChannelMsg::ExitSignal {
                signal_name,
                core_dumped,
                error_message,
                ..
            } => state.status(ExitStatus::Signal {
                name: signal_text(signal_name),
                core_dumped,
                message: error_message,
            }),
            ChannelMsg::Success => {
                if let Some(replied) = replied.take() {
                    let _unheard = replied.send(None);
                }
            }
            // The only request that asks for a reply is `exec`.
            ChannelMsg::Failure => {
                let refused = ExecError::Backend(SshBackendError::Session {
                    detail: "the server refused the exec request".into(),
                });
                state.fail(refused.clone());
                if let Some(replied) = replied.take() {
                    let _unheard = replied.send(Some(refused));
                }
                return;
            }
            ChannelMsg::Close => {
                state.closed();
                return;
            }
            _ => {}
        }
    }
}

/// What the next wait on the channel gave.
enum Next {
    Msg(ChannelMsg),
    /// The channel's queue ended without `Close`: the session ended.
    Ended,
    /// The app's side ended the exec.
    Stopped,
    /// No message within the channel's timer.
    Idle(Duration),
}

/// The next message of `read`, unless `stop` comes first or the timer passes.
async fn next(read: &mut ChannelReadHalf, stop: &Notify, timer: ChannelTimer) -> Next {
    let wait = async {
        match timer.idle() {
            None => read.wait().await.map_or(Next::Ended, Next::Msg),
            Some(idle) => match tokio::time::timeout(idle, read.wait()).await {
                Ok(msg) => msg.map_or(Next::Ended, Next::Msg),
                Err(_) => Next::Idle(idle),
            },
        }
    };
    let mut wait = pin!(wait);
    let mut stopped = pin!(stop.notified());
    poll_fn(|cx| {
        if stopped.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Next::Stopped);
        }
        wait.as_mut().poll(cx)
    })
    .await
}

/// The name of an `exit-signal` without `SIG`, as RFC 4254 6.10 sends it (russh's own
/// `Sig::name` is not public in 0.65.4).
fn signal_text(sig: Sig) -> String {
    match sig {
        Sig::ABRT => "ABRT".into(),
        Sig::ALRM => "ALRM".into(),
        Sig::FPE => "FPE".into(),
        Sig::HUP => "HUP".into(),
        Sig::ILL => "ILL".into(),
        Sig::INT => "INT".into(),
        Sig::KILL => "KILL".into(),
        Sig::PIPE => "PIPE".into(),
        Sig::QUIT => "QUIT".into(),
        Sig::SEGV => "SEGV".into(),
        Sig::TERM => "TERM".into(),
        Sig::USR1 => "USR1".into(),
        Sig::Custom(name) => name,
    }
}

/// Asks the server to close the channel (see `close_channel`), bounded by `open_timeout`.
async fn close(write: &ChannelWriteHalf<Msg>, open_timeout: Duration) {
    let _closed = tokio::time::timeout(open_timeout, write.close())
        .await
        .is_ok_and(|sent| sent.is_ok());
}

/// The embedded backend's [`ExecControl`]: the channel's write half on the session's runtime.
struct EmbeddedControl {
    write: Arc<ChannelWriteHalf<Msg>>,
    signals: Arc<Signals>,
    stdin_closed: AtomicBool,
    runtime: Arc<Runtime>,
    open_timeout: Duration,
    _session: Arc<Session>,
}

fn ended_input() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "the remote command's input is closed",
    )
}

impl EmbeddedControl {
    /// Runs `send` on the runtime until it is done or the exec ended.
    fn send<F>(&self, send: impl FnOnce(Arc<ChannelWriteHalf<Msg>>) -> F) -> io::Result<()>
    where
        F: Future<Output = Result<(), russh::Error>> + Send + 'static,
    {
        let mut done = self.signals.done.subscribe();
        let sending = send(Arc::clone(&self.write));
        let sent = run_blocking(&self.runtime, async move {
            let mut sending = pin!(sending);
            let mut ended = pin!(done.wait_for(|done| *done));
            Ok(poll_fn(|cx| {
                if ended.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(ended_input()));
                }
                sending
                    .as_mut()
                    .poll(cx)
                    .map(|sent| sent.map_err(|_| ended_input()))
            })
            .await)
        });
        sent.map_err(io::Error::other)?
    }
}

impl ExecControl for EmbeddedControl {
    fn write(&self, data: &[u8]) -> io::Result<()> {
        if self.stdin_closed.load(Ordering::Acquire) {
            return Err(ended_input());
        }
        let data = data.to_vec();
        self.send(move |write| async move { write.data_bytes(data).await })
    }

    fn close_stdin(&self) -> io::Result<()> {
        if self.stdin_closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let open_timeout = self.open_timeout;
        self.send(move |write| async move {
            tokio::time::timeout(open_timeout, write.eof())
                .await
                .unwrap_or(Err(russh::Error::SendError))
        })?;
        // Only a sent `EOF` closes the input: after a failure, the next call sends it again.
        self.stdin_closed.store(true, Ordering::Release);
        Ok(())
    }

    fn close(&self) {
        self.signals.stop.notify_one();
    }
}
