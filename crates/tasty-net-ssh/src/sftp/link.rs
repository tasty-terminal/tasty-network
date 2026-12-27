//! The byte stream russh-sftp runs on (docs/design/ssh-backends.md "출력 상한과 세션 수신 루프",
//! the SFTP item): what the backend read goes on it through a [`Feed`], what russh-sftp writes
//! goes to the backend. The stream looks at the head of each packet both ways, so it bounds what
//! waits for russh-sftp by what the requests sent ask for, and keeps an answer to a READ within
//! the READ's range, before russh-sftp sees it.
//!
//! - Each request that goes out lets one answer more wait: at most `sftp.max_packet` and its
//!   length field, the longest packet russh-sftp takes. The answer's head, once russh-sftp reads
//!   up to it, takes that back. What waits (put on the stream and not read by russh-sftp yet) is
//!   at most one such answer for each request still waiting and one for the answer being read.
//!   A request counts until its answer comes, however late (russh-sftp keeps the reads ahead of
//!   an open file with no timer running while the file is not read, and takes their answers
//!   when it reads again). The requests waiting are at most [`ASKED_PER_CONCURRENT_READ`] times
//!   `sftp.max_concurrent_reads`, and `sftp.max_concurrent_writes` more for the one file that is
//!   written at a time: a request past them ends the stream
//!   ([`LinkEnd::OutOfBounds`]), so a server that never answers (and a client that gives up and
//!   asks again) does not pile them up.
//!   A backend never waits for room: past the bound the server sent what nothing asked for, and
//!   the stream ends there ([`LinkEnd::OutOfBounds`]), so the embedded backend's channel task
//!   always takes the channel's messages and the session's other channels go on. A stream whose
//!   first packet head is not that of `SSH_FXP_VERSION` (its type, a length russh-sftp takes)
//!   is output that is not SFTP (a login script's words, another program at the subsystem's
//!   place): past the bound it is dropped, and the stream's end is the backend's (the child's
//!   exit, the channel's close), as for anything that comes once russh-sftp gave up on it.
//! - A DATA answer to a READ carries at most the READ's length, and its end stays within the
//!   offsets of a file: russh-sftp adds the length of a short answer to the READ's offset with no
//!   check, and hands on what an answer carries past the range. Such an answer ends the stream
//!   before russh-sftp reads it, however late it comes.
//! - One listing (from [`LinkState::start_listing`] until its `read_dir` returns: the
//!   `SSH_FXP_NAME` answers to `SSH_FXP_READDIR`, which russh-sftp gathers whole before it
//!   hands any on, and every other `SSH_FXP_NAME` meanwhile, its links' targets) holds at most
//!   `sftp.max_packet` / [`MAX_PACKET_PER_LISTED`] entries (of its pages; an answer with none
//!   counts as one) and [`LISTED_PACKETS`] times `sftp.max_packet` bytes (of all those
//!   answers); past either the stream ends out of bounds.
//! - On an SFTP stream, a packet longer than `sftp.max_packet` ends the stream before russh-sftp
//!   reads it, as above, once its length field came.
//! - An end out of bounds, found by either side, ends the backend's side too ([`Cut`]): the
//!   embedded backend closes its channel, the system one ends its `ssh` child.
//! - A write russh-sftp makes never waits without an end: once the version's head was read, a
//!   write that does not move for `sftp.request_timeout` ends the stream ([`LinkEnd::Stalled`],
//!   and [`Cut`]); a write that waits when the backend's side ended fails once russh-sftp read
//!   the stream's end (what came before it is read first), or `sftp.request_timeout` after the
//!   end when nothing reads it. So russh-sftp's writing task (which waits for its write alone)
//!   ends, and with it the stream and what it holds.
//! - A status code past those russh-sftp knows is kept for the call that gets the status
//!   ([`LinkState::status_code`]): russh-sftp reads it as `SSH_FX_FAILURE`.
//! - The code of a refused WRITE is kept for the write that runs ([`LinkState::write_refused`]),
//!   as russh-sftp hands its failure on as text: only of that write's own WRITEs, and of those
//!   the one that went out first, whatever order the answers come in.
//! - The code of a refused CLOSE of the file being written is kept for that write too
//!   ([`LinkState::close_refused`]), for the same reason. The file is told by its handle: the
//!   answer to the OPEN of the write's temporary name gives it, and the CLOSE that carries it is
//!   the write's. The CLOSE of any other file is not looked at.
//! - The extensions `SSH_FXP_VERSION` tells are kept ([`LinkState::has_extension`]): russh-sftp
//!   does not show them.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use super::{LinkEnd, LinkState, WriteAsked};
use crate::settings::SshSettings;

/// The packet types this side looks at (the SFTP version 3 draft, the one russh-sftp speaks).
const SSH_FXP_INIT: u8 = 1;
const SSH_FXP_VERSION: u8 = 2;
const SSH_FXP_OPEN: u8 = 3;
const SSH_FXP_CLOSE: u8 = 4;
const SSH_FXP_READ: u8 = 5;
const SSH_FXP_WRITE: u8 = 6;
const SSH_FXP_READDIR: u8 = 12;
const SSH_FXP_STATUS: u8 = 101;
const SSH_FXP_HANDLE: u8 = 102;
const SSH_FXP_DATA: u8 = 103;
const SSH_FXP_NAME: u8 = 104;
/// The status code of a request that was done.
const SSH_FX_OK: u32 = 0;
/// The last status code russh-sftp knows (`SSH_FX_OP_UNSUPPORTED`); it reads any later one as
/// `SSH_FX_FAILURE`.
const SSH_FX_OP_UNSUPPORTED: u32 = 8;
/// How many requests may wait for their answers, for each of `sftp.max_concurrent_reads`: the
/// reads ahead of that many files at once, each with all its reads waiting (a file that is not
/// read keeps its reads ahead), and the other calls beside them. One past them ends the stream.
const ASKED_PER_CONCURRENT_READ: usize = 64;
/// How many `sftp.request_timeout`s a status code russh-sftp does not know is kept for the call
/// that gets it ([`LinkState::keep_status_code`]): the call takes it at once, and one that gave
/// up (its timeout, once its write was done) never does.
const KEEP_CODE_TIMEOUTS: u32 = 2;
/// The bytes of `sftp.max_packet` for each entry one listing may hold: 65,536 entries at its
/// default (256 KiB), 8,192 at its smallest. russh-sftp skips `.` and `..` by calling itself
/// once for each, so the entries bound how deep that goes ([`super::LISTING_STACK_PER_ENTRY`]).
const MAX_PACKET_PER_LISTED: u32 = 4;
/// How many `sftp.max_packet`s of `SSH_FXP_NAME` answers one listing may take: 64 MiB at its
/// default, 8 MiB at its smallest (32 KiB). russh-sftp holds them all until the listing ends.
const LISTED_PACKETS: u64 = 256;

/// A `uint32` of the wire: a packet's length, a string's length, a request's id.
const U32: usize = size_of::<u32>();
/// A `uint64` of the wire: a READ's offset.
const U64: usize = size_of::<u64>();
/// A packet's type.
const TYPE: usize = size_of::<u8>();
/// The head of an answer this side reads: the length, the type, the id and a DATA's length.
const ANSWER_HEAD: usize = U32 + TYPE + U32 + U32;
/// A READ or a CLOSE up to its handle, an OPEN up to its file name: the length, the type, the id
/// and the length of that string.
const BEFORE_STRING: usize = U32 + TYPE + U32 + U32;
/// The longest handle of the protocol, in bytes. A longer one is not kept.
const HANDLE_MAX: usize = 256;

/// One piece the backend puts on a [`Link`].
enum Piece {
    Data(Vec<u8>),
    /// The stream ended; its backend recorded why in the [`LinkState`] first.
    End,
}

/// The range a READ asked for.
#[derive(Clone, Copy)]
struct Range {
    offset: u64,
    len: u32,
}

/// A request the stream saw go out.
enum Request {
    /// `SSH_FXP_INIT`, which `SSH_FXP_VERSION` answers.
    Init,
    /// A request with its id and what it asks.
    Asked(u32, Asked),
    /// `SSH_FXP_WRITE` with its id, which the ledger gives its place.
    Write(u32),
    /// `SSH_FXP_OPEN` with its id and its file name.
    Open(u32, Vec<u8>),
    /// `SSH_FXP_CLOSE` with its id and its handle.
    Close(u32, Vec<u8>),
}

/// What a request that went out asks, as far as its answer is looked at.
#[derive(Clone, Copy)]
enum Asked {
    /// `SSH_FXP_READ`, with its range.
    Read(Range),
    /// `SSH_FXP_READDIR`: a page of a listing.
    List,
    /// `SSH_FXP_WRITE`: a piece of the file being written, with the write it is of and its
    /// place.
    Write(WriteAsked),
    /// `SSH_FXP_OPEN` of the temporary file of a write, with that write
    /// ([`LinkState::temporary_opened`]).
    OpenTemporary(u64),
    /// `SSH_FXP_CLOSE` of that file.
    CloseTemporary(u64),
    Other,
}

/// What the requests sent allow against what waits for russh-sftp.
struct Ledger {
    /// The requests sent whose answer's head russh-sftp has not read yet.
    asked: HashMap<u32, Asked>,
    /// `SSH_FXP_INIT` went and the head of its answer has not been read.
    init: bool,
    /// The head of `SSH_FXP_VERSION` was read.
    versioned: bool,
    /// The first bytes of the stream, up to a packet head.
    first: Vec<u8>,
    /// Whether the first packet head is that of `SSH_FXP_VERSION`, once it all came.
    sftp: Option<bool>,
    /// The bytes put on the stream that russh-sftp has not read.
    waiting: u64,
    /// The stream went out of bounds: nothing more goes on it.
    out: bool,
    /// Output that is not SFTP went past the bound: what comes is dropped.
    dropping: bool,
    /// The backend gave the stream's end ([`Feed::end`]).
    backend_ended: bool,
    /// The task of a write that waits, woken by the stream's end.
    writer: Option<Waker>,
}

impl Ledger {
    /// Wakes the write that waits, which looks again at the stream's end.
    fn wake_writer(&mut self) {
        if let Some(writer) = self.writer.take() {
            writer.wake();
        }
    }
}

/// What ends the backend's side of the stream when the stream went out of bounds: the
/// embedded backend's channel, the system backend's `ssh` child.
pub(crate) type Cut = Box<dyn Fn() + Send + Sync>;

/// What a [`Feed`] and its [`Link`] share.
struct Bounds {
    ledger: Mutex<Ledger>,
    /// The longest packet russh-sftp takes and its length field: what one answer may hold.
    answer: u64,
    /// The most requests that wait for answers ([`ASKED_PER_CONCURRENT_READ`] for each of
    /// `sftp.max_concurrent_reads`, and `sftp.max_concurrent_writes`).
    most_asked: usize,
    /// The most entries and bytes of one listing ([`MAX_PACKET_PER_LISTED`],
    /// [`LISTED_PACKETS`]).
    most_listed: u64,
    most_listed_bytes: u64,
    /// `sftp.request_timeout`: how long a write may wait ([`Link`]).
    request_timeout: Duration,
    /// How long a status code is kept ([`KEEP_CODE_TIMEOUTS`]).
    keep_code: Duration,
    state: Arc<LinkState>,
    cut: Cut,
    /// The stream's own end, given when this side ends it; weak, so the stream still ends
    /// once every [`Feed`] is gone.
    to_link: mpsc::WeakUnboundedSender<Piece>,
}

impl Bounds {
    fn ledger(&self) -> MutexGuard<'_, Ledger> {
        self.ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keeps the stream's first bytes until a packet head came, and tells whether it is that of
    /// `SSH_FXP_VERSION`.
    fn first_head(&self, ledger: &mut Ledger, data: &[u8]) {
        if ledger.sftp.is_some() {
            return;
        }
        let need = (U32 + TYPE).saturating_sub(ledger.first.len());
        ledger
            .first
            .extend_from_slice(data.get(..need.min(data.len())).unwrap_or_default());
        let mut head = ledger.first.as_slice();
        if let (Some(length), Some(kind)) = (take_u32(&mut head), take_u8(&mut head)) {
            let longest = self.answer.saturating_sub(U32 as u64);
            ledger.sftp = Some(
                kind == SSH_FXP_VERSION && ((TYPE + U32) as u64..=longest).contains(&length.into()),
            );
        }
    }

    /// The most that may wait: one answer for each request whose answer's head was not read,
    /// and one for the answer being read.
    fn allowed(&self, ledger: &Ledger) -> u64 {
        let answers = ledger.asked.len() + usize::from(ledger.init);
        self.answer
            .saturating_mul(answers as u64)
            .saturating_add(self.answer)
    }

    /// Ends the stream out of bounds: the first end of the stream, nothing more goes on it, and
    /// the backend's side ends ([`Cut`]).
    fn out_of_bounds(&self, mut ledger: MutexGuard<'_, Ledger>, detail: String) {
        ledger.out = true;
        ledger.wake_writer();
        drop(ledger);
        self.state.end(LinkEnd::OutOfBounds { detail });
        self.cut_now();
    }

    /// Ends the backend's side and gives the stream its end.
    fn cut_now(&self) {
        (self.cut)();
        if let Some(to_link) = self.to_link.upgrade() {
            let _gone = to_link.send(Piece::End);
        }
    }

    /// A write did not move for `sftp.request_timeout` once the version came: the stream ends
    /// ([`LinkEnd::Stalled`]), unless it ended before.
    fn stalled(&self) {
        self.state.end(LinkEnd::Stalled {
            waited: self.request_timeout,
        });
        self.cut_now();
    }

    /// Counts a request that is about to go out. One past [`Self::most_asked`] ends the stream.
    fn sent(&self, request: Request) {
        let mut ledger = self.ledger();
        if ledger.out {
            return;
        }
        let (id, asked) = match request {
            Request::Init => {
                ledger.init = true;
                return;
            }
            Request::Asked(id, asked) => (id, asked),
            Request::Write(id) => (id, Asked::Write(self.state.write_asked())),
            Request::Open(id, name) => {
                let write = self.state.temporary_opened(&name);
                (id, write.map_or(Asked::Other, Asked::OpenTemporary))
            }
            Request::Close(id, handle) => {
                let write = self.state.temporary_closed(&handle);
                (id, write.map_or(Asked::Other, Asked::CloseTemporary))
            }
        };
        if !ledger.asked.contains_key(&id) && ledger.asked.len() >= self.most_asked {
            let detail = format!(
                "the SFTP client has {} requests waiting for answers, the most \
                 sftp.max_concurrent_reads and sftp.max_concurrent_writes allow",
                self.most_asked
            );
            self.out_of_bounds(ledger, detail);
            return;
        }
        ledger.asked.insert(id, asked);
    }

    /// russh-sftp read `n` bytes.
    fn taken(&self, n: usize) {
        let mut ledger = self.ledger();
        ledger.waiting = ledger.waiting.saturating_sub(n as u64);
    }

    /// Looks at the head of the next answer, which starts `head`: its request no longer
    /// waits. `None` while the head has not all come.
    fn answer(&self, head: &[u8]) -> Option<Answer> {
        let length = take_u32(&mut &head[..])?;
        let mut ledger = self.ledger();
        // On an SFTP stream, a packet longer than russh-sftp takes is what no request asked
        // for: it ends here, with why, rather than as russh-sftp's own refusal (whose end
        // would come first or not, as the bound of what waits is reached). The length field
        // tells it; the rest of the head is not waited for.
        if ledger.sftp == Some(true) && u64::from(length) > self.answer.saturating_sub(U32 as u64) {
            let detail = format!(
                "the server sent a packet of {length} bytes, past the {} sftp.max_packet allows",
                self.answer.saturating_sub(U32 as u64)
            );
            self.out_of_bounds(ledger, detail);
            return Some(Answer::OutOfBounds);
        }
        let whole = U32.saturating_add(usize::try_from(length).unwrap_or(usize::MAX));
        // A packet shorter than the head ends before it (russh-sftp refuses it): what is read
        // stays within the packet.
        let mut wire = head.get(U32..ANSWER_HEAD.min(whole))?;
        let kind = take_u8(&mut wire);
        if kind == Some(SSH_FXP_VERSION) {
            ledger.init = false;
            ledger.versioned = true;
            self.state.version_came();
            return Some(Answer::Version(whole));
        } else if let Some(id) = take_u32(&mut wire)
            && let Some(asked) = ledger.asked.remove(&id)
        {
            // A DATA's length, a STATUS's code, a HANDLE's length, a NAME's count.
            let after_id = take_u32(&mut wire);
            if let (Some(SSH_FXP_STATUS), Some(code)) = (kind, after_id)
                && code != SSH_FX_OK
            {
                match asked {
                    Asked::Write(write) => self.state.write_refused(write, code),
                    Asked::CloseTemporary(write) => self.state.close_refused(write, code),
                    Asked::Read(_) | Asked::List | Asked::OpenTemporary(_) | Asked::Other => {}
                }
            }
            match (kind, asked, after_id) {
                (Some(SSH_FXP_STATUS), _, Some(code)) if code > SSH_FX_OP_UNSUPPORTED => {
                    self.state.keep_status_code(id, code, self.keep_code);
                }
                (Some(SSH_FXP_DATA), Asked::Read(range), Some(carried))
                    if carried > range.len
                        || range.offset.checked_add(carried.into()).is_none() =>
                {
                    let detail = format!(
                        "the server's DATA for the READ of {} bytes at {} carries {carried} bytes",
                        range.len, range.offset
                    );
                    self.out_of_bounds(ledger, detail);
                    return Some(Answer::OutOfBounds);
                }
                (Some(SSH_FXP_HANDLE), Asked::OpenTemporary(write), Some(_))
                    if whole <= ANSWER_HEAD + HANDLE_MAX =>
                {
                    return Some(Answer::Handle { whole, write });
                }
                // A page of the listing, or another name (a link's target) while it runs.
                (Some(SSH_FXP_NAME), asked, count) => {
                    let page = match asked {
                        Asked::List => count,
                        Asked::Read(_)
                        | Asked::Write(_)
                        | Asked::OpenTemporary(_)
                        | Asked::CloseTemporary(_)
                        | Asked::Other => None,
                    };
                    let Some((entries, bytes)) = self.state.listed(page, length) else {
                        return Some(Answer::Pass(whole));
                    };
                    if entries > self.most_listed || bytes > self.most_listed_bytes {
                        let detail = format!(
                            "the server listed {entries} entries in {bytes} bytes for one \
                             directory, past the {} entries and {} bytes sftp.max_packet allows",
                            self.most_listed, self.most_listed_bytes
                        );
                        self.out_of_bounds(ledger, detail);
                        return Some(Answer::OutOfBounds);
                    }
                }
                _ => {}
            }
        }
        Some(Answer::Pass(whole))
    }
}

/// What the head of an answer allows.
enum Answer {
    /// The packet goes to russh-sftp: its whole length.
    Pass(usize),
    /// [`Answer::Pass`] for `SSH_FXP_VERSION`, whose extensions the stream reads as it passes.
    Version(usize),
    /// [`Answer::Pass`] for the `SSH_FXP_HANDLE` of the temporary file of `write`, which the
    /// stream reads as it passes.
    Handle { whole: usize, write: u64 },
    /// The stream ended out of bounds.
    OutOfBounds,
}

/// Why a [`Feed`] did not take a piece.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The client is gone, on a stream that began as SFTP.
    Gone,
    /// The output is not SFTP (past the bound, or russh-sftp gave up on it): it is dropped,
    /// and the backend reads on (and drops what it reads) until its side ends and records
    /// that end.
    NotSftp,
    /// The stream is out of bounds: its end is recorded ([`LinkEnd::OutOfBounds`]), and the
    /// backend ends its side.
    OutOfBounds,
}

/// Where the backend puts what it read for russh-sftp.
#[derive(Clone)]
pub(crate) struct Feed {
    to_link: mpsc::UnboundedSender<Piece>,
    bounds: Arc<Bounds>,
}

impl Feed {
    /// Puts `data` on the stream, unless it would take what waits past what the requests sent
    /// allow: then the stream ends there, or, on a stream that is not SFTP, what comes is
    /// dropped. A client that is gone takes nothing, and nothing is counted for it.
    pub(crate) fn data(&self, data: &[u8]) -> Result<(), Refused> {
        if data.is_empty() {
            return Ok(());
        }
        let mut ledger = self.bounds.ledger();
        self.bounds.first_head(&mut ledger, data);
        // The client left: an SFTP stream has no reader any more, other output is dropped
        // (its end tells why) as past the bound.
        let gone = if ledger.sftp == Some(true) {
            Refused::Gone
        } else {
            Refused::NotSftp
        };
        if self.to_link.is_closed() {
            return Err(gone);
        }
        if ledger.out {
            return Err(Refused::OutOfBounds);
        }
        if ledger.dropping {
            return Err(Refused::NotSftp);
        }
        let waiting = ledger.waiting.saturating_add(data.len() as u64);
        let allowed = self.bounds.allowed(&ledger);
        if waiting > allowed && ledger.sftp != Some(true) {
            // The output is something else, and its end tells why
            // (`SftpError::EndedBeforeSftp`).
            ledger.dropping = true;
            return Err(Refused::NotSftp);
        }
        if waiting > allowed {
            let detail = format!(
                "the server sent {waiting} bytes that wait for the SFTP client, past the \
                 {allowed} its requests waiting for answers allow"
            );
            self.bounds.out_of_bounds(ledger, detail);
            return Err(Refused::OutOfBounds);
        }
        ledger.waiting = waiting;
        drop(ledger);
        // The client may leave after the look above (russh-sftp gives up on the first
        // packet's head as it reads it): the same refusal.
        self.to_link
            .send(Piece::Data(data.to_vec()))
            .map_err(|_| gone)
    }

    /// The stream's end: the backend recorded why in the [`LinkState`] first. A write that
    /// waits looks at it ([`Link`]).
    pub(crate) fn end(&self) {
        let _gone = self.to_link.send(Piece::End);
        let mut ledger = self.bounds.ledger();
        ledger.backend_ended = true;
        ledger.wake_writer();
    }
}

/// The receiving end of a [`Feed`], for [`Link::new`].
pub(crate) struct Incoming {
    from_feed: mpsc::UnboundedReceiver<Piece>,
    bounds: Arc<Bounds>,
}

#[cfg(all(test, feature = "system-ssh"))]
impl Incoming {
    /// The next piece on the stream, if one waits: its bytes, or `None` for the end.
    pub(crate) fn try_next(&mut self) -> Option<Option<Vec<u8>>> {
        match self.from_feed.try_recv().ok()? {
            Piece::Data(data) => Some(Some(data)),
            Piece::End => Some(None),
        }
    }
}

/// The settings a stream's bounds come from.
#[derive(Clone, Copy)]
pub(crate) struct LinkLimits {
    /// `sftp.max_packet`: the longest packet russh-sftp takes.
    pub(crate) max_packet: u32,
    /// `sftp.request_timeout`.
    pub(crate) request_timeout: Duration,
    /// `sftp.max_concurrent_reads`.
    pub(crate) max_concurrent_reads: usize,
    /// `sftp.max_concurrent_writes`.
    pub(crate) max_concurrent_writes: usize,
}

impl LinkLimits {
    pub(crate) fn of(settings: &SshSettings) -> Self {
        Self {
            max_packet: settings.sftp_max_packet(),
            request_timeout: settings.sftp_request_timeout(),
            max_concurrent_reads: settings.sftp_max_concurrent_reads(),
            max_concurrent_writes: settings.sftp_max_concurrent_writes(),
        }
    }
}

/// A stream's feed and its receiving end, bounded by `limits`; an out of bounds end is recorded
/// in `state`, and `cut` ends the backend's side then.
pub(crate) fn feed(state: Arc<LinkState>, limits: LinkLimits, cut: Cut) -> (Feed, Incoming) {
    let (to_link, from_feed) = mpsc::unbounded_channel();
    let max_packet = u64::from(limits.max_packet);
    let bounds = Arc::new(Bounds {
        ledger: Mutex::new(Ledger {
            asked: HashMap::new(),
            init: false,
            versioned: false,
            first: Vec::new(),
            sftp: None,
            waiting: u64::MIN,
            out: false,
            dropping: false,
            backend_ended: false,
            writer: None,
        }),
        answer: max_packet.saturating_add(U32 as u64),
        most_asked: limits
            .max_concurrent_reads
            .saturating_mul(ASKED_PER_CONCURRENT_READ)
            .saturating_add(limits.max_concurrent_writes),
        most_listed: max_packet / u64::from(MAX_PACKET_PER_LISTED),
        most_listed_bytes: max_packet.saturating_mul(LISTED_PACKETS),
        request_timeout: limits.request_timeout,
        keep_code: limits.request_timeout.saturating_mul(KEEP_CODE_TIMEOUTS),
        state,
        cut,
        to_link: to_link.downgrade(),
    });
    let feed = Feed {
        to_link,
        bounds: Arc::clone(&bounds),
    };
    (feed, Incoming { from_feed, bounds })
}

/// What the stream reads of a packet that it gathers while it passes.
enum Gathered {
    /// The extensions of `SSH_FXP_VERSION`.
    Extensions,
    /// The handle of the temporary file of this write.
    Handle(u64),
}

/// The byte stream russh-sftp runs on: what the backend read comes from the [`Feed`], what
/// russh-sftp writes goes to `outgoing`.
pub(crate) struct Link {
    from_feed: mpsc::UnboundedReceiver<Piece>,
    /// What came off the feed: `at..passed` is for russh-sftp, after `passed` the start of the
    /// next packet whose head has not all come.
    held: Vec<u8>,
    at: usize,
    passed: usize,
    /// The bytes of the packet being passed that have not come yet.
    owed: usize,
    /// The packet being passed, as far as it came, when the stream reads it: an
    /// `SSH_FXP_VERSION` (at most `sftp.max_packet`, as any packet that is passed) or an
    /// `SSH_FXP_HANDLE` (at most [`HANDLE_MAX`] and its head).
    gathered: Option<(Gathered, Vec<u8>)>,
    ended: bool,
    /// russh-sftp read the stream's end.
    end_read: bool,
    /// Where the outgoing bytes stand in their packets.
    sent: Sent,
    /// Where the bytes whose requests were counted stand: `registered` bytes past `sent` (a
    /// write that is tried again with the same bytes counts nothing again).
    ahead: Sent,
    registered: usize,
    /// The bound of the write that waits ([`Self::wait`]).
    waiting: Option<Pin<Box<tokio::time::Sleep>>>,
    outgoing: Pin<Box<dyn AsyncWrite + Send>>,
    bounds: Arc<Bounds>,
}

impl Link {
    pub(crate) fn new(incoming: Incoming, outgoing: Pin<Box<dyn AsyncWrite + Send>>) -> Self {
        Self {
            from_feed: incoming.from_feed,
            held: Vec::new(),
            at: usize::MIN,
            passed: usize::MIN,
            owed: usize::MIN,
            gathered: None,
            ended: false,
            end_read: false,
            sent: Sent::default(),
            ahead: Sent::default(),
            registered: usize::MIN,
            waiting: None,
            outgoing,
            bounds: incoming.bounds,
        }
    }

    /// A write that waits: it ends with the stream. Once the version came, one that does not
    /// move for `sftp.request_timeout` ends the stream ([`Bounds::stalled`]). Once the backend's
    /// side ended, it fails when russh-sftp read the end ([`AsyncRead`] wakes it), or
    /// `sftp.request_timeout` after the end when nothing reads the stream any more (russh-sftp's
    /// reading ended at what it could not read).
    fn wait(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let (backend_ended, versioned) = {
            let mut ledger = self.bounds.ledger();
            ledger.writer = Some(cx.waker().clone());
            (ledger.backend_ended, ledger.versioned)
        };
        if !backend_ended && !versioned {
            // The version exchange's own bounds hold (the stream's end, the cancel).
            return Poll::Pending;
        }
        let request_timeout = self.bounds.request_timeout;
        let bound = self
            .waiting
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(request_timeout)));
        std::task::ready!(bound.as_mut().poll(cx));
        self.waiting = None;
        if !backend_ended {
            self.bounds.stalled();
        }
        Poll::Ready(Err(stream_ended()))
    }
}

/// The failure of a write after the stream's end.
fn stream_ended() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the SFTP stream ended")
}

impl AsyncRead for Link {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.at < this.passed {
                let ready = this.held.get(this.at..this.passed).unwrap_or_default();
                let n = ready.len().min(buf.remaining());
                buf.put_slice(ready.get(..n).unwrap_or_default());
                this.at += n;
                this.bounds.taken(n);
                return Poll::Ready(Ok(()));
            }
            let come = this.held.len().saturating_sub(this.passed);
            if this.owed > usize::MIN {
                // The rest of the packet being passed, as it comes.
                let n = this.owed.min(come);
                if n > usize::MIN {
                    let next = this.passed + n;
                    if let Some((_, packet)) = &mut this.gathered {
                        packet.extend_from_slice(
                            this.held.get(this.passed..next).unwrap_or_default(),
                        );
                    }
                    this.passed = next;
                    this.owed -= n;
                    // Whole before russh-sftp reads its last bytes, so what it tells is there
                    // when the open (of the session, of the file) returns.
                    if this.owed == usize::MIN
                        && let Some((what, packet)) = this.gathered.take()
                    {
                        let state = &this.bounds.state;
                        match what {
                            Gathered::Extensions => {
                                state.set_extensions(extensions(&packet).unwrap_or_default());
                            }
                            Gathered::Handle(write) => {
                                if let Some(handle) = handle(&packet) {
                                    state.keep_temporary_handle(write, handle);
                                }
                            }
                        }
                    }
                    continue;
                }
            } else if come > usize::MIN {
                // The next packet's head, one packet at a time: the heads of the packets after
                // it still count as waiting for their answers.
                match this
                    .bounds
                    .answer(this.held.get(this.passed..).unwrap_or_default())
                {
                    Some(Answer::Pass(whole)) => {
                        this.owed = whole;
                        continue;
                    }
                    Some(Answer::Version(whole)) => {
                        this.owed = whole;
                        this.gathered = Some((Gathered::Extensions, Vec::new()));
                        continue;
                    }
                    Some(Answer::Handle { whole, write }) => {
                        this.owed = whole;
                        this.gathered = Some((Gathered::Handle(write), Vec::new()));
                        continue;
                    }
                    Some(Answer::OutOfBounds) => {
                        this.ended = true;
                        this.held.clear();
                        this.at = usize::MIN;
                        this.passed = usize::MIN;
                    }
                    None => {}
                }
            }
            if this.ended {
                if !this.end_read {
                    this.end_read = true;
                    this.bounds.ledger().wake_writer();
                }
                return Poll::Ready(Ok(()));
            }
            match this.from_feed.poll_recv(cx) {
                Poll::Ready(Some(Piece::Data(data))) => {
                    // All before `passed` was read.
                    this.held.drain(..this.at);
                    this.at = usize::MIN;
                    this.passed = usize::MIN;
                    this.held.extend_from_slice(&data);
                }
                Poll::Ready(Some(Piece::End) | None) => this.ended = true,
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for Link {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.end_read || this.bounds.ledger().out {
            return Poll::Ready(Err(stream_ended()));
        }
        // The requests in `buf` count before it goes, so no answer comes before its request
        // counts; each counts once, however often the write is tried with the same bytes.
        if let Some(new) = buf.get(this.registered..).filter(|new| !new.is_empty()) {
            let bounds = &this.bounds;
            this.ahead.scan(new, |request| bounds.sent(request));
            this.registered = buf.len();
            if this.bounds.ledger().out {
                return Poll::Ready(Err(stream_ended()));
            }
        }
        match this.outgoing.as_mut().poll_write(cx, buf) {
            Poll::Pending => this.wait(cx),
            Poll::Ready(wrote) => {
                this.waiting = None;
                if let Ok(n) = &wrote {
                    let n = (*n).min(this.registered);
                    this.sent.scan(buf.get(..n).unwrap_or_default(), |_| {});
                    this.registered -= n;
                    if this.registered == usize::MIN {
                        this.ahead = this.sent.clone();
                    }
                }
                Poll::Ready(wrote)
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.outgoing.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.outgoing.as_mut().poll_shutdown(cx)
    }
}

/// Where the outgoing bytes stand: the head of the packet being written, or how much of it
/// is left after its head.
#[derive(Clone, Default)]
struct Sent {
    head: Vec<u8>,
    skip: usize,
}

impl Sent {
    /// Goes on over `data`, the bytes after those it went over before, and gives each request
    /// whose head is in it.
    fn scan(&mut self, mut data: &[u8], mut found: impl FnMut(Request)) {
        loop {
            if self.skip > usize::MIN {
                let n = self.skip.min(data.len());
                if n == usize::MIN {
                    return;
                }
                self.skip -= n;
                data = data.get(n..).unwrap_or_default();
                continue;
            }
            let (need, whole) = request_head(&self.head);
            if self.head.len() >= need {
                if let Some(request) = request(&self.head) {
                    found(request);
                }
                self.skip = whole.saturating_sub(self.head.len());
                self.head.clear();
                continue;
            }
            if data.is_empty() {
                return;
            }
            let n = (need - self.head.len()).min(data.len());
            self.head
                .extend_from_slice(data.get(..n).unwrap_or_default());
            data = data.get(n..).unwrap_or_default();
        }
    }
}

/// How much of an outgoing packet that starts `head` tells its request (the type and the id;
/// a READ's range, an OPEN's file name and a CLOSE's handle too), within the packet; and the packet's whole length once it is known.
fn request_head(head: &[u8]) -> (usize, usize) {
    let mut wire = head;
    let Some(length) = take_u32(&mut wire) else {
        return (U32 + TYPE, usize::MAX);
    };
    let whole = U32.saturating_add(usize::try_from(length).unwrap_or(usize::MAX));
    let need = match take_u8(&mut wire) {
        None => U32 + TYPE,
        Some(kind @ (SSH_FXP_OPEN | SSH_FXP_CLOSE | SSH_FXP_READ)) => match head
            .get(BEFORE_STRING - U32..)
            .map(|mut w| take_u32(&mut w))
        {
            Some(Some(string)) => {
                let through =
                    BEFORE_STRING.saturating_add(usize::try_from(string).unwrap_or(usize::MAX));
                match kind {
                    SSH_FXP_READ => through.saturating_add(U64 + U32),
                    _ => through,
                }
            }
            _ => BEFORE_STRING,
        },
        // Up to the id (`SSH_FXP_INIT`'s version is where the id is in the others).
        Some(_) => U32 + TYPE + U32,
    };
    (need.min(whole), whole)
}

/// The request whose head is `head`, if it tells one.
fn request(head: &[u8]) -> Option<Request> {
    let mut wire = head.get(U32..)?;
    match take_u8(&mut wire)? {
        SSH_FXP_INIT => Some(Request::Init),
        SSH_FXP_READ => {
            let id = take_u32(&mut wire)?;
            let handle = usize::try_from(take_u32(&mut wire)?).ok()?;
            let mut wire = wire.get(handle..)?;
            let offset = take_u64(&mut wire)?;
            let len = take_u32(&mut wire)?;
            Some(Request::Asked(id, Asked::Read(Range { offset, len })))
        }
        SSH_FXP_WRITE => Some(Request::Write(take_u32(&mut wire)?)),
        SSH_FXP_OPEN => {
            let id = take_u32(&mut wire)?;
            Some(Request::Open(id, take_bytes(&mut wire)?.to_vec()))
        }
        SSH_FXP_CLOSE => {
            let id = take_u32(&mut wire)?;
            Some(Request::Close(id, take_bytes(&mut wire)?.to_vec()))
        }
        SSH_FXP_READDIR => Some(Request::Asked(take_u32(&mut wire)?, Asked::List)),
        _ => Some(Request::Asked(take_u32(&mut wire)?, Asked::Other)),
    }
}

/// The extensions (name and value) of a whole `SSH_FXP_VERSION` packet, `None` when it is not
/// well formed (russh-sftp refuses it then).
fn extensions(packet: &[u8]) -> Option<HashMap<String, String>> {
    let mut wire = packet.get(U32 + TYPE..)?;
    let _version = take_u32(&mut wire)?;
    let mut found = HashMap::new();
    while !wire.is_empty() {
        let name = take_string(&mut wire)?;
        let value = take_string(&mut wire)?;
        found.insert(name, value);
    }
    Some(found)
}

/// The handle of a whole `SSH_FXP_HANDLE` packet, `None` when it is not well formed.
fn handle(packet: &[u8]) -> Option<Vec<u8>> {
    let mut wire = packet.get(U32 + TYPE..)?;
    let _id = take_u32(&mut wire)?;
    Some(take_bytes(&mut wire)?.to_vec())
}

/// A `string` of the wire; bytes that are not UTF-8 are replaced.
fn take_string(wire: &mut &[u8]) -> Option<String> {
    Some(String::from_utf8_lossy(take_bytes(wire)?).into_owned())
}

/// The bytes of a `string` of the wire.
fn take_bytes<'a>(wire: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = usize::try_from(take_u32(wire)?).ok()?;
    let (bytes, rest) = wire.split_at_checked(length)?;
    *wire = rest;
    Some(bytes)
}

fn take_u8(wire: &mut &[u8]) -> Option<u8> {
    let (first, rest) = wire.split_first()?;
    *wire = rest;
    Some(*first)
}

fn take_u32(wire: &mut &[u8]) -> Option<u32> {
    let (bytes, rest) = wire.split_first_chunk()?;
    *wire = rest;
    Some(u32::from_be_bytes(*bytes))
}

fn take_u64(wire: &mut &[u8]) -> Option<u64> {
    let (bytes, rest) = wire.split_first_chunk()?;
    *wire = rest;
    Some(u64::from_be_bytes(*bytes))
}

#[cfg(test)]
mod tests;
