//! The stream's bounds, with packets written by hand.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::*;

/// `sftp.max_packet` of these tests (its smallest value).
const MAX_PACKET: u32 = 32 * 1024;
/// What one answer may hold: the packet and its length field.
const ANSWER: usize = MAX_PACKET as usize + 4;
/// A READ whose DATA answer is the longest packet russh-sftp takes (its length field is
/// [`MAX_PACKET`]: the type, the id and the data's length, then the data): one whole
/// [`ANSWER`]. russh-sftp itself asks for 4 bytes less (`MAX_PACKET - 13`).
const READ_LEN: u32 = MAX_PACKET - 9;

const SSH_FXP_STAT: u8 = 17;

fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut packet = u32::try_from(body.len() + 1)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    packet.push(kind);
    packet.extend_from_slice(body);
    packet
}

fn read(id: u32, offset: u64, len: u32) -> Vec<u8> {
    let mut body = id.to_be_bytes().to_vec();
    body.extend_from_slice(&5u32.to_be_bytes());
    body.extend_from_slice(b"hndl1");
    body.extend_from_slice(&offset.to_be_bytes());
    body.extend_from_slice(&len.to_be_bytes());
    packet(SSH_FXP_READ, &body)
}

fn stat(id: u32) -> Vec<u8> {
    let mut body = id.to_be_bytes().to_vec();
    body.extend_from_slice(&1u32.to_be_bytes());
    body.push(b'/');
    packet(SSH_FXP_STAT, &body)
}

fn data(id: u32, carried: &[u8]) -> Vec<u8> {
    let mut body = id.to_be_bytes().to_vec();
    body.extend_from_slice(&u32::try_from(carried.len()).unwrap().to_be_bytes());
    body.extend_from_slice(carried);
    packet(SSH_FXP_DATA, &body)
}

fn status(id: u32) -> Vec<u8> {
    let mut body = id.to_be_bytes().to_vec();
    body.extend_from_slice(&[0; 12]);
    packet(SSH_FXP_STATUS, &body)
}

/// A writer that takes at most `chunk` bytes a write and keeps them.
struct Kept {
    bytes: Arc<std::sync::Mutex<Vec<u8>>>,
    chunk: usize,
}

impl AsyncWrite for Kept {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = buf.len().min(self.chunk);
        self.bytes.lock().unwrap().extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct Stream {
    feed: Feed,
    link: Link,
    state: Arc<LinkState>,
    written: Arc<std::sync::Mutex<Vec<u8>>>,
    /// How many times the stream ended the backend's side.
    cuts: Arc<AtomicUsize>,
}

/// `sftp.request_timeout` of these tests, unless one says otherwise (its default).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// `sftp.max_concurrent_reads` of these tests (its default).
const CONCURRENT_READS: usize = 16;

/// A stream whose writes go `chunk` bytes at a time.
fn stream(chunk: usize) -> Stream {
    stream_with(chunk, REQUEST_TIMEOUT)
}

fn stream_with(chunk: usize, request_timeout: Duration) -> Stream {
    let written = Arc::new(std::sync::Mutex::new(Vec::new()));
    let outgoing = Kept {
        bytes: Arc::clone(&written),
        chunk,
    };
    let limits = LinkLimits {
        max_packet: MAX_PACKET,
        request_timeout,
        max_concurrent_reads: CONCURRENT_READS,
    };
    stream_to(Box::pin(outgoing), limits, written)
}

/// A stream whose writes go to `outgoing`, with `written` as what the tests see of them.
fn stream_to(
    outgoing: Pin<Box<dyn AsyncWrite + Send>>,
    limits: LinkLimits,
    written: Arc<std::sync::Mutex<Vec<u8>>>,
) -> Stream {
    let state = Arc::new(LinkState::default());
    let cuts = Arc::new(AtomicUsize::new(0));
    let cut: Cut = {
        let cuts = Arc::clone(&cuts);
        Box::new(move || {
            cuts.fetch_add(1, Ordering::AcqRel);
        })
    };
    let (feed, incoming) = feed(Arc::clone(&state), limits, cut);
    Stream {
        feed,
        link: Link::new(incoming, outgoing),
        state,
        written,
        cuts,
    }
}

fn cuts(s: &Stream) -> usize {
    s.cuts.load(Ordering::Acquire)
}

fn init() -> Vec<u8> {
    packet(SSH_FXP_INIT, &3u32.to_be_bytes())
}

fn version() -> Vec<u8> {
    packet(SSH_FXP_VERSION, &3u32.to_be_bytes())
}

/// The version exchange, done: the stream counts what comes after it as answers.
fn versioned(s: &mut Stream) {
    write(&mut s.link, &init());
    let version = version();
    s.feed.data(&version).unwrap();
    assert_eq!(take(&mut s.link, version.len()), version);
}

fn block_on<T>(f: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

/// Reads `n` bytes off the link.
fn take(link: &mut Link, n: usize) -> Vec<u8> {
    block_on(async {
        let mut got = vec![0; n];
        link.read_exact(&mut got).await.unwrap();
        got
    })
}

/// The link's next read gives the end (nothing more for russh-sftp).
fn ends(link: &mut Link) -> bool {
    block_on(async {
        let mut buf = [0; 16];
        link.read(&mut buf).await.unwrap() == 0
    })
}

fn write(link: &mut Link, bytes: &[u8]) {
    block_on(link.write_all(bytes)).unwrap();
}

fn out_of_bounds(state: &LinkState) -> String {
    match state.settled(None) {
        Some(LinkEnd::OutOfBounds { detail }) => detail,
        other => panic!("{other:?}"),
    }
}

/// A backed-up stream (russh-sftp reads nothing) holds the whole answers of the requests
/// that wait and one more, and no byte past them; what russh-sftp reads gives the room back.
#[test]
fn a_backed_up_stream_holds_the_answers_of_the_requests_waiting_and_no_more() {
    let mut s = stream(usize::MAX);
    versioned(&mut s);
    for id in 1..=3 {
        write(&mut s.link, &read(id, u64::from(id) * 1_000_000, READ_LEN));
    }
    let answers: Vec<Vec<u8>> = (1..=3)
        .map(|id| data(id, &vec![id as u8; READ_LEN as usize]))
        .collect();
    assert!(answers.iter().all(|a| a.len() == ANSWER));
    for answer in &answers {
        assert_eq!(s.feed.data(answer), Ok(()));
    }
    // The room for the answer being read.
    assert_eq!(s.feed.data(&vec![0; ANSWER]), Ok(()));
    assert_eq!(s.feed.data(&[0]), Err(Refused::OutOfBounds));
    let detail = out_of_bounds(&s.state);
    assert!(detail.contains(&(4 * ANSWER + 1).to_string()), "{detail}");
    // Nothing more goes on it, and the backend's side was ended once.
    assert_eq!(s.feed.data(&[0]), Err(Refused::OutOfBounds));
    assert_eq!(cuts(&s), 1);

    // Read as it comes: each answer read gives its room back.
    let mut s = stream(usize::MAX);
    versioned(&mut s);
    for id in 1..=3 {
        write(&mut s.link, &read(id, 0, READ_LEN));
    }
    for answer in &answers {
        assert_eq!(s.feed.data(answer), Ok(()));
    }
    for answer in &answers {
        assert_eq!(take(&mut s.link, ANSWER), *answer);
    }
    assert_eq!(s.feed.data(&vec![0; ANSWER]), Ok(()));
    assert_eq!(s.feed.data(&[0]), Err(Refused::OutOfBounds));
}

/// The version exchange and any request count, not only reads, and a request whose write
/// goes in pieces counts once.
#[test]
fn each_request_counts_once_although_its_write_goes_in_pieces() {
    let mut s = stream(3);
    let init = init();
    let mut sent = init.clone();
    sent.extend(stat(1));
    sent.extend(read(2, 0, 10));
    write(&mut s.link, &sent);
    // The bytes went out as they were.
    assert_eq!(*s.written.lock().unwrap(), sent);
    // The version, the stat and the read wait: three answers, and the one being read. (Past
    // them before the version is output that is not SFTP: see below.)
    assert_eq!(s.feed.data(&vec![0; 4 * ANSWER]), Ok(()));
    assert_eq!(s.feed.data(&[0]), Err(Refused::NotSftp));
    // The answers' heads take their requests back.
    let mut s = stream(usize::MAX);
    write(&mut s.link, &init);
    write(&mut s.link, &stat(1));
    let version = version();
    let answered = status(1);
    s.feed.data(&version).unwrap();
    s.feed.data(&answered).unwrap();
    assert_eq!(take(&mut s.link, version.len()), version);
    assert_eq!(take(&mut s.link, answered.len()), answered);
    assert_eq!(s.feed.data(&vec![0; ANSWER]), Ok(()));
    assert_eq!(s.feed.data(&[0]), Err(Refused::OutOfBounds));
}

/// A DATA that carries more than its READ asked for, or whose end is past the largest offset,
/// ends the stream before russh-sftp reads any of it, however its bytes come.
#[test]
fn a_data_past_its_read_ends_the_stream_before_it_is_read() {
    let near_the_end = u64::MAX - 5;
    for (offset, len, carried) in [(100, 10, 11), (near_the_end, 100, 6), (near_the_end, 4, 5)] {
        let mut s = stream(usize::MAX);
        assert_eq!(cuts(&s), 0);
        write(&mut s.link, &read(7, offset, len));
        for byte in data(7, &vec![1; carried]) {
            assert_eq!(s.feed.data(&[byte]), Ok(()));
        }
        assert!(ends(&mut s.link), "{offset} {len} {carried}");
        let detail = out_of_bounds(&s.state);
        assert_eq!(
            detail,
            format!(
                "the server's DATA for the READ of {len} bytes at {offset} carries {carried} bytes"
            )
        );
        assert_eq!(s.feed.data(&[0]), Err(Refused::OutOfBounds));
        // The backend's side was ended: the stream found the answer, not the backend.
        assert_eq!(cuts(&s), 1, "{offset} {len} {carried}");
    }
    // Up to the largest offset, and no more than asked: it goes on, byte for byte.
    for (offset, len, carried) in [(near_the_end, 100, 5), (100, 10, 10), (100, 10, 0)] {
        let mut s = stream(usize::MAX);
        write(&mut s.link, &read(7, offset, len));
        let answer = data(7, &vec![1; carried]);
        for byte in &answer {
            s.feed.data(&[*byte]).unwrap();
        }
        assert_eq!(take(&mut s.link, answer.len()), answer);
        assert_eq!(s.state.settled(None), None);
        assert_eq!(cuts(&s), 0);
    }
}

/// A DATA for a request that was not a READ, or for no request, is not a READ's answer: the
/// stream hands it on (russh-sftp tells what is wrong with it), within the bound.
#[test]
fn an_answer_to_no_read_goes_on() {
    let mut s = stream(usize::MAX);
    write(&mut s.link, &stat(1));
    for answer in [data(1, b"abc"), data(9, b"defg")] {
        s.feed.data(&answer).unwrap();
        assert_eq!(take(&mut s.link, answer.len()), answer);
    }
    assert_eq!(s.state.settled(None), None);
}

/// Requests whose answers never come (a server that drops them, or answers only some, while
/// the client gives up and asks again) count until their answers come, however long; one past
/// [`ASKED_PER_CONCURRENT_READ`] times `sftp.max_concurrent_reads` ends the stream, and the
/// stream's writes and reads end with it. Requests that were answered do not count.
#[test]
fn the_requests_waiting_are_bounded_and_one_past_them_ends_the_stream() {
    let most = ASKED_PER_CONCURRENT_READ * CONCURRENT_READS;
    let mut s = stream_with(usize::MAX, Duration::from_millis(50));
    versioned(&mut s);
    for id in 1..=u32::try_from(most).unwrap() {
        write(&mut s.link, &read(id, u64::from(id) * 100, 10));
    }
    // Long after their timeout, every one still counts: as many answers may wait.
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(s.feed.data(&vec![0; most * ANSWER]), Ok(()));
    assert_eq!(cuts(&s), 0);
    let mut s = stream_with(usize::MAX, Duration::from_millis(50));
    versioned(&mut s);
    for id in 1..=u32::try_from(most).unwrap() {
        write(&mut s.link, &stat(id));
    }
    let past = block_on(s.link.write_all(&stat(u32::MAX)));
    assert_eq!(past.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    let detail = out_of_bounds(&s.state);
    assert!(detail.contains(&format!("{most} requests")), "{detail}");
    assert_eq!(cuts(&s), 1);
    // Its reads end too (russh-sftp's reading ends), and nothing more goes on it.
    assert!(ends(&mut s.link));
    assert_eq!(s.feed.data(&[0]), Err(Refused::OutOfBounds));
    // Against: answered requests do not count, however many went before.
    let mut s = stream(usize::MAX);
    versioned(&mut s);
    for id in 1..=u32::try_from(2 * most).unwrap() {
        write(&mut s.link, &stat(id));
        let answer = status(id);
        s.feed.data(&answer).unwrap();
        assert_eq!(take(&mut s.link, answer.len()), answer);
    }
    assert_eq!(s.state.settled(None), None);
    assert_eq!(cuts(&s), 0);
}

/// A stream that does not begin with the head of a version is output that is not SFTP: past
/// the bound it is dropped, with no end out of bounds and nothing ended, so the backend's own
/// end tells why. A client that is gone takes nothing either, and nothing is counted for it.
/// A stream that begins with a version is held to the bound however soon what follows comes.
#[test]
fn output_that_is_not_sftp_past_the_bound_is_dropped_and_not_out_of_bounds() {
    let mut s = stream(usize::MAX);
    write(&mut s.link, &init());
    // The version's answer and the one being read.
    assert_eq!(s.feed.data(&vec![b'x'; 2 * ANSWER]), Ok(()));
    assert_eq!(s.feed.data(b"x"), Err(Refused::NotSftp));
    assert_eq!(s.feed.data(b"x"), Err(Refused::NotSftp));
    assert_eq!(s.state.settled(None), None);
    assert_eq!(cuts(&s), 0);
    // A client gone before the version: whatever comes is not SFTP.
    let s = stream(usize::MAX);
    drop(s.link);
    assert_eq!(s.feed.data(&vec![b'x'; 10 * ANSWER]), Err(Refused::NotSftp));
    assert_eq!(s.state.settled(None), None);
    // A version, and at once more than its requests allow, before the version is read: out
    // of bounds.
    let mut s = stream(usize::MAX);
    write(&mut s.link, &init());
    s.feed.data(&version()).unwrap();
    assert_eq!(s.feed.data(&vec![0; 2 * ANSWER]), Err(Refused::OutOfBounds));
    assert_eq!(cuts(&s), 1);
    // A head of another type, or with a length russh-sftp does not take, is not a version.
    for head in [
        packet(SSH_FXP_STATUS, &[0; 8]),
        [&u32::to_be_bytes(MAX_PACKET + 1)[..], &[SSH_FXP_VERSION]].concat(),
        [&u32::to_be_bytes(1)[..], &[SSH_FXP_VERSION]].concat(),
    ] {
        let s = stream(usize::MAX);
        s.feed.data(&head).unwrap();
        assert_eq!(s.feed.data(&vec![0; 2 * ANSWER]), Err(Refused::NotSftp));
    }
    // Gone after the version: no room is looked at, and nothing ends out of bounds.
    let mut s = stream(usize::MAX);
    versioned(&mut s);
    drop(s.link);
    assert_eq!(s.feed.data(&vec![0; 10 * ANSWER]), Err(Refused::Gone));
    assert_eq!(s.state.settled(None), None);
    assert_eq!(s.cuts.load(Ordering::Acquire), 0);
}

/// A status code past those russh-sftp knows (it reads them as `SSH_FX_FAILURE`) is kept for
/// the call that gets the status; the codes it knows are not.
#[test]
fn a_status_code_russh_sftp_does_not_know_is_kept_for_its_request() {
    let mut s = stream(usize::MAX);
    versioned(&mut s);
    for (id, code) in [(1, 31), (2, 4), (3, 9)] {
        write(&mut s.link, &stat(id));
        let mut body = id.to_be_bytes().to_vec();
        body.extend_from_slice(&u32::to_be_bytes(code));
        body.extend_from_slice(&[0; 8]);
        let answer = packet(SSH_FXP_STATUS, &body);
        s.feed.data(&answer).unwrap();
        assert_eq!(take(&mut s.link, answer.len()), answer);
    }
    assert_eq!(s.state.status_code(1), Some(31));
    assert_eq!(s.state.status_code(1), None, "taken once");
    assert_eq!(s.state.status_code(2), None);
    assert_eq!(s.state.status_code(3), Some(9));
}

/// On a stream that began with a version, a packet head longer than `sftp.max_packet` ends the
/// stream before russh-sftp reads it, and the backend's side with it. The first packet of a
/// stream that is not SFTP is handed on (its end is the backend's).
#[test]
fn a_packet_past_the_max_packet_after_the_version_ends_the_stream() {
    let mut s = stream(usize::MAX);
    versioned(&mut s);
    write(&mut s.link, &stat(1));
    let head = [
        &u32::to_be_bytes(MAX_PACKET + 1)[..],
        &[SSH_FXP_STATUS],
        &[0; 8],
    ]
    .concat();
    s.feed.data(&head).unwrap();
    assert!(ends(&mut s.link));
    let detail = out_of_bounds(&s.state);
    assert!(
        detail.contains(&format!("a packet of {} bytes", MAX_PACKET + 1)),
        "{detail}"
    );
    assert_eq!(cuts(&s), 1);
    // Against: the longest packet russh-sftp takes goes on.
    let mut s = stream(usize::MAX);
    versioned(&mut s);
    write(&mut s.link, &stat(1));
    let head = [
        &u32::to_be_bytes(MAX_PACKET)[..],
        &[SSH_FXP_STATUS],
        &[0; 8],
    ]
    .concat();
    s.feed.data(&head).unwrap();
    assert_eq!(take(&mut s.link, head.len()), head);
    assert_eq!(s.state.settled(None), None);
    // A stream that is not SFTP: its words go to russh-sftp, which refuses them.
    let mut s = stream(usize::MAX);
    s.feed.data(b"Welcome to the build box\n").unwrap();
    assert_eq!(take(&mut s.link, 4), b"Welc");
    assert_eq!(s.state.settled(None), None);
    assert_eq!(cuts(&s), 0);
}

/// The next read off the link within `wait`: how many bytes it gave, `None` when it still
/// waited.
fn read_within(link: &mut Link, wait: Duration) -> Option<usize> {
    block_on(async {
        let mut buf = [0; 16];
        tokio::time::timeout(wait, link.read(&mut buf))
            .await
            .ok()
            .map(|read| read.unwrap())
    })
}

/// The length field alone tells a packet past `sftp.max_packet`: the stream ends with it, the
/// rest of the head not come (a server that sends no more held the read before).
#[test]
fn a_length_field_past_the_max_packet_ends_the_stream_before_the_rest_of_its_head() {
    let mut s = stream(usize::MAX);
    versioned(&mut s);
    write(&mut s.link, &stat(1));
    s.feed.data(&u32::to_be_bytes(MAX_PACKET + 1)).unwrap();
    assert_eq!(read_within(&mut s.link, Duration::from_secs(5)), Some(0));
    let detail = out_of_bounds(&s.state);
    assert!(
        detail.contains(&format!("a packet of {} bytes", MAX_PACKET + 1)),
        "{detail}"
    );
    assert_eq!(cuts(&s), 1);
    // Against: a length within it waits for the rest of the head.
    let mut s = stream(usize::MAX);
    versioned(&mut s);
    write(&mut s.link, &stat(1));
    s.feed.data(&u32::to_be_bytes(MAX_PACKET)).unwrap();
    assert_eq!(read_within(&mut s.link, Duration::from_millis(200)), None);
    assert_eq!(s.state.settled(None), None);
    assert_eq!(cuts(&s), 0);
}

/// A READ that went out long ago (a read ahead of a file that was not read since) still holds
/// its room and its range: late answers of several such READs wait together while nothing
/// reads them, and an answer past its range ends the stream however late it comes.
#[test]
fn late_answers_to_reads_ahead_wait_together_and_keep_their_ranges() {
    let request_timeout = Duration::from_millis(50);
    let late = request_timeout * 4;
    let mut s = stream_with(usize::MAX, request_timeout);
    versioned(&mut s);
    write(&mut s.link, &read(7, 0, READ_LEN));
    write(&mut s.link, &read(8, u64::from(READ_LEN), READ_LEN));
    std::thread::sleep(late);
    // Both whole answers come before russh-sftp reads either, and one more for the answer
    // being read would still fit.
    let answers = [
        data(7, &vec![7; READ_LEN as usize]),
        data(8, &vec![8; READ_LEN as usize]),
    ];
    for answer in &answers {
        assert_eq!(s.feed.data(answer), Ok(()));
    }
    for answer in &answers {
        assert_eq!(take(&mut s.link, ANSWER), *answer);
    }
    assert_eq!(s.state.settled(None), None);
    assert_eq!(cuts(&s), 0);
    // A late answer past its range.
    let mut s = stream_with(usize::MAX, request_timeout);
    versioned(&mut s);
    write(&mut s.link, &read(7, 100, 10));
    std::thread::sleep(late);
    s.feed.data(&data(7, &[1; 11])).unwrap();
    assert!(ends(&mut s.link));
    assert_eq!(
        out_of_bounds(&s.state),
        "the server's DATA for the READ of 10 bytes at 100 carries 11 bytes"
    );
    assert_eq!(cuts(&s), 1);
}

/// A writer that waits once (with no wake: the test polls by hand), then takes all.
struct WaitsOnce {
    waited: bool,
    bytes: Arc<std::sync::Mutex<Vec<u8>>>,
}

impl AsyncWrite for WaitsOnce {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.waited {
            self.waited = true;
            return Poll::Pending;
        }
        self.bytes.lock().unwrap().extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn limits(request_timeout: Duration) -> LinkLimits {
    LinkLimits {
        max_packet: MAX_PACKET,
        request_timeout,
        max_concurrent_reads: CONCURRENT_READS,
    }
}

/// A write that waited and is tried again with the same bytes counts its requests once: an
/// answer that came in between (the system backend's thread wrote the bytes already) leaves no
/// request behind it.
#[test]
fn a_write_tried_again_with_the_same_bytes_counts_its_requests_once() {
    let written = Arc::new(std::sync::Mutex::new(Vec::new()));
    let outgoing = WaitsOnce {
        waited: true,
        bytes: Arc::clone(&written),
    };
    let mut s = stream_to(Box::pin(outgoing), limits(REQUEST_TIMEOUT), written);
    versioned(&mut s);
    // The writer waits from here.
    let mut s = Stream {
        link: Link {
            outgoing: Box::pin(WaitsOnce {
                waited: false,
                bytes: Arc::clone(&s.written),
            }),
            ..s.link
        },
        ..s
    };
    let request = stat(1);
    let answer = status(1);
    block_on(async {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            Pin::new(&mut s.link)
                .poll_write(&mut cx, &request)
                .is_pending()
        );
        // The answer comes, and russh-sftp reads it, before the write is tried again.
        s.feed.data(&answer).unwrap();
        let mut got = vec![0; answer.len()];
        s.link.read_exact(&mut got).await.unwrap();
        assert_eq!(got, answer);
        assert!(matches!(
            Pin::new(&mut s.link).poll_write(&mut cx, &request),
            Poll::Ready(Ok(n)) if n == request.len()
        ));
    });
    // No request waits: only the answer being read may.
    assert_eq!(s.feed.data(&vec![0; ANSWER]), Ok(()));
    assert_eq!(s.feed.data(&[0]), Err(Refused::OutOfBounds));
}

/// A writer that never takes a byte and never wakes its task (an `ssh` child's input that
/// failed, or one the child does not read).
struct Stuck;

impl AsyncWrite for Stuck {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// A write that waits when the backend's side ends fails once russh-sftp read the end, after
/// what came before it; when nothing reads the stream, `sftp.request_timeout` after the end.
#[test]
fn a_write_that_waits_ends_with_the_stream() {
    let request_timeout = Duration::from_millis(300);
    let rt = runtime();
    // russh-sftp reads: the version first, then the end, then the write fails.
    let s = stream_to(
        Box::pin(Stuck),
        limits(Duration::from_secs(30)),
        Arc::default(),
    );
    rt.block_on(async move {
        let (mut rd, mut wr) = tokio::io::split(s.link);
        let writer = tokio::spawn(async move { wr.write_all(&init()).await });
        let version = version();
        s.feed.data(&version).unwrap();
        s.state.end(LinkEnd::Lost);
        s.feed.end();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!writer.is_finished(), "it waits until the end is read");
        let mut got = vec![0; version.len()];
        rd.read_exact(&mut got).await.unwrap();
        assert_eq!(got, version);
        let mut more = [0; 4];
        assert_eq!(rd.read(&mut more).await.unwrap(), 0);
        let wrote = tokio::time::timeout(Duration::from_secs(5), writer)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(wrote.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    });
    // Nothing reads (russh-sftp's reading ended at what it could not read).
    let s = stream_to(Box::pin(Stuck), limits(request_timeout), Arc::default());
    rt.block_on(async move {
        let (_rd, mut wr) = tokio::io::split(s.link);
        let writer = tokio::spawn(async move { wr.write_all(&init()).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let ended = Instant::now();
        s.state.end(LinkEnd::Lost);
        s.feed.end();
        let wrote = tokio::time::timeout(Duration::from_secs(5), writer)
            .await
            .unwrap()
            .unwrap();
        assert!(wrote.is_err());
        assert!(ended.elapsed() >= request_timeout, "{:?}", ended.elapsed());
        // The end is the backend's, and nothing was cut.
        assert_eq!(s.state.settled(None), Some(LinkEnd::Lost));
        assert_eq!(s.cuts.load(Ordering::Acquire), 0);
    });
}

/// After the version, a write that does not move for `sftp.request_timeout` ends the stream
/// (the backend's side is cut, russh-sftp's reading gets the end) and fails. Before the
/// version it waits (the exchange's own bounds hold).
#[test]
fn a_write_that_does_not_move_after_the_version_ends_the_stream() {
    let request_timeout = Duration::from_millis(300);
    let rt = runtime();
    let written = Arc::new(std::sync::Mutex::new(Vec::new()));
    let outgoing = WaitsOnce {
        waited: true,
        bytes: Arc::clone(&written),
    };
    let mut s = stream_to(Box::pin(outgoing), limits(request_timeout), written);
    versioned(&mut s);
    let s = Stream {
        link: Link {
            outgoing: Box::pin(Stuck),
            ..s.link
        },
        ..s
    };
    rt.block_on(async move {
        let (mut rd, mut wr) = tokio::io::split(s.link);
        let started = Instant::now();
        let writer = tokio::spawn(async move { wr.write_all(&stat(1)).await });
        let wrote = tokio::time::timeout(Duration::from_secs(5), writer)
            .await
            .unwrap()
            .unwrap();
        assert!(wrote.is_err());
        assert!(
            started.elapsed() >= request_timeout,
            "{:?}",
            started.elapsed()
        );
        assert_eq!(
            s.state.settled(None),
            Some(LinkEnd::Stalled {
                waited: request_timeout
            })
        );
        assert_eq!(s.cuts.load(Ordering::Acquire), 1);
        let mut buf = [0; 4];
        assert_eq!(rd.read(&mut buf).await.unwrap(), 0);
    });
    // Before the version: no bound of its own.
    let s = stream_to(Box::pin(Stuck), limits(request_timeout), Arc::default());
    rt.block_on(async move {
        let (_rd, mut wr) = tokio::io::split(s.link);
        let writer = tokio::spawn(async move { wr.write_all(&init()).await });
        tokio::time::sleep(request_timeout * 3).await;
        assert!(!writer.is_finished());
        assert_eq!(s.state.settled(None), None);
        writer.abort();
    });
}

/// One listing holds at most `sftp.max_packet` / [`MAX_PACKET_PER_LISTED`] entries (an answer
/// with none counts as one): past them the stream ends. A new listing counts from none.
#[test]
fn a_listing_past_its_entries_ends_the_stream() {
    let most = u64::from(MAX_PACKET / MAX_PACKET_PER_LISTED);
    let name = |id: u32, count: u32| {
        let mut body = id.to_be_bytes().to_vec();
        body.extend_from_slice(&count.to_be_bytes());
        packet(SSH_FXP_NAME, &body)
    };
    let readdir = |id: u32| {
        let mut body = id.to_be_bytes().to_vec();
        body.extend_from_slice(&5u32.to_be_bytes());
        body.extend_from_slice(b"hndl1");
        packet(SSH_FXP_READDIR, &body)
    };
    let mut s = stream(usize::MAX);
    versioned(&mut s);
    s.state.start_listing();
    let counts = [u32::try_from(most).unwrap() - 1, 0];
    for (id, count) in (1..).zip(counts) {
        write(&mut s.link, &readdir(id));
        let answer = name(id, count);
        s.feed.data(&answer).unwrap();
        assert_eq!(take(&mut s.link, answer.len()), answer);
    }
    assert_eq!(s.state.settled(None), None);
    write(&mut s.link, &readdir(3));
    s.feed.data(&name(3, 1)).unwrap();
    assert!(ends(&mut s.link));
    let detail = out_of_bounds(&s.state);
    assert!(
        detail.contains(&format!("{} entries", most + 1)),
        "{detail}"
    );
    assert_eq!(cuts(&s), 1);
    // Against: a new listing counts from none, and an answer to another request while it runs
    // counts its bytes, not its entries.
    let mut s = stream(usize::MAX);
    versioned(&mut s);
    s.state.start_listing();
    write(&mut s.link, &readdir(1));
    let answer = name(1, u32::try_from(most).unwrap());
    s.feed.data(&answer).unwrap();
    assert_eq!(take(&mut s.link, answer.len()), answer);
    s.state.start_listing();
    write(&mut s.link, &readdir(2));
    let answer = name(2, 1);
    s.feed.data(&answer).unwrap();
    assert_eq!(take(&mut s.link, answer.len()), answer);
    write(&mut s.link, &stat(3));
    let answer = name(3, u32::MAX);
    s.feed.data(&answer).unwrap();
    assert_eq!(take(&mut s.link, answer.len()), answer);
    assert_eq!(s.state.settled(None), None);
}
