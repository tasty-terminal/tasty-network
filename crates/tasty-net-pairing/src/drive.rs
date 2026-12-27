//! The exchange over a blocking stream. Both functions use the stream only; the caller closes
//! the connection as docs/design/pairing.md "승인 교환" says ("닫기").

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use tasty_net_identity::DeviceId;

use crate::error::PairError;
use crate::host::{Challenge, Decision, PairingHost};
use crate::joiner::Joiner;
use crate::message::MAX_LINE_BYTES;
use crate::proof::Code;
use crate::record::PairedPeer;
use crate::settings::PairingSettings;

/// A stream read and written a line at a time, each within a limit.
struct Lines<S, L> {
    stream: S,
    set_limit: L,
    /// What was read after the last line.
    held: Vec<u8>,
}

impl<S: Read + Write, L: FnMut(&mut S, Duration) -> io::Result<()>> Lines<S, L> {
    fn new(stream: S, set_limit: L) -> Self {
        Lines {
            stream,
            set_limit,
            held: Vec::new(),
        }
    }

    /// Run `step` within what is left until `end`.
    fn step<T>(
        &mut self,
        end: Instant,
        mut step: impl FnMut(&mut S) -> io::Result<T>,
    ) -> Result<T, PairError> {
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(PairError::Timeout);
            }
            (self.set_limit)(&mut self.stream, left)?;
            match step(&mut self.stream) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                done => return Ok(done?),
            }
        }
    }

    fn read(&mut self, limit: Duration) -> Result<Vec<u8>, PairError> {
        let end = Instant::now() + limit;
        loop {
            if let Some(at) = self.held.iter().position(|b| *b == b'\n') {
                let rest = self.held.split_off(at + 1);
                let line = std::mem::replace(&mut self.held, rest);
                return if line.len() > MAX_LINE_BYTES {
                    Err(PairError::Protocol)
                } else {
                    Ok(line)
                };
            }
            if self.held.len() >= MAX_LINE_BYTES {
                return Err(PairError::Protocol);
            }
            let mut chunk = [u8::MIN; MAX_LINE_BYTES];
            let n = self.step(end, |s| s.read(&mut chunk))?;
            if n == usize::MIN {
                return Err(PairError::Io(io::ErrorKind::UnexpectedEof));
            }
            self.held.extend_from_slice(&chunk[..n]);
        }
    }

    fn write(&mut self, line: &str, limit: Duration) -> Result<(), PairError> {
        let end = Instant::now() + limit;
        let mut left = line.as_bytes();
        while !left.is_empty() {
            let n = self.step(end, |s| s.write(left))?;
            if n == usize::MIN {
                return Err(PairError::Io(io::ErrorKind::WriteZero));
            }
            left = &left[n..];
        }
        self.step(end, Write::flush)
    }
}

/// Ask to pair over `stream`, the first bidirectional stream of the pairing connection, which
/// this device opened.
///
/// `set_limit` bounds the next read or write of the stream, and `now_unix` is this device's
/// clock. `on_code` gets the digits and the inviting device's name; it must show them and
/// return. When it fails, the person has nothing to compare: the call ends with
/// [`PairError::CodeNotShown`] without reading the result, and the caller closes the connection
/// and keeps nothing. Otherwise the call waits for the person at the other device, for up to
/// `pairing.approval_timeout` and `pairing.message_timeout` of `settings`. The caller puts the
/// returned peer on its allow list and then closes the connection.
pub fn run_joiner<S: Read + Write>(
    stream: S,
    mut joiner: Joiner,
    settings: &PairingSettings,
    set_limit: impl FnMut(&mut S, Duration) -> io::Result<()>,
    now_unix: impl Fn() -> u64,
    on_code: impl FnOnce(Code, &str) -> io::Result<()>,
) -> Result<PairedPeer, PairError> {
    let limit = settings.message_timeout();
    let mut lines = Lines::new(stream, set_limit);
    lines.write(&joiner.request_line(), limit)?;
    let code = joiner.on_challenge(&lines.read(limit)?)?;
    on_code(code, joiner.host_name().unwrap_or_default()).map_err(|_| PairError::CodeNotShown)?;
    let line = lines.read(settings.approval_timeout().saturating_add(limit))?;
    joiner.on_result(&line, now_unix())
}

/// Answer a candidate over `stream`, the first bidirectional stream it opened. `joiner_id` is
/// the device ID its TLS verified.
///
/// `ask` shows the request and waits for the person up to the given time. `store` puts the
/// peer on the allow list (and keeps its record); it runs before the approval is sent, and
/// when it fails nothing is sent and the invitation stays used. The other parameters are those
/// of [`run_joiner`]. Afterwards, also after a refusal, the caller ends its sending side and
/// waits up to `pairing.message_timeout` for the peer to close before it closes itself, since
/// a close drops what was not delivered yet.
///
/// Closing the admission of candidates when the invitation expires is up to the caller, and it
/// must not wait for this call to return: the call can block for `pairing.message_timeout` per
/// line and for the time the person has to answer. Arrange the closing at
/// [`Invitation::expires_unix`](crate::Invitation::expires_unix) where the invitation is opened.
/// An exchange that is under way then is not cut off; it ends by its own limits and checks.
/// Usually that is the refusal `expired`, but it is `rejected` when the person refuses first,
/// and there is no answer when the request line does not come within `pairing.message_timeout`.
pub fn run_host<S: Read + Write>(
    stream: S,
    host: &PairingHost,
    joiner_id: DeviceId,
    set_limit: impl FnMut(&mut S, Duration) -> io::Result<()>,
    now_unix: impl Fn() -> u64,
    ask: impl FnOnce(&Challenge, Duration) -> Decision,
    store: impl FnOnce(&PairedPeer) -> io::Result<()>,
) -> Result<PairedPeer, PairError> {
    let limit = host.settings().message_timeout();
    let mut lines = Lines::new(stream, set_limit);
    let request = lines.read(limit)?;
    let settled = (|| -> Result<PairedPeer, PairError> {
        let challenge = host.begin(now_unix(), joiner_id, &request)?;
        lines.write(challenge.line(), limit)?;
        let decision = ask(&challenge, challenge.time_left(now_unix()));
        host.finish(challenge, decision, now_unix())
    })();
    match settled {
        Ok(peer) => {
            store(&peer).map_err(|e| PairError::Io(e.kind()))?;
            lines.write(&PairingHost::approval(), limit)?;
            Ok(peer)
        }
        Err(PairError::Refused(reason)) => {
            lines.write(&PairingHost::refusal(reason), limit)?;
            Err(PairError::Refused(reason))
        }
        Err(e) => Err(e),
    }
}
