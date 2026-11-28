//! A peer that sends this end's secrets back, in a refusal, in a success or in its own
//! instance ID and capability names, does not get them into the texts that leave this end: the
//! errors, the shown peer values, `ext`, request errors, `Debug` texts, connection list, causes
//! and events. The checks and the domain check get the peer's texts as sent.

use std::io::Read;
use std::str::FromStr;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tasty_net_frame::{StreamTag, read_frame, write_frame};
use tasty_net_identity::{ConnectionToken, DeviceKey};

use super::{CREDENTIAL_MASK, TOKEN_MASK};
use crate::cancel::AttemptCancel;
use crate::channel::RawChannel;
use crate::connection_table::{
    ConnectionEvent, ConnectionPeer, ConnectionState, ConnectionTable, ConnectionTableConfig,
    EntryRef, NewEntry, PathKind, Phase, Via,
};
use crate::domain::{AttachRequest, BulkRequest, DomainAccept, DomainPolicy, DomainReject};
use crate::handshake::{
    AcceptConfig, Accepted, DialConfig, accept_handshake, dial_handshake, dial_request,
    read_first_line,
};
use crate::link::{Link, LinkTimeouts};
use crate::memory::{MemoryListener, MemoryTransport, memory_transport};
use crate::reject::{HandshakeError, RejectReason};
use crate::request::{RequestError, RequestHandler};
use crate::role::{Holder, Side};
use crate::transport::{Connection, DialAuth, Listener, Transport};
use crate::wire::{Ack, Greeting, MAX_HANDSHAKE_LINE, parse_open_line};

/// The test token: its bytes are `^` 32 times, valid UTF-8, so its text form is masked too.
fn token() -> ConnectionToken {
    ConnectionToken::from_str(&"5e".repeat(32)).expect("token")
}

fn hex() -> String {
    token().expose_hex().to_string()
}

fn token_bytes() -> String {
    "^".repeat(32)
}

fn key(n: u8) -> DeviceKey {
    DeviceKey::from_seed([n; 32])
}

fn timeouts() -> LinkTimeouts {
    LinkTimeouts {
        read_timeout: Duration::from_secs(5),
        write_timeout: Duration::from_secs(5),
        handshake_timeout: Duration::from_secs(5),
        role_proposal_timeout: Duration::from_millis(500),
        drain_cap: Duration::from_millis(300),
    }
}

fn dialer() -> DialConfig {
    DialConfig::new(key(1), "dialer-1")
        .expect("instance ID")
        .with_timeouts(timeouts())
}

/// Fails when `text` holds a secret in a form this end masks: the token's hex in any case, the
/// token's bytes, or `credential`'s hex in any case.
fn assert_clean(what: &str, text: &str, credential: Option<&str>) {
    let lower = text.to_ascii_lowercase();
    assert!(!lower.contains(&hex()), "{what} shows the token: {text}");
    assert!(
        !text.contains(&token_bytes()),
        "{what} shows the token's bytes: {text}"
    );
    if let Some(credential) = credential {
        assert!(
            !lower.contains(credential),
            "{what} shows the bulk credential: {text}"
        );
    }
}

/// The dialer's entry for a channel, as a transport that reports opens it, and a handle to
/// end it as that transport would.
fn dialing_entry(table: &ConnectionTable, conn: Connection) -> (Connection, EntryRef) {
    let entry = table.open(NewEntry {
        previous: None,
        parent: None,
        peer: ConnectionPeer::default(),
        path: PathKind::SshForward,
        local_side: Side::Dialer,
        segments: Vec::new(),
        via: Via::Loopback,
        state: ConnectionState::Connecting,
        phase: Some(Phase::Handshake),
        held: false,
        path_fixed: true,
    });
    let handle = entry.clone();
    let conn = Connection {
        channel: conn.channel.with_entry(entry),
        endpoint: conn.endpoint,
    };
    (conn, handle)
}

/// Reads message 1 of the next channel and returns its params.
fn first_params(channel: &mut RawChannel) -> serde_json::Map<String, Value> {
    let line = read_first_line(
        channel,
        MAX_HANDSHAKE_LINE,
        Instant::now() + Duration::from_secs(5),
    )
    .expect("first line");
    parse_open_line(&line).expect("message 1")
}

/// Writes `ack` and keeps the channel until the dialer closes it.
fn answer_and_wait(mut channel: RawChannel, ack: &Value) {
    write_frame(&mut channel, StreamTag::Control, ack.to_string().as_bytes()).expect("ACK");
    let _rest = channel.read_to_end(&mut Vec::new());
}

/// A refusal that puts `secret` into the sentence, an unknown reason code and the `ext`, in
/// lowercase, uppercase and as given.
fn refusal_with(secret: &str) -> Value {
    json!({
        "ok": false,
        "proto": 2,
        "error": format!("your secret {secret} is no good"),
        "reason": format!("bad_{secret}"),
        "ext": format!(r#"{{"seen":"{}","again":"{secret}"}}"#, secret.to_uppercase()),
    })
}

/// Refuses every channel of `listener`, `n` of them, with a refusal holding the token.
fn refusing_peer(listener: Arc<MemoryListener>, n: usize) -> JoinHandle<()> {
    std::thread::spawn(move || {
        for _ in 0..n {
            let mut channel = listener.accept().expect("accept");
            let _params = first_params(&mut channel);
            answer_and_wait(channel, &refusal_with(&hex()));
        }
    })
}

fn token_pair() -> (MemoryTransport, Arc<MemoryListener>) {
    let (transport, listener) = memory_transport();
    (
        transport.with_auth(DialAuth::Token(token())),
        Arc::new(listener),
    )
}

/// The refusal of attach and request: the error's reason code, sentence and `ext`, its
/// `Debug` and `Display`, the entry's cause and history, and the events.
#[test]
fn a_token_the_peer_sends_back_in_a_refusal_is_masked() {
    let (transport, listener) = token_pair();
    let peer = refusing_peer(listener, 2);
    let table = ConnectionTable::new(ConnectionTableConfig::new());
    let cancel = AttemptCancel::new();
    let (conn, attach_entry) =
        dialing_entry(&table, transport.connect(&(), &cancel).expect("connect"));
    let attach = dial_handshake(conn, &dialer(), Holder::Dialer, None, &cancel)
        .expect_err("the peer refuses");
    let (conn, request_entry) =
        dialing_entry(&table, transport.connect(&(), &cancel).expect("connect"));
    let request = dial_request(conn, &dialer(), &cancel).expect_err("the peer refuses");
    peer.join().expect("peer");
    // The transport ends a failed attempt's entry with the cause the handshake noted.
    for entry in [attach_entry, request_entry] {
        let (_, cause) = entry.status().expect("an entry");
        entry.end(cause.expect("the noted cause"));
    }
    for error in [&attach, &request] {
        match error {
            HandshakeError::Rejected { reason, error, ext } => {
                assert_eq!(reason, &RejectReason::Unknown(format!("bad_{TOKEN_MASK}")));
                assert_eq!(error, &format!("your secret {TOKEN_MASK} is no good"));
                assert_eq!(
                    ext.as_deref(),
                    Some(r#"{"seen":"[token]","again":"[token]"}"#)
                );
            }
            other => panic!("expected a refusal: {other:?}"),
        }
        assert_clean("refusal debug", &format!("{error:?}"), None);
        assert_clean("refusal text", &error.to_string(), None);
    }
    let infos = table.connections();
    let events = table.events();
    let with_cause = events
        .iter()
        .filter(|e| matches!(e, ConnectionEvent::Transition { entry, .. } if entry.cause.is_some()))
        .count();
    assert_eq!(with_cause, 2, "{events:?}");
    for (what, text) in infos
        .iter()
        .map(|i| ("entry", format!("{i:?}")))
        .chain(events.iter().map(|e| ("event", format!("{e:?}"))))
    {
        assert_clean(what, &text, None);
    }
    for info in infos {
        assert_eq!(
            info.last_cause.map(|c| c.to_string()),
            Some(format!("rejected: bad_{TOKEN_MASK}"))
        );
    }
}

/// An acceptor that names itself with `instance_id`, offers the token as a capability, puts
/// the token into the `ext` of its attach and bulk answers and into its request errors.
struct EchoesToken;

impl DomainPolicy for EchoesToken {
    fn accept_attach(&self, _request: &AttachRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Ok(DomainAccept {
            ext: Some(format!(r#"{{"seen":"{}"}}"#, hex().to_uppercase())),
            ..DomainAccept::default()
        })
    }

    fn accept_bulk(&self, _request: &BulkRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Ok(DomainAccept {
            ext: Some(format!("bulk {}", token_bytes())),
            ..DomainAccept::default()
        })
    }
}

impl RequestHandler for EchoesToken {
    fn handle(
        &self,
        _peer: &crate::link::PeerInfo,
        _method: &str,
        _params: Value,
    ) -> Result<Value, Value> {
        Err(json!({ "code": format!("bad_{}", hex()), hex(): [token_bytes()] }))
    }
}

/// Runs the real accepting handshake on `n` channels, echoes the link's ordered channel and
/// serves requests with [`EchoesToken`].
fn echoing_peer(listener: Arc<MemoryListener>, instance_id: &str, n: usize) -> JoinHandle<()> {
    let config = AcceptConfig::new(key(2), instance_id, Some(token()), Arc::new(EchoesToken))
        .with_timeouts(timeouts())
        .with_caps(vec![hex(), "net.request".into()])
        .expect("the token's hex is a valid capability name");
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        for _ in 0..n {
            let mut channel = listener.accept().expect("accept");
            let line = read_first_line(
                &mut channel,
                MAX_HANDSHAKE_LINE,
                Instant::now() + Duration::from_secs(5),
            )
            .expect("first line");
            match accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new())
                .expect("accepted")
            {
                Accepted::Request(server) => {
                    kept.push(std::thread::spawn(move || {
                        let _served = server.serve(&EchoesToken);
                    }));
                }
                // Each stays until the dialer ends it: the link holds the bulk credential.
                Accepted::Link(mut link) => kept.push(std::thread::spawn(move || {
                    if let Some((mut reader, _writer)) = link.take_ordered() {
                        while reader.read_frame().is_ok() {}
                    }
                })),
                Accepted::Bulk(mut bulk) => kept.push(std::thread::spawn(move || {
                    while bulk.reader.read_frame().is_ok() {}
                })),
            }
        }
        for thread in kept {
            thread.join().expect("served");
        }
    })
}

/// A successful attach, bulk and request with a peer that gives the token as its instance ID
/// (hex and bytes) and capability, and in its `ext` and request errors.
#[test]
fn a_token_the_peer_gives_in_a_success_is_masked() {
    for instance_id in [hex(), token_bytes()] {
        success_is_masked(&instance_id);
    }
}

fn success_is_masked(instance_id: &str) {
    let (transport, listener) = token_pair();
    let peer = echoing_peer(listener, instance_id, 3);
    let table = ConnectionTable::new(ConnectionTableConfig::new());
    let cancel = AttemptCancel::new();
    let (conn, _attach_entry) =
        dialing_entry(&table, transport.connect(&(), &cancel).expect("connect"));
    let link = dial_handshake(conn, &dialer(), Holder::Dialer, None, &cancel).expect("attach");
    // The values as sent stay for the consumer's checks; the shown ones are masked.
    assert_eq!(link.peer().instance_id(), instance_id);
    assert_eq!(link.peer().caps(), [hex().as_str(), "net.request"]);
    assert!(link.peer().has_cap(&hex()));
    assert_eq!(link.peer().shown_instance_id(), TOKEN_MASK);
    assert_eq!(link.peer().shown_caps(), [TOKEN_MASK, "net.request"]);
    assert_eq!(
        link.ext(),
        Some(format!(r#"{{"seen":"{}"}}"#, hex().to_uppercase()).as_str())
    );
    assert_eq!(link.shown_ext(), Some(r#"{"seen":"[token]"}"#));
    let bulk = link.open_bulk(None).expect("bulk");
    assert_eq!(bulk.ext(), Some(format!("bulk {}", token_bytes()).as_str()));
    assert_eq!(bulk.shown_ext(), Some("bulk [token]"));
    assert_eq!(bulk.peer().instance_id(), instance_id);
    assert_eq!(bulk.peer().shown_instance_id(), TOKEN_MASK);
    let (conn, _request_entry) =
        dialing_entry(&table, transport.connect(&(), &cancel).expect("connect"));
    let client = dial_request(conn, &dialer(), &cancel).expect("request");
    assert_eq!(client.peer().instance_id(), instance_id);
    assert_eq!(client.peer().shown_instance_id(), TOKEN_MASK);
    let answer = client.call("any", Value::Null, Duration::from_secs(5));
    match &answer {
        Err(RequestError::Remote(error)) => assert_eq!(
            error,
            &json!({ "code": "bad_[token]", "[token]": ["[token]"] })
        ),
        other => panic!("expected the peer's error: {other:?}"),
    }
    let credential = bulk_credential_of(&link);
    let infos = table.connections();
    assert_eq!(infos.len(), 2);
    for info in &infos {
        assert_eq!(info.peer.instance_id.as_deref(), Some(TOKEN_MASK));
    }
    let events = table.events();
    assert!(!events.is_empty());
    let texts = [
        ("link", format!("{link:?}")),
        ("bulk", format!("{bulk:?}")),
        ("request", format!("{client:?}")),
        ("answer", format!("{answer:?}")),
        ("entries", format!("{infos:?}")),
        ("events", format!("{events:?}")),
    ];
    for (what, text) in &texts {
        assert_clean(what, text, Some(&credential));
    }
    drop((bulk, client, link));
    peer.join().expect("peer");
}

fn bulk_credential_of(link: &Link) -> String {
    crate::hex::encode(&link.bulk.as_ref().expect("a dialer's link").credential)
}

/// A bulk refusal that sends back the token and the bulk credential from the bulk channel's
/// message 1: neither reaches the bulk error.
#[test]
fn the_secrets_of_a_bulk_channel_sent_back_are_masked() {
    let (transport, listener) = token_pair();
    let config = AcceptConfig::new(key(2), "acceptor-1", Some(token()), Arc::new(EchoesToken))
        .with_timeouts(timeouts());
    let peer = std::thread::spawn(move || {
        let mut channel = listener.accept().expect("accept");
        let line = read_first_line(
            &mut channel,
            MAX_HANDSHAKE_LINE,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("first line");
        let link = accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new())
            .expect("attach");
        let mut bulk = listener.accept().expect("bulk");
        let params = first_params(&mut bulk);
        let credential = params
            .get("bulk_credential")
            .and_then(Value::as_str)
            .expect("a bulk credential")
            .to_string();
        answer_and_wait(
            bulk,
            &refusal_with(&format!("{credential} {}", hex().to_uppercase())),
        );
        drop(link);
    });
    let cancel = AttemptCancel::new();
    let link = dial_handshake(
        transport.connect(&(), &cancel).expect("connect"),
        &dialer(),
        Holder::Dialer,
        None,
        &cancel,
    )
    .expect("attach");
    let credential = bulk_credential_of(&link);
    let error = link.open_bulk(None).expect_err("the peer refuses");
    match &error {
        HandshakeError::Rejected { reason, error, ext } => {
            let both = format!("{CREDENTIAL_MASK} {TOKEN_MASK}");
            assert_eq!(reason, &RejectReason::Unknown(format!("bad_{both}")));
            assert_eq!(error, &format!("your secret {both} is no good"));
            assert_eq!(
                ext.as_deref(),
                Some(format!(r#"{{"seen":"{both}","again":"{both}"}}"#).as_str())
            );
        }
        other => panic!("expected a refusal: {other:?}"),
    }
    assert_clean("bulk refusal", &format!("{error:?}"), Some(&credential));
    assert_clean("bulk refusal text", &error.to_string(), Some(&credential));
    drop(link);
    peer.join().expect("peer");
}

/// How the P2P endpoint of [`ClosedByPeer`] gives the peer's close words when a stream does
/// not open.
#[derive(Clone, Copy)]
enum CloseForm {
    /// In the text of an I/O error, as quinn's connection error reads.
    Io,
    /// In the text of an I/O error inside a P2P error.
    P2pIo,
    /// Only in the `Debug` of an inner error whose text is a fixed sentence.
    Inner,
}

/// An inner I/O error that keeps the peer's close words: its text is a fixed sentence, its
/// `Debug` shows the words.
struct CloseWords {
    words: String,
}

impl std::fmt::Debug for CloseWords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloseWords")
            .field("words", &self.words)
            .finish()
    }
}

impl std::fmt::Display for CloseWords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the connection was closed by the peer")
    }
}

impl std::error::Error for CloseWords {}

/// The P2P endpoint of a link whose QUIC connection the peer closed: opening a stream fails
/// with the peer's close words, and they hold `words`.
struct ClosedByPeer {
    remote_id: tasty_net_identity::DeviceId,
    words: String,
    form: CloseForm,
}

impl crate::transport::EndpointHandle for ClosedByPeer {
    fn connect_more(
        &self,
        _cancel: &AttemptCancel,
    ) -> Result<RawChannel, crate::transport::ConnectError> {
        let kind = std::io::ErrorKind::ConnectionAborted;
        let text = || std::io::Error::new(kind, format!("closed by peer: 0: {}", self.words));
        Err(match self.form {
            CloseForm::Io => crate::transport::ConnectError::Io(text()),
            CloseForm::P2pIo => {
                crate::transport::ConnectError::P2p(tasty_net_p2p::P2pError::Io(text()))
            }
            CloseForm::Inner => crate::transport::ConnectError::Io(std::io::Error::new(
                kind,
                CloseWords {
                    words: self.words.clone(),
                },
            )),
        })
    }

    fn auth(&self) -> Option<DialAuth> {
        Some(DialAuth::P2p {
            remote_id: self.remote_id,
        })
    }
}

/// The error of opening a bulk channel under a link whose peer closed the QUIC connection
/// with the link's bulk credential in its close words, given in `form`, and that credential
/// in hex.
fn bulk_open_failure(form: CloseForm) -> (HandshakeError, String) {
    let credential = [0xab_u8; 32];
    let credential_hex = crate::hex::encode(&credential);
    let acceptor = key(2);
    let (transport, listener) = memory_transport();
    let transport = transport.with_auth(DialAuth::P2p {
        remote_id: acceptor.id(),
    });
    let remote_id = acceptor.id();
    let peer = std::thread::spawn(move || {
        let mut channel = listener.accept().expect("accept");
        let _params = first_params(&mut channel);
        let hello = Greeting {
            device_id: acceptor.id(),
            instance_id: "peer".into(),
            caps: Vec::new(),
            nonce: None,
            sig: None,
        };
        write_frame(&mut channel, StreamTag::Control, &hello.encode("hello")).expect("hello");
        let ack = Ack {
            ok: true,
            proto: 2,
            bulk_credential: Some(credential),
            ..Ack::default()
        };
        write_frame(&mut channel, StreamTag::Control, &ack.encode()).expect("ACK");
        while read_frame(&mut channel).is_ok() {}
    });
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&(), &cancel).expect("connect");
    let conn = Connection {
        channel: conn.channel,
        endpoint: crate::transport::Endpoint::new(Arc::new(ClosedByPeer {
            remote_id,
            words: format!("revoked {}", credential_hex.to_uppercase()),
            form,
        })),
    };
    let link = dial_handshake(conn, &dialer(), Holder::Dialer, None, &cancel).expect("attach");
    let error = link.open_bulk(None).expect_err("the connection is closed");
    drop(link);
    peer.join().expect("peer");
    (error, credential_hex)
}

/// Fails when `error`, its text, its `Debug` or any of its sources shows a secret
/// ([`assert_clean`]).
fn assert_chain_clean(what: &str, error: &(dyn std::error::Error + 'static), credential: &str) {
    let mut current = Some(error);
    while let Some(e) = current {
        assert_clean(what, &format!("{e:?}"), Some(credential));
        assert_clean(what, &e.to_string(), Some(credential));
        current = e.source();
    }
}

/// A peer that closes the QUIC connection with the link's bulk credential in its close words
/// while the dialer waits to open a bulk stream does not get it into the bulk error, its
/// `Debug` or its text, also when the words come in a P2P error.
#[test]
fn a_bulk_credential_in_the_close_words_of_the_peer_is_masked() {
    let expected = format!("closed by peer: 0: revoked {CREDENTIAL_MASK}");
    for form in [CloseForm::Io, CloseForm::P2pIo] {
        let (error, credential_hex) = bulk_open_failure(form);
        let e = match &error {
            HandshakeError::Connect(crate::transport::ConnectError::Io(e))
            | HandshakeError::Connect(crate::transport::ConnectError::P2p(
                tasty_net_p2p::P2pError::Io(e),
            )) => e,
            other => panic!("expected the opening's error: {other:?}"),
        };
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionAborted);
        assert_eq!(e.to_string(), expected);
        assert_chain_clean("bulk open", &error, &credential_hex);
    }
}

/// An opening error whose inner error keeps the peer's close words only in its `Debug` does
/// not get them into the bulk error's `Debug` or its sources: the masked error keeps the kind
/// and the text, not the inner error.
#[test]
fn the_inner_error_of_a_closed_opening_is_not_kept() {
    let (error, credential_hex) = bulk_open_failure(CloseForm::Inner);
    match &error {
        HandshakeError::Connect(crate::transport::ConnectError::Io(e)) => {
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionAborted);
            assert_eq!(e.to_string(), "the connection was closed by the peer");
        }
        other => panic!("expected the opening's error: {other:?}"),
    }
    assert_chain_clean("bulk open", &error, &credential_hex);
}

/// A control that does what it is asked and has nothing to set.
struct QuietControl;

impl crate::channel::ChannelControl for QuietControl {
    fn set_read_timeout(&self, _timeout: Option<Duration>) -> std::io::Result<()> {
        Ok(())
    }

    fn set_write_timeout(&self, _timeout: Option<Duration>) -> std::io::Result<()> {
        Ok(())
    }

    fn shutdown_write(&self) -> std::io::Result<()> {
        Ok(())
    }

    fn shutdown_and_wake(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Reads that fail with an I/O error of its own class whose text holds `words`, as a
/// transport that keeps the peer's close words in its errors would.
struct ReadsFail(String);

impl std::io::Read for ReadsFail {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other(format!("closed by peer: {}", self.0)))
    }
}

/// An endpoint that gives the test token to the handshake and opens nothing more.
struct TokenOnly;

impl crate::transport::EndpointHandle for TokenOnly {
    fn connect_more(
        &self,
        _cancel: &AttemptCancel,
    ) -> Result<RawChannel, crate::transport::ConnectError> {
        Err(crate::transport::ConnectError::Cancelled)
    }

    fn auth(&self) -> Option<DialAuth> {
        Some(DialAuth::Token(token()))
    }
}

/// A token channel: message 1 is written, then reading the answer fails with the token in
/// the close words.
fn token_channel_closed_with_the_token() -> Connection {
    Connection {
        channel: RawChannel::new(
            Box::new(ReadsFail(format!("revoked {}", hex().to_uppercase()))),
            Box::new(std::io::sink()),
            Arc::new(QuietControl),
            crate::transport::TransportKind::Tcp,
        ),
        endpoint: crate::transport::Endpoint::new(Arc::new(TokenOnly)),
    }
}

/// A transport that closes a token channel with the token in its close words right after
/// message 1 does not get it into the attach or request error or the cause of its entry.
#[test]
fn the_close_words_of_a_peer_are_masked_in_the_dialers_error() {
    let table = ConnectionTable::new(ConnectionTableConfig::new());
    let cancel = AttemptCancel::new();
    let expected = format!("closed by peer: revoked {TOKEN_MASK}");
    let (conn, attach_entry) = dialing_entry(&table, token_channel_closed_with_the_token());
    let attach =
        dial_handshake(conn, &dialer(), Holder::Dialer, None, &cancel).expect_err("the read fails");
    let (conn, request_entry) = dialing_entry(&table, token_channel_closed_with_the_token());
    let request = dial_request(conn, &dialer(), &cancel).expect_err("the read fails");
    for (error, entry) in [(&attach, attach_entry), (&request, request_entry)] {
        match error {
            HandshakeError::Io(e) => assert_eq!(e.to_string(), expected),
            other => panic!("expected the read's error: {other:?}"),
        }
        let (_, cause) = entry.status().expect("an entry");
        let cause = cause.expect("the noted cause");
        assert_eq!(cause.to_string(), format!("connect_failed: {expected}"));
        entry.end(cause);
        assert_clean("dial error", &format!("{error:?}"), None);
    }
    for (what, text) in [
        ("entries", format!("{:?}", table.connections())),
        ("events", format!("{:?}", table.events())),
    ] {
        assert_clean(what, &text, None);
    }
}

/// The read timeout of the framing in [`FramingFails`]: no handshake read waits this long.
const FRAMING_READ_TIMEOUT: Duration = Duration::from_secs(7);

/// The control of a loopback TCP channel that fails setting [`FRAMING_READ_TIMEOUT`], the
/// framing's first step after the success ACK, with `words` when it has them.
struct FramingControl {
    stream: std::net::TcpStream,
    words: Option<String>,
}

impl crate::channel::ChannelControl for FramingControl {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        match &self.words {
            Some(words) if timeout == Some(FRAMING_READ_TIMEOUT) => {
                Err(std::io::Error::other(format!("closed by peer: {words}")))
            }
            _ => self.stream.set_read_timeout(timeout),
        }
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.stream.set_write_timeout(timeout)
    }

    fn shutdown_write(&self) -> std::io::Result<()> {
        self.stream.shutdown(std::net::Shutdown::Write)
    }

    fn shutdown_and_wake(&self) -> std::io::Result<()> {
        self.stream.shutdown(std::net::Shutdown::Both)
    }
}

/// The dialing side of loopback TCP channels with the accepting end's token. While `words`
/// holds a text, a channel it opens fails its framing with that text.
struct FramingFails {
    addr: std::net::SocketAddr,
    words: std::sync::Mutex<Option<String>>,
}

impl FramingFails {
    fn fail_with(&self, words: Option<String>) {
        *self.words.lock().expect("words") = words;
    }
}

impl crate::transport::EndpointHandle for FramingFails {
    fn connect_more(
        &self,
        _cancel: &AttemptCancel,
    ) -> Result<RawChannel, crate::transport::ConnectError> {
        let io = crate::transport::ConnectError::Io;
        let stream = std::net::TcpStream::connect(self.addr).map_err(io)?;
        let reader = stream.try_clone().map_err(io)?;
        let writer = stream.try_clone().map_err(io)?;
        let control = FramingControl {
            stream,
            words: self.words.lock().expect("words").clone(),
        };
        Ok(RawChannel::new(
            Box::new(reader),
            Box::new(writer),
            Arc::new(control),
            crate::transport::TransportKind::Tcp,
        ))
    }

    fn auth(&self) -> Option<DialAuth> {
        Some(DialAuth::Token(token()))
    }
}

/// Accepts every link, bulk channel and request channel.
struct AcceptsAll;

impl DomainPolicy for AcceptsAll {
    fn accept_attach(&self, _request: &AttachRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Ok(DomainAccept::default())
    }

    fn accept_bulk(&self, _request: &BulkRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Ok(DomainAccept::default())
    }
}

/// A transport whose framing step after the success ACK fails with the token, or on a bulk
/// channel the bulk credential, in its words does not get them into the attach, request or
/// bulk error. The link or channel was not handed out yet.
#[test]
fn a_framing_failure_after_the_ack_is_masked() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let config = crate::handshake::AcceptConfig::new(
        key(2),
        "acceptor-1",
        Some(token()),
        Arc::new(AcceptsAll),
    )
    .with_timeouts(timeouts());
    let acceptor = std::thread::spawn(move || {
        let mut served = Vec::new();
        for _ in 0..4 {
            let (stream, _) = listener.accept().expect("accept");
            let config = config.clone();
            served.push(std::thread::spawn(move || {
                let mut channel = RawChannel::from_tcp(stream).expect("channel");
                let line = read_first_line(
                    &mut channel,
                    MAX_HANDSHAKE_LINE,
                    Instant::now() + Duration::from_secs(5),
                )
                .expect("first line");
                let accepted = crate::handshake::accept_handshake(
                    channel,
                    &line,
                    Vec::new(),
                    &config,
                    &AttemptCancel::new(),
                );
                // Each stays until the dialer ends it.
                match accepted {
                    Ok(crate::handshake::Accepted::Link(mut link)) => {
                        if let Some((mut reader, _writer)) = link.take_ordered() {
                            while reader.read_frame().is_ok() {}
                        }
                    }
                    Ok(crate::handshake::Accepted::Bulk(mut bulk)) => {
                        while bulk.reader.read_frame().is_ok() {}
                    }
                    Ok(crate::handshake::Accepted::Request(server)) => drop(server),
                    Err(_) => {}
                }
            }));
        }
        for served in served {
            served.join().expect("served");
        }
    });
    let handle = Arc::new(FramingFails {
        addr,
        words: std::sync::Mutex::new(None),
    });
    let connection = |handle: &Arc<FramingFails>| Connection {
        channel: crate::transport::EndpointHandle::connect_more(&**handle, &AttemptCancel::new())
            .expect("connect"),
        endpoint: crate::transport::Endpoint::new(Arc::clone(handle) as _),
    };
    let dial = dialer().with_timeouts(LinkTimeouts {
        read_timeout: FRAMING_READ_TIMEOUT,
        ..timeouts()
    });
    let cancel = AttemptCancel::new();
    handle.fail_with(Some(format!("revoked {}", hex().to_uppercase())));
    let attach = dial_handshake(connection(&handle), &dial, Holder::Dialer, None, &cancel)
        .expect_err("the framing fails");
    let request = dial_request(connection(&handle), &dial, &cancel).expect_err("the framing fails");
    handle.fail_with(None);
    let link =
        dial_handshake(connection(&handle), &dial, Holder::Dialer, None, &cancel).expect("attach");
    let credential = bulk_credential_of(&link);
    handle.fail_with(Some(format!(
        "revoked {} {}",
        credential.to_uppercase(),
        hex()
    )));
    let bulk = link.open_bulk(None).expect_err("the framing fails");
    let expected = [
        format!("closed by peer: revoked {TOKEN_MASK}"),
        format!("closed by peer: revoked {TOKEN_MASK}"),
        format!("closed by peer: revoked {CREDENTIAL_MASK} {TOKEN_MASK}"),
    ];
    for (error, expected) in [&attach, &request, &bulk].into_iter().zip(&expected) {
        match error {
            HandshakeError::Io(e) => assert_eq!(&e.to_string(), expected),
            other => panic!("expected the framing's error: {other:?}"),
        }
        assert_chain_clean("framing", error, &credential);
    }
    drop(link);
    acceptor.join().expect("acceptor");
}

/// An attach ACK and a bulk ACK whose `ext` JSON has the bulk credential's bytes run across a
/// field: masked, the `target` field would be gone. The consumer gets the `ext` as sent, with
/// both fields; `shown_ext` and the bulk channel's `Debug` have the credential masked.
#[test]
fn the_ext_of_a_success_reaches_the_consumer_as_sent() {
    let bytes = format!(r#"x","target":1,"b":"{}"#, "y".repeat(13));
    let credential: [u8; 32] = bytes.as_bytes().try_into().expect("32 bytes");
    let ext = format!(r#"{{"a":"{bytes}","target_workspace":2}}"#);
    let shown = r#"{"a":"[bulk_credential]","target_workspace":2}"#;
    let acceptor = key(2);
    let (transport, listener) = memory_transport();
    let transport = transport.with_auth(DialAuth::P2p {
        remote_id: acceptor.id(),
    });
    let peer = {
        let ext = ext.clone();
        std::thread::spawn(move || {
            let mut channel = listener.accept().expect("accept");
            let _params = first_params(&mut channel);
            let hello = Greeting {
                device_id: acceptor.id(),
                instance_id: "peer".into(),
                caps: Vec::new(),
                nonce: None,
                sig: None,
            };
            write_frame(&mut channel, StreamTag::Control, &hello.encode("hello")).expect("hello");
            let ack = Ack {
                ok: true,
                proto: 2,
                bulk_credential: Some(credential),
                ext: Some(ext.clone()),
                ..Ack::default()
            };
            write_frame(&mut channel, StreamTag::Control, &ack.encode()).expect("ACK");
            let mut bulk = listener.accept().expect("bulk");
            let _params = first_params(&mut bulk);
            let ack = Ack {
                ok: true,
                proto: 2,
                ext: Some(ext),
                ..Ack::default()
            };
            write_frame(&mut bulk, StreamTag::Control, &ack.encode()).expect("bulk ACK");
            while read_frame(&mut bulk).is_ok() {}
            while read_frame(&mut channel).is_ok() {}
        })
    };
    let cancel = AttemptCancel::new();
    let link = dial_handshake(
        transport.connect(&(), &cancel).expect("connect"),
        &dialer(),
        Holder::Dialer,
        None,
        &cancel,
    )
    .expect("attach");
    let bulk = link.open_bulk(None).expect("bulk");
    for sent in [link.ext(), bulk.ext()] {
        assert_eq!(sent, Some(ext.as_str()));
        let value: Value = serde_json::from_str(sent.unwrap_or("{}")).expect("JSON");
        assert!(value.get("target").is_some() && value.get("target_workspace").is_some());
    }
    assert_eq!(link.shown_ext(), Some(shown));
    assert_eq!(bulk.shown_ext(), Some(shown));
    // `Debug` escapes the quotes: compare with the escaped texts.
    let debug = format!("{bulk:?}");
    assert!(debug.contains(&format!("{shown:?}")), "{debug}");
    assert!(!debug.contains(&format!("{ext:?}")), "{debug}");
    drop((bulk, link));
    peer.join().expect("peer");
}

/// On the P2P path the attach ACK gives the bulk credential: a peer that also puts it into the
/// `ext` of that ACK and into its instance ID does not get it into the link.
#[test]
fn the_bulk_credential_the_attach_ack_also_puts_elsewhere_is_masked() {
    let credential = [0xab_u8; 32];
    let credential_hex = crate::hex::encode(&credential);
    let acceptor = key(2);
    let (transport, listener) = memory_transport();
    let transport = transport.with_auth(DialAuth::P2p {
        remote_id: acceptor.id(),
    });
    let peer = {
        let credential_hex = credential_hex.clone();
        std::thread::spawn(move || {
            let mut channel = listener.accept().expect("accept");
            let _params = first_params(&mut channel);
            let hello = Greeting {
                device_id: acceptor.id(),
                instance_id: format!("peer {}", credential_hex.to_uppercase()),
                caps: vec![credential_hex.clone()],
                nonce: None,
                sig: None,
            };
            write_frame(&mut channel, StreamTag::Control, &hello.encode("hello")).expect("hello");
            let ack = Ack {
                ok: true,
                proto: 2,
                bulk_credential: Some(credential),
                ext: Some(format!("cred {credential_hex}")),
                ..Ack::default()
            };
            write_frame(&mut channel, StreamTag::Control, &ack.encode()).expect("ACK");
            // Drains until the dialer's link closes the channel.
            while read_frame(&mut channel).is_ok() {}
        })
    };
    let cancel = AttemptCancel::new();
    let link = dial_handshake(
        transport.connect(&(), &cancel).expect("connect"),
        &dialer(),
        Holder::Dialer,
        None,
        &cancel,
    )
    .expect("attach");
    assert_eq!(link.ext(), Some(format!("cred {credential_hex}").as_str()));
    assert_eq!(link.shown_ext(), Some("cred [bulk_credential]"));
    assert_eq!(
        link.peer().instance_id(),
        format!("peer {}", credential_hex.to_uppercase())
    );
    assert_eq!(link.peer().shown_instance_id(), "peer [bulk_credential]");
    assert_eq!(link.peer().shown_caps(), [CREDENTIAL_MASK]);
    assert_clean("link", &format!("{link:?}"), Some(&credential_hex));
    drop(link);
    peer.join().expect("peer");
}
