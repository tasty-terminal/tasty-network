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
    AcceptConfig, Accepted, DialConfig, accept_handshake, accept_p2p_handshake, dial_handshake,
    dial_request, read_first_line,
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
    LinkTimeouts::new()
        .with_read_timeout(Duration::from_secs(5))
        .with_write_timeout(Duration::from_secs(5))
        .with_handshake_timeout(Duration::from_secs(5))
        .with_role_proposal_timeout(Duration::from_millis(500))
        .with_drain_cap(Duration::from_millis(300))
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
        home: false,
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
        .expect("instance ID")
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
        .expect("instance ID")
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
    #[cfg(feature = "p2p")]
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
            #[cfg(feature = "p2p")]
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
    #[cfg(not(feature = "p2p"))]
    let forms = [CloseForm::Io];
    #[cfg(feature = "p2p")]
    let forms = [CloseForm::Io, CloseForm::P2pIo];
    for form in forms {
        let (error, credential_hex) = bulk_open_failure(form);
        let e = match &error {
            HandshakeError::Connect(crate::transport::ConnectError::Io(e)) => e,
            #[cfg(feature = "p2p")]
            HandshakeError::Connect(crate::transport::ConnectError::P2p(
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
    .expect("instance ID")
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
    let dial = dialer().with_timeouts(timeouts().with_read_timeout(FRAMING_READ_TIMEOUT));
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

/// The dialing side of a loopback TCP channel with the token of the accepting end.
struct Loopback(std::net::SocketAddr);

impl crate::transport::EndpointHandle for Loopback {
    fn connect_more(
        &self,
        _cancel: &AttemptCancel,
    ) -> Result<RawChannel, crate::transport::ConnectError> {
        let stream =
            std::net::TcpStream::connect(self.0).map_err(crate::transport::ConnectError::Io)?;
        RawChannel::from_tcp(stream).map_err(crate::transport::ConnectError::Io)
    }

    fn auth(&self) -> Option<DialAuth> {
        Some(DialAuth::Token(token()))
    }
}

fn loopback_connection(addr: std::net::SocketAddr) -> Connection {
    let handle = Loopback(addr);
    let channel = crate::transport::EndpointHandle::connect_more(&handle, &AttemptCancel::new())
        .expect("connect");
    Connection {
        channel,
        endpoint: crate::transport::Endpoint::new(Arc::new(handle)),
    }
}

/// Records what the accepting end's domain check is handed: the instance ID and `ext` as the
/// dialer sent them, and apart from those the request's `Debug` and shown `ext`.
#[derive(Default)]
struct Records(std::sync::Mutex<Vec<String>>, std::sync::Mutex<Vec<String>>);

impl Records {
    fn push(&self, text: String) {
        self.0.lock().expect("records").push(text);
    }

    fn shown(&self, debug: String, shown_ext: Option<&str>) {
        let mut shown = self.1.lock().expect("shown records");
        shown.push(debug);
        shown.push(shown_ext.unwrap_or("").to_string());
    }
}

impl DomainPolicy for Records {
    fn accept_attach(&self, request: &AttachRequest<'_>) -> Result<DomainAccept, DomainReject> {
        self.push(format!(
            "attach {} {}",
            request.peer().instance_id(),
            request.ext().unwrap_or("")
        ));
        self.shown(format!("{request:?}"), request.shown_ext());
        Ok(DomainAccept::default())
    }

    fn accept_bulk(&self, request: &BulkRequest<'_>) -> Result<DomainAccept, DomainReject> {
        self.push(format!(
            "bulk {} {}",
            request.parent().instance_id(),
            request.ext().unwrap_or("")
        ));
        self.shown(format!("{request:?}"), request.shown_ext());
        Ok(DomainAccept::default())
    }

    fn accept_request(&self, peer: &crate::link::PeerInfo) -> Result<(), DomainReject> {
        self.push(format!("request {}", peer.instance_id()));
        Ok(())
    }
}

/// A dialer that knows the accepting end's token and puts it into its instance ID (hex and
/// bytes), a capability name and its `ext`, and the bulk credential into a bulk `ext`, does not
/// get them into the accepting end's shown peer values, kept `ext`, `Debug` texts, connection
/// list or events. The domain check and the peer's own values get the texts as sent.
#[test]
fn the_secrets_the_dialer_puts_into_its_texts_are_masked_on_the_accepting_end() {
    for instance_id in [hex(), token_bytes()] {
        accepting_end_masks(&instance_id);
    }
}

fn accepting_end_masks(instance_id: &str) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let table = ConnectionTable::new(ConnectionTableConfig::new());
    let records = Arc::new(Records::default());
    let config = AcceptConfig::new(key(2), "acceptor-1", Some(token()), records.clone())
        .expect("instance ID")
        .with_timeouts(timeouts())
        .with_connections(table.clone());
    let (tx, rx) = std::sync::mpsc::channel::<Vec<(String, String)>>();
    let acceptor = std::thread::spawn(move || {
        let mut kept = Vec::new();
        for _ in 0..3 {
            let (stream, _) = listener.accept().expect("accept");
            let mut channel = RawChannel::from_tcp(stream).expect("channel");
            let line = read_first_line(
                &mut channel,
                MAX_HANDSHAKE_LINE,
                Instant::now() + Duration::from_secs(5),
            )
            .expect("first line");
            let accepted =
                accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new())
                    .expect("accepted");
            let texts = match &accepted {
                Accepted::Link(link) => vec![
                    ("sent peer".into(), link.peer().instance_id().to_string()),
                    ("sent caps".into(), link.peer().caps().join(" ")),
                    (
                        "link peer".into(),
                        link.peer().shown_instance_id().to_string(),
                    ),
                    ("link caps".into(), link.peer().shown_caps().join(" ")),
                    ("sent ext".into(), link.ext().unwrap_or("").to_string()),
                    (
                        "link ext".into(),
                        link.shown_ext().unwrap_or("").to_string(),
                    ),
                    ("link debug".into(), format!("{link:?}")),
                ],
                Accepted::Bulk(bulk) => vec![
                    ("sent bulk ext".into(), bulk.ext().unwrap_or("").to_string()),
                    (
                        "bulk ext".into(),
                        bulk.shown_ext().unwrap_or("").to_string(),
                    ),
                    ("bulk debug".into(), format!("{bulk:?}")),
                ],
                Accepted::Request(server) => {
                    vec![("request debug".into(), format!("{server:?}"))]
                }
            };
            tx.send(texts).expect("texts");
            kept.push(accepted);
        }
        // Each stays until the dialer ends it.
        for accepted in kept {
            match accepted {
                Accepted::Link(mut link) => {
                    if let Some((mut reader, _writer)) = link.take_ordered() {
                        while reader.read_frame().is_ok() {}
                    }
                }
                Accepted::Bulk(mut bulk) => while bulk.reader.read_frame().is_ok() {},
                Accepted::Request(server) => drop(server),
            }
        }
    });
    let dial = DialConfig::new(key(1), instance_id)
        .expect("instance ID")
        .with_timeouts(timeouts())
        .with_caps(vec![hex()])
        .expect("the token's hex is a valid capability name");
    let cancel = AttemptCancel::new();
    let ext = format!(r#"{{"seen":"{}"}}"#, hex().to_uppercase());
    let link = dial_handshake(
        loopback_connection(addr),
        &dial,
        Holder::Dialer,
        Some(&ext),
        &cancel,
    )
    .expect("attach");
    let mut texts = rx.recv().expect("link texts");
    let credential = bulk_credential_of(&link);
    let bulk = link
        .open_bulk(Some(&format!("{} {}", credential.to_uppercase(), hex())))
        .expect("bulk");
    texts.extend(rx.recv().expect("bulk texts"));
    let client = dial_request(loopback_connection(addr), &dial, &cancel).expect("request");
    texts.extend(rx.recv().expect("request texts"));
    let get = |what: &str| {
        texts
            .iter()
            .find(|(w, _)| w == what)
            .map(|(_, t)| t.clone())
            .expect(what)
    };
    assert_eq!(get("sent peer"), instance_id);
    assert_eq!(get("sent caps"), hex());
    assert_eq!(get("sent ext"), ext);
    assert_eq!(
        get("sent bulk ext"),
        format!("{} {}", credential.to_uppercase(), hex())
    );
    assert_eq!(get("link peer"), TOKEN_MASK);
    assert_eq!(get("link caps"), TOKEN_MASK);
    assert_eq!(get("link ext"), r#"{"seen":"[token]"}"#);
    assert_eq!(get("bulk ext"), "[bulk_credential] [token]");
    let infos = table.connections();
    assert_eq!(infos.len(), 3, "{infos:?}");
    for info in &infos {
        assert_eq!(
            info.peer.instance_id.as_deref(),
            Some(TOKEN_MASK),
            "{info:?}"
        );
    }
    let events = table.events();
    assert!(!events.is_empty());
    let seen = records.0.lock().expect("records").clone();
    assert_eq!(
        seen,
        [
            format!("attach {instance_id} {ext}"),
            format!("bulk {instance_id} {} {}", credential.to_uppercase(), hex()),
            format!("request {instance_id}"),
        ]
    );
    let shown = records.1.lock().expect("shown records").clone();
    assert_eq!(shown.len(), 4, "{shown:?}");
    assert_eq!(shown[1], r#"{"seen":"[token]"}"#);
    assert_eq!(shown[3], "[bulk_credential] [token]");
    texts.retain(|(what, _)| !what.starts_with("sent "));
    for (n, text) in shown.into_iter().enumerate() {
        texts.push((format!("domain request {n}"), text));
    }
    texts.push(("entries".into(), format!("{infos:?}")));
    texts.push(("events".into(), format!("{events:?}")));
    for (what, text) in &texts {
        assert_clean(what, text, Some(&credential));
    }
    drop((bulk, client, link));
    acceptor.join().expect("acceptor");
}

/// A writer that fails every write as a stream would on a transport that keeps the words the
/// peer closed the connection with in its I/O error.
struct ClosedWithWords(String);

impl std::io::Write for ClosedWithWords {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other(format!("closed by peer: {}", self.0)))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Writes that fail with an I/O error whose inner error keeps `words` only in its `Debug`
/// ([`CloseWords`]).
struct ClosedWithInnerWords(String);

impl std::io::Write for ClosedWithInnerWords {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other(CloseWords {
            words: self.0.clone(),
        }))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The accepting end's P2P stream for the next channel of `listener`: it reads message 1 of
/// that channel, then writes go to `writer` (which fails them). It is on the control of the
/// channel, in an entry of `table`, which it returns too. The channel itself is dropped, so
/// the dialer sees it end.
fn closing_stream(
    listener: &MemoryListener,
    table: &ConnectionTable,
    writer: Box<dyn std::io::Write + Send>,
) -> (RawChannel, EntryRef) {
    let mut channel = listener.accept().expect("accept");
    let mut line = read_first_line(
        &mut channel,
        MAX_HANDSHAKE_LINE,
        Instant::now() + Duration::from_secs(5),
    )
    .expect("first line");
    line.push(b'\n');
    let entry = table.open(NewEntry {
        home: false,
        previous: None,
        parent: None,
        peer: ConnectionPeer::default(),
        path: PathKind::P2pUdp,
        local_side: Side::Acceptor,
        segments: Vec::new(),
        via: Via::Loopback,
        state: ConnectionState::Connecting,
        phase: Some(Phase::Handshake),
        held: false,
        path_fixed: true,
    });
    let stream = RawChannel::new(
        Box::new(std::io::Cursor::new(line)),
        writer,
        channel.control(),
        channel.kind(),
    )
    .with_entry(entry.clone());
    drop(channel);
    (stream, entry)
}

/// A dialer that closes its P2P connection with the token the accepting end expects in its
/// words, or on a bulk channel with the bulk credential it showed, while the accepting end
/// writes its answer does not get them into the accepting end's error, its `Debug`, text or
/// sources, the connection list or the events; also when only an inner error's `Debug` keeps
/// the words.
#[test]
fn the_close_words_of_a_dialer_are_masked_on_the_accepting_end() {
    let acceptor = key(2);
    let dialer_id = key(1).id();
    let table = ConnectionTable::new(ConnectionTableConfig::new());
    let config = AcceptConfig::new(
        key(2),
        "acceptor-1",
        Some(token()),
        Arc::new(Records::default()),
    )
    .expect("instance ID")
    .with_timeouts(timeouts())
    .with_connections(table.clone());
    let (transport, listener) = memory_transport();
    let transport = transport.with_auth(DialAuth::P2p {
        remote_id: acceptor.id(),
    });
    let (credentials, credential_rx) = std::sync::mpsc::channel::<String>();
    let acceptor = {
        let table = table.clone();
        std::thread::spawn(move || {
            let cancel = AttemptCancel::new();
            let channel = listener.accept().expect("accept");
            let parent = accept_p2p_handshake(channel, dialer_id, 7, &config, &cancel)
                .expect("the parent link");
            let words = format!("revoked {}", hex().to_uppercase());
            let (stream, attach_entry) =
                closing_stream(&listener, &table, Box::new(ClosedWithWords(words.clone())));
            let attach = accept_p2p_handshake(stream, dialer_id, 7, &config, &cancel)
                .expect_err("the writes fail");
            let (stream, inner_entry) =
                closing_stream(&listener, &table, Box::new(ClosedWithInnerWords(words)));
            let inner = accept_p2p_handshake(stream, dialer_id, 7, &config, &cancel)
                .expect_err("the writes fail");
            let credential = credential_rx.recv().expect("credential");
            let (stream, bulk_entry) = closing_stream(
                &listener,
                &table,
                Box::new(ClosedWithWords(format!(
                    "revoked {} {}",
                    credential.to_uppercase(),
                    hex()
                ))),
            );
            let bulk = accept_p2p_handshake(stream, dialer_id, 7, &config, &cancel)
                .expect_err("the writes fail");
            (
                parent,
                [
                    (attach, attach_entry),
                    (inner, inner_entry),
                    (bulk, bulk_entry),
                ],
            )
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
    let _ended = dial_handshake(
        transport.connect(&(), &cancel).expect("connect"),
        &dialer(),
        Holder::Dialer,
        None,
        &cancel,
    )
    .expect_err("the accepting end failed");
    let _ended = dial_handshake(
        transport.connect(&(), &cancel).expect("connect"),
        &dialer(),
        Holder::Dialer,
        None,
        &cancel,
    )
    .expect_err("the accepting end failed");
    let credential = bulk_credential_of(&link);
    credentials.send(credential.clone()).expect("send");
    let _ended = link.open_bulk(None).expect_err("the accepting end failed");
    let (parent, failures) = acceptor.join().expect("acceptor");
    let expected = [
        format!("closed by peer: revoked {TOKEN_MASK}"),
        "the connection was closed by the peer".to_string(),
        format!("closed by peer: revoked {CREDENTIAL_MASK} {TOKEN_MASK}"),
    ];
    let mut texts = Vec::new();
    for ((error, entry), expected) in failures.iter().zip(&expected) {
        assert_chain_clean("error", error, &credential);
        match error {
            HandshakeError::Io(e) => assert_eq!(&e.to_string(), expected),
            other => panic!("expected the write's error: {other:?}"),
        }
        let (_, cause) = entry.status().expect("an entry");
        let cause = cause.expect("the noted cause");
        assert_eq!(cause.to_string(), format!("connect_failed: {expected}"));
        entry.end(cause);
        texts.push(("error debug", format!("{error:?}")));
        texts.push(("error text", error.to_string()));
    }
    texts.push(("entries", format!("{:?}", table.connections())));
    texts.push(("events", format!("{:?}", table.events())));
    for (what, text) in &texts {
        assert_clean(what, text, Some(&credential));
    }
    drop((parent, link));
}

/// The events emitted where this subscriber is the default, each as the text of its fields.
#[derive(Clone, Default)]
struct Events(Arc<std::sync::Mutex<Vec<String>>>);

/// Writes each field of an event as `name=value`.
struct FieldText<'a>(&'a mut String);

impl tracing::field::Visit for FieldText<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _written = write!(self.0, "{}={value:?} ", field.name());
    }
}

impl tracing::Subscriber for Events {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut text = String::new();
        event.record(&mut FieldText(&mut text));
        self.0.lock().expect("events").push(text);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// Which step after a refusal fails, with the peer's words.
#[derive(Clone, Copy, Debug)]
enum RefusalStep {
    /// Writing the refusing ACK.
    Ack,
    /// Ending the sending direction.
    Finish,
    /// Setting the linger's read timeout.
    ReadTimeout,
    /// The linger's read: the peer resets the channel with its words.
    Read,
}

/// The control of a refused channel whose `step` fails with `words`.
struct RefusedControl {
    step: RefusalStep,
    words: String,
}

impl RefusedControl {
    fn fail(&self, step: RefusalStep, kind: std::io::ErrorKind) -> std::io::Result<()> {
        if std::mem::discriminant(&self.step) == std::mem::discriminant(&step) {
            return Err(std::io::Error::new(
                kind,
                format!("closed by peer: {}", self.words),
            ));
        }
        Ok(())
    }
}

impl crate::channel::ChannelControl for RefusedControl {
    fn set_read_timeout(&self, _timeout: Option<Duration>) -> std::io::Result<()> {
        self.fail(RefusalStep::ReadTimeout, std::io::ErrorKind::Other)
    }

    fn set_write_timeout(&self, _timeout: Option<Duration>) -> std::io::Result<()> {
        Ok(())
    }

    fn shutdown_write(&self) -> std::io::Result<()> {
        self.fail(RefusalStep::Finish, std::io::ErrorKind::Other)
    }

    fn shutdown_and_wake(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The halves of a refused channel: the write of the ACK and the linger's read fail with
/// `words` at their `step`, else the write takes everything and the read sees EOF.
struct RefusedHalf(Arc<RefusedControl>);

impl std::io::Read for RefusedHalf {
    fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        self.0
            .fail(RefusalStep::Read, std::io::ErrorKind::ConnectionReset)
            .map(|()| 0)
    }
}

impl std::io::Write for RefusedHalf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .fail(RefusalStep::Ack, std::io::ErrorKind::Other)
            .map(|()| buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A dialer that answers this end's refusal with the token this end expects in its words,
/// when the refusing ACK is written, the sending direction ended, the linger's read timeout
/// set or its read made, does not get the token into this end's debug events.
#[test]
fn the_words_after_a_refusal_are_not_logged() {
    let config = AcceptConfig::new(key(2), "acceptor-1", Some(token()), Arc::new(AcceptsAll))
        .expect("instance ID")
        .with_timeouts(timeouts());
    let words = format!("revoked {} {}", hex().to_uppercase(), token_bytes());
    for (step, marker) in [
        (RefusalStep::Ack, "the refusing ACK could not be written"),
        (RefusalStep::Finish, "ending the sending direction failed"),
        (
            RefusalStep::ReadTimeout,
            "the read timeout could not be set",
        ),
        (RefusalStep::Read, "read error: ConnectionReset"),
    ] {
        let control = Arc::new(RefusedControl {
            step,
            words: words.clone(),
        });
        let channel = RawChannel::new(
            Box::new(RefusedHalf(Arc::clone(&control))),
            Box::new(RefusedHalf(Arc::clone(&control))),
            control,
            crate::transport::TransportKind::Tcp,
        );
        let events = Events::default();
        let refused = tracing::subscriber::with_default(events.clone(), || {
            accept_handshake(
                channel,
                b"not message 1",
                Vec::new(),
                &config,
                &AttemptCancel::new(),
            )
        });
        assert!(
            matches!(refused, Err(HandshakeError::Refused(_))),
            "{step:?}: {refused:?}"
        );
        let events = events.0.lock().expect("events").clone();
        assert!(
            events.iter().any(|e| e.contains(marker)),
            "{step:?}: no event with {marker:?} in {events:?}"
        );
        for event in &events {
            assert_clean(&format!("{step:?} event"), event, None);
        }
    }
}

/// Where the accepting end's clean-up before the end of a handshake starts.
#[derive(Clone, Copy, Debug)]
enum CleanupStep {
    /// The domain callback cancels the attempt the handshake runs under.
    DomainCancel,
    /// Writing the success ACK fails.
    SuccessAck,
}

/// A control that passes everything to `inner`, but whose closing both ways fails with the
/// peer's `words`, as a transport that keeps the peer's close words in its errors would.
struct WordsOnClose {
    inner: Arc<dyn crate::channel::ChannelControl>,
    words: String,
}

impl crate::channel::ChannelControl for WordsOnClose {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }

    fn shutdown_write(&self) -> std::io::Result<()> {
        self.inner.shutdown_write()
    }

    fn shutdown_and_wake(&self) -> std::io::Result<()> {
        let _closed = self.inner.shutdown_and_wake();
        Err(std::io::Error::other(format!(
            "closed by peer: {}",
            self.words
        )))
    }
}

/// A half of a channel shared by its reader and its writer; the writes fail with `words`
/// once `failing` is set.
struct SharedHalf {
    channel: Arc<std::sync::Mutex<RawChannel>>,
    failing: Arc<std::sync::atomic::AtomicBool>,
    words: String,
}

impl std::io::Read for SharedHalf {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.channel.lock().expect("channel").read(buf)
    }
}

impl std::io::Write for SharedHalf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(std::io::Error::other(format!(
                "closed by peer: {}",
                self.words
            )));
        }
        std::io::Write::write(&mut *self.channel.lock().expect("channel"), buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut *self.channel.lock().expect("channel"))
    }
}

/// Accepts the attach, after it cancels `cancel` or makes the channel's writes fail.
struct CleanupPolicy {
    step: CleanupStep,
    cancel: AttemptCancel,
    failing: Arc<std::sync::atomic::AtomicBool>,
}

impl DomainPolicy for CleanupPolicy {
    fn accept_attach(&self, _request: &AttachRequest<'_>) -> Result<DomainAccept, DomainReject> {
        match self.step {
            CleanupStep::DomainCancel => self.cancel.cancel(),
            CleanupStep::SuccessAck => self
                .failing
                .store(true, std::sync::atomic::Ordering::SeqCst),
        }
        Ok(DomainAccept::default())
    }

    fn accept_bulk(&self, _request: &BulkRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Ok(DomainAccept::default())
    }
}

/// When the domain callback cancels the attempt, or the success ACK cannot be written, the
/// accepting end closes the channel before it hands it over; a close that fails with the
/// peer's words holding the token this end expects does not get the token into this end's
/// debug events.
#[test]
fn the_words_of_a_close_before_the_handover_are_not_logged() {
    let words = format!("revoked {} {}", hex().to_uppercase(), token_bytes());
    for step in [CleanupStep::DomainCancel, CleanupStep::SuccessAck] {
        let cancel = AttemptCancel::new();
        let failing = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let policy = CleanupPolicy {
            step,
            cancel: cancel.clone(),
            failing: Arc::clone(&failing),
        };
        let config = AcceptConfig::new(key(2), "acceptor-1", Some(token()), Arc::new(policy))
            .expect("instance ID")
            .with_timeouts(timeouts());
        let (transport, listener) = token_pair();
        let dialing = std::thread::spawn(move || {
            let cancel = AttemptCancel::new();
            let conn = transport.connect(&(), &cancel).expect("connect");
            dial_handshake(conn, &dialer(), Holder::Dialer, None, &cancel).map(drop)
        });
        let mut channel = listener.accept().expect("accept");
        let line = read_first_line(
            &mut channel,
            MAX_HANDSHAKE_LINE,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("first line");
        let control = Arc::new(WordsOnClose {
            inner: channel.control(),
            words: words.clone(),
        });
        let kind = channel.kind();
        let shared = Arc::new(std::sync::Mutex::new(channel));
        let half = || SharedHalf {
            channel: Arc::clone(&shared),
            failing: Arc::clone(&failing),
            words: words.clone(),
        };
        let stream = RawChannel::new(Box::new(half()), Box::new(half()), control, kind);
        let events = Events::default();
        let accepted = tracing::subscriber::with_default(events.clone(), || {
            accept_handshake(stream, &line, Vec::new(), &config, &cancel)
        });
        assert!(accepted.is_err(), "{step:?}: {accepted:?}");
        assert_clean(&format!("{step:?} error"), &format!("{accepted:?}"), None);
        assert!(dialing.join().expect("dialer").is_err(), "{step:?}");
        let events = events.0.lock().expect("events").clone();
        let marker = "closing a channel both ways failed";
        assert!(
            events.iter().any(|e| e.contains(marker)),
            "{step:?}: no event with {marker:?} in {events:?}"
        );
        for event in &events {
            assert_clean(&format!("{step:?} event"), event, None);
        }
    }
}

/// A P2P stream whose first line breaks off with an I/O error holding the token this end
/// expects in the peer's words does not get the token into the accepting end's error, the
/// connection's cause or the events.
#[test]
fn a_first_line_that_fails_with_the_peers_words_is_masked() {
    let table = ConnectionTable::new(ConnectionTableConfig::new());
    let config = AcceptConfig::new(key(2), "acceptor-1", Some(token()), Arc::new(AcceptsAll))
        .expect("instance ID")
        .with_timeouts(timeouts())
        .with_connections(table.clone());
    let words = format!("revoked {} {}", hex().to_uppercase(), token_bytes());
    let entry = table.open(NewEntry {
        home: false,
        previous: None,
        parent: None,
        peer: ConnectionPeer::default(),
        path: PathKind::P2pUdp,
        local_side: Side::Acceptor,
        segments: Vec::new(),
        via: Via::Loopback,
        state: ConnectionState::Connecting,
        phase: Some(Phase::Handshake),
        held: false,
        path_fixed: true,
    });
    let reader = std::io::Read::chain(&b"{\"proto\":"[..], ReadsFail(words));
    let stream = RawChannel::new(
        Box::new(reader),
        Box::new(std::io::sink()),
        Arc::new(QuietControl),
        crate::transport::TransportKind::P2p,
    )
    .with_entry(entry.clone());
    let error = accept_p2p_handshake(stream, key(1).id(), 7, &config, &AttemptCancel::new())
        .expect_err("the read fails");
    assert!(matches!(error, HandshakeError::Io(_)), "{error:?}");
    let mut texts = vec![
        ("error", error.to_string()),
        ("error Debug", format!("{error:?}")),
    ];
    let info = table
        .connections()
        .into_iter()
        .find(|info| info.id == entry.id())
        .expect("the entry");
    texts.push(("entry", format!("{info:?}")));
    texts.push(("events", format!("{:?}", table.events())));
    assert!(
        texts[2].1.contains(TOKEN_MASK),
        "the cause shows the masked words: {}",
        texts[2].1
    );
    for (what, text) in &texts {
        assert_clean(what, text, None);
    }
    drop(entry);
}

/// Which step after the success ACK of an attach fails with the credential it sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AfterAck {
    /// The ACK's bytes are all written, its flush fails.
    Flush,
    /// The framing's read timeout cannot be set.
    Framing,
}

/// A channel of the accepting end that reads the bulk credential out of the success ACK it
/// writes, and then fails at `step` with the peer's words holding that credential.
struct AckWatch {
    step: AfterAck,
    inner: Arc<dyn crate::channel::ChannelControl>,
    credential: std::sync::Mutex<Option<String>>,
}

impl AckWatch {
    fn fail(&self, step: AfterAck) -> std::io::Result<()> {
        match self.credential.lock().expect("credential").as_ref() {
            Some(credential) if self.step == step => Err(std::io::Error::other(format!(
                "closed by peer: revoked {}",
                credential.to_uppercase()
            ))),
            _ => Ok(()),
        }
    }
}

impl crate::channel::ChannelControl for AckWatch {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.fail(AfterAck::Framing)?;
        self.inner.set_read_timeout(timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.inner.set_write_timeout(timeout)
    }

    fn shutdown_write(&self) -> std::io::Result<()> {
        self.inner.shutdown_write()
    }

    fn shutdown_and_wake(&self) -> std::io::Result<()> {
        self.inner.shutdown_and_wake()
    }
}

/// The halves of an [`AckWatch`] channel over a shared inner channel.
struct AckHalf {
    channel: Arc<std::sync::Mutex<RawChannel>>,
    watch: Arc<AckWatch>,
}

impl std::io::Read for AckHalf {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.channel.lock().expect("channel").read(buf)
    }
}

impl std::io::Write for AckHalf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        let key = "\"bulk_credential\":\"";
        if let Some(at) = text.find(key) {
            let start = at + key.len();
            let credential = text.get(start..start + 64).expect("the credential's hex");
            *self.watch.credential.lock().expect("credential") = Some(credential.to_string());
        }
        std::io::Write::write(&mut *self.channel.lock().expect("channel"), buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut *self.channel.lock().expect("channel"))?;
        self.watch.fail(AfterAck::Flush)
    }
}

/// The accepting end sends a new bulk credential in the success ACK of an attach. When the
/// ACK's flush or the framing after it fails with the peer's words holding that credential,
/// the accepting end's error (`Display`, `Debug`, sources) and the connection's cause do not
/// show it.
#[test]
fn the_credential_the_success_ack_sent_is_masked_in_a_later_failure() {
    let acceptor = key(2);
    for step in [AfterAck::Flush, AfterAck::Framing] {
        let table = ConnectionTable::new(ConnectionTableConfig::new());
        let config = AcceptConfig::new(key(2), "acceptor-1", Some(token()), Arc::new(AcceptsAll))
            .expect("instance ID")
            .with_timeouts(timeouts())
            .with_connections(table.clone());
        let (transport, listener) = memory_transport();
        let transport = transport.with_auth(DialAuth::P2p {
            remote_id: acceptor.id(),
        });
        let dialing = std::thread::spawn(move || {
            let cancel = AttemptCancel::new();
            let conn = transport.connect(&(), &cancel).expect("connect");
            dial_handshake(conn, &dialer(), Holder::Dialer, None, &cancel).map(drop)
        });
        let channel = listener.accept().expect("accept");
        let watch = Arc::new(AckWatch {
            step,
            inner: channel.control(),
            credential: std::sync::Mutex::new(None),
        });
        let kind = channel.kind();
        let shared = Arc::new(std::sync::Mutex::new(channel));
        let half = || AckHalf {
            channel: Arc::clone(&shared),
            watch: Arc::clone(&watch),
        };
        let entry = table.open(NewEntry {
            home: false,
            previous: None,
            parent: None,
            peer: ConnectionPeer::default(),
            path: PathKind::P2pUdp,
            local_side: Side::Acceptor,
            segments: Vec::new(),
            via: Via::Loopback,
            state: ConnectionState::Connecting,
            phase: Some(Phase::Handshake),
            held: false,
            path_fixed: true,
        });
        let stream = RawChannel::new(
            Box::new(half()),
            Box::new(half()),
            Arc::clone(&watch) as Arc<dyn crate::channel::ChannelControl>,
            kind,
        )
        .with_entry(entry.clone());
        let error = accept_p2p_handshake(stream, key(1).id(), 7, &config, &AttemptCancel::new())
            .expect_err("the step after the ACK fails");
        let _dialed = dialing.join().expect("dialer");
        let credential = watch
            .credential
            .lock()
            .expect("credential")
            .clone()
            .expect("the ACK's credential");
        let expected = format!("closed by peer: revoked {CREDENTIAL_MASK}");
        match &error {
            HandshakeError::Io(e) => assert_eq!(e.to_string(), expected, "{step:?}"),
            other => panic!("{step:?}: expected the I/O error: {other:?}"),
        }
        assert_chain_clean(&format!("{step:?} error"), &error, &credential);
        let (_, cause) = entry.status().expect("an entry");
        let cause = cause.expect("the noted cause");
        assert_eq!(
            cause.to_string(),
            format!("connect_failed: {expected}"),
            "{step:?}"
        );
        for (what, text) in [
            ("error text", error.to_string()),
            ("error Debug", format!("{error:?}")),
            ("cause", format!("{cause:?}")),
            ("entries", format!("{:?}", table.connections())),
            ("events", format!("{:?}", table.events())),
        ] {
            assert_clean(
                &format!("{step:?} {what}"),
                text.as_str(),
                Some(&credential),
            );
        }
        drop(entry);
    }
}

/// Takes one attach link per instance ID, as a consumer that occupies a slot per instance does,
/// and records the instance IDs it took.
#[derive(Default)]
struct OnePerInstance(std::sync::Mutex<Vec<String>>);

impl DomainPolicy for OnePerInstance {
    fn accept_attach(&self, request: &AttachRequest<'_>) -> Result<DomainAccept, DomainReject> {
        let mut taken = self.0.lock().expect("taken");
        let id = request.peer().instance_id().to_string();
        if taken.contains(&id) {
            return Err(DomainReject::new("occupied"));
        }
        taken.push(id);
        Ok(DomainAccept::default())
    }

    fn accept_bulk(&self, _request: &BulkRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Ok(DomainAccept::default())
    }
}

/// Two dialers of one device key with different instance IDs that read the same once the
/// accepting end's token is masked (its hex and its bytes): the domain check and the links
/// tell them apart by the IDs as sent, and only the list shows them masked.
#[test]
fn the_accepting_end_tells_peers_apart_by_the_ids_they_sent() {
    // Loopback TCP: the accepting end lists only the channels it can name an address of.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let table = ConnectionTable::new(ConnectionTableConfig::new());
    let policy = Arc::new(OnePerInstance::default());
    let config = AcceptConfig::new(key(2), "acceptor-1", Some(token()), policy.clone())
        .expect("instance ID")
        .with_timeouts(timeouts())
        .with_connections(table.clone());
    let acceptor = std::thread::spawn(move || {
        let mut links = Vec::new();
        for _ in 0..2 {
            let (stream, _) = listener.accept().expect("accept");
            let mut channel = RawChannel::from_tcp(stream).expect("channel");
            let line = read_first_line(
                &mut channel,
                MAX_HANDSHAKE_LINE,
                Instant::now() + Duration::from_secs(5),
            )
            .expect("first line");
            match accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new()) {
                Ok(Accepted::Link(link)) => links.push(Ok(link)),
                Ok(_) => panic!("an attach link"),
                Err(e) => links.push(Err(e)),
            }
        }
        // The links stay until the list is read: an ended link's entry may leave the list.
        links
    });
    let cancel = AttemptCancel::new();
    let mut dialed = Vec::new();
    for instance_id in [hex(), token_bytes()] {
        let dial = DialConfig::new(key(1), &instance_id)
            .expect("instance ID")
            .with_timeouts(timeouts());
        dialed.push(dial_handshake(
            loopback_connection(addr),
            &dial,
            Holder::Dialer,
            None,
            &cancel,
        ));
    }
    let accepted = acceptor.join().expect("acceptor");
    for result in &dialed {
        assert!(result.is_ok(), "{result:?}");
    }
    let links: Vec<_> = accepted.into_iter().map(|r| r.expect("accepted")).collect();
    let peers: Vec<_> = links.iter().map(|link| link.peer().clone()).collect();
    assert_eq!(
        peers.iter().map(|p| p.instance_id()).collect::<Vec<_>>(),
        [hex(), token_bytes()]
    );
    assert_ne!(peers[0], peers[1]);
    for peer in &peers {
        assert_eq!(peer.shown_instance_id(), TOKEN_MASK);
    }
    assert_eq!(*policy.0.lock().expect("taken"), [hex(), token_bytes()]);
    let infos = table.connections();
    assert_eq!(infos.len(), 2, "{infos:?}");
    for info in &infos {
        assert_eq!(info.peer.instance_id.as_deref(), Some(TOKEN_MASK));
    }
    drop((links, dialed));
}

/// Refuses an attach whose `ext` names more than one target, as tasty does
/// (docs/design/handshake.md: `target` and `target_workspace` exclude each other).
struct OneTarget;

impl DomainPolicy for OneTarget {
    fn accept_attach(&self, request: &AttachRequest<'_>) -> Result<DomainAccept, DomainReject> {
        let ext: Value = serde_json::from_str(request.ext().unwrap_or("{}"))
            .map_err(|_| DomainReject::new("malformed_ext"))?;
        let targets = ["target", "target_workspace", "bulk_workspace"]
            .iter()
            .filter(|key| ext.get(**key).is_some())
            .count();
        if targets > 1 {
            return Err(DomainReject::new("conflicting_targets"));
        }
        Ok(DomainAccept::default())
    }

    fn accept_bulk(&self, _request: &BulkRequest<'_>) -> Result<DomainAccept, DomainReject> {
        Ok(DomainAccept::default())
    }
}

/// An `ext` that names two targets, where the token's bytes span one target and its
/// neighbours: masked, it would name one target only. The domain check sees the `ext` as sent
/// and refuses it.
#[test]
fn the_domain_check_judges_the_ext_as_sent() {
    let bytes = format!(r#"x","target":1,"b":"{}"#, "y".repeat(13));
    assert_eq!(bytes.len(), 32);
    let secret = ConnectionToken::from_str(&crate::hex::encode(bytes.as_bytes())).expect("token");
    let ext = format!(r#"{{"a":"{bytes}","target_workspace":2}}"#);
    let sent: Value = serde_json::from_str(&ext).expect("the ext is JSON");
    assert!(sent.get("target").is_some() && sent.get("target_workspace").is_some());
    let masked: Value =
        serde_json::from_str(&super::Secrets::of_token(Some(&secret)).text(&ext)).expect("JSON");
    assert!(masked.get("target").is_none() && masked.get("target_workspace").is_some());
    let (transport, listener) = memory_transport();
    let transport = transport.with_auth(DialAuth::Token(secret.clone()));
    let config = AcceptConfig::new(key(2), "acceptor-1", Some(secret), Arc::new(OneTarget))
        .expect("instance ID")
        .with_timeouts(timeouts());
    let acceptor = std::thread::spawn(move || {
        let mut channel = listener.accept().expect("accept");
        let line = read_first_line(
            &mut channel,
            MAX_HANDSHAKE_LINE,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("first line");
        accept_handshake(channel, &line, Vec::new(), &config, &AttemptCancel::new()).map(drop)
    });
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&(), &cancel).expect("connect");
    let error = dial_handshake(conn, &dialer(), Holder::Dialer, Some(&ext), &cancel)
        .expect_err("two targets");
    match &error {
        HandshakeError::Rejected {
            reason: RejectReason::Domain,
            ext,
            ..
        } => assert_eq!(
            ext.as_deref().and_then(crate::domain_code).as_deref(),
            Some("conflicting_targets")
        ),
        other => panic!("expected the domain refusal: {other:?}"),
    }
    assert!(acceptor.join().expect("acceptor").is_err());
}

/// The peer's close words, once set: from then on every read and write of the channels
/// [`breakable`] made fails with them.
type CloseWordsSlot = Arc<std::sync::Mutex<Option<String>>>;

/// The halves of one raw channel that pass to it until the peer's close words are set, as a
/// transport that puts the peer's words in its errors as text reads (a P2P stream does not:
/// `tasty-net-p2p` gives a lost QUIC connection's class and code only).
#[derive(Clone)]
struct Breakable {
    inner: Arc<std::sync::Mutex<RawChannel>>,
    words: CloseWordsSlot,
}

impl Breakable {
    fn closed(&self) -> Option<std::io::Error> {
        let words = self.words.lock().expect("words");
        words
            .as_ref()
            .map(|w| std::io::Error::other(format!("closed by peer: {w}")))
    }
}

impl std::io::Read for Breakable {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(closed) = self.closed() {
            return Err(closed);
        }
        self.inner.lock().expect("channel").read(buf)
    }
}

impl std::io::Write for Breakable {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(closed) = self.closed() {
            return Err(closed);
        }
        self.inner.lock().expect("channel").write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(closed) = self.closed() {
            return Err(closed);
        }
        self.inner.lock().expect("channel").flush()
    }
}

/// `channel` with its reads and writes failing once `words` is set.
fn breakable(channel: RawChannel, words: &CloseWordsSlot) -> RawChannel {
    let control = channel.control();
    let kind = channel.kind();
    let halves = Breakable {
        inner: Arc::new(std::sync::Mutex::new(channel)),
        words: Arc::clone(words),
    };
    RawChannel::new(Box::new(halves.clone()), Box::new(halves), control, kind)
}

/// An endpoint whose further channels are [`breakable`] with `words`.
struct BreakableEndpoint {
    inner: crate::transport::Endpoint,
    words: CloseWordsSlot,
}

impl crate::transport::EndpointHandle for BreakableEndpoint {
    fn connect_more(
        &self,
        cancel: &AttemptCancel,
    ) -> Result<RawChannel, crate::transport::ConnectError> {
        self.inner
            .connect_more(cancel)
            .map(|channel| breakable(channel, &self.words))
    }

    fn auth(&self) -> Option<DialAuth> {
        self.inner.auth()
    }
}

/// Timeouts whose heartbeat sends no Ping while a test runs (a Ping that failed first would
/// fail the frame write with its own fixed text).
fn quiet_timeouts() -> LinkTimeouts {
    timeouts().with_read_timeout(Duration::from_secs(60))
}

/// A transport that puts the peer's close words in its errors as text, under an established
/// link with P2P authentication: the peer that closes with this end's secrets in its words
/// (the bulk credential of the link, and on the accepting end the token it expects) does not
/// get them into the read and write errors of the link's ordered channel or of its bulk
/// channel, their `Debug`, text or sources, on either end.
#[test]
fn the_close_words_of_a_peer_are_masked_in_the_errors_of_an_established_channel() {
    let acceptor = key(2);
    let dialer_id = key(1).id();
    let config = AcceptConfig::new(key(2), "acceptor-1", Some(token()), Arc::new(AcceptsAll))
        .expect("instance ID")
        .with_timeouts(quiet_timeouts());
    let (transport, listener) = memory_transport();
    let transport = transport.with_auth(DialAuth::P2p {
        remote_id: acceptor.id(),
    });
    let dialer_words = CloseWordsSlot::default();
    let acceptor_words = CloseWordsSlot::default();
    let accepting = {
        let words = Arc::clone(&acceptor_words);
        std::thread::spawn(move || {
            let cancel = AttemptCancel::new();
            let accept = || {
                let channel = breakable(listener.accept().expect("accept"), &words);
                accept_p2p_handshake(channel, dialer_id, 7, &config, &cancel)
            };
            (accept().expect("the link"), accept().expect("the bulk"))
        })
    };
    let cancel = AttemptCancel::new();
    let conn = transport.connect(&(), &cancel).expect("connect");
    let conn = Connection {
        channel: breakable(conn.channel, &dialer_words),
        endpoint: crate::transport::Endpoint::new(Arc::new(BreakableEndpoint {
            inner: conn.endpoint,
            words: Arc::clone(&dialer_words),
        })),
    };
    let dial = dialer().with_timeouts(quiet_timeouts());
    let mut link = dial_handshake(conn, &dial, Holder::Dialer, None, &cancel).expect("attach");
    let mut bulk = link.open_bulk(None).expect("bulk");
    let (Accepted::Link(mut accepted), Accepted::Bulk(mut accepted_bulk)) =
        accepting.join().expect("acceptor")
    else {
        panic!("expected a link and a bulk channel");
    };
    let credential = bulk_credential_of(&link);
    *dialer_words.lock().expect("words") = Some(format!("revoked {}", credential.to_uppercase()));
    *acceptor_words.lock().expect("words") = Some(format!(
        "revoked {} {}",
        credential.to_uppercase(),
        hex().to_uppercase()
    ));
    let on_dialer = format!("closed by peer: revoked {CREDENTIAL_MASK}");
    let on_acceptor = format!("closed by peer: revoked {CREDENTIAL_MASK} {TOKEN_MASK}");
    let (mut reader, writer) = link.take_ordered().expect("ordered");
    let (mut accepted_reader, accepted_writer) = accepted.take_ordered().expect("ordered");
    for (what, reader, writer, expected) in [
        ("dialer link", &mut reader, &writer, &on_dialer),
        ("dialer bulk", &mut bulk.reader, &bulk.writer, &on_dialer),
        (
            "accepting link",
            &mut accepted_reader,
            &accepted_writer,
            &on_acceptor,
        ),
        (
            "accepting bulk",
            &mut accepted_bulk.reader,
            &accepted_bulk.writer,
            &on_acceptor,
        ),
    ] {
        let read = reader.read_frame().expect_err("the read fails");
        assert_eq!(
            std::error::Error::source(&read).map(ToString::to_string),
            Some(expected.clone()),
            "{what} read"
        );
        assert_chain_clean(what, &read, &credential);
        assert_clean(what, &format!("{reader:?}"), Some(&credential));
        let write = writer
            .write_frame(StreamTag::Data, b"frame")
            .expect_err("the write fails");
        assert_eq!(&write.to_string(), expected, "{what} write");
        assert_chain_clean(what, &write, &credential);
    }
}

/// A control whose ending of the sending direction fails with the peer's `words`, as a
/// transport that puts the peer's words in its errors as text would.
struct ShutsWithWords(String);

impl crate::channel::ChannelControl for ShutsWithWords {
    fn set_read_timeout(&self, _timeout: Option<Duration>) -> std::io::Result<()> {
        Ok(())
    }

    fn set_write_timeout(&self, _timeout: Option<Duration>) -> std::io::Result<()> {
        Ok(())
    }

    fn shutdown_write(&self) -> std::io::Result<()> {
        Err(std::io::Error::other(format!("closed by peer: {}", self.0)))
    }

    fn shutdown_and_wake(&self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A framed channel whose sending direction ends with the peer's close words in its error
/// gets the link's secrets masked in the half close's error, and the debug event of the
/// writer's end shows the error's kind only, not the words.
#[test]
fn the_close_words_at_the_writers_end_are_not_logged() {
    let words = format!("revoked {} {}", hex().to_uppercase(), token_bytes());
    let framed = || {
        RawChannel::new(
            Box::new(std::io::empty()),
            Box::new(std::io::sink()),
            Arc::new(ShutsWithWords(words.clone())),
            crate::transport::TransportKind::P2p,
        )
        .with_secrets(super::Secrets::of_token(Some(&token())))
        .framed(&quiet_timeouts().channel(crate::heartbeat::HeartbeatPolicy::WhenIdle))
        .expect("framed")
    };
    let mut half = framed();
    let error = half.writer.half_close().expect_err("the half close fails");
    assert_eq!(
        error.to_string(),
        format!("closed by peer: revoked {TOKEN_MASK} {TOKEN_MASK}")
    );
    let mut ended = framed();
    drop(ended.reader);
    let events = Events::default();
    let finish = tracing::subscriber::with_default(events.clone(), || ended.writer.finish());
    assert_eq!(finish, crate::channel::Finish::ReaderEnded);
    let events = events.0.lock().expect("events").clone();
    let marker = "half-closing the channel failed";
    assert!(
        events.iter().any(|e| e.contains(marker)),
        "no event with {marker:?} in {events:?}"
    );
    for event in &events {
        assert!(
            !event.contains("revoked"),
            "the event shows the words: {event}"
        );
        assert_clean("event", event, None);
    }
}
