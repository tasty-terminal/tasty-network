//! The invitation: a binary payload as a text a QR code holds in its alphanumeric mode
//! (docs/design/pairing.md "초대").

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use tasty_net_identity::DeviceId;

use crate::base32;
use crate::error::{InvalidServer, InvitationError};

const PREFIX: &str = "TASTY-PAIR:";
const VERSION: u8 = 1;
/// The server asks for an access credential.
const FLAG_CREDENTIAL: u8 = 1;
pub(crate) const SECRET_LEN: usize = 16;
const CHECK_LEN: usize = 4;
const ID_LEN: usize = 32;
/// The longest server host in bytes, the longest DNS name.
const HOST_MAX_BYTES: usize = 253;
/// The longest label of a DNS name.
const LABEL_MAX_BYTES: usize = 63;
/// The bit of an extension tag that says a reader must know the extension.
const CRITICAL: u8 = 0x80;

/// A rendezvous server as an invitation and a [`crate::PairedPeer`] name it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingServer {
    host: String,
    port: u16,
    key: DeviceId,
    credential_required: bool,
}

impl PairingServer {
    /// The server at `host` (a DNS name, an IPv4 or an IPv6 address without brackets and zone)
    /// and UDP port `port`, with the public key `key`. `credential_required`: its access policy
    /// asks for a credential, which each device gets for itself.
    pub fn new(
        host: impl Into<String>,
        port: u16,
        key: DeviceId,
        credential_required: bool,
    ) -> Result<Self, InvalidServer> {
        let host = host.into();
        if port == u16::MIN || !is_host(&host) {
            return Err(InvalidServer);
        }
        Ok(PairingServer {
            host,
            port,
            key,
            credential_required,
        })
    }

    /// The DNS name or the address.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The UDP port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The public key.
    pub fn key(&self) -> DeviceId {
        self.key
    }

    /// Whether the server asks for an access credential.
    pub fn credential_required(&self) -> bool {
        self.credential_required
    }
}

fn is_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let label = |l: &str| {
        !l.is_empty()
            && l.len() <= LABEL_MAX_BYTES
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    // A last label of digits only is a mistyped IPv4 address, not a name.
    let numeric_end = host
        .rsplit('.')
        .next()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    host.len() <= HOST_MAX_BYTES && !numeric_end && host.split('.').all(label)
}

/// An invitation to pair with the device that made it. Its text is a secret for as long as it
/// is open; the `Debug` form does not show it.
#[derive(Clone)]
pub struct Invitation {
    host_id: DeviceId,
    server: PairingServer,
    expires: u32,
    secret: [u8; SECRET_LEN],
    /// Every byte, with the check: what the proofs cover.
    payload: Vec<u8>,
}

impl fmt::Debug for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invitation")
            .field("host_id", &self.host_id)
            .field("server", &self.server)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

/// Reads a payload from the front.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], InvitationError> {
        let (head, rest) = self
            .0
            .split_at_checked(n)
            .ok_or(InvitationError::Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], InvitationError> {
        self.take(N)?
            .try_into()
            .map_err(|_| InvitationError::Malformed)
    }

    fn byte(&mut self) -> Result<u8, InvitationError> {
        self.array().map(u8::from_be_bytes)
    }

    fn id(&mut self) -> Result<DeviceId, InvitationError> {
        DeviceId::from_bytes(&self.array::<ID_LEN>()?).map_err(|_| InvitationError::Malformed)
    }

    /// A length byte and that many bytes.
    fn counted(&mut self) -> Result<&'a [u8], InvitationError> {
        let n = self.byte()?;
        self.take(usize::from(n))
    }
}

fn check_of(body: &[u8]) -> [u8; CHECK_LEN] {
    let mut out = [u8::MIN; CHECK_LEN];
    for (o, b) in out.iter_mut().zip(Sha256::digest(body)) {
        *o = b;
    }
    out
}

impl Invitation {
    /// A new invitation of `host_id` that ends at `expires` (Unix seconds), with a secret from
    /// the OS.
    pub(crate) fn issue(
        host_id: DeviceId,
        server: PairingServer,
        expires: u32,
    ) -> io::Result<Self> {
        let mut secret = [u8::MIN; SECRET_LEN];
        getrandom::fill(&mut secret).map_err(|_| io::Error::from(io::ErrorKind::Other))?;
        Ok(Self::build(host_id, server, expires, secret, &[]))
    }

    pub(crate) fn build(
        host_id: DeviceId,
        server: PairingServer,
        expires: u32,
        secret: [u8; SECRET_LEN],
        extensions: &[u8],
    ) -> Self {
        let flags = if server.credential_required {
            FLAG_CREDENTIAL
        } else {
            u8::MIN
        };
        let mut payload = vec![VERSION, flags];
        payload.extend(expires.to_be_bytes());
        payload.extend(host_id.as_bytes());
        payload.extend(server.key.as_bytes());
        payload.extend(secret);
        payload.extend(server.port.to_be_bytes());
        // PairingServer::new bounds the host at 253 bytes.
        payload.push(u8::try_from(server.host.len()).unwrap_or(u8::MAX));
        payload.extend(server.host.bytes());
        payload.extend(extensions);
        payload.extend(check_of(&payload));
        Invitation {
            host_id,
            server,
            expires,
            secret,
            payload,
        }
    }

    /// The text for the QR code. All of it is in the alphanumeric mode of QR codes.
    pub fn encode(&self) -> String {
        format!("{PREFIX}{}", base32::encode(&self.payload))
    }

    /// Read the text of a QR code, in either case and with white space around it. It says
    /// nothing about the time: see [`Invitation::check_fresh`].
    pub fn parse(text: &str) -> Result<Self, InvitationError> {
        let text = text.trim();
        let (prefix, code) = text
            .split_at_checked(PREFIX.len())
            .ok_or(InvitationError::NotAnInvitation)?;
        if !prefix.eq_ignore_ascii_case(PREFIX) {
            return Err(InvitationError::NotAnInvitation);
        }
        let payload = base32::decode(code).ok_or(InvitationError::Corrupt)?;
        let (body, check) = payload
            .split_last_chunk::<CHECK_LEN>()
            .ok_or(InvitationError::Corrupt)?;
        if check_of(body) != *check {
            return Err(InvitationError::Corrupt);
        }
        let mut r = Reader(body);
        let version = r.byte()?;
        if version != VERSION {
            return Err(InvitationError::UnsupportedVersion(version));
        }
        let flags = r.byte()?;
        if flags & !FLAG_CREDENTIAL != u8::MIN {
            return Err(InvitationError::UnsupportedField);
        }
        let expires = u32::from_be_bytes(r.array()?);
        let host_id = r.id()?;
        let key = r.id()?;
        let secret = r.array()?;
        let port = u16::from_be_bytes(r.array()?);
        let host = str::from_utf8(r.counted()?).map_err(|_| InvitationError::Malformed)?;
        let server = PairingServer::new(host, port, key, flags & FLAG_CREDENTIAL != u8::MIN)
            .map_err(|_| InvitationError::Malformed)?;
        while !r.0.is_empty() {
            let tag = r.byte()?;
            r.counted()?;
            // This version knows no extension.
            if tag & CRITICAL != u8::MIN {
                return Err(InvitationError::UnsupportedField);
            }
        }
        Ok(Invitation {
            host_id,
            server,
            expires,
            secret,
            payload,
        })
    }

    /// Whether the invitation is still worth a request at `now_unix`, the time of this device,
    /// whose clock may be ahead by `skew` (`pairing.clock_skew`). The inviting device decides
    /// by its own clock.
    pub fn check_fresh(&self, now_unix: u64, skew: Duration) -> Result<(), InvitationError> {
        if now_unix > u64::from(self.expires).saturating_add(skew.as_secs()) {
            return Err(InvitationError::Expired);
        }
        Ok(())
    }

    /// The device that made the invitation.
    pub fn host_id(&self) -> DeviceId {
        self.host_id
    }

    /// The rendezvous server to meet on.
    pub fn server(&self) -> &PairingServer {
        &self.server
    }

    /// When it ends, in Unix seconds.
    pub fn expires_unix(&self) -> u64 {
        u64::from(self.expires)
    }

    pub(crate) fn secret(&self) -> &[u8; SECRET_LEN] {
        &self.secret
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tasty_net_identity::DeviceKey;

    fn id(n: u8) -> DeviceId {
        DeviceKey::from_seed([n; 32]).id()
    }

    fn server(host: &str) -> PairingServer {
        PairingServer::new(host, 3478, id(9), true).unwrap()
    }

    fn made(host: &str, extensions: &[u8]) -> Invitation {
        Invitation::build(id(1), server(host), 1_800_000_000, [7; 16], extensions)
    }

    /// The text of `body` with the right check.
    fn text_of(body: &[u8]) -> String {
        let mut p = body.to_vec();
        p.extend(check_of(body));
        format!("{PREFIX}{}", base32::encode(&p))
    }

    #[test]
    fn an_invitation_round_trips_in_either_case() {
        let made = made("rendezvous.example.com", &[]);
        for text in [
            made.encode(),
            made.encode().to_lowercase(),
            format!("  {}\n", made.encode()),
        ] {
            let read = Invitation::parse(&text).unwrap();
            assert_eq!(read.host_id(), id(1));
            assert_eq!(*read.server(), server("rendezvous.example.com"));
            assert_eq!(read.expires_unix(), 1_800_000_000);
            assert_eq!(read.secret, [7; 16]);
            assert_eq!(read.payload, made.payload);
        }
        for host in ["192.0.2.7", "2001:db8::1", "localhost"] {
            let read = Invitation::parse(&self::made(host, &[]).encode()).unwrap();
            assert_eq!(read.server().host(), host);
        }
    }

    #[test]
    fn a_server_name_of_24_letters_fits_qr_version_8() {
        let host = "rendezvous.tasty.example";
        assert_eq!(host.len(), 24);
        let text = made(host, &[]).encode();
        assert_eq!(text.len(), 199);
        // The alphanumeric mode of QR codes.
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase() || b" $%*+-./:".contains(&b))
        );
        // The longest name that still fits its 221 letters.
        assert!(made(&"a".repeat(38), &[]).encode().len() <= 221);
        assert!(made(&"a".repeat(39), &[]).encode().len() > 221);
    }

    #[test]
    fn a_changed_letter_is_corrupt() {
        let text = made("r.example", &[]).encode();
        for at in PREFIX.len()..text.len() {
            let mut changed = text.clone().into_bytes();
            changed[at] = if changed[at] == b'A' { b'B' } else { b'A' };
            let changed = String::from_utf8(changed).unwrap();
            assert_eq!(
                Invitation::parse(&changed).unwrap_err(),
                InvitationError::Corrupt,
                "letter {at}"
            );
        }
        for cut in [PREFIX.len(), PREFIX.len() + 3, text.len() - 1] {
            assert_eq!(
                Invitation::parse(&text[..cut]).unwrap_err(),
                InvitationError::Corrupt
            );
        }
    }

    #[test]
    fn other_texts_are_not_invitations() {
        for text in [
            "",
            "TASTY",
            "https://example.com/",
            "tasty-pair-v1:abc",
            "\u{d55c}\u{ae00}\u{d55c}\u{ae00}",
        ] {
            assert_eq!(
                Invitation::parse(text).unwrap_err(),
                InvitationError::NotAnInvitation,
                "{text}"
            );
        }
    }

    #[test]
    fn unknown_versions_flags_and_critical_extensions_are_refused() {
        let made_payload = made("r.example", &[]).payload;
        let body = &made_payload[..made_payload.len() - CHECK_LEN];
        let with = |at: usize, v: u8| {
            let mut b = body.to_vec();
            b[at] = v;
            Invitation::parse(&text_of(&b)).unwrap_err()
        };
        assert_eq!(with(0, 2), InvitationError::UnsupportedVersion(2));
        assert_eq!(with(1, 2), InvitationError::UnsupportedField);
        // An extension that need not be known is skipped and still covered by the payload.
        let extended = made("r.example", &[0x01, 2, 5, 5, 0x7f, 0]);
        let read = Invitation::parse(&extended.encode()).unwrap();
        assert_eq!(read.payload, extended.payload);
        for (extensions, error) in [
            (&[0x81, 0][..], InvitationError::UnsupportedField),
            (&[0x01, 0, 0x80, 1, 9], InvitationError::UnsupportedField),
            (&[0x01], InvitationError::Malformed),
            (&[0x01, 3, 1], InvitationError::Malformed),
        ] {
            let text = made("r.example", extensions).encode();
            assert_eq!(Invitation::parse(&text).unwrap_err(), error);
        }
    }

    #[test]
    fn whole_texts_with_bad_values_are_malformed() {
        let payload = made("r.example", &[]).payload;
        let body = &payload[..payload.len() - CHECK_LEN];
        let port = 2 + 4 + 32 + 32 + 16;
        let mut zero_port = body.to_vec();
        zero_port[port] = 0;
        zero_port[port + 1] = 0;
        let mut long_host = body.to_vec();
        long_host[port + 2] = 200;
        let mut bad_host = body.to_vec();
        bad_host[port + 3] = b' ';
        for b in [&zero_port[..], &long_host, &bad_host, &body[..40]] {
            assert_eq!(
                Invitation::parse(&text_of(b)).unwrap_err(),
                InvitationError::Malformed
            );
        }
    }

    #[test]
    fn a_server_host_is_a_name_or_an_address() {
        for good in ["a", "a.b-c.example", "_x.example", "10.0.0.1", "::1"] {
            assert!(PairingServer::new(good, 1, id(9), false).is_ok(), "{good}");
        }
        let long = format!("{}.example", "a".repeat(64));
        let longer = vec!["a"; 128].join(".");
        for bad in [
            "",
            ".",
            "a..b",
            "a.",
            "-a",
            "a-",
            "a b",
            "a:1",
            "[::1]",
            "fe80::1%eth0",
            "1.2.3.999",
            "\u{d55c}.example",
            &long,
            &longer,
        ] {
            assert_eq!(
                PairingServer::new(bad, 1, id(9), false),
                Err(InvalidServer),
                "{bad}"
            );
        }
        assert_eq!(PairingServer::new("a", 0, id(9), false), Err(InvalidServer));
    }

    #[test]
    fn the_clock_of_the_joiner_has_a_margin() {
        let i = made("r.example", &[]);
        let skew = Duration::from_secs(120);
        assert_eq!(i.check_fresh(1_800_000_120, skew), Ok(()));
        assert_eq!(
            i.check_fresh(1_800_000_121, skew),
            Err(InvitationError::Expired)
        );
    }

    #[test]
    fn debug_hides_the_secret() {
        let shown = format!("{:?}", made("r.example", &[]));
        assert!(!shown.contains("7, 7"), "{shown}");
        assert!(!shown.contains("payload"), "{shown}");
    }
}
