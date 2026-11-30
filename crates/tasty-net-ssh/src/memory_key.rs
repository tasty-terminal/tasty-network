//! Private keys a target holds in memory instead of in files (docs/design/ssh-backends.md
//! "android 요구의 자리" #2 and #13).
//!
//! A [`MemoryKey`] is the only place such a key lives in this crate. Its bytes and passphrase
//! are wiped as soon as the key is decoded, and the decoded key is shared, never copied: a
//! clone of a key (or of the [`crate::SshTarget`] that holds it) points to the same key, and
//! the key is wiped when the last of them goes (`ssh-key` zeroizes a private key when it is
//! dropped). Nothing prints it: `Debug`, the settings query, the connection info and every
//! error show its type and fingerprint only ([`KeyFingerprint`]).

use std::fmt;
#[cfg(feature = "embedded-ssh")]
use std::sync::Arc;

/// The public side of a memory key: all that is shown of it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyFingerprint {
    /// The key type as SSH names it (`ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`, ...).
    pub key_type: String,
    /// The SHA-256 fingerprint of the public key as OpenSSH prints it (`SHA256:...`).
    pub fingerprint: String,
}

impl fmt::Display for KeyFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.key_type, self.fingerprint)
    }
}

/// A private key given as bytes, for the embedded backend
/// ([`crate::SshTarget::memory_keys`]). Cloning shares the key.
#[derive(Clone)]
pub struct MemoryKey {
    #[cfg_attr(not(feature = "embedded-ssh"), allow(dead_code))]
    secret: Secret,
    fingerprint: KeyFingerprint,
}

/// The decoded key. A build without the embedded backend cannot decode one, so it has no
/// value and no [`MemoryKey`] can be made there.
#[cfg(feature = "embedded-ssh")]
#[derive(Clone)]
struct Secret(Arc<russh::keys::PrivateKey>);

#[cfg(not(feature = "embedded-ssh"))]
#[derive(Clone)]
enum Secret {}

/// Why bytes could not become a [`MemoryKey`]. It carries nothing of the bytes or the
/// passphrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemoryKeyError {
    /// The bytes are not text: OpenSSH and PEM private keys are.
    NotText,
    /// The bytes are not a private key OpenSSH reads (the OpenSSH format or PEM), or are
    /// over a limit of `ssh`: more than 128 MiB, or an encrypted key of the OpenSSH format
    /// with more than 2^20 bcrypt rounds. An encrypted PKCS#8 key whose envelope is broken or
    /// whose scrypt parameters are not valid is unreadable whether a passphrase is given or
    /// not.
    Unreadable,
    /// A key format or type OpenSSH does not use without more than the file: a PuTTY key, or
    /// a security key (`sk-*`) that needs its hardware. Also an encrypted PKCS#8 key whose
    /// encryption is not decrypted here: PBES1, an unknown algorithm, or PBKDF2 with
    /// HMAC-SHA1.
    Unsupported,
    /// The key is encrypted and no passphrase was given.
    PassphraseRequired,
    /// The key is encrypted and the passphrase does not decrypt it.
    WrongPassphrase,
}

impl MemoryKeyError {
    /// `not_text`, `unreadable`, `unsupported`, `passphrase_required` or `wrong_passphrase`.
    pub fn name(self) -> &'static str {
        match self {
            Self::NotText => "not_text",
            Self::Unreadable => "unreadable",
            Self::Unsupported => "unsupported",
            Self::PassphraseRequired => "passphrase_required",
            Self::WrongPassphrase => "wrong_passphrase",
        }
    }
}

impl fmt::Display for MemoryKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotText => "The memory key is not text.",
            Self::Unreadable => "The memory key is not an OpenSSH or PEM private key.",
            Self::Unsupported => "The memory key is of a format or type that is not supported.",
            Self::PassphraseRequired => "The memory key is encrypted and needs its passphrase.",
            Self::WrongPassphrase => "The passphrase does not decrypt the memory key.",
        })
    }
}

impl std::error::Error for MemoryKeyError {}

impl MemoryKey {
    /// Decodes `key_bytes`, a private key in the OpenSSH format or PEM (as a key file holds
    /// it), with `passphrase` when it is encrypted. A passphrase for a key that is not
    /// encrypted is not used, as `ssh` does not ask for one. Both arguments are wiped before
    /// this returns, whatever it returns.
    #[cfg(feature = "embedded-ssh")]
    pub fn new(key_bytes: Vec<u8>, passphrase: Option<String>) -> Result<Self, MemoryKeyError> {
        let key_bytes = Wiped(key_bytes);
        let passphrase = passphrase.map(Wiped);
        let key = decode(&key_bytes.0, passphrase.as_ref().map(|p| p.0.as_str()))?;
        let public = key.public_key();
        let fingerprint = KeyFingerprint {
            key_type: public.algorithm().as_str().to_string(),
            fingerprint: public.fingerprint(russh::keys::HashAlg::Sha256).to_string(),
        };
        Ok(Self {
            secret: Secret(Arc::new(key)),
            fingerprint,
        })
    }

    /// The key's type and fingerprint.
    pub fn fingerprint(&self) -> &KeyFingerprint {
        &self.fingerprint
    }

    /// The decoded key, shared (for signing).
    #[cfg(feature = "embedded-ssh")]
    pub(crate) fn private_key(&self) -> Arc<russh::keys::PrivateKey> {
        Arc::clone(&self.secret.0)
    }

    /// The public key.
    #[cfg(feature = "embedded-ssh")]
    pub(crate) fn public_key(&self) -> &russh::keys::PublicKey {
        self.secret.0.public_key()
    }

    /// A handle that tells whether the decoded key is still held anywhere.
    #[cfg(all(test, feature = "embedded-ssh"))]
    pub(crate) fn watch(&self) -> std::sync::Weak<russh::keys::PrivateKey> {
        Arc::downgrade(&self.secret.0)
    }
}

/// Two memory keys are equal when their public keys are.
impl PartialEq for MemoryKey {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
    }
}

impl Eq for MemoryKey {}

impl fmt::Debug for MemoryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryKey")
            .field("key_type", &self.fingerprint.key_type)
            .field("fingerprint", &self.fingerprint.fingerprint)
            .finish()
    }
}

/// The door of a target's memory keys, before they are resolved, cloned or shown: more
/// than `ssh` takes identities (`SSH_MAX_IDENTITY_FILES`, a memory key counts as a `-i`
/// file) end here with the refusal the resolution gives for the same target
/// (`tasty-net-ssh-config` `CommandLine::MemoryIdentity`). Each public entry point that takes
/// a target passes it once, as its first step: before a configuration file is read, a backend
/// is chosen or the target is cloned.
pub(crate) fn count_limit(target: &crate::SshTarget) -> Result<(), crate::SshBackendError> {
    let max = tasty_net_ssh_config::options::MAX_IDENTITY_FILES;
    if target.memory_keys.len() <= max {
        return Ok(());
    }
    Err(crate::SshBackendError::ConfigRefused {
        refusal: Box::new(crate::inspect::RefusalNote {
            kind: "config_error",
            keyword: None,
            origin: Some("target".into()),
            message: format!("Too many identity files specified (max {max})"),
        }),
        notes: Vec::new(),
    })
}

/// A buffer wiped when it goes.
#[cfg(feature = "embedded-ssh")]
struct Wiped<T: zeroize::Zeroize>(T);

#[cfg(feature = "embedded-ssh")]
impl<T: zeroize::Zeroize> Drop for Wiped<T> {
    fn drop(&mut self) {
        self.0.zeroize();
        #[cfg(test)]
        tests::WIPES.with(|w| w.set(w.get() + 1));
    }
}

/// `SSHBUF_SIZE_MAX` (`sshbuf.h:39`): the most `ssh` reads of a key file (`sshbuf_load_fd`,
/// `sshbuf-io.c:34`-`:77`), so the most bytes a memory key may have.
#[cfg(feature = "embedded-ssh")]
const MAX_KEY_BYTES: usize = 0x0800_0000;

/// `MAX_KDF_ROUNDS` (`sshkey.c:76`): the most bcrypt rounds `ssh` runs for an encrypted key
/// of the OpenSSH format (`sshkey.c:3134`).
#[cfg(feature = "embedded-ssh")]
const MAX_KDF_ROUNDS: u32 = 1 << 20;

/// The bytes of a scrypt block for each unit of `r` (`scrypt` 0.12.0 `src/lib.rs:115`,
/// `r128 = r * 128`): the work buffer of a cost `N` is `N * r * 128` bytes.
#[cfg(feature = "embedded-ssh")]
const SCRYPT_BLOCK_BYTES: u128 = 128;

/// The PEM boundaries `russh` reads (`russh` `keys/format/mod.rs` `decode_secret_key`).
#[cfg(feature = "embedded-ssh")]
const OPENSSH_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
#[cfg(feature = "embedded-ssh")]
const PKCS8_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
#[cfg(feature = "embedded-ssh")]
const SEC1_BEGIN: &str = "-----BEGIN EC PRIVATE KEY-----";
#[cfg(feature = "embedded-ssh")]
const PEM_END: &str = "-----END ";

/// How the key text is framed.
#[cfg(feature = "embedded-ssh")]
enum Framing {
    /// The OpenSSH format: its body, decoded.
    Openssh(Wiped<Vec<u8>>),
    /// PKCS#8 or SEC1: its body, decoded, and whether it is encrypted.
    Pkcs8(Wiped<Vec<u8>>, bool),
    /// PKCS#1 RSA, plain or with a `DEK-Info` line, or no framing `russh` knows: `russh`
    /// reads the text itself.
    Other,
}

/// The body between the first boundary of the OpenSSH format or PKCS#8 and the `-----END `
/// line, decoded, read line by line as `russh` reads it (a line of base64 characters is body,
/// another line is skipped). Both the gathered base64 and the decoded body live in [`Wiped`]
/// buffers sized once, so they are not moved while they grow.
#[cfg(feature = "embedded-ssh")]
fn framing(text: &str) -> Result<Framing, MemoryKeyError> {
    use base64::Engine as _;
    let mut lines = text.lines();
    let encrypted = loop {
        match lines.next() {
            None => return Ok(Framing::Other),
            Some(OPENSSH_BEGIN) => break None,
            Some(crate::embedded::session::PKCS8_ENCRYPTED_HEADER) => break Some(true),
            Some(PKCS8_BEGIN | SEC1_BEGIN) => break Some(false),
            Some(_) => {}
        }
    };
    let mut body = Wiped(String::with_capacity(text.len()));
    for l in lines {
        if l.starts_with(PEM_END) {
            break;
        }
        if l.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/+=".contains(&b))
        {
            body.0.push_str(l);
        }
    }
    let mut der = Wiped(vec![0; base64::decoded_len_estimate(body.0.len())]);
    let len = base64::engine::general_purpose::STANDARD
        .decode_slice(body.0.as_bytes(), &mut der.0)
        .map_err(|_| MemoryKeyError::Unreadable)?;
    der.0.truncate(len);
    Ok(match encrypted {
        None => Framing::Openssh(der),
        Some(encrypted) => Framing::Pkcs8(der, encrypted),
    })
}

/// [`MemoryKey::new`] without the wiping of its arguments: the key text read the way a key
/// file is read (`embedded/session.rs` `load_key`), with the limits of `ssh`
/// ([`MAX_KEY_BYTES`], [`MAX_KDF_ROUNDS`]). The OpenSSH format is decoded by `ssh-key` and
/// PKCS#8 by `russh` from the [`Wiped`] body; what those crates and `russh`'s reading of
/// PKCS#1 keep unwiped is in docs/design/ssh-backends.md "메모리 키".
#[cfg(feature = "embedded-ssh")]
fn decode(
    bytes: &[u8],
    passphrase: Option<&str>,
) -> Result<russh::keys::PrivateKey, MemoryKeyError> {
    use crate::embedded::session::PPK_HEADER;
    use russh::keys::Algorithm;
    use russh::keys::ssh_key::Kdf;
    if bytes.len() > MAX_KEY_BYTES {
        return Err(MemoryKeyError::Unreadable);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| MemoryKeyError::NotText)?;
    if text.trim_start().starts_with(PPK_HEADER) {
        return Err(MemoryKeyError::Unsupported);
    }
    let key = match framing(text)? {
        Framing::Openssh(der) => {
            let key = russh::keys::PrivateKey::from_bytes(&der.0)
                .map_err(|_| MemoryKeyError::Unreadable)?;
            if !key.is_encrypted() {
                key
            } else {
                if let Kdf::Bcrypt { rounds, .. } = key.kdf()
                    && *rounds > MAX_KDF_ROUNDS
                {
                    return Err(MemoryKeyError::Unreadable);
                }
                let passphrase = passphrase.ok_or(MemoryKeyError::PassphraseRequired)?;
                key.decrypt(passphrase)
                    .map_err(|_| MemoryKeyError::WrongPassphrase)?
            }
        }
        Framing::Pkcs8(der, false) => russh::keys::pkcs8::decode_pkcs8(&der.0, None)
            .map_err(|_| MemoryKeyError::Unreadable)?,
        Framing::Pkcs8(der, true) => {
            pkcs8_envelope(&der.0)?;
            let passphrase = passphrase.ok_or(MemoryKeyError::PassphraseRequired)?;
            russh::keys::pkcs8::decode_pkcs8(&der.0, Some(passphrase.as_bytes()))
                .map_err(|_| MemoryKeyError::WrongPassphrase)?
        }
        Framing::Other => match russh::keys::decode_secret_key(text, None) {
            Ok(key) => key,
            Err(russh::keys::Error::KeyIsEncrypted) => {
                let passphrase = passphrase.ok_or(MemoryKeyError::PassphraseRequired)?;
                russh::keys::decode_secret_key(text, Some(passphrase))
                    .map_err(|_| MemoryKeyError::WrongPassphrase)?
            }
            Err(_) => return Err(MemoryKeyError::Unreadable),
        },
    };
    if matches!(
        key.algorithm(),
        Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256
    ) {
        return Err(MemoryKeyError::Unsupported);
    }
    Ok(key)
}

/// Reads the envelope of an encrypted PKCS#8 key before its passphrase is used, so a broken
/// envelope or an encryption this crate does not decrypt is told apart from a wrong
/// passphrase, and a value `pkcs5` would panic on never reaches it: `pkcs5` 0.8.1 takes the
/// log2 of the scrypt cost before it checks it (`src/pbes2/kdf.rs:507`-`:515`), which a cost
/// of 0 underflows. The PBKDF2 iteration count and the scrypt cost have no upper bound
/// (docs/design/ssh-backends.md "메모리 키").
#[cfg(feature = "embedded-ssh")]
fn pkcs8_envelope(der: &[u8]) -> Result<(), MemoryKeyError> {
    use pkcs8::der::Decode as _;
    use pkcs8::pkcs5::EncryptionScheme;
    use pkcs8::pkcs5::pbes2::{Kdf, Pbkdf2Prf};
    let info = pkcs8::EncryptedPrivateKeyInfoRef::from_der(der).map_err(|e| match e.kind() {
        pkcs8::der::ErrorKind::OidUnknown { .. } => MemoryKeyError::Unsupported,
        _ => MemoryKeyError::Unreadable,
    })?;
    let EncryptionScheme::Pbes2(params) = &info.encryption_algorithm else {
        return Err(MemoryKeyError::Unsupported);
    };
    if params
        .kdf
        .key_length()
        .is_some_and(|len| usize::from(len) != params.encryption.key_size())
    {
        return Err(MemoryKeyError::Unreadable);
    }
    match &params.kdf {
        Kdf::Pbkdf2(pbkdf2) if pbkdf2.prf == Pbkdf2Prf::HmacWithSha1 => {
            Err(MemoryKeyError::Unsupported)
        }
        Kdf::Scrypt(scrypt) => {
            // A power of two, so the log2 `pkcs5` takes is exact; then the limits of `scrypt`.
            if !scrypt.cost_parameter.is_power_of_two()
                || pkcs8::pkcs5::scrypt::Params::try_from(scrypt).is_err()
                || !scrypt_buffer_fits(scrypt)
            {
                return Err(MemoryKeyError::Unreadable);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Whether the work buffer of `scrypt` (`N * r * 128` bytes, `scrypt` 0.12.0 `src/lib.rs:117`,
/// made at `:133`) can be a `Vec`: `scrypt` checks only that its length fits `usize`
/// (`src/params.rs:68`-`:83`), and a `Vec` of more than `isize::MAX` bytes panics before it
/// allocates. Whether that much memory is there is not asked: the cost has no upper bound
/// (docs/design/ssh-backends.md "메모리 키").
#[cfg(feature = "embedded-ssh")]
fn scrypt_buffer_fits(scrypt: &pkcs8::pkcs5::pbes2::ScryptParams) -> bool {
    let n = u128::from(scrypt.cost_parameter);
    let r = u128::from(scrypt.block_size);
    u128::try_from(isize::MAX).is_ok_and(|max| n * r * SCRYPT_BLOCK_BYTES <= max)
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "embedded-ssh")]
    thread_local! {
        /// How many [`super::Wiped`] buffers this thread wiped.
        pub(super) static WIPES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[cfg(feature = "embedded-ssh")]
    mod embedded {
        use super::super::*;
        use super::WIPES;
        use crate::embedded::test_server::client_key;
        use russh::keys::ssh_key::{Cipher, Kdf, LineEnding};

        fn openssh_text(key: &russh::keys::PrivateKey) -> Vec<u8> {
            key.to_openssh(LineEnding::LF)
                .expect("encode")
                .as_bytes()
                .to_vec()
        }

        const SALT: [u8; 16] = [1; 16];
        const ROUNDS: u32 = 2;

        fn encrypted_key(passphrase: &str) -> russh::keys::PrivateKey {
            client_key()
                .encrypt_with(
                    Cipher::Aes256Ctr,
                    Kdf::Bcrypt {
                        salt: SALT.to_vec(),
                        rounds: ROUNDS,
                    },
                    7,
                    passphrase,
                )
                .expect("encrypt")
        }

        fn encrypted_text(passphrase: &str) -> Vec<u8> {
            openssh_text(&encrypted_key(passphrase))
        }

        /// [`encrypted_text`] whose KDF options say `rounds`: encrypted with [`ROUNDS`], then
        /// the count after the salt rewritten (running bcrypt that many rounds here would
        /// take hours).
        fn encrypted_with_rounds(passphrase: &str, rounds: u32) -> Vec<u8> {
            let mut bytes = encrypted_key(passphrase)
                .to_bytes()
                .expect("encode")
                .to_vec();
            let mut was = SALT.to_vec();
            was.extend(ROUNDS.to_be_bytes());
            let at = bytes
                .windows(was.len())
                .position(|w| w == was.as_slice())
                .expect("the KDF options");
            bytes[at + SALT.len()..at + was.len()].copy_from_slice(&rounds.to_be_bytes());
            let key = russh::keys::PrivateKey::from_bytes(&bytes).expect("decode");
            assert_eq!(
                key.kdf(),
                &Kdf::Bcrypt {
                    salt: SALT.to_vec(),
                    rounds
                }
            );
            openssh_text(&key)
        }

        /// The buffers [`MemoryKey::new`] wipes: the bytes, the passphrase when given, and the
        /// gathered and the decoded body when the text has a boundary of the OpenSSH format or
        /// PKCS#8.
        fn buffers(passphrase: bool, framed: bool) -> usize {
            1 + usize::from(passphrase) + 2 * usize::from(framed)
        }

        fn wipes_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
            let before = WIPES.with(std::cell::Cell::get);
            let out = f();
            (out, WIPES.with(std::cell::Cell::get) - before)
        }

        #[test]
        fn a_plain_and_an_encrypted_key_give_the_same_fingerprint() {
            let (plain, wiped) = wipes_of(|| MemoryKey::new(openssh_text(&client_key()), None));
            let plain = plain.expect("plain key");
            assert_eq!(
                wiped,
                buffers(false, true),
                "the bytes and the body are wiped"
            );
            let (encrypted, wiped) =
                wipes_of(|| MemoryKey::new(encrypted_text("secret"), Some("secret".into())));
            let encrypted = encrypted.expect("encrypted key");
            assert_eq!(
                wiped,
                buffers(true, true),
                "the bytes, the body and the passphrase are wiped"
            );
            assert_eq!(plain, encrypted);
            let public = client_key().public_key().clone();
            assert_eq!(
                plain.fingerprint(),
                &KeyFingerprint {
                    key_type: "ssh-ed25519".into(),
                    fingerprint: public.fingerprint(russh::keys::HashAlg::Sha256).to_string(),
                }
            );
            // A passphrase given for a plain key is not needed, and is wiped too.
            let (again, wiped) =
                wipes_of(|| MemoryKey::new(openssh_text(&client_key()), Some("x".into())));
            assert_eq!(again.expect("plain key"), plain);
            assert_eq!(wiped, buffers(true, true));
        }

        #[test]
        fn a_pem_key_with_its_passphrase_is_read() {
            let mut pem = Vec::new();
            russh::keys::encode_pkcs8_pem_encrypted(&client_key(), b"secret", 2, &mut pem)
                .expect("encode");
            assert_eq!(
                MemoryKey::new(pem.clone(), None),
                Err(MemoryKeyError::PassphraseRequired)
            );
            assert_eq!(
                MemoryKey::new(pem.clone(), Some("wrong".into())),
                Err(MemoryKeyError::WrongPassphrase)
            );
            let (key, wiped) = wipes_of(|| MemoryKey::new(pem, Some("secret".into())));
            let key = key.expect("pem key");
            assert_eq!(wiped, buffers(true, true));
            let mut plain = Vec::new();
            russh::keys::encode_pkcs8_pem(&client_key(), &mut plain).expect("encode");
            let (same, wiped) = wipes_of(|| MemoryKey::new(plain, None));
            assert_eq!(same.expect("plain pem key"), key);
            assert_eq!(wiped, buffers(false, true));
            assert_eq!(
                key,
                MemoryKey::new(openssh_text(&client_key()), None).expect("plain")
            );
        }

        /// An encrypted PKCS#8 text of `der`, its base64 on one line.
        fn encrypted_pkcs8_text(der: &[u8]) -> Vec<u8> {
            use base64::Engine as _;
            format!(
                "{}\n{}\n-----END ENCRYPTED PRIVATE KEY-----\n",
                crate::embedded::session::PKCS8_ENCRYPTED_HEADER,
                base64::engine::general_purpose::STANDARD.encode(der)
            )
            .into_bytes()
        }

        /// The envelope of an encrypted PKCS#8 key with `kdf` and AES-256-CBC around bytes
        /// that are no key.
        fn envelope(kdf: pkcs8::pkcs5::pbes2::Kdf) -> Vec<u8> {
            use pkcs8::der::Encode as _;
            use pkcs8::pkcs5::pbes2::{EncryptionScheme, Parameters};
            pkcs8::EncryptedPrivateKeyInfoRef {
                encryption_algorithm: pkcs8::pkcs5::EncryptionScheme::Pbes2(Parameters {
                    kdf,
                    encryption: EncryptionScheme::Aes256Cbc { iv: SALT },
                }),
                encrypted_data: pkcs8::der::asn1::OctetStringRef::new(&SALT).expect("data"),
            }
            .to_der()
            .expect("encode")
        }

        fn scrypt_kdf(cost: u64) -> pkcs8::pkcs5::pbes2::Kdf {
            use pkcs8::pkcs5::pbes2::{Kdf, Salt, ScryptParams};
            Kdf::Scrypt(ScryptParams {
                salt: Salt::new(SALT).expect("salt"),
                cost_parameter: cost,
                block_size: 8,
                parallelization: 1,
                key_length: None,
            })
        }

        /// The envelope of an encrypted PKCS#8 key is read before its passphrase is used: a
        /// broken one, scrypt parameters that are not valid (a cost of 0 panics in `pkcs5`, a
        /// work buffer over `isize::MAX` bytes panics in `scrypt`) and an encryption not
        /// decrypted here end the same with a passphrase or without.
        #[test]
        fn an_encrypted_pkcs8_envelope_is_read_before_the_passphrase() {
            use pkcs8::pkcs5::pbes2::{Kdf, Pbkdf2Params, Pbkdf2Prf, Salt};
            let broken = encrypted_pkcs8_text(&[0x30, 0x03, 0x02, 0x01]);
            let sha1 = Kdf::Pbkdf2(Pbkdf2Params {
                salt: Salt::new(SALT).expect("salt"),
                iteration_count: ROUNDS,
                key_length: None,
                prf: Pbkdf2Prf::HmacWithSha1,
            });
            let cases = [
                (broken, MemoryKeyError::Unreadable),
                (
                    encrypted_pkcs8_text(&envelope(scrypt_kdf(0))),
                    MemoryKeyError::Unreadable,
                ),
                (
                    encrypted_pkcs8_text(&envelope(scrypt_kdf(3))),
                    MemoryKeyError::Unreadable,
                ),
                // `scrypt` takes it (2^63 bytes fit `usize`), but no `Vec` is that long.
                (
                    encrypted_pkcs8_text(&envelope(scrypt_kdf(1 << 53))),
                    MemoryKeyError::Unreadable,
                ),
                (
                    encrypted_pkcs8_text(&envelope(sha1)),
                    MemoryKeyError::Unsupported,
                ),
            ];
            for (text, error) in cases {
                for passphrase in [None, Some("secret".to_string())] {
                    let given = passphrase.is_some();
                    let (out, wiped) = wipes_of(|| MemoryKey::new(text.clone(), passphrase));
                    assert_eq!(out, Err(error), "passphrase given: {given}");
                    assert_eq!(wiped, buffers(given, true));
                }
            }
            // The control: a valid scrypt envelope gets to the passphrase, which does not
            // decrypt bytes that are no key.
            let valid = encrypted_pkcs8_text(&envelope(scrypt_kdf(2)));
            assert_eq!(
                MemoryKey::new(valid.clone(), None),
                Err(MemoryKeyError::PassphraseRequired)
            );
            assert_eq!(
                MemoryKey::new(valid, Some("secret".into())),
                Err(MemoryKeyError::WrongPassphrase)
            );
        }

        #[test]
        fn bad_input_is_refused_and_still_wiped() {
            let cases: [(Vec<u8>, Option<String>, MemoryKeyError, bool); 6] = [
                (vec![0xff, 0xfe, 0x00], None, MemoryKeyError::NotText, false),
                (
                    b"not a key".to_vec(),
                    None,
                    MemoryKeyError::Unreadable,
                    false,
                ),
                (
                    b"PuTTY-User-Key-File-3: ssh-ed25519\n".to_vec(),
                    None,
                    MemoryKeyError::Unsupported,
                    false,
                ),
                (
                    encrypted_text("secret"),
                    None,
                    MemoryKeyError::PassphraseRequired,
                    true,
                ),
                (
                    encrypted_text("secret"),
                    Some("wrong".into()),
                    MemoryKeyError::WrongPassphrase,
                    true,
                ),
                (
                    format!("{OPENSSH_BEGIN}\n!!\nAAAA====\n{PEM_END}").into_bytes(),
                    None,
                    MemoryKeyError::Unreadable,
                    true,
                ),
            ];
            for (bytes, passphrase, want, framed) in cases {
                let given = buffers(passphrase.is_some(), framed);
                let (got, wiped) = wipes_of(|| MemoryKey::new(bytes, passphrase));
                assert_eq!(got, Err(want));
                assert_eq!(wiped, given, "{want:?}: every buffer is wiped");
                // The error says nothing of the input.
                assert!(!want.to_string().contains("secret"));
            }
        }

        #[test]
        fn input_over_the_limits_of_ssh_is_refused_at_once() {
            // One byte over SSHBUF_SIZE_MAX: refused before it is read as text.
            let (got, wiped) = wipes_of(|| MemoryKey::new(vec![b'A'; MAX_KEY_BYTES + 1], None));
            assert_eq!(got, Err(MemoryKeyError::Unreadable));
            assert_eq!(wiped, buffers(false, false));
            // One round over MAX_KDF_ROUNDS: refused before bcrypt runs, so at once and with
            // the passphrase too.
            let over = encrypted_with_rounds("secret", MAX_KDF_ROUNDS + 1);
            let started = std::time::Instant::now();
            let (got, wiped) = wipes_of(|| MemoryKey::new(over, Some("secret".into())));
            assert_eq!(got, Err(MemoryKeyError::Unreadable));
            assert_eq!(wiped, buffers(true, true));
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "{:?}",
                started.elapsed()
            );
        }

        #[test]
        fn debug_shows_the_fingerprint_only() {
            let text = openssh_text(&client_key());
            let body: String = String::from_utf8(text.clone())
                .expect("text")
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect();
            let key = MemoryKey::new(text, None).expect("key");
            let shown = format!("{key:?} {key:#?}");
            assert!(shown.contains(&key.fingerprint().fingerprint), "{shown}");
            for piece in body.as_bytes().chunks(16) {
                let piece = std::str::from_utf8(piece).expect("base64");
                assert!(!shown.contains(piece), "{shown}");
            }
        }

        #[test]
        fn clones_share_one_key_that_goes_with_the_last() {
            let key = MemoryKey::new(openssh_text(&client_key()), None).expect("key");
            let watch = key.watch();
            let copy = key.clone();
            assert!(Arc::ptr_eq(&key.private_key(), &copy.private_key()));
            drop(key);
            assert!(watch.upgrade().is_some(), "the clone holds it");
            drop(copy);
            assert!(watch.upgrade().is_none(), "the last one dropped it");
        }
    }
}
