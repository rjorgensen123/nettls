// SPDX-License-Identifier: MIT OR Apache-2.0
//! Sealed envelopes — the carrier as a **blind courier**.
//!
//! The pair secret that unlocks a connection does not sit in cleartext at the
//! party that carries it. It sits as an envelope encrypted to the recipient's
//! public key. The carrier stores and delivers opaque blobs, and can **never**
//! read them — not in memory either.
//!
//! That gives a split which is the whole point:
//!
//! | Party | Has | Can |
//! |---|---|---|
//! | The recipient | `sk` (private key, outside the locked file) | open an envelope — but has none |
//! | portal | the envelopes, in the safe | deliver them — but never read them |
//! | The operator | the password that opens the safe | trigger the delivery |
//!
//! **The recipient has a key that opens nothing. portal has an envelope it
//! cannot read.** Neither is anything alone, and it takes a human to bring
//! them together.
//!
//! ## What the envelope protects, and what it does not
//!
//! The payload is encrypted to the recipient. An eavesdropper gets a blob he
//! cannot open, and an envelope altered on the way does not open. That is what
//! removes the chicken-and-egg at startup — delivery can happen to a module
//! that cannot yet terminate TLS.
//!
//! The envelope has **no sender**. It is sealed with a key made for that one
//! envelope, so anyone who knows the recipient's public key can seal a new
//! one, and an old envelope can be delivered again: it does not say who sealed
//! it or when. Where that matters, it must come from the channel or from the
//! content. In the delivery above it is the content: a secret that does not
//! fit the lock it is meant to open is refused there *(0.11.0: this text used
//! to say a man in the middle could not swap the envelope)*.
//!
//! ## The construction
//!
//! The envelope is krypto's HPKE envelope (RFC 9180, base mode, one-shot): the
//! bytes [`seal`] returns are krypto's `FAFH` envelope, with nothing of this
//! crate's around it *(0.12.0)*. nettls gives it its `info` label, which binds
//! the envelope to this purpose in the key schedule, and no associated data.
//! HPKE binds the recipient's public key into the shared secret itself.
//!
//! The KEM is **X-Wing** by default: ML-KEM-768 with X25519. ML-KEM-768 is
//! designed to stand against a quantum computer, so that an envelope recorded
//! today stays closed to whoever has one later; X25519 still protects it
//! against anyone without one, should ML-KEM-768 fail. An existing X25519 key is used
//! only by choice, with [`RecipientKey::from_private_with`] or
//! [`RecipientKey::from_bytes_with`], [`seal_with`] and `Kem::X25519`, and such
//! an envelope has no protection against a quantum computer. A key opens only
//! envelopes of its own KEM, and nothing is negotiated. The AEAD is
//! AES-256-GCM, the only one krypto's HPKE has.
//!
//! A key that must outlive the process is kept as its private key alone and
//! given to [`RecipientKey::from_private`], which computes the public key
//! *(0.12.0)*, or as both keys, given to [`RecipientKey::from_bytes`], which
//! checks that they belong together. The private key does not say which KEM
//! it is for, so a program that keeps it alone keeps that too, or uses the
//! default throughout.
//!
//! nettls opens an envelope in its own earlier form, magic `NETENV\x01\x00`,
//! with the X25519 key it was sealed to *(0.12.0)*: the sender's
//! ephemeral X25519 key, krypto's HKDF over the shared secret and both public
//! keys, and a krypto blob whose header names its AEAD, AEGIS-256,
//! XChaCha20-Poly1305 or AES-256-GCM. nettls never makes one: what it
//! seals is krypto's HPKE envelope, and an existing X25519 key is sealed to by
//! choice in that form. Such an envelope has the exposure of X25519: one
//! computed recipient key opens it.
//!
//! krypto states that the HPKE operations run on a thread with a stack of
//! 96 KiB in an optimised build and 192 KiB in a debug build. A thread with
//! less may overflow its stack, which ends the process and is not an error
//! nettls can return.

use krypto::SecretBuf;
use krypto::hpke::{self, Aead, Kem};

use crate::error::TlsError;

/// The magic of nettls' own earlier envelope form: such an envelope is opened
/// with the X25519 key it was sealed to, and never made *(0.12.0)*.
const EARLIER_MAGIC: &[u8; 8] = b"NETENV\x01\x00";
/// The HKDF `info` of the earlier form *(0.12.0)*.
const EARLIER_INFO: &[u8] = b"nettls/envelope/v1";
/// The length of an X25519 key, public and private alike.
pub const X25519_LEN: usize = krypto::exchange::X25519_KEY_LEN;
/// The longest envelope in the earlier form [`open`] takes: the magic, the
/// sender's key and krypto's largest blob *(0.12.0)*.
const EARLIER_MAX_LEN: usize = EARLIER_MAGIC.len() + X25519_LEN + crate::KRYPTO_MAX_BLOB_BYTES;
/// The length of an X-Wing public key *(0.12.0)*.
pub const XWING_PUBLIC_LEN: usize = hpke::HPKE_XWING_PUBLIC_LEN;
/// HPKE `info`: purpose separation in krypto's key schedule, so that an
/// envelope made for another purpose with the same key never opens here.
const INFO: &[u8] = b"nettls/envelope/v2";
/// The HPKE associated data: none.
const AAD: &[u8] = b"";

/// A recipient's key pair: the private key, the public key, and the KEM they
/// are for *(0.12.0)*.
///
/// The private part sits **outside** the locked file (§8.7) — it must be
/// readable while the module is still locked. Alone it opens nothing: without
/// the envelope from portal the module gets no further.
pub struct RecipientKey {
    kem: Kem,
    private: SecretBuf,
    public: Vec<u8>,
}

impl std::fmt::Debug for RecipientKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecipientKey([REDACTED])")
    }
}

impl RecipientKey {
    /// An X-Wing key pair from its 32-byte private key and its 1216-byte
    /// public key *(0.12.0)*. **Consumes** the private key — the key lives on
    /// only inside the fence (the secret-types rule (secrets cross APIs only as krypto types): a private key never crosses an API
    /// boundary as `&[u8]`).
    ///
    /// A 32-byte public key is an X25519 key and is refused with
    /// [`TlsError::Params`]: it is used only by choice, with
    /// [`RecipientKey::from_bytes_with`]. Otherwise as `from_bytes_with` with
    /// `Kem::XWing`.
    pub fn from_bytes(private: SecretBuf, public: &[u8]) -> Result<Self, TlsError> {
        if public.len() == X25519_LEN {
            return Err(TlsError::Params(format!(
                "an X25519 public key ({X25519_LEN} bytes) is used only by choice, with \
                 from_bytes_with and the KEM X25519; from_bytes takes an X-Wing key pair, whose \
                 public key is {XWING_PUBLIC_LEN} bytes"
            )));
        }
        Self::from_bytes_with(private, public, Kem::XWing)
    }

    /// A key pair for the named KEM from its private and its public key
    /// *(0.12.0)*. An existing X25519 key is used with `Kem::X25519`: its 32
    /// private bytes and the public key `krypto::exchange::x25519_public`
    /// gives for them.
    ///
    /// The two are checked to belong together: the public key is computed from
    /// the private key, as [`RecipientKey::from_private_with`] does, and
    /// compared with the one given. A public key of the wrong length is
    /// [`TlsError::Params`], refused before the private key is used. Then the
    /// errors are those of `from_private_with`, and a public key that is not
    /// the one computed, a pair that does not belong together, is
    /// [`TlsError::Params`].
    pub fn from_bytes_with(private: SecretBuf, public: &[u8], kem: Kem) -> Result<Self, TlsError> {
        let (_, public_len) = key_lens(kem)?;
        if public.len() != public_len {
            return Err(TlsError::Params(format!(
                "the recipient's public key was not accepted: a public key for {} must be \
                 {public_len} bytes, got {}",
                kem_name(kem),
                public.len()
            )));
        }
        let key = Self::from_private_with(private, kem)?;
        if key.public.as_slice() != public {
            return Err(TlsError::Params(format!(
                "the public key does not belong to the private key: the private key gives \
                 another {} public key",
                kem_name(kem)
            )));
        }
        Ok(key)
    }

    /// An X-Wing key from its 32-byte private key alone *(0.12.0)*: the
    /// 1216-byte public key is computed from it, so a program stores the
    /// private key alone. **Consumes** the private key, as `from_bytes` does.
    /// Otherwise as [`RecipientKey::from_private_with`] with `Kem::XWing`.
    pub fn from_private(private: SecretBuf) -> Result<Self, TlsError> {
        Self::from_private_with(private, Kem::XWing)
    }

    /// A key for the named KEM from its private key alone *(0.12.0)*: krypto's
    /// `hpke_kem_public` computes the public key. An existing X25519 key is
    /// used with `Kem::X25519` and its 32 private bytes.
    ///
    /// The private key does not say which KEM it was made for: both are 32
    /// bytes, and any 32 bytes are a private key of either. Naming another KEM
    /// than the key was made for is therefore not an error: it gives a valid
    /// key of that other KEM, with another public key, which opens nothing
    /// sealed to the first. A program that stores the private key alone stores
    /// which KEM it is for, or uses the default throughout.
    /// [`RecipientKey::from_bytes_with`] detects it: the public key handed in
    /// has the length of the KEM it was made for, 32 bytes for X25519 and 1216
    /// for X-Wing, and one of the other KEM's length is [`TlsError::Params`].
    ///
    /// A private key of the wrong length, and a KEM this crate does not know,
    /// are [`TlsError::Params`]. A public key krypto cannot compute is
    /// [`TlsError::Envelope`], with krypto's text, and so is a computed public
    /// key that does not have the KEM's length.
    pub fn from_private_with(private: SecretBuf, kem: Kem) -> Result<Self, TlsError> {
        let (_, public_len) = key_lens(kem)?;
        let public = hpke::hpke_kem_public(kem, &private).map_err(|e| match e {
            krypto::Error::Format(_) => {
                TlsError::Params(format!("the private key was not accepted: {e}"))
            }
            _ => TlsError::Envelope(format!(
                "the public key could not be computed from the private key: {e}"
            )),
        })?;
        if public.len() != public_len {
            return Err(TlsError::Envelope(format!(
                "the {} public key computed from the private key is {} bytes, not {public_len}",
                kem_name(kem),
                public.len()
            )));
        }
        Ok(Self {
            kem,
            private,
            public,
        })
    }

    /// Draws a new X-Wing pair. Returns `(key, public part)`; the public part
    /// is 1216 bytes *(0.12.0)*.
    pub fn generate() -> Result<(Self, Vec<u8>), TlsError> {
        Self::generate_with(Kem::XWing)
    }

    /// Draws a new pair for the named KEM *(0.12.0)*. Returns `(key, public
    /// part)`. A KEM krypto no longer makes key pairs for is
    /// [`TlsError::Params`]; a random source that does not answer is
    /// [`TlsError::Random`], a private key that cannot be held in locked memory
    /// [`TlsError::LockedMemory`], and any other key generation krypto cannot
    /// carry out [`TlsError::Envelope`], each with krypto's text. A pair whose
    /// keys do not have the KEM's lengths is [`TlsError::Envelope`] too.
    pub fn generate_with(kem: Kem) -> Result<(Self, Vec<u8>), TlsError> {
        let (private_len, public_len) = key_lens(kem)?;
        let (private, public) = hpke::hpke_kem_keypair_with(kem).map_err(|e| match e {
            krypto::Error::Format(_) => {
                TlsError::Params(format!("no key pair is made for this KEM: {e}"))
            }
            krypto::Error::LockedMemory(_) => TlsError::not_held("the new private key", e),
            krypto::Error::RandomSource(_) => TlsError::Random(e.to_string()),
            _ => TlsError::Envelope(format!("key generation failed: {e}")),
        })?;
        if private.len() != private_len || public.len() != public_len {
            return Err(TlsError::Envelope(format!(
                "key generation gave a {}-byte private and a {}-byte public key, not \
                 {private_len} and {public_len}",
                private.len(),
                public.len()
            )));
        }
        Ok((
            Self {
                kem,
                private,
                public: public.clone(),
            },
            public,
        ))
    }

    /// The public part — distributed as a file, same pattern as the signing
    /// keys. It is the public key the pair was made with, or the one the
    /// private key gives *(0.12.0)*.
    pub fn public(&self) -> &[u8] {
        &self.public
    }
}

/// Seals `plaintext` to the recipient's X-Wing public key (1216 bytes)
/// *(0.12.0)*.
///
/// A 32-byte public key is an X25519 key and is refused with
/// [`TlsError::Params`]: an envelope to it has no protection against a quantum
/// computer and is made only by choice, with [`seal_with`] and `Kem::X25519`.
///
/// The sender needs **no** key of its own: the KEM draws one for the envelope
/// alone. That is why portal can make an envelope it cannot open.
///
/// A plaintext over `krypto::MAX_DATA_BYTES`, a public key of another length
/// or one krypto refuses, and a public key whose X25519 part is low-order, are
/// [`TlsError::Params`]. A plaintext, or a secret of the sealing, that cannot
/// be held in locked memory is [`TlsError::LockedMemory`], a random source that
/// does not answer [`TlsError::Random`], and any other seal krypto cannot carry
/// out [`TlsError::Envelope`], each with krypto's text.
pub fn seal(recipient_public: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, TlsError> {
    if recipient_public.len() == X25519_LEN {
        return Err(TlsError::Params(format!(
            "an X25519 public key ({X25519_LEN} bytes) is sealed to only by choice, with \
             seal_with and the KEM X25519; seal makes X-Wing envelopes and takes an X-Wing \
             public key ({XWING_PUBLIC_LEN} bytes)"
        )));
    }
    seal_with(recipient_public, plaintext, Kem::XWing)
}

/// Like [`seal`], but with the KEM named *(0.12.0)*: `Kem::X25519` seals to an
/// existing X25519 public key (32 bytes). The errors are those of `seal`.
pub fn seal_with(recipient_public: &[u8], plaintext: &[u8], kem: Kem) -> Result<Vec<u8>, TlsError> {
    crate::secret::check_len("the plaintext", plaintext.len())?;
    let plaintext = SecretBuf::from_vec(plaintext.to_vec())
        .map_err(|e| TlsError::not_held("the plaintext", e))?;
    seal_held(recipient_public, &plaintext, kem)
}

/// Opens an envelope. **Only** the recipient can.
///
/// *(0.12.0)* The key opens only envelopes of its own KEM. What krypto refuses
/// as no envelope or the wrong one, not starting with `FAFH`, over
/// `krypto::hpke::MAX_HPKE_ENVELOPE_BYTES`, or naming another KEM than the
/// key's, is [`TlsError::Envelope`] with krypto's text. An envelope that is not
/// sealed to this key, or was altered, cut short, made longer than the limit for
/// the KEM it names or given an unknown version or algorithm past its magic, is
/// [`TlsError::ProofInvalid`]. A secret of the opening, its content included,
/// that cannot be held in locked memory is [`TlsError::LockedMemory`].
///
/// *(0.12.0)* An envelope in nettls' own earlier form, told by its magic
/// `NETENV\x01\x00`, is opened as that form was: the sender's X25519 key, an
/// HKDF bound to both public keys, and a krypto blob, whose header names its
/// AEAD. Only an X25519 key opens it; another key is [`TlsError::Envelope`],
/// and so is such an envelope shorter than its magic and the sender's key, or
/// longer than those and krypto's largest blob, before the key is used, and a
/// blob krypto refuses as no blob. A sender's key that would force a
/// predictable shared secret, and a blob that is not sealed to this key or was
/// altered, are [`TlsError::ProofInvalid`].
pub fn open(key: &RecipientKey, envelope: &[u8]) -> Result<SecretBuf, TlsError> {
    if envelope.starts_with(EARLIER_MAGIC) {
        return open_earlier(key, envelope);
    }
    hpke::hpke_open_with(key.kem, Aead::Aes256Gcm, &key.private, INFO, AAD, envelope).map_err(|e| {
        match e {
            krypto::Error::Hardening(_) | krypto::Error::LockedMemory(_) => {
                TlsError::not_held("a secret of the opening", e)
            }
            krypto::Error::Format(_) => {
                TlsError::Envelope(format!("the envelope was not accepted: {e}"))
            }
            _ => TlsError::ProofInvalid(
                "could not open the envelope — it is not sealed to this key, \
                 or it was altered"
                    .into(),
            ),
        }
    })
}

/// Opens `envelope`, in nettls' own earlier form, with `key` *(0.12.0)*. The
/// form: the 8-byte magic, the sender's 32-byte X25519 key, then a krypto
/// blob sealed with the key [`earlier_key`] derives.
fn open_earlier(key: &RecipientKey, envelope: &[u8]) -> Result<SecretBuf, TlsError> {
    if key.kem != Kem::X25519 {
        let this = match key.kem {
            Kem::XWing => "an X-Wing key",
            _ => "not an X25519 key",
        };
        return Err(TlsError::Envelope(format!(
            "this envelope is in nettls' own earlier form (magic NETENV), sealed to an X25519 \
             key; this key is {this} and does not open it"
        )));
    }
    let header = EARLIER_MAGIC.len() + X25519_LEN;
    if envelope.len() < header {
        return Err(TlsError::Envelope(format!(
            "the envelope in nettls' own earlier form is {} bytes, shorter than its magic and the \
             sender's {X25519_LEN}-byte key",
            envelope.len()
        )));
    }
    if envelope.len() > EARLIER_MAX_LEN {
        return Err(TlsError::Envelope(format!(
            "the envelope in nettls' own earlier form is {} bytes, over the bound of \
             {EARLIER_MAX_LEN} (magic, the sender's key and krypto's largest blob)",
            envelope.len()
        )));
    }
    let sender = &envelope[EARLIER_MAGIC.len()..header];
    let blob = &envelope[header..];
    let shared = krypto::exchange::x25519_shared(&key.private, sender).map_err(|e| match e {
        krypto::Error::Hardening(_) | krypto::Error::LockedMemory(_) => {
            TlsError::not_held("the shared secret", e)
        }
        _ => TlsError::ProofInvalid(
            "the ephemeral key in the envelope is invalid — the envelope is malformed or \
             manipulated"
                .into(),
        ),
    })?;
    let derived = earlier_key(&shared, sender, &key.public)?;
    krypto::open(&derived, blob).map_err(|e| match e {
        krypto::Error::Hardening(_) | krypto::Error::LockedMemory(_) => {
            TlsError::not_held("the opened content", e)
        }
        krypto::Error::Format(_) => {
            TlsError::Envelope(format!("the envelope was not accepted: {e}"))
        }
        _ => TlsError::ProofInvalid(
            "could not open the envelope — it is not sealed to this key, or it was altered".into(),
        ),
    })
}

/// The AEAD key of an envelope in the earlier form *(0.12.0)*: krypto's HKDF
/// over the shared secret followed by the sender's and the recipient's public
/// key, under [`EARLIER_INFO`], with the sender's key as the salt. Binding both
/// keys keeps a swapped sender key from deriving another key than the one
/// sealed with.
///
/// The key material is built in place in locked memory *(0.12.0)*. Key
/// material, or a derived key, that cannot be held in locked memory is
/// [`TlsError::LockedMemory`]; a derivation krypto refuses for another reason
/// is [`TlsError::Envelope`].
fn earlier_key(
    shared: &SecretBuf,
    sender: &[u8],
    recipient: &[u8],
) -> Result<krypto::DerivedKey, TlsError> {
    let material =
        shared.expose(|s| crate::secret::joined("the key material", &[s, sender, recipient]))?;
    let root = krypto::MasterKey::from_bytes(material)
        .map_err(|e| TlsError::Envelope(format!("could not build the key root: {e}")))?;
    root.derive(EARLIER_INFO, sender)
        .map_err(earlier_key_failed)
}

/// The error for a derivation of [`earlier_key`] that krypto refuses
/// *(0.12.0)*: memory that cannot be locked for the key is
/// [`TlsError::LockedMemory`], any other refusal [`TlsError::Envelope`].
fn earlier_key_failed(e: krypto::Error) -> TlsError {
    match e {
        krypto::Error::Hardening(_) | krypto::Error::LockedMemory(_) => {
            TlsError::not_held("the AEAD key of the envelope", e)
        }
        _ => TlsError::Envelope(format!("key derivation failed: {e}")),
    }
}

/// The private and the public key length of `kem`, as krypto states them. A
/// KEM this crate does not know is [`TlsError::Params`].
fn key_lens(kem: Kem) -> Result<(usize, usize), TlsError> {
    match kem {
        Kem::XWing => Ok((hpke::HPKE_XWING_SECRET_LEN, XWING_PUBLIC_LEN)),
        Kem::X25519 => Ok((X25519_LEN, X25519_LEN)),
        other => Err(TlsError::Params(format!(
            "nettls does not know the KEM {other:?}"
        ))),
    }
}

/// The name of `kem` in messages.
fn kem_name(kem: Kem) -> &'static str {
    match kem {
        Kem::XWing => "X-Wing",
        Kem::X25519 => "X25519",
        _ => "this KEM",
    }
}

/// The seal of [`seal_with`], on a plaintext already in locked memory.
fn seal_held(
    recipient_public: &[u8],
    plaintext: &SecretBuf,
    kem: Kem,
) -> Result<Vec<u8>, TlsError> {
    hpke::hpke_seal_with(kem, Aead::Aes256Gcm, recipient_public, INFO, AAD, plaintext).map_err(
        |e| match e {
            krypto::Error::Format(_) => {
                TlsError::Params(format!("the recipient's public key was not accepted: {e}"))
            }
            krypto::Error::Auth => TlsError::Params(
                "the recipient's public key is invalid (its X25519 part would force a \
                 predictable shared secret) — no envelope is made for it"
                    .into(),
            ),
            krypto::Error::LockedMemory(_) => TlsError::not_held("a secret of the sealing", e),
            krypto::Error::RandomSource(_) => TlsError::Random(e.to_string()),
            _ => TlsError::Envelope(format!("sealing failed: {e}")),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An existing X25519 key from fixed bytes, used by choice.
    fn x25519_key() -> (RecipientKey, Vec<u8>) {
        let private = SecretBuf::from_vec(vec![0x42; X25519_LEN]).unwrap();
        let public = krypto::exchange::x25519_public(&private).unwrap().to_vec();
        let key = RecipientKey::from_bytes_with(private, &public, Kem::X25519).unwrap();
        (key, public)
    }

    /// The `kem_id` an envelope's header names.
    fn kem_id(envelope: &[u8]) -> u16 {
        u16::from_be_bytes([envelope[5], envelope[6]])
    }

    #[test]
    fn roundtrip() {
        let (n, public) = RecipientKey::generate().unwrap();
        assert_eq!(public.len(), XWING_PUBLIC_LEN);
        assert_eq!(n.public(), &public[..]);
        let k = seal(&public, b"pair-secret").unwrap();
        assert_eq!(&k[..4], b"FAFH");
        assert_eq!(kem_id(&k), hpke::HPKE_KEM_XWING_ID);
        let out = open(&n, &k).unwrap();
        out.expose(|b| assert_eq!(b, b"pair-secret"));
    }

    #[test]
    fn the_courier_cannot_read_what_he_carries() {
        // The whole point: whoever SEALS has no key and cannot open.
        let (recipient, public) = RecipientKey::generate().unwrap();
        let (courier, _) = RecipientKey::generate().unwrap();
        let k = seal(&public, b"secret").unwrap();
        assert!(
            open(&courier, &k).is_err(),
            "the courier could open the envelope he carries"
        );
        open(&recipient, &k).expect("the recipient must be able to");
    }

    #[test]
    fn altered_ciphertext_is_rejected() {
        let (n, public) = RecipientKey::generate().unwrap();
        let mut k = seal(&public, b"secret").unwrap();
        let last = k.len() - 1;
        k[last] ^= 0x01;
        let err = open(&n, &k).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
    }

    #[test]
    fn same_plaintext_gives_different_envelopes() {
        // A fresh encapsulation per sealing.
        let (_n, public) = RecipientKey::generate().unwrap();
        assert_ne!(seal(&public, b"x").unwrap(), seal(&public, b"x").unwrap());
    }

    #[test]
    fn seal_refuses_an_x25519_key_and_names_the_choice() {
        let err = seal(&[0x09; X25519_LEN], b"x").unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(format!("{err}").contains("only by choice"), "{err}");
        assert!(format!("{err}").contains("seal_with"), "{err}");
    }

    #[test]
    fn an_existing_x25519_key_still_works_by_choice() {
        // The fixed private bytes and the public key krypto's key agreement
        // gives for them are accepted as a pair for the X25519 KEM.
        let (key, public) = x25519_key();
        assert_eq!(key.public(), &public[..]);
        let k = seal_with(&public, b"pair-secret", Kem::X25519).unwrap();
        assert_eq!(kem_id(&k), hpke::HPKE_KEM_X25519_ID);
        open(&key, &k)
            .unwrap()
            .expose(|b| assert_eq!(b, b"pair-secret"));
    }

    #[test]
    fn a_key_does_not_open_an_envelope_of_another_kem() {
        let (x25519, _) = x25519_key();
        let (_, xwing_public) = RecipientKey::generate().unwrap();
        let k = seal(&xwing_public, b"x").unwrap();
        let err = open(&x25519, &k).unwrap_err();
        assert!(matches!(err, TlsError::Envelope(_)), "{err:?}");
        assert!(format!("{err}").contains("X-Wing"), "{err}");
    }

    /// The envelopes in the earlier form that the released code made, one per
    /// AEAD, from `testvectors/envelope-earlier.json`: the X25519 key they are
    /// sealed to, their plaintext, and the envelopes.
    fn earlier_vectors() -> (RecipientKey, Vec<u8>, Vec<Vec<u8>>) {
        let (private, public, plaintext, envelopes) = earlier_vector_bytes();
        let private = SecretBuf::from_vec(private).unwrap();
        let key = RecipientKey::from_bytes_with(private, &public, Kem::X25519).unwrap();
        (key, plaintext, envelopes)
    }

    /// The same file as bytes: the X25519 private and public key, the
    /// plaintext, and the envelopes.
    fn earlier_vector_bytes() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<Vec<u8>>) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testvectors/envelope-earlier.json");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let hex = |value: &serde_json::Value| krypto::hex::decode(value.as_str().unwrap()).unwrap();
        let envelopes = v["envelopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| hex(&e["hex"]))
            .collect();
        (
            hex(&v["x25519_private_hex"]),
            hex(&v["x25519_public_hex"]),
            hex(&v["plaintext_hex"]),
            envelopes,
        )
    }

    #[test]
    fn the_envelopes_of_the_earlier_form_open_with_their_x25519_key() {
        // One per AEAD the blob header can name: AEGIS-256 (1),
        // XChaCha20-Poly1305 (2) and AES-256-GCM (3).
        let (key, plaintext, envelopes) = earlier_vectors();
        let mut aeads: Vec<u8> = envelopes
            .iter()
            .map(|e| e[EARLIER_MAGIC.len() + 32 + 5])
            .collect();
        aeads.sort_unstable();
        assert_eq!(aeads, [1, 2, 3]);
        for envelope in &envelopes {
            assert!(envelope.starts_with(EARLIER_MAGIC));
            open(&key, envelope)
                .unwrap()
                .expose(|b| assert_eq!(b, &plaintext[..]));
        }
    }

    #[test]
    fn an_envelope_in_the_earlier_form_is_refused_by_an_x_wing_key() {
        let (_, _, envelopes) = earlier_vectors();
        let (xwing, _) = RecipientKey::generate().unwrap();
        let err = open(&xwing, &envelopes[0]).unwrap_err();
        assert!(matches!(err, TlsError::Envelope(_)), "{err:?}");
        assert!(
            format!("{err}").contains(
                "this envelope is in nettls' own earlier form (magic NETENV), sealed to an X25519 \
                 key; this key is an X-Wing key and does not open it"
            ),
            "{err}"
        );
    }

    #[test]
    fn an_earlier_envelope_altered_or_for_another_key_is_proof_invalid() {
        let (key, _, envelopes) = earlier_vectors();
        let mut altered = envelopes[0].clone();
        let last = altered.len() - 1;
        altered[last] ^= 0x01;
        let (other, _) = x25519_key();
        for err in [
            open(&key, &altered).unwrap_err(),
            open(&other, &envelopes[0]).unwrap_err(),
        ] {
            assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
            assert!(
                format!("{err}").contains("it is not sealed to this key, or it was altered"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_low_order_sender_key_in_an_earlier_envelope_is_proof_invalid() {
        let (key, _, envelopes) = earlier_vectors();
        let mut envelope = envelopes[0].clone();
        envelope[EARLIER_MAGIC.len()..EARLIER_MAGIC.len() + X25519_LEN].fill(0);
        let err = open(&key, &envelope).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(format!("{err}").contains("ephemeral key"), "{err}");
    }

    #[test]
    fn an_earlier_key_that_cannot_be_held_is_locked_memory_and_another_refusal_envelope() {
        let err = earlier_key_failed(krypto::Error::LockedMemory("mlock refused".into()));
        assert!(
            matches!(&err, TlsError::LockedMemory(s)
                if s.starts_with("the AEAD key of the envelope")),
            "{err:?}"
        );
        let err = earlier_key_failed(krypto::Error::Format("empty info".into()));
        assert!(
            matches!(&err, TlsError::Envelope(s) if s.starts_with("key derivation failed")),
            "{err:?}"
        );
    }

    #[test]
    fn a_plaintext_over_krypto_limit_is_refused_as_lock_with_refuses_it() {
        // The same class and text as `lockbox::lock_with` gives for it, whose
        // test makes an input of this size too.
        let large = vec![0u8; krypto::MAX_DATA_BYTES + 1];
        let (_, public) = x25519_key();
        let err = seal_with(&public, &large, Kem::X25519).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        let password = krypto::SecretString::from_string("secret".into()).unwrap();
        let locked =
            crate::lockbox::lock_with(&password, &large, krypto::Alg::Aegis256).unwrap_err();
        assert_eq!(err.to_string(), locked.to_string());
    }

    #[test]
    fn an_earlier_envelope_cut_short_too_long_or_without_a_blob_is_envelope() {
        let (key, _, envelopes) = earlier_vectors();
        let header = EARLIER_MAGIC.len() + X25519_LEN;
        let mut too_long = envelopes[0][..header].to_vec();
        too_long.resize(EARLIER_MAX_LEN + 1, 0);
        let mut no_blob = envelopes[0][..header].to_vec();
        no_blob.extend_from_slice(b"not a krypto blob");
        for (envelope, text) in [
            (
                &envelopes[0][..header - 1],
                "is 39 bytes, shorter than its magic and the sender's 32-byte key",
            ),
            (
                &too_long[..],
                "(magic, the sender's key and krypto's largest blob)",
            ),
            (&no_blob[..], "the envelope was not accepted"),
        ] {
            let err = open(&key, envelope).unwrap_err();
            assert!(matches!(err, TlsError::Envelope(_)), "{err:?}");
            assert!(format!("{err}").contains(text), "{err}");
        }
    }

    #[test]
    fn an_envelope_cut_short_past_the_magic_is_proof_invalid() {
        // An envelope cut short past krypto's magic does not authenticate.
        let (key, public) = x25519_key();
        let err = open(&key, b"FAFH\x01").unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        let k = seal_with(&public, b"pair-secret", Kem::X25519).unwrap();
        for len in [hpke::HPKE_HEADER_LEN, k.len() / 2, k.len() - 1] {
            let err = open(&key, &k[..len]).unwrap_err();
            assert!(matches!(err, TlsError::ProofInvalid(_)), "{len}: {err:?}");
        }
    }

    #[test]
    fn an_envelope_whose_ephemeral_key_is_replaced_is_proof_invalid() {
        // The sender's key (`enc`) of an X25519 envelope replaced, here by all
        // zeros. The refusal of a low-order point is krypto's, tested there.
        let (key, public) = x25519_key();
        let mut k = seal_with(&public, b"x", Kem::X25519).unwrap();
        let enc = hpke::HPKE_HEADER_LEN..hpke::HPKE_HEADER_LEN + hpke::HPKE_X25519_ENC_LEN;
        k[enc].fill(0);
        let err = open(&key, &k).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
    }

    #[test]
    fn low_order_recipient_key_is_rejected_at_sealing() {
        // The all-zero point is the canonical low-order case — an envelope
        // "sealed" to it would have a predictable key, so it is never made.
        let err = seal_with(&[0u8; X25519_LEN], b"x", Kem::X25519).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
    }

    #[test]
    fn wrong_format_says_it_is_the_format() {
        let (n, _) = x25519_key();
        let err = open(&n, b"this is quite definitely not an envelope at all").unwrap_err();
        assert!(matches!(err, TlsError::Envelope(_)), "{err:?}");
        assert!(
            format!("{err}").contains("not a krypto HPKE envelope"),
            "{err}"
        );
    }

    #[test]
    fn an_envelope_over_krypto_limit_is_refused_by_size() {
        // Not a wrong key, so not `ProofInvalid`.
        let (n, _) = x25519_key();
        let mut envelope = b"FAFH".to_vec();
        envelope.resize(hpke::MAX_HPKE_ENVELOPE_BYTES + 1, 0);
        let err = open(&n, &envelope).unwrap_err();
        assert!(matches!(err, TlsError::Envelope(_)), "{err:?}");
        assert!(
            format!("{err}").contains(&envelope.len().to_string()),
            "{err}"
        );
    }

    #[test]
    fn an_envelope_over_the_limit_for_its_kem_is_proof_invalid() {
        // Within krypto's largest envelope, but longer than any X25519
        // envelope: krypto answers it as an altered envelope.
        let (key, public) = x25519_key();
        let mut envelope = seal_with(&public, b"x", Kem::X25519).unwrap();
        envelope.resize(hpke::MAX_HPKE_ENVELOPE_BYTES, 0);
        let err = open(&key, &envelope).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
    }

    #[test]
    fn a_new_private_key_that_cannot_be_held_is_locked_memory() {
        // Not `Envelope`. The test runs its own binary again with a memlock
        // limit of zero, so the new private key cannot be locked. Skipped where
        // no memlock limit binds, as in the lockbox tests.
        if !crate::lockbox::tests::memlock_limit_binds() {
            eprintln!("skipped: CAP_IPC_LOCK is set, so no memlock limit binds this process");
            return;
        }
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(r#"ulimit -S -l 0 && exec "$0" "$1" --exact --ignored"#)
            .arg(std::env::current_exe().unwrap())
            .arg("envelope::tests::generate_without_locked_memory")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    #[ignore = "run by a_new_private_key_that_cannot_be_held_is_locked_memory, under a memlock limit of zero"]
    fn generate_without_locked_memory() {
        let err = RecipientKey::generate().unwrap_err();
        assert!(
            matches!(&err, TlsError::LockedMemory(s) if s.starts_with("the new private key")),
            "{err:?}"
        );
    }

    #[test]
    fn wrong_key_lengths_are_rejected() {
        let short = SecretBuf::from_vec(vec![0x42; 16]).unwrap();
        let (_, public) = x25519_key();
        let err = RecipientKey::from_bytes_with(short, &public, Kem::X25519).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        let err = seal(&[0x09; 31], b"x").unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        // 0.12.0: the message names the lengths and carries no key bytes.
        let short = SecretBuf::from_vec(vec![0x42; 16]).unwrap();
        let err = RecipientKey::from_private(short).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            format!("{err}").contains("a private key for X-Wing must be 32 bytes, got 16"),
            "{err}"
        );
        assert!(!format!("{err}").contains("4242"), "{err}");
        let private = SecretBuf::from_vec(vec![0x42; X25519_LEN]).unwrap();
        let err = RecipientKey::from_bytes(private, &[0x09; 31]).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            format!("{err}").contains("must be 1216 bytes, got 31"),
            "{err}"
        );
    }

    #[test]
    fn a_private_and_a_public_key_that_do_not_belong_together_are_refused() {
        // 0.12.0: for both KEMs; the public key the private key gives is
        // compared with the one handed in.
        let (_, public) = RecipientKey::generate().unwrap();
        let other = SecretBuf::from_vec(vec![0x07; hpke::HPKE_XWING_SECRET_LEN]).unwrap();
        let err = RecipientKey::from_bytes(other, &public).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(format!("{err}").contains("does not belong"), "{err}");
        let (_, public) = RecipientKey::generate_with(Kem::X25519).unwrap();
        let other = SecretBuf::from_vec(vec![0x07; X25519_LEN]).unwrap();
        let err = RecipientKey::from_bytes_with(other, &public, Kem::X25519).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(format!("{err}").contains("does not belong"), "{err}");
    }

    #[test]
    fn from_private_gives_the_public_key_of_the_pair_and_opens_what_is_sealed_to_it() {
        let (private, public) = hpke::hpke_kem_keypair().unwrap();
        let key = RecipientKey::from_private(private).unwrap();
        assert_eq!(key.public(), &public[..]);
        let k = seal(&public, b"pair-secret").unwrap();
        open(&key, &k)
            .unwrap()
            .expose(|b| assert_eq!(b, b"pair-secret"));
    }

    #[test]
    fn from_private_with_x25519_gives_the_x25519_public_key_and_opens_both_forms() {
        let (private, public, plaintext, envelopes) = earlier_vector_bytes();
        let computed =
            krypto::exchange::x25519_public(&SecretBuf::from_vec(private.clone()).unwrap())
                .unwrap();
        let key =
            RecipientKey::from_private_with(SecretBuf::from_vec(private).unwrap(), Kem::X25519)
                .unwrap();
        assert_eq!(key.public(), &computed[..]);
        assert_eq!(key.public(), &public[..]);
        for envelope in &envelopes {
            assert!(envelope.starts_with(EARLIER_MAGIC));
            open(&key, envelope)
                .unwrap()
                .expose(|b| assert_eq!(b, &plaintext[..]));
        }
        let k = seal_with(&public, b"pair-secret", Kem::X25519).unwrap();
        open(&key, &k)
            .unwrap()
            .expose(|b| assert_eq!(b, b"pair-secret"));
    }

    #[test]
    fn the_same_private_bytes_named_as_the_other_kem_give_another_public_key() {
        // The documented limit: the private key does not say its KEM. The
        // bytes of an X25519 key, named as X-Wing, make a working X-Wing key
        // whose public key is another one, down to its X25519 part.
        let first = RecipientKey::from_private_with(
            SecretBuf::from_vec(vec![0x42; 32]).unwrap(),
            Kem::X25519,
        )
        .unwrap();
        let other =
            RecipientKey::from_private(SecretBuf::from_vec(vec![0x42; 32]).unwrap()).unwrap();
        assert_eq!(first.public().len(), X25519_LEN);
        assert_eq!(other.public().len(), XWING_PUBLIC_LEN);
        assert_ne!(
            &other.public()[XWING_PUBLIC_LEN - X25519_LEN..],
            first.public()
        );
        let k = seal(other.public(), b"x").unwrap();
        open(&other, &k).unwrap().expose(|b| assert_eq!(b, b"x"));
        let k = seal_with(first.public(), b"x", Kem::X25519).unwrap();
        let err = open(&other, &k).unwrap_err();
        assert!(matches!(err, TlsError::Envelope(_)), "{err:?}");
    }

    #[test]
    fn the_right_public_key_in_another_encoding_or_an_unusable_one_does_not_belong() {
        // The public key must be the bytes the private key gives, not a key
        // that decodes to the same point.
        let private = || SecretBuf::from_vec(vec![0x42; X25519_LEN]).unwrap();
        let right = krypto::exchange::x25519_public(&private()).unwrap();
        let mut top_bit = right;
        top_bit[31] |= 0x80;
        assert_ne!(top_bit, right);
        for public in [top_bit, [0u8; X25519_LEN], [0xff; X25519_LEN]] {
            let err = RecipientKey::from_bytes_with(private(), &public, Kem::X25519).unwrap_err();
            assert!(matches!(err, TlsError::Params(_)), "{err:?}");
            assert!(format!("{err}").contains("does not belong"), "{err}");
        }
        let (secret, mut public) = hpke::hpke_kem_keypair().unwrap();
        public[XWING_PUBLIC_LEN - 1] |= 0x80;
        let err = RecipientKey::from_bytes(secret, &public).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(format!("{err}").contains("does not belong"), "{err}");
    }

    #[test]
    fn from_bytes_refuses_an_x25519_public_key_and_names_the_choice() {
        let private = SecretBuf::from_vec(vec![0x42; X25519_LEN]).unwrap();
        let err = RecipientKey::from_bytes(private, &[0x09; X25519_LEN]).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(format!("{err}").contains("only by choice"), "{err}");
        assert!(format!("{err}").contains("from_bytes_with"), "{err}");
    }

    #[test]
    fn the_key_is_redacted_in_debug() {
        // What matters is that no key bytes come out — not what the redaction
        // looks like. (The first draft checked that the string contained no
        // `[`, which `[REDACTED]` obviously does.)
        let private = SecretBuf::from_vec(vec![0xAB; X25519_LEN]).unwrap();
        let public = krypto::exchange::x25519_public(&private).unwrap();
        let n = RecipientKey::from_bytes_with(private, &public, Kem::X25519).unwrap();
        let d = format!("{n:?}");
        assert!(d.contains("REDACTED"), "{d}");
        assert!(!d.contains("171"), "key bytes in Debug: {d}");
        assert!(!d.to_lowercase().contains("ab"), "key bytes in Debug: {d}");
    }

    #[test]
    fn an_x_wing_roundtrip_runs_on_a_256_kib_thread_stack() {
        // krypto states 192 KiB for the HPKE operations in a debug build; the
        // test profile is one. 0.12.0: a key from its private key alone, and
        // one whose pair is checked, are the same key, made on this stack too.
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                let (n, public) = RecipientKey::generate().unwrap();
                let k = seal(&public, b"x").unwrap();
                open(&n, &k).unwrap().expose(|b| assert_eq!(b, b"x"));

                let (private, public) = hpke::hpke_kem_keypair().unwrap();
                let pair =
                    RecipientKey::from_bytes(crate::secret::copy(&private).unwrap(), &public)
                        .unwrap();
                let alone = RecipientKey::from_private(private).unwrap();
                assert_eq!(alone.public(), pair.public());
                let k = seal(&public, b"x").unwrap();
                open(&alone, &k).unwrap().expose(|b| assert_eq!(b, b"x"));
                open(&pair, &k).unwrap().expose(|b| assert_eq!(b, b"x"));
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
