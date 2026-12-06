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
//! only by choice, with [`RecipientKey::from_bytes_with`], [`seal_with`] and
//! `Kem::X25519`, and such an envelope has no protection against a quantum
//! computer. A key opens only envelopes of its own KEM, and nothing is
//! negotiated. The AEAD is AES-256-GCM, the only one krypto's HPKE has.
//!
//! krypto states that the HPKE operations run on a thread with a stack of
//! 96 KiB in an optimised build and 192 KiB in a debug build. A thread with
//! less may overflow its stack, which ends the process and is not an error
//! nettls can return.

use krypto::SecretBuf;
use krypto::hpke::{self, Aead, Kem};

use crate::error::TlsError;

/// The magic of nettls' own earlier envelope form. It is only recognised, so
/// that such an envelope is refused with a message that says what it is.
const EARLIER_MAGIC: &[u8; 8] = b"NETENV\x01\x00";
/// The length of an X25519 key, public and private alike.
pub const X25519_LEN: usize = krypto::exchange::X25519_KEY_LEN;
/// The length of an X-Wing public key *(0.12.0)*.
pub const XWING_PUBLIC_LEN: usize = hpke::HPKE_XWING_PUBLIC_LEN;
/// HPKE `info`: purpose separation in krypto's key schedule, so that an
/// envelope made for another purpose with the same key never opens here.
const INFO: &[u8] = b"nettls/envelope/v2";
/// The HPKE associated data: none.
const AAD: &[u8] = b"";
/// What the check that a private and a public key belong together seals and
/// opens again.
const KEY_PAIR_PROBE: &[u8] = b"nettls/envelope/key-pair-check";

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
    /// The two are checked to belong together: a probe is sealed to the public
    /// key and opened with the private key. A key of the wrong length, a
    /// public key krypto refuses or whose X25519 part is low-order, and a pair
    /// that does not belong together, are [`TlsError::Params`]. A probe or a
    /// secret of the check that cannot be held in locked memory is
    /// [`TlsError::LockedMemory`], and a seal krypto cannot carry out is
    /// [`TlsError::Envelope`], with krypto's text.
    pub fn from_bytes_with(private: SecretBuf, public: &[u8], kem: Kem) -> Result<Self, TlsError> {
        let probe = SecretBuf::from_vec(KEY_PAIR_PROBE.to_vec())
            .map_err(|e| TlsError::not_held("the probe of the key-pair check", e))?;
        let sealed = seal_held(public, &probe, kem)?;
        let opened = hpke::hpke_open_with(kem, Aead::Aes256Gcm, &private, INFO, AAD, &sealed)
            .map_err(|e| match e {
                krypto::Error::Hardening(_) => {
                    TlsError::not_held("a secret of the key-pair check", e)
                }
                krypto::Error::Format(_) => {
                    TlsError::Params(format!("the private key was not accepted: {e}"))
                }
                _ => TlsError::Params(
                    "the public key does not belong to the private key: an envelope sealed to \
                     the public key does not open with the private key"
                        .into(),
                ),
            })?;
        if !opened.expose(|b| b == KEY_PAIR_PROBE) {
            return Err(TlsError::Envelope(
                "the key-pair check opened other content than it sealed".into(),
            ));
        }
        Ok(Self {
            kem,
            private,
            public: public.to_vec(),
        })
    }

    /// Draws a new X-Wing pair. Returns `(key, public part)`; the public part
    /// is 1216 bytes *(0.12.0)*.
    pub fn generate() -> Result<(Self, Vec<u8>), TlsError> {
        Self::generate_with(Kem::XWing)
    }

    /// Draws a new pair for the named KEM *(0.12.0)*. Returns `(key, public
    /// part)`. A KEM krypto no longer makes key pairs for is
    /// [`TlsError::Params`]; a key generation krypto cannot carry out is
    /// [`TlsError::Envelope`], with krypto's text, which names what failed:
    /// krypto gives a failed random source and locked memory that cannot be had
    /// as one class, so nettls claims neither. A pair whose keys do not have the
    /// KEM's lengths is [`TlsError::Envelope`] too.
    pub fn generate_with(kem: Kem) -> Result<(Self, Vec<u8>), TlsError> {
        let (private_len, public_len) = key_lens(kem)?;
        let (private, public) = hpke::hpke_kem_keypair_with(kem).map_err(|e| match e {
            krypto::Error::Format(_) => {
                TlsError::Params(format!("no key pair is made for this KEM: {e}"))
            }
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
    /// keys. It is the public key the pair was made or given with.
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
/// [`TlsError::Params`]. A plaintext that cannot be held in locked memory is
/// [`TlsError::LockedMemory`], and a seal krypto cannot carry out is
/// [`TlsError::Envelope`], with krypto's text, which names what failed: krypto
/// gives a failed random source and locked memory that cannot be had as one
/// class, so nettls claims neither.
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
    let plaintext = SecretBuf::from_vec(plaintext.to_vec())
        .map_err(|e| TlsError::not_held("the plaintext", e))?;
    seal_held(recipient_public, &plaintext, kem)
}

/// Opens an envelope. **Only** the recipient can.
///
/// *(0.12.0)* The key opens only envelopes of its own KEM. An envelope in
/// nettls' own earlier form (magic `NETENV`) is not opened and is
/// [`TlsError::Envelope`]; so is what krypto refuses as no envelope or the
/// wrong one: not starting with `FAFH`, too long, or naming another KEM than
/// the key's, with krypto's text. An envelope that is not sealed to this key,
/// or was altered, cut short or given an unknown version or algorithm past its
/// magic, is [`TlsError::ProofInvalid`]. A secret of the opening, its content
/// included, that cannot be held in locked memory is
/// [`TlsError::LockedMemory`].
pub fn open(key: &RecipientKey, envelope: &[u8]) -> Result<SecretBuf, TlsError> {
    if envelope.starts_with(EARLIER_MAGIC) {
        return Err(TlsError::Envelope(
            "this is an envelope in nettls' own earlier form (magic NETENV), which nettls does \
             not open; the content must be sealed again"
                .into(),
        ));
    }
    hpke::hpke_open_with(key.kem, Aead::Aes256Gcm, &key.private, INFO, AAD, envelope).map_err(|e| {
        match e {
            krypto::Error::Hardening(_) => TlsError::not_held("a secret of the opening", e),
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

/// The seal of [`seal_with`] and of the key-pair check, on a plaintext already
/// in locked memory.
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

    #[test]
    fn an_envelope_in_the_earlier_form_is_refused_as_such() {
        let (key, _) = x25519_key();
        let mut earlier = EARLIER_MAGIC.to_vec();
        earlier.resize(200, 0x5A);
        let err = open(&key, &earlier).unwrap_err();
        assert!(matches!(err, TlsError::Envelope(_)), "{err:?}");
        assert!(format!("{err}").contains("magic NETENV"), "{err}");
        assert!(format!("{err}").contains("sealed again"), "{err}");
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
    fn wrong_key_lengths_are_rejected() {
        let short = SecretBuf::from_vec(vec![0x42; 16]).unwrap();
        let (_, public) = x25519_key();
        let err = RecipientKey::from_bytes_with(short, &public, Kem::X25519).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        let err = seal(&[0x09; 31], b"x").unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
    }

    #[test]
    fn a_private_and_a_public_key_that_do_not_belong_together_are_refused() {
        let (_, public) = RecipientKey::generate().unwrap();
        let other = SecretBuf::from_vec(vec![0x07; hpke::HPKE_XWING_SECRET_LEN]).unwrap();
        let err = RecipientKey::from_bytes(other, &public).unwrap_err();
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
        // test profile is one.
        std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(|| {
                let (n, public) = RecipientKey::generate().unwrap();
                let k = seal(&public, b"x").unwrap();
                open(&n, &k).unwrap().expose(|b| assert_eq!(b, b"x"));
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
