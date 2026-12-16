// SPDX-License-Identifier: MIT OR Apache-2.0
//! Signing and verification for the §6 messages.
//!
//! Two signature types, because §6 has two kinds of senders:
//!
//! | Type | Key | Used for |
//! |---|---|---|
//! | **ECDSA P-256** or **ML-DSA-65** alone *(0.12.0)*, the kind of the certificate's key | the certificate's key | the announcement (§6.5) — two signatures, from `prev` and `curr`, each in the kind of its own certificate |
//! | **ML-DSA-65 with Ed25519**, krypto's hybrid *(0.12.0)* | the service's signing key, which the caller holds | the receipt (§6.6b), the handled message, the operator approval (§6.4), the key change |
//! | **Ed25519** alone, the earlier form *(0.12.0)* | a signing key the caller holds in the earlier kind | the same three messages in their earlier versions, read from a peer whose key is held in that kind and written only by choice; the old key's signature in a key change |
//!
//! [`SignatureKind`] names the kind of a key the caller holds. Which kind a
//! message is verified with follows the key the caller hands in: 32 bytes is
//! an Ed25519 key, 1984 bytes an ML-DSA-65 with Ed25519 key, and the length
//! decides before any cryptography *(0.12.0)*. A message in a form that does
//! not fit the kind of the key held is refused: an Ed25519 key never verifies
//! a hybrid message, and the Ed25519 half of a hybrid key never verifies a
//! message signed with Ed25519 alone.
//!
//! krypto marks its Ed25519 functions as on the way out, so the earlier form
//! is read and written for as long as krypto has them *(0.12.0)*.
//!
//! The reason there are two and not one: the certificate lineage **rotates**,
//! and that rotation is exactly what the two signatures on the announcement
//! protect. The service keys, by contrast, are stable, operator-distributed
//! identities the peer already pins — and a receipt moves no identity, so it
//! needs authenticity, not continuity.
//!
//! The hybrid signature holds as long as either of its halves does: ML-DSA-65
//! is designed to stand against a quantum computer, and Ed25519 still holds
//! against anyone without one. ECDSA P-256 does not hold against a quantum
//! computer. The announcement and the TLS handshake are signed with the
//! certificate's key, in the kind of that key: ML-DSA-65 for the certificates
//! nettls makes, or ECDSA P-256 when the program names it *(0.12.0)*. Which
//! kind a signature in an announcement is verified in follows the certificate
//! the receiver holds for its key; nothing in the message names the kind
//! *(0.12.0)*.
//!
//! ## The primitives are `krypto`'s
//!
//! Since krypto 0.5 the actual cryptography lives in `krypto::sign`
//! (deterministic ECDSA P-256 — bit-compatible with what this crate produced
//! via `ring` — ML-DSA-65 alone *(0.12.0)*, and the hybrid ML-DSA-65 with
//! Ed25519) and `krypto::hex`. §8d.1 added them precisely so no consumer
//! carries its own signature layer — this crate was the consumer in question.
//! What remains here is the **TLS end** of the §6 domain: getting the P-256 or
//! ML-DSA-65 key out of an X.509 certificate, and the §6 field rules. X.509
//! stays with nettls by the boundary agreed with `krypto`.
//!
//! ## ML-DSA-65 alone: sizes and stack *(0.12.0)*
//!
//! The private key of a certificate is PKCS#8 in the seed form of RFC 9881, 54
//! bytes; the public key is the 1952 bytes in the certificate, and a signature
//! is 3309 bytes, 6618 characters of hex in a message, made with the empty
//! context. krypto states that signing and giving the public key of a private
//! key run on a thread with a stack of 296 KiB in an optimised build and 472
//! KiB in a debug build, as it measured them on x86-64 Linux; a thread with
//! less may overflow its stack, which ends the process. That stack is needed
//! for an ML-DSA-65 key only: an ECDSA P-256 key is read and signed with by
//! krypto's ECDSA P-256 functions alone, which krypto states run on a thread
//! of 36 KiB and 123 KiB *(0.12.0)*.
//!
//! ## The hybrid signature's sizes and stack *(0.12.0)*
//!
//! A private key is 64 bytes, a public key 1984 bytes and a signature 3373
//! bytes, 6746 characters of hex in a message. The context of each signature
//! is the message's first canonical line, its version tag. krypto states that
//! signing, making a key pair and giving the public key of a private key run
//! on a thread with a stack of 320 KiB in an optimised build and 576 KiB in a
//! debug build, as it measured them on x86-64 Linux. A thread with less may
//! overflow its stack, which ends the process and is not an error nettls can
//! return.
//!
//! ## Serialization: **hex**, always
//!
//! Not base64. Not "whatever your library happens to give you". The choice is
//! normative (§6.5), and the reason is in the spec: Rust picked hex and Python
//! base64 last time, and the result was two legal choices and one unusable
//! protocol. The canonical form is `krypto::hex` — lowercase, fail-closed.

use crate::error::TlsError;
use crate::material::{ID_EC_PUBLIC_KEY, ID_ML_DSA_65, KeyKind};

/// The longest signature made with a certificate's key that a message read
/// from JSON may carry, in hex: 6618 characters, the 3309 bytes of an
/// ML-DSA-65 signature, the longer of the two kinds; an ECDSA P-256 signature
/// is at most 72 bytes *(0.12.0)*. The announcement carries such signatures.
const MAX_SIGNATURE_HEX_LEN: usize = 2 * krypto::sign::MLDSA65_SIG_LEN;

/// The kind of a signing key the caller holds, for the approval, the receipt,
/// the handled message and the key change *(0.12.0)*.
///
/// What nettls writes is the newest kind unless the caller names another with
/// a `new_with`. Which kind a message is verified with follows the length of
/// the public key the caller hands in: 32 bytes for [`SignatureKind::Ed25519`],
/// 1984 bytes for [`SignatureKind::MlDsa65Ed25519`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureKind {
    /// ML-DSA-65 with Ed25519, krypto's hybrid signature: a 64-byte private
    /// key, a 1984-byte public key, a 3373-byte signature made under the
    /// message's first line as its context. The newest kind, and the default.
    MlDsa65Ed25519,
    /// Ed25519 alone, the earlier form: a 32-byte private key, a 32-byte
    /// public key, a 64-byte signature over the canonical bytes, with no
    /// context. Read from a peer whose key is held in this kind, and written
    /// only by choice. It does not hold against a quantum computer.
    Ed25519,
}

/// The kind a public key of `len` bytes is a key of, by its length: 32 bytes
/// Ed25519, 1984 bytes ML-DSA-65 with Ed25519, any other length neither.
pub(crate) fn kind_of_public_key(len: usize) -> Option<SignatureKind> {
    match len {
        krypto::sign::ED25519_PUBLIC_LEN => Some(SignatureKind::Ed25519),
        krypto::sign::MLDSA65_ED25519_PUBLIC_LEN => Some(SignatureKind::MlDsa65Ed25519),
        _ => None,
    }
}

/// Hex → bytes for a §6 message field (a signature or a key).
///
/// The wire form is normative (§6.5): **lowercase**, even length — and a §6
/// field is never empty. The decoding itself is `krypto::hex::decode`
/// (canonical and fail-closed: uppercase, odd length or non-hex are errors,
/// never a guess). The empty-check is the one §6 rule added on top: an empty
/// signature field is a protocol error, not "zero bytes of signature".
///
/// Only an error krypto gives for the text itself says the hex is invalid;
/// any other, such as memory that could not be reserved, says the hex could
/// not be decoded *(0.12.0)*.
pub fn from_hex(s: &str) -> Result<Vec<u8>, TlsError> {
    if s.is_empty() {
        return Err(TlsError::Proof("empty hex string".into()));
    }
    krypto::hex::decode(s).map_err(|e| match e {
        krypto::Error::Format(_) => TlsError::Proof(format!("invalid hex (§6.5): {e}")),
        _ => TlsError::Proof(format!("the hex could not be decoded: {e}")),
    })
}

/// [`from_hex`] for the field `field` of a message read from JSON that holds a
/// signature made with a certificate's key. A text over
/// [`MAX_SIGNATURE_HEX_LEN`] bytes is [`TlsError::Proof`], refused before it is
/// decoded *(0.12.0)*. Every such signature field nettls reads from a message
/// is decoded here; whether its length is right for the kind is checked where
/// it is verified, against the certificate *(0.12.0)*.
pub(crate) fn signature_from_hex(s: &str, field: &str) -> Result<Vec<u8>, TlsError> {
    if s.len() > MAX_SIGNATURE_HEX_LEN {
        return Err(TlsError::Proof(format!(
            "{field} is {} bytes of hex, over the bound of {MAX_SIGNATURE_HEX_LEN} for a signature; \
             it was not decoded",
            s.len()
        )));
    }
    from_hex(s)
}

/// [`from_hex`] for the signature field `field` of a message read from JSON,
/// whose form signs with `kind` *(0.12.0)*. A text that is not exactly the
/// length of a `kind` signature in hex, 6746 characters for the hybrid and
/// 128 for Ed25519, is [`TlsError::Proof`], refused before it is decoded; one
/// that is not lowercase hex is [`TlsError::Proof`] from [`from_hex`]. Every
/// signature field nettls reads from a message signed with a key the caller
/// holds is decoded here.
///
/// The error gives the length of an ASCII text in characters, which is its
/// length in bytes. For a text with other characters it gives no length, only
/// that the text holds characters that are not hex.
pub(crate) fn signature_of_kind_from_hex(
    s: &str,
    field: &str,
    kind: SignatureKind,
) -> Result<Vec<u8>, TlsError> {
    match kind {
        SignatureKind::MlDsa65Ed25519 => exact_from_hex(
            s,
            field,
            krypto::sign::MLDSA65_ED25519_SIG_LEN,
            "an ML-DSA-65 with Ed25519 signature",
        ),
        SignatureKind::Ed25519 => exact_from_hex(
            s,
            field,
            krypto::sign::ED25519_SIG_LEN,
            "an Ed25519 signature",
        ),
    }
}

/// [`from_hex`] for the field `field` of a message read from JSON that holds
/// exactly `len` bytes of `name`, such as "an Ed25519 signature" *(0.12.0)*.
/// A text that is not exactly `2 * len` bytes is [`TlsError::Proof`], refused
/// before it is decoded, giving the length of an ASCII text and, for a text
/// with other characters, only that it holds characters that are not hex.
pub(crate) fn exact_from_hex(
    s: &str,
    field: &str,
    len: usize,
    name: &str,
) -> Result<Vec<u8>, TlsError> {
    let hex_len = 2 * len;
    if s.len() != hex_len {
        let found = if s.is_ascii() {
            format!("{field} is {} characters", s.len())
        } else {
            format!("{field} holds characters that are not hex")
        };
        return Err(TlsError::Proof(format!(
            "{found}, but {name} is {hex_len} characters of hex ({len} bytes); it was not decoded"
        )));
    }
    from_hex(s)
}

// --------------------------------------------------------------------------- //
// ML-DSA-65 with Ed25519 — the keys the caller holds
// --------------------------------------------------------------------------- //

/// Signs `message` with the hybrid private key `signing_key` under `context`,
/// the message's version tag *(0.12.0)*. A random source that does not answer
/// is [`TlsError::Random`] with krypto's text. Any other failure is
/// [`TlsError::Sign`] with krypto's reason: a key that is not 64 bytes, which
/// krypto names with both lengths, or a signing step that fails.
pub(crate) fn sign_hybrid(
    signing_key: &krypto::SecretBuf,
    context: &str,
    message: &[u8],
) -> Result<Vec<u8>, TlsError> {
    krypto::sign::mldsa65_ed25519_sign(signing_key, context.as_bytes(), message).map_err(
        |e| match e {
            krypto::Error::RandomSource(_) => TlsError::Random(e.to_string()),
            _ => TlsError::Sign(format!("ML-DSA-65 with Ed25519 signing failed: {e}")),
        },
    )
}

/// Verifies the hybrid `signature` over `message` under `context` against
/// `public_key`, the key the caller pinned or looked up, named `what` in an
/// error *(0.12.0)*.
///
/// A key that is not 1984 bytes is [`TlsError::Params`], refused before
/// krypto is called, and so is a key of 1984 bytes whose Ed25519 half krypto
/// refuses: the key is the caller's. A signature that does not hold is
/// [`TlsError::ProofInvalid`]. The signature's length was checked where the
/// message was read or made.
pub(crate) fn verify_hybrid(
    public_key: &[u8],
    what: &str,
    context: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), TlsError> {
    let expected = krypto::sign::MLDSA65_ED25519_PUBLIC_LEN;
    if public_key.len() != expected {
        return Err(TlsError::Params(format!(
            "{what} is {} bytes, but an ML-DSA-65 with Ed25519 public key is {expected} bytes",
            public_key.len()
        )));
    }
    hybrid_verification(public_key, context, message, signature).map_err(|e| match e {
        krypto::Error::Format(_) => TlsError::Params(format!(
            "{what} is not a usable ML-DSA-65 with Ed25519 public key: {e}"
        )),
        other => hybrid_refusal(other),
    })
}

/// [`verify_hybrid`] for a public key the message itself carries, named
/// `what`, which must be 1984 bytes *(0.12.0)*: the key is part of what was
/// read, so a key krypto refuses is [`TlsError::ProofInvalid`], not
/// [`TlsError::Params`]. A signature that does not hold is
/// [`TlsError::ProofInvalid`].
pub(crate) fn verify_hybrid_carried(
    public_key: &[u8],
    what: &str,
    context: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), TlsError> {
    hybrid_verification(public_key, context, message, signature).map_err(|e| match e {
        krypto::Error::Format(_) => TlsError::ProofInvalid(format!(
            "{what} is not a usable ML-DSA-65 with Ed25519 public key: {e}"
        )),
        other => hybrid_refusal(other),
    })
}

/// krypto's verification of a hybrid signature under `context`.
fn hybrid_verification(
    public_key: &[u8],
    context: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), krypto::Error> {
    krypto::sign::mldsa65_ed25519_verify(public_key, context.as_bytes(), message, signature)
}

/// The [`TlsError::ProofInvalid`] for a hybrid verification krypto refused
/// with `e`, other than for the key's format.
fn hybrid_refusal(e: krypto::Error) -> TlsError {
    match e {
        krypto::Error::Auth => {
            TlsError::ProofInvalid("the ML-DSA-65 with Ed25519 signature does not hold".into())
        }
        other => TlsError::ProofInvalid(format!(
            "the ML-DSA-65 with Ed25519 signature could not be verified: {other}"
        )),
    }
}

/// Signs `message` with `signing_key`, a private key of `kind` *(0.12.0)*:
/// the hybrid under `context`, the message's version tag, as
/// [`sign_hybrid`] does; Ed25519 over the message alone, with no context, as
/// the earlier form was signed. A random source that does not answer as the
/// hybrid signs is [`TlsError::Random`]; any other failure is
/// [`TlsError::Sign`] with krypto's reason, which for a key of the wrong length
/// gives both lengths.
pub(crate) fn sign_with(
    kind: SignatureKind,
    signing_key: &krypto::SecretBuf,
    context: &str,
    message: &[u8],
) -> Result<Vec<u8>, TlsError> {
    match kind {
        SignatureKind::MlDsa65Ed25519 => sign_hybrid(signing_key, context, message),
        SignatureKind::Ed25519 => sign_ed25519(signing_key, message),
    }
}

/// Signs `message` with the 32-byte Ed25519 private key `seed`, as the
/// earlier form was signed *(0.12.0)*. A failure is [`TlsError::Sign`] with
/// krypto's reason.
// krypto marks Ed25519 alone as deprecated; nettls signs with it only where the caller names that kind, and krypto has no other function for it.
#[allow(deprecated)]
fn sign_ed25519(seed: &krypto::SecretBuf, message: &[u8]) -> Result<Vec<u8>, TlsError> {
    krypto::sign::ed25519_sign(seed, message)
        .map(|sig| sig.to_vec())
        .map_err(|e| TlsError::Sign(format!("Ed25519 signing failed: {e}")))
}

/// The 32-byte public key of the Ed25519 private key `seed`, or krypto's
/// error, for the caller to name the key in its own *(0.12.0)*.
// krypto marks Ed25519 alone as deprecated; nettls reads the public key of an Ed25519 key only where the caller names that kind, and krypto has no other function for it.
#[allow(deprecated)]
pub(crate) fn ed25519_public(seed: &krypto::SecretBuf) -> Result<Vec<u8>, krypto::Error> {
    krypto::sign::ed25519_public(seed).map(|public| public.to_vec())
}

/// Verifies the Ed25519 `signature` over `message` against `public_key`, a
/// key of 32 bytes the caller holds, named `what` in an error, strictly
/// *(0.12.0)*. A key krypto refuses, one that is not a curve point or not the
/// canonical encoding of its point, is [`TlsError::Params`]; a signature that
/// does not hold, which for krypto includes a key of small order, is
/// [`TlsError::ProofInvalid`].
// krypto marks Ed25519 alone as deprecated; nettls reads the earlier form of its messages with it, and krypto has no other function for it.
#[allow(deprecated)]
fn verify_ed25519(
    public_key: &[u8],
    what: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), TlsError> {
    krypto::sign::ed25519_verify(public_key, message, signature).map_err(|e| match e {
        krypto::Error::Auth => TlsError::ProofInvalid("the Ed25519 signature does not hold".into()),
        krypto::Error::Format(_) => {
            TlsError::Params(format!("{what} is not a usable Ed25519 public key: {e}"))
        }
        other => TlsError::ProofInvalid(format!(
            "the Ed25519 signature could not be verified: {other}"
        )),
    })
}

/// Verifies the signature of a message signed in the form of `kind` against
/// `held_key`, the public key the caller holds for its sender, named `what`
/// *(0.12.0)*. `message_name` names the message ("the receipt"), and
/// `version` is its first line, the hybrid signature's context.
///
/// The length of `held_key` decides before any cryptography: 32 bytes is an
/// Ed25519 key, 1984 bytes an ML-DSA-65 with Ed25519 key. A message whose form
/// does not fit the kind of the key held is [`TlsError::ProofInvalid`]: one in
/// the earlier form, signed with Ed25519 alone, is never checked against the
/// Ed25519 half of a hybrid key, and a hybrid message is never checked
/// against an Ed25519 key. A key of any other length is [`TlsError::Params`],
/// naming the length the message's form takes.
pub(crate) fn verify_held(
    kind: SignatureKind,
    held_key: &[u8],
    what: &str,
    message_name: &str,
    version: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), TlsError> {
    match (kind, kind_of_public_key(held_key.len())) {
        (SignatureKind::Ed25519, Some(SignatureKind::Ed25519)) => {
            verify_kind(kind, held_key, what, version, message, signature)
        }
        (SignatureKind::Ed25519, Some(SignatureKind::MlDsa65Ed25519)) => {
            Err(TlsError::ProofInvalid(format!(
                "{message_name} is in the earlier form, {version}, signed with Ed25519 alone, but \
                 {what} is an ML-DSA-65 with Ed25519 key (1984 bytes): a message weaker than the \
                 key held is not accepted"
            )))
        }
        (SignatureKind::Ed25519, None) => Err(TlsError::Params(format!(
            "{what} is {} bytes, but an Ed25519 public key is {} bytes",
            held_key.len(),
            krypto::sign::ED25519_PUBLIC_LEN
        ))),
        (SignatureKind::MlDsa65Ed25519, Some(SignatureKind::Ed25519)) => {
            Err(TlsError::ProofInvalid(format!(
                "{message_name} is signed with ML-DSA-65 with Ed25519 ({version}), but {what} is \
                 an Ed25519 key (32 bytes): a message is verified only with the kind of key held \
                 for its sender"
            )))
        }
        (SignatureKind::MlDsa65Ed25519, _) => {
            verify_kind(kind, held_key, what, version, message, signature)
        }
    }
}

/// Verifies `signature` over `message` against `public_key`, a key the caller
/// holds whose length the caller has already found to be that of `kind`, named
/// `what` *(0.12.0)*: the hybrid under `context`, as [`verify_hybrid`] does;
/// Ed25519 over the message alone, with the errors [`verify_held`] gives for
/// that kind.
pub(crate) fn verify_kind(
    kind: SignatureKind,
    public_key: &[u8],
    what: &str,
    context: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), TlsError> {
    match kind {
        SignatureKind::MlDsa65Ed25519 => {
            verify_hybrid(public_key, what, context, message, signature)
        }
        SignatureKind::Ed25519 => verify_ed25519(public_key, what, message, signature),
    }
}

// --------------------------------------------------------------------------- //
// ECDSA P-256 — the certificate lineage
// --------------------------------------------------------------------------- //

/// Extracts the public P-256 key from a DER-encoded certificate.
///
/// Refuses everything but uncompressed P-256, and says so at once. The key of
/// an ML-DSA-65 certificate is read by [`mldsa65_public_key`] *(0.12.0)*.
///
/// The bytes must be exactly one certificate, nothing after it, and the key's
/// parameters must name the curve P-256 (OID 1.2.840.10045.3.1.7) *(0.12.0)*.
/// The key's BIT STRING must have no unused bits, as RFC 5480 writes it: one
/// that has some is [`TlsError::ProofInvalid`], refused before the length of
/// the point is looked at, as [`mldsa65_public_key`] does *(0.12.0)*.
/// The point must lie on that curve: one that does not is
/// [`TlsError::ProofInvalid`] *(0.12.0)*.
/// More than 1 MiB of DER is [`TlsError::Params`], refused before it is parsed
/// *(0.12.0)*.
pub fn p256_public_key(cert_der: &[u8]) -> Result<Vec<u8>, TlsError> {
    let cert = crate::material::read_certificate(cert_der)?;
    let spki = cert.public_key();

    // 1.2.840.10045.2.1 = id-ecPublicKey.
    let alg = spki.algorithm.algorithm.to_id_string();
    if alg != "1.2.840.10045.2.1" {
        return Err(TlsError::ProofInvalid(format!(
            "the certificate has key type OID {alg}, not ECDSA (id-ecPublicKey) — \
             §6 signatures are defined for ECDSA P-256"
        )));
    }

    // 1.2.840.10045.3.1.7 = prime256v1, the curve P-256. The point length alone
    // does not tell P-256 from another curve of the same size.
    let curve = match &spki.algorithm.parameters {
        Some(p) if p.tag() == x509_parser::asn1_rs::Tag::Oid => {
            p.as_oid().ok().map(|oid| oid.to_id_string())
        }
        _ => None,
    };
    if curve.as_deref() != Some("1.2.840.10045.3.1.7") {
        let named = match &curve {
            Some(oid) => format!("the curve OID {oid}"),
            None => "no curve OID".to_string(),
        };
        return Err(TlsError::ProofInvalid(format!(
            "the certificate's EC key parameters name {named}, not P-256 \
             (1.2.840.10045.3.1.7) — the EC key §6 takes is ECDSA P-256"
        )));
    }

    refuse_unused_bits(&spki.subject_public_key, "P-256", "RFC 5480")?;
    let point = spki.subject_public_key.data.as_ref();
    if point.len() != 65 || point[0] != 0x04 {
        return Err(TlsError::ProofInvalid(format!(
            "expected an uncompressed P-256 point (65 bytes, first byte 0x04), got {} bytes \
             starting with 0x{:02x}",
            point.len(),
            point.first().copied().unwrap_or(0)
        )));
    }
    check_on_p256_curve(point)?;
    Ok(point.to_vec())
}

/// Refuses a certificate key whose BIT STRING has unused bits, with
/// [`TlsError::ProofInvalid`] *(0.12.0)*. `kind` names the key and `rfc` the
/// RFC that writes it with none: RFC 5480 for P-256, RFC 9881 for ML-DSA-65.
/// Both [`p256_public_key`] and [`mldsa65_public_key`] check this before they
/// look at the key's length.
fn refuse_unused_bits(
    key: &x509_parser::asn1_rs::BitString<'_>,
    kind: &str,
    rfc: &str,
) -> Result<(), TlsError> {
    if key.unused_bits != 0 {
        return Err(TlsError::ProofInvalid(format!(
            "the certificate's {kind} key has {} unused bits, where {rfc} has none",
            key.unused_bits
        )));
    }
    Ok(())
}

/// A well-formed ECDSA signature (r = 1, s = 1, ASN.1 DER) that
/// [`check_on_p256_curve`] gives krypto with the key.
const ON_CURVE_PROBE_SIGNATURE: [u8; 8] = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];

/// Refuses an uncompressed point that is not on the curve P-256, with
/// [`TlsError::ProofInvalid`] *(0.12.0)*. krypto has no call that only reads a
/// P-256 key, so the key goes through its signature check with a fixed,
/// well-formed signature: krypto answers `Error::Format` for a key it cannot
/// read as a point on the curve, and `Error::Auth` for a signature that does not
/// hold against a key it read.
// krypto marks its ECDSA P-256 functions as deprecated; the certificate key is ECDSA P-256.
#[allow(deprecated)]
fn check_on_p256_curve(point: &[u8]) -> Result<(), TlsError> {
    match krypto::sign::ecdsa_p256_verify(point, &[], &ON_CURVE_PROBE_SIGNATURE) {
        Ok(()) | Err(krypto::Error::Auth) => Ok(()),
        Err(krypto::Error::Format(_)) => Err(TlsError::ProofInvalid(
            "the certificate's key has the uncompressed form (65 bytes, first byte 0x04) but \
             is not a point on the curve P-256"
                .into(),
        )),
        Err(e) => Err(TlsError::ProofInvalid(format!(
            "the certificate's P-256 key could not be checked against the curve: {e}"
        ))),
    }
}

/// Verifies an ECDSA P-256 signature against the **issuer's certificate**.
///
/// It is the certificate and not the fingerprint that must come in: a
/// fingerprint is a hash, and a public key cannot be derived from it. That is
/// the whole reason the announcement carries the certificate in full (§6.5).
///
/// The key is read with [`p256_public_key`], so the certificate must be
/// exactly one certificate with a P-256 key *(0.12.0)*, of at most 1 MiB
/// *(0.12.0)*.
// krypto marks its ECDSA P-256 functions as deprecated; a certificate's key may be ECDSA P-256,
// and krypto has no other function to verify its signature.
#[allow(deprecated)]
pub fn verify_p256(cert_der: &[u8], message: &[u8], signature: &[u8]) -> Result<(), TlsError> {
    let key = p256_public_key(cert_der)?;
    krypto::sign::ecdsa_p256_verify(&key, message, signature).map_err(|_| {
        TlsError::ProofInvalid(
            "the ECDSA P-256 signature does not hold against the issuer's certificate".into(),
        )
    })
}

/// Signs a §6 message with a certificate's P-256 key (PKCS#8 DER form).
///
/// The signing itself is `krypto::sign::ecdsa_p256_sign` — deterministic
/// (RFC 6979) and ASN.1 DER, bit-compatible with what `ring` verified. This
/// function is the boundary where the certificate key, which must exist as
/// raw DER for rustls' sake, enters krypto's fence for the signing operation.
///
/// **0.8.3:** the key arrives as a `krypto::SecretBuf` — it has been in locked
/// memory since it was built (`TlsMaterial::anchor_pkcs8`), and is never
/// copied out of it here.
///
/// **0.12.0:** a failure is [`TlsError::Sign`] with krypto's reason, which
/// names the key or the message, whichever krypto refused.
// krypto marks its ECDSA P-256 functions as deprecated; a certificate's key may be ECDSA P-256,
// and krypto has no other function to sign with it.
#[allow(deprecated)]
pub fn sign_p256(pkcs8: &krypto::SecretBuf, message: &[u8]) -> Result<Vec<u8>, TlsError> {
    krypto::sign::ecdsa_p256_sign(pkcs8, message)
        .map_err(|e| TlsError::Sign(format!("ECDSA P-256 signing failed: {e}")))
}

// --------------------------------------------------------------------------- //
// ML-DSA-65 — the certificate lineage *(0.12.0)*
// --------------------------------------------------------------------------- //

/// Extracts the public ML-DSA-65 key from a DER-encoded certificate
/// *(0.12.0)*: the 1952 bytes FIPS 204 encodes, as they stand in the
/// certificate.
///
/// The key must be an `id-ml-dsa-65` key (OID 2.16.840.1.101.3.4.3.18) as RFC
/// 9881 writes it: no parameters, no unused bits in its BIT STRING, and 1952
/// bytes. [`KeyKind::of_certificate`] reads an `id-ml-dsa-65` key with this
/// function, so the two hold a key to the same rules. A key of
/// another type, or one that breaks one of those rules, is
/// [`TlsError::ProofInvalid`]. As for [`p256_public_key`], the bytes must be
/// exactly one certificate, nothing after it, and more than 1 MiB of DER is
/// [`TlsError::Params`], refused before it is parsed.
pub fn mldsa65_public_key(cert_der: &[u8]) -> Result<Vec<u8>, TlsError> {
    let cert = crate::material::read_certificate(cert_der)?;
    let spki = cert.public_key();
    let alg = spki.algorithm.algorithm.to_id_string();
    if alg != ID_ML_DSA_65 {
        return Err(TlsError::ProofInvalid(format!(
            "the certificate has key type OID {alg}, not ML-DSA-65 (id-ml-dsa-65)"
        )));
    }
    if spki.algorithm.parameters.is_some() {
        return Err(TlsError::ProofInvalid(
            "the certificate's ML-DSA-65 key has parameters, which RFC 9881 leaves out".into(),
        ));
    }
    let key = &spki.subject_public_key;
    refuse_unused_bits(key, "ML-DSA-65", "RFC 9881")?;
    let expected = krypto::sign::MLDSA65_PUBLIC_LEN;
    if key.data.len() != expected {
        return Err(TlsError::ProofInvalid(format!(
            "the certificate's ML-DSA-65 key is {} bytes, not {expected}",
            key.data.len()
        )));
    }
    Ok(key.data.to_vec())
}

/// Verifies an ML-DSA-65 signature against the **issuer's certificate**
/// *(0.12.0)*: pure ML-DSA-65 with the empty context, krypto's
/// `mldsa65_verify`, with the key [`mldsa65_public_key`] reads.
///
/// A signature that does not hold is [`TlsError::ProofInvalid`]. So is a
/// signature that is not 3309 bytes, which krypto refuses as a format error
/// before it verifies anything; the text then gives krypto's reason, with the
/// length.
pub fn verify_mldsa65(cert_der: &[u8], message: &[u8], signature: &[u8]) -> Result<(), TlsError> {
    let key = mldsa65_public_key(cert_der)?;
    krypto::sign::mldsa65_verify(&key, message, signature).map_err(|e| match e {
        krypto::Error::Auth => TlsError::ProofInvalid(
            "the ML-DSA-65 signature does not hold against the issuer's certificate".into(),
        ),
        other => TlsError::ProofInvalid(format!(
            "the ML-DSA-65 signature could not be verified against the issuer's certificate: \
             {other}"
        )),
    })
}

/// Signs a §6 message with a certificate's ML-DSA-65 key *(0.12.0)*: PKCS#8
/// DER in the seed form of RFC 9881, 54 bytes, the form nettls generates. The
/// signing is krypto's `mldsa65_sign`, pure ML-DSA-65 with the empty context
/// and randomized, so two signatures over one message differ; the key is not
/// copied out of its locked memory here.
///
/// A random source that does not answer is [`TlsError::Random`] with krypto's
/// text. Any other failure is [`TlsError::Sign`] with krypto's reason: a key
/// that is not 54 bytes, or not the seed form, or a signing step that fails.
pub fn sign_mldsa65(pkcs8: &krypto::SecretBuf, message: &[u8]) -> Result<Vec<u8>, TlsError> {
    krypto::sign::mldsa65_sign(pkcs8, message).map_err(|e| match e {
        krypto::Error::RandomSource(_) => TlsError::Random(e.to_string()),
        _ => TlsError::Sign(format!("ML-DSA-65 signing failed: {e}")),
    })
}

// --------------------------------------------------------------------------- //
// The kind of the certificate's key decides *(0.12.0)*
// --------------------------------------------------------------------------- //

/// The kind of the key in the certificate `cert_der`, when it is a kind a
/// certificate's key signs with: ECDSA P-256 as [`p256_public_key`] reads it,
/// ML-DSA-65 as [`mldsa65_public_key`] reads it, so `Ok` exactly where
/// [`KeyKind::of_certificate`] gives `Some` *(0.12.0)*.
///
/// A key of another kind is [`TlsError::ProofInvalid`]: an EC key with the
/// reason [`p256_public_key`] gives, an `id-ml-dsa-65` key with the reason
/// [`mldsa65_public_key`] gives, any other with its OID. Bytes that are not
/// exactly one certificate are [`TlsError::Certificate`], and more than 1 MiB
/// is [`TlsError::Params`].
pub(crate) fn certificate_key_kind(cert_der: &[u8]) -> Result<KeyKind, TlsError> {
    let cert = crate::material::read_certificate(cert_der)?;
    let alg = cert.public_key().algorithm.algorithm.to_id_string();
    match alg.as_str() {
        ID_EC_PUBLIC_KEY => p256_public_key(cert_der).map(|_| KeyKind::EcdsaP256),
        ID_ML_DSA_65 => mldsa65_public_key(cert_der).map(|_| KeyKind::MlDsa65),
        _ => Err(TlsError::ProofInvalid(format!(
            "the certificate has key type OID {alg}, neither ECDSA (id-ecPublicKey) nor \
             ML-DSA-65 (id-ml-dsa-65) — §6 signatures with a certificate's key are defined for \
             ECDSA P-256 and ML-DSA-65"
        ))),
    }
}

/// The rule that a chain only moves forward *(0.12.0)*: a rotation from a
/// certificate whose key is of the kind `current` to one whose key is of the
/// kind `new` holds when `new` is not older than `current` in the order of
/// [`KeyKind`]. When it does not hold, the error says so in words the caller
/// puts in its own error. The previous certificate plays no part in it.
pub(crate) fn require_not_older(new: KeyKind, current: KeyKind) -> Result<(), String> {
    if new < current {
        return Err(format!(
            "{new}, the kind of the new key, is older than {current}, the kind of the current \
             one, and a rotation does not go back to an older kind"
        ));
    }
    Ok(())
}

/// Verifies `signature` over `message` with the key of the certificate
/// `cert_der`, in the kind of that key *(0.12.0)*: ECDSA P-256 as
/// [`verify_p256`] does, ML-DSA-65 as [`verify_mldsa65`] does. The certificate
/// decides, and nothing is tried in the other kind, so a signature of the
/// other kind does not hold: [`TlsError::ProofInvalid`]. A certificate whose
/// key is of neither kind is refused as [`certificate_key_kind`] refuses it.
pub(crate) fn verify_with_certificate(
    cert_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), TlsError> {
    match certificate_key_kind(cert_der)? {
        KeyKind::EcdsaP256 => verify_p256(cert_der, message, signature),
        KeyKind::MlDsa65 => verify_mldsa65(cert_der, message, signature),
    }
}

/// The kind of the certificate's private key `pkcs8`, read from the key
/// itself *(0.12.0)*. Its length decides which reader krypto is asked: a key
/// of exactly `krypto::sign::MLDSA65_PKCS8_LEN` bytes, 54, can only be
/// ML-DSA-65 in the seed form, and goes to krypto's ML-DSA-65 reader alone;
/// any other goes to krypto's ECDSA P-256 reader alone. So an ECDSA P-256 key
/// never needs the stack krypto's ML-DSA-65 reader takes. A key the reader
/// refuses is an error that names `field`, says which reader was asked and
/// why, and gives krypto's reason, for the caller to put in its own error. No
/// part of the key is in the text.
// krypto marks its ECDSA P-256 functions as deprecated; a certificate key may be ECDSA P-256, and
// krypto has no other function to read it.
#[allow(deprecated)]
pub(crate) fn signing_key_kind(pkcs8: &krypto::SecretBuf, field: &str) -> Result<KeyKind, String> {
    let seed_form = krypto::sign::MLDSA65_PKCS8_LEN;
    if pkcs8.len() == seed_form {
        return krypto::sign::mldsa65_public(pkcs8)
            .map(|_| KeyKind::MlDsa65)
            .map_err(|e| {
                format!(
                    "{field}: neither a usable ECDSA P-256 private key nor a usable ML-DSA-65 \
                     private key in the seed form: at {seed_form} bytes it can only be the seed \
                     form, and krypto refuses it as that ({e})"
                )
            });
    }
    krypto::sign::ecdsa_p256_public(pkcs8)
        .map(|_| KeyKind::EcdsaP256)
        .map_err(|e| {
            format!(
                "{field}: neither a usable ECDSA P-256 private key ({e}) nor an ML-DSA-65 \
                 private key in the seed form, which is {seed_form} bytes"
            )
        })
}

/// Signs `message` with the certificate's private key `pkcs8`, named `field`,
/// in the kind of that key as [`signing_key_kind`] reads it *(0.12.0)*: ECDSA
/// P-256 as [`sign_p256`] does, ML-DSA-65 as [`sign_mldsa65`] does. A key of
/// neither kind is [`TlsError::Sign`] with the reason [`signing_key_kind`]
/// gives.
pub(crate) fn sign_with_certificate_key(
    pkcs8: &krypto::SecretBuf,
    field: &str,
    message: &[u8],
) -> Result<Vec<u8>, TlsError> {
    match signing_key_kind(pkcs8, field).map_err(TlsError::Sign)? {
        KeyKind::EcdsaP256 => sign_p256(pkcs8, message),
        KeyKind::MlDsa65 => sign_mldsa65(pkcs8, message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::material::TlsMaterial;
    use crate::{CertSource, SelfSignedParams};

    fn cert_and_pkcs8() -> (Vec<u8>, krypto::SecretBuf) {
        let m = TlsMaterial::load(&CertSource::self_signed(
            SelfSignedParams::new("test", ["test"]).key(KeyKind::EcdsaP256),
        ))
        .expect("self-signed");
        let der = m.cert_chain()[0].as_ref().to_vec();
        let pkcs8 = crate::pkcs8::pkcs8_p256(m.key_der(), &der).expect("pkcs8");
        (der, pkcs8)
    }

    // --- ECDSA P-256 -------------------------------------------------------- //

    #[test]
    fn p256_rejects_altered_message() {
        let (der, pkcs8) = cert_and_pkcs8();
        let sig = sign_p256(&pkcs8, b"hey").unwrap();
        assert!(verify_p256(&der, b"hez", &sig).is_err());
    }

    #[test]
    fn p256_key_requires_one_certificate_on_the_p256_curve() {
        // 0.12.0
        let (der, _) = cert_and_pkcs8();
        let mut trailing = der.clone();
        trailing.push(0);
        let err = p256_public_key(&trailing).unwrap_err();
        assert!(
            format!("{err}").contains("there is data after the certificate (1 of"),
            "{err}"
        );

        // The curve OID 1.2.840.10045.3.1.7 with its last arc set to 1: the
        // point keeps its 65 bytes, so only the curve check can refuse it.
        let p256 = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        let at = der
            .windows(p256.len())
            .position(|w| w == p256)
            .expect("the P-256 curve OID");
        let mut other_curve = der.clone();
        other_curve[at + p256.len() - 1] = 0x01;
        let err = p256_public_key(&other_curve).unwrap_err();
        assert!(
            format!("{err}").contains("the curve OID 1.2.840.10045.3.1.1, not P-256"),
            "{err}"
        );
    }

    /// A point of the right form that is not on the curve is refused where the
    /// certificate is read (0.12.0).
    #[test]
    fn p256_key_must_be_a_point_on_the_curve() {
        let (der, _) = cert_and_pkcs8();
        let point = p256_public_key(&der).unwrap();
        let at = der
            .windows(point.len())
            .position(|w| w == point.as_slice())
            .expect("the point in the certificate");
        // The last bit of y flipped: the point keeps its form, but y is no
        // longer one of the two values the curve gives for x.
        let mut off_curve = der.clone();
        off_curve[at + point.len() - 1] ^= 0x01;
        let err = p256_public_key(&off_curve).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            format!("{err}").contains("is not a point on the curve P-256"),
            "{err}"
        );
    }

    /// A P-256 key whose BIT STRING has an unused bit is refused before its
    /// point is looked at, as an ML-DSA-65 key is (0.12.0).
    #[test]
    fn p256_key_with_an_unused_bit_is_refused() {
        let (der, _) = cert_and_pkcs8();
        let point = p256_public_key(&der).unwrap();
        let at = der
            .windows(point.len())
            .position(|w| w == point.as_slice())
            .expect("the point in the certificate");
        // One unused bit, the point's last bit cleared as DER wants it.
        let mut unused = der.clone();
        assert_eq!(unused[at - 1], 0x00);
        unused[at - 1] = 0x01;
        unused[at + point.len() - 1] &= 0xfe;
        let err = p256_public_key(&unused).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            format!("{err}")
                .contains("the certificate's P-256 key has 1 unused bits, where RFC 5480 has none"),
            "{err}"
        );
        assert_eq!(KeyKind::of_certificate(&unused).unwrap(), None);
    }

    #[test]
    fn p256_signing_with_a_key_that_is_not_p256_says_so() {
        // 0.12.0: the reason is krypto's own, so it names what was refused.
        let not_p256 = krypto::SecretBuf::from_vec(vec![7u8; 32]).unwrap();
        let err = sign_p256(&not_p256, b"hey").unwrap_err();
        assert!(matches!(err, TlsError::Sign(_)), "{err:?}");
        assert!(
            format!("{err}").contains("format error: the private key is not ECDSA P-256 in PKCS#8"),
            "{err}"
        );
    }

    #[test]
    fn a_p256_key_is_read_and_signed_with_on_a_187_kib_thread_stack() {
        // 0.12.0: krypto states 123 KiB for its ECDSA P-256 functions in a
        // debug build, the test profile, and 472 KiB for ML-DSA-65; the key
        // never reaches the ML-DSA-65 reader, so this stack is enough.
        let (_, pkcs8) = cert_and_pkcs8();
        std::thread::Builder::new()
            .stack_size((123 + 64) * 1024)
            .spawn(move || {
                assert_eq!(signing_key_kind(&pkcs8, "the key"), Ok(KeyKind::EcdsaP256));
                sign_with_certificate_key(&pkcs8, "the key", b"hey").unwrap();
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn p256_rejects_tampered_signature() {
        let (der, pkcs8) = cert_and_pkcs8();
        let mut sig = sign_p256(&pkcs8, b"hey").unwrap();
        let last = sig.len() - 1;
        sig[last] ^= 0x01;
        assert!(verify_p256(&der, b"hey", &sig).is_err());
    }
}
