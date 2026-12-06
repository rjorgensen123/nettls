// SPDX-License-Identifier: MIT OR Apache-2.0
//! Private keys in memory — what is locked, what is wiped, and what is neither.
//!
//! Since 0.8.3 every private key this crate *holds* lives in a
//! [`krypto::SecretBuf`]: `mlock`ed (never swapped to disk), zeroized on drop,
//! `[REDACTED]` in `Debug`, and readable only inside an `expose` closure. That
//! covers the PKCS#8 keys of the generation triple ([`OwnMaterial`],
//! [`Pending`]), the anchor handed to the consumer ([`TlsMaterial::anchor_pkcs8`]),
//! the PEM read from disk, the PEM unlocked from `material.locked`, whose
//! chain and key are parsed where they lie *(0.12.0)*, and the PEM written to
//! disk. What the announcer locks, and the previous-key file, are built in one
//! buffer of their exact size, never reallocated, which `SecretBuf::from_vec`
//! wipes as it takes it over, and they are sealed or written from locked
//! memory; the previous key read back from `previous-key.json` goes into one
//! buffer reserved once at that file's bound, and is wiped *(0.12.0)*.
//!
//! **The honest limit.** Five places hold key material outside our fence, and
//! no amount of wrapping here changes that:
//!
//! - **rustls' own key.** `TlsMaterial` keeps the key as rustls'
//!   `PrivateKeyDer` because that is the only type rustls accepts. We wrap it
//!   in [`zeroize::Zeroizing`] as the first thing done with it *(0.12.0)*, so
//!   it is wiped on drop, also when the pair is refused, but it is ordinary heap
//!   — not locked. And when a `ServerConfig` is built, the rustls provider parses
//!   the key into its own structures, which live as long as the config does.
//! - **rcgen at generation.** The freshly generated key pair passes through
//!   rcgen's `KeyPair` before it becomes ours.
//! - **krypto's X-Wing expansion** *(0.12.0)*. Each time krypto opens with a
//!   recipient's X-Wing private key — `envelope::open`, and the pair check of
//!   `RecipientKey::from_bytes` and `from_bytes_with` — and when `generate` or
//!   `generate_with` makes an X-Wing pair, the 32-byte key lies on the stack,
//!   and X-Wing expands it into the ML-KEM decapsulation key and an X25519
//!   secret in ordinary memory, not locked. X-Wing wipes them when they are
//!   dropped, and krypto overwrites the stack afterwards.
//! - **krypto's Ed25519 signing** *(0.12.0)*. When a message is signed with an
//!   Ed25519 key, which is only by the caller's choice, and when a key change
//!   is made from one, krypto does not overwrite the stack afterwards, as it
//!   does after the hybrid's work; what the signing leaves on the stack stays
//!   there until it is overwritten.
//! - **krypto's X25519 key agreement** *(0.12.0)*. Opening an envelope in
//!   nettls' own earlier form calls `krypto::exchange::x25519_shared` directly:
//!   it copies the recipient's X25519 private key onto the stack and builds
//!   the shared secret in x25519-dalek's types, and krypto does not overwrite
//!   the stack afterwards, as it does after its HPKE operations, which call the
//!   same key agreement inside them.
//!
//! One intermediate is an ordinary buffer *(0.12.0)*: opening an envelope in
//! nettls' own earlier form, the key material, the shared secret followed by
//! the two public keys, is built in one buffer of its exact size, never
//! reallocated, which `SecretBuf::from_vec` wipes as it takes it over; krypto
//! has no way to build it in locked memory.
//!
//! Anything short-lived we cannot put in a `SecretBuf` (PEM handed in by the
//! consumer) is a `Zeroizing<Vec<u8>>` — guaranteed wipe, no lock. The PKCS#8
//! built from a SEC1 key has no such intermediate *(0.12.0)*: the scalar goes
//! straight into a `SecretBuf`, and the key is assembled in one buffer of its
//! final size, which `SecretBuf::from_vec` wipes as it takes it over. Nor has
//! the PEM of a key nettls writes *(0.12.0)*: its base64 goes straight into a
//! `SecretBuf`, and the PEM is assembled from it in the same way.
//! `pem::wipe`, the best-effort loop this crate
//! carried under `forbid(unsafe_code)`, is gone: `zeroize` does the same job
//! with a guarantee, and without `unsafe` in this crate.
//!
//! `SecretBuf::from_vec` fails if the memory cannot be locked
//! (`RLIMIT_MEMLOCK`), or *(0.12.0)* if the content is over krypto's size
//! limit, `krypto::MAX_DATA_BYTES`. Both are hard errors here, never a silent
//! fallback to ordinary memory — the same rule krypto itself follows.
//!
//! [`OwnMaterial`]: crate::announcer::OwnMaterial
//! [`Pending`]: crate::announcer::Pending
//! [`TlsMaterial::anchor_pkcs8`]: crate::material::TlsMaterial::anchor_pkcs8

use krypto::SecretBuf;

use crate::error::TlsError;

/// Moves `v` into locked memory. The source is zeroized by `from_vec`.
/// Content over krypto's size limit is [`TlsError::Params`], memory that
/// cannot be locked [`TlsError::LockedMemory`] *(0.12.0)*.
pub(crate) fn hold(v: Vec<u8>) -> Result<SecretBuf, TlsError> {
    SecretBuf::from_vec(v).map_err(|e| TlsError::not_held("a private key", e))
}

/// A second locked copy. `SecretBuf` is deliberately not `Clone`; this is the
/// one place the crate copies a key, and it copies it into another lock.
pub(crate) fn copy(s: &SecretBuf) -> Result<SecretBuf, TlsError> {
    s.expose(|b| hold(b.to_vec()))
}
