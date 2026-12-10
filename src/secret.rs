// SPDX-License-Identifier: MIT OR Apache-2.0
//! Private keys in memory — what is locked, what is wiped, and what is neither.
//!
//! Since 0.8.3 every private key this crate *holds* lives in a
//! [`krypto::SecretBuf`]: `mlock`ed (never swapped to disk), zeroized on drop,
//! `[REDACTED]` in `Debug`, and readable only inside an `expose` closure. That
//! covers the PKCS#8 keys of the generation triple ([`OwnMaterial`],
//! [`Pending`]), the anchor handed to the consumer ([`TlsMaterial::anchor_pkcs8`]),
//! the PEM read from disk, the PEM unlocked from `material.locked`, which is
//! split into chain and key where it lies *(0.12.0)*, and the PEM written to
//! disk. The PEM reader that parses a key read from disk or unlocked copies
//! its base64 out of locked memory; that copy is named below. What the
//! announcer locks, and the previous-key file, are built in
//! place in locked memory, and sealed or written from there *(0.12.0)*. The
//! key material that opens an envelope in nettls' own earlier form, the shared
//! secret followed by the two public keys, is built in place in locked memory
//! too *(0.12.0)*. The previous key read back from `previous-key.json` goes
//! into one buffer reserved once at that file's bound, and is wiped
//! *(0.12.0)*.
//!
//! **The honest limit.** Ten places hold key material outside our fence, and
//! no amount of wrapping here changes that:
//!
//! - **The PEM reader's buffers.** Every private key nettls reads from PEM is
//!   read by the PEM reader of `rustls-pki-types`, which copies the key's
//!   base64 into a buffer of its own in ordinary memory and frees it without
//!   wiping it. When that buffer grows for a long key, the blocks it leaves
//!   are freed the same way; and when the base64 cannot be decoded, so is the
//!   part of the key decoded before the fault. A private-key block in the
//!   certificate PEM a program gives or names, a combined file or the same PEM
//!   given as both, lies in an ordinary buffer that is not wiped, and the
//!   reader of the certificates decodes every block it knows, so it copies and
//!   decodes that key too, into ordinary buffers it frees unwiped, also when
//!   the load succeeds.
//! - **rustls' own key.** `TlsMaterial` keeps the key as rustls'
//!   `PrivateKeyDer` because that is the only type rustls accepts. We wrap it
//!   in [`zeroize::Zeroizing`] as the first thing done with it *(0.12.0)*, so
//!   it is wiped on drop, also when the pair is refused, but it is ordinary heap
//!   — not locked. The copies `TlsMaterial` hands to rustls with `clone_key()`,
//!   to check the pair and to build a config, are loaded by rustls' provider
//!   (aws-lc-rs) under `Zeroizing`. And when a `ServerConfig` is built, the
//!   rustls provider parses the key into its own structures, which live as long
//!   as the config does.
//! - **The handshake secrets and record keys of a TLS connection.** rustls and
//!   the cipher library hold them in their own memory, not locked. For the
//!   AEGIS-256 suite nettls adds, nettls holds the record key in a `Zeroizing`
//!   array, wiped when rustls drops the suite's encrypter or decrypter but not
//!   locked, and copies it for each record into a value of the `aegis` crate
//!   that is not wiped.
//! - **rcgen at generation.** The freshly generated key pair passes through
//!   rcgen's `KeyPair` before it becomes ours.
//! - **krypto's X-Wing expansion** *(0.12.0)*. Each time krypto opens with a
//!   recipient's X-Wing private key — `envelope::open` — or gives the public
//!   key of one with `hpke_kem_public` — `RecipientKey::from_private`,
//!   `from_private_with`, and the pair check of `from_bytes` and
//!   `from_bytes_with` — and when `generate` or `generate_with` makes an X-Wing
//!   pair, the 32-byte key lies on the stack, and X-Wing expands it into the
//!   ML-KEM decapsulation key and an X25519 secret in ordinary memory, not
//!   locked. X-Wing wipes them when they are dropped, and krypto overwrites the
//!   stack afterwards.
//! - **krypto's Ed25519 signing** *(0.12.0)*. When a message is signed with an
//!   Ed25519 key, which is only by the caller's choice, and when a key change
//!   is made from one, the signing holds copies of the key on the stack, and
//!   krypto overwrites the stack afterwards.
//! - **krypto's P-256 signing.** When a message is signed with a
//!   certificate's ECDSA P-256 key, with `krypto::sign::ecdsa_p256_sign`, and
//!   when such a key is checked with `ecdsa_p256_public`, krypto parses the key
//!   into the `p256` crate's signing key, which wipes its scalar when it is
//!   dropped, and overwrites the stack afterwards.
//! - **krypto's ML-DSA-65 signing** *(0.12.0)*. When a message is signed with
//!   a certificate's ML-DSA-65 key, with `krypto::sign::mldsa65_sign`, and
//!   when such a key is checked with `mldsa65_public`, krypto hands ML-DSA the
//!   seed where it lies in locked memory, wipes the key expanded from it when
//!   it is dropped, and overwrites the stack afterwards.
//! - **krypto's X25519 key agreement** *(0.12.0)*. Opening an envelope in
//!   nettls' own earlier form calls `krypto::exchange::x25519_shared` directly:
//!   it copies the recipient's X25519 private key onto the stack and builds
//!   the shared secret in x25519-dalek's types, and krypto overwrites the
//!   stack afterwards. For an X25519 recipient key,
//!   `hpke_kem_public` copies the private key onto the stack into
//!   x25519-dalek's secret type to give the public key; krypto overwrites the
//!   stack afterwards.
//! - **serde_json's digits** *(0.12.0)*. As the previous key is written to
//!   `previous-key.json` and read back from it, with or without a password,
//!   serde_json formats or reads the digits of each of its bytes on its stack,
//!   which is not overwritten afterwards. The buffers themselves are the ones
//!   named above, and are wiped.
//!
//! Anything short-lived we cannot put in a `SecretBuf` (PEM handed in by the
//! consumer) is a `Zeroizing<Vec<u8>>` — guaranteed wipe, no lock. The PKCS#8
//! built from a SEC1 key passes through ordinary buffers that are wiped
//! *(0.12.0)*: the scalar is copied into one, which `SecretBuf::from_vec` wipes
//! as it takes it over, and the key is assembled in one buffer of its final
//! size, which is wiped in the same way. So does the PEM of a key nettls writes
//! *(0.12.0)*: its base64 is made in an ordinary buffer, wiped in the same way
//! as it goes into a `SecretBuf`, and the PEM is assembled from it in one
//! buffer of its final size, wiped in the same way.
//! `pem::wipe`, the best-effort loop this crate
//! carried under `forbid(unsafe_code)`, is gone: `zeroize` does the same job
//! with a guarantee, and without `unsafe` in this crate.
//!
//! `SecretBuf::from_vec`, and *(0.12.0)* `SecretBuf::fill_with` where a secret
//! is built in place, fail if the memory cannot be locked (`RLIMIT_MEMLOCK`),
//! or *(0.12.0)* if the content is over krypto's size limit,
//! `krypto::MAX_DATA_BYTES`. Both are hard errors here, never a silent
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

/// Refuses content of `len` bytes over `krypto::MAX_DATA_BYTES` before it is
/// copied anywhere, with the answer `SecretBuf::from_vec` gives for it:
/// [`TlsError::Params`], naming `what` *(0.12.0)*.
pub(crate) fn check_len(what: &str, len: usize) -> Result<(), TlsError> {
    let max = krypto::MAX_DATA_BYTES;
    if len > max {
        return Err(TlsError::not_held(
            what,
            krypto::Error::Format(format!("secret is {len} bytes — max {max}")),
        ));
    }
    Ok(())
}

/// A second locked copy. `SecretBuf` is deliberately not `Clone`; this is the
/// one place the crate copies a key, and it copies it into another lock,
/// built in place from the locked source *(0.12.0)*.
pub(crate) fn copy(s: &SecretBuf) -> Result<SecretBuf, TlsError> {
    s.expose(|b| joined("a private key", &[b]))
}

/// Builds a secret of `len` bytes in place in locked memory: krypto hands
/// `fill` the locked buffer, all zeros, and `fill` writes the secret straight
/// into it *(0.12.0)*. An error `fill` returns is returned as it is, and
/// krypto wipes what was written. A `len` over `krypto::MAX_DATA_BYTES` is
/// [`TlsError::Params`], and memory that cannot be locked
/// [`TlsError::LockedMemory`], both naming `what`; `fill` does not run then.
/// Nor does it when krypto hands a buffer of another length than `len`, which
/// is refused by [`exact_len`].
pub(crate) fn build(
    what: &str,
    len: usize,
    fill: impl FnOnce(&mut [u8]) -> Result<(), TlsError>,
) -> Result<SecretBuf, TlsError> {
    // krypto's `fill` answers with krypto's error type, so a nettls error is
    // kept beside it and comes back in its own class.
    let mut failed = None;
    let built = SecretBuf::fill_with(len, |out| {
        exact_len(what, len, out.len())
            .and_then(|()| fill(out))
            .map_err(|e| {
                failed = Some(e);
                krypto::Error::Format(format!("{what} could not be built"))
            })
    });
    match failed {
        Some(e) => Err(e),
        None => built.map_err(|e| TlsError::not_held(what, e)),
    }
}

/// Refuses a locked buffer of `given` bytes where `len` were asked for, before
/// anything is written into it *(0.12.0)*. krypto documents a buffer of
/// exactly the length asked for. Another length is [`TlsError::LockedMemory`],
/// the class of every other failure to get the locked buffer that was asked
/// for.
fn exact_len(what: &str, len: usize, given: usize) -> Result<(), TlsError> {
    if given == len {
        return Ok(());
    }
    Err(TlsError::LockedMemory(format!(
        "{what} (krypto gave a locked buffer of {given} bytes for the {len} asked for)"
    )))
}

/// `parts` one after the other, as one secret built in place by [`build`]
/// *(0.12.0)*. Its length is the sum of theirs, known before the buffer is
/// made; a sum a `usize` cannot hold is [`TlsError::Params`], as a length over
/// krypto's size limit is.
pub(crate) fn joined(what: &str, parts: &[&[u8]]) -> Result<SecretBuf, TlsError> {
    let len = parts
        .iter()
        .try_fold(0usize, |sum, part| sum.checked_add(part.len()))
        .ok_or_else(|| {
            TlsError::Params(format!(
                "{what} was not accepted: the lengths of its parts add up to more than a usize holds"
            ))
        })?;
    build(what, len, |out| {
        // `out` is `len` bytes, the sum of the parts, as `build` has checked,
        // so every byte of it is written once.
        for (to, from) in out
            .iter_mut()
            .zip(parts.iter().flat_map(|part| part.iter()))
        {
            *to = *from;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_holds_the_same_bytes() {
        let bytes: Vec<u8> = (0u8..138).collect();
        let key = SecretBuf::from_vec(bytes.clone()).unwrap();
        let second = copy(&key).unwrap();
        second.expose(|b| assert_eq!(b, &bytes[..]));
    }

    #[test]
    fn a_locked_buffer_of_another_length_than_asked_for_is_refused() {
        // krypto hands `build` exactly the length asked for, so the check is
        // called with another length here.
        assert!(exact_len("a test secret", 4, 4).is_ok());
        let err = exact_len("a test secret", 4, 5).unwrap_err();
        assert!(
            matches!(&err, TlsError::LockedMemory(s)
                if s == "a test secret (krypto gave a locked buffer of 5 bytes for the 4 asked for)"),
            "{err:?}"
        );
    }

    #[test]
    fn joined_holds_the_parts_one_after_the_other() {
        let secret = joined("a test secret", &[b"chain", b"", b"\n", b"key"]).unwrap();
        secret.expose(|b| assert_eq!(b, b"chain\nkey"));
        assert!(joined("a test secret", &[]).unwrap().is_empty());
    }

    #[test]
    fn an_error_from_the_fill_comes_back_in_its_own_class() {
        let err = build("a test secret", 4, |out| {
            out.fill(9);
            Err(TlsError::Encode("the test value".into()))
        })
        .unwrap_err();
        assert!(
            matches!(&err, TlsError::Encode(s) if s == "the test value"),
            "{err:?}"
        );
    }

    #[test]
    fn check_len_refuses_with_the_text_krypto_gives_for_the_same_length() {
        let len = krypto::MAX_DATA_BYTES + 1;
        let kryptos = SecretBuf::from_vec(vec![0u8; len]).unwrap_err();
        let err = check_len("the plaintext", len).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert_eq!(
            err.to_string(),
            TlsError::not_held("the plaintext", kryptos).to_string()
        );
    }

    #[test]
    fn a_secret_over_kryptos_limit_is_params_and_the_fill_does_not_run() {
        let large = vec![0u8; krypto::MAX_DATA_BYTES];
        let err = joined("a test secret", &[&large, b"x"]).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string().contains("a test secret was not accepted"),
            "{err}"
        );
        let mut ran = false;
        let err = build("a test secret", krypto::MAX_DATA_BYTES + 1, |_| {
            ran = true;
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(!ran, "the fill ran for a length over the limit");
    }
}
