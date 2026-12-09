// SPDX-License-Identifier: MIT OR Apache-2.0
//! The key change — the old signing key vouches for the new one *(0.12.0)*.
//!
//! A signing key the caller holds, the service's key that signs receipts and
//! handled messages or the operator's key that signs approvals, is replaced in
//! one of two ways. The operator hands out the new public key, as the first
//! one was handed out. Or, by choice, the owner sends a key change: a message
//! signed by the old key, which vouches for the new one, and by the new key,
//! which shows it is held. A peer that verifies it with the key it holds for
//! that owner gets the new public key back, and stores it in the old one's
//! place: nettls keeps no state, and a key is trusted while the program holds
//! it.
//!
//! One message serves both owners. Its owner kind is signed with it: a
//! component, named as an acker is, or a key id, named as an approval's
//! `key_id` is, so a change for the component `portal` is not one for the key
//! id `portal`.
//!
//! The old key is Ed25519 or ML-DSA-65 with Ed25519; the new key is always
//! ML-DSA-65 with Ed25519, and never the same key as the old. The JSON carries
//! the new key as the message states it, unverified. [`KeyChange::verify`] is
//! the only way to get it with the proof that the held key vouches for it, and
//! a program stores only what `verify` returns.
//!
//! **A key change is only as strong as the old key.** Whoever holds a stolen
//! old key, or can forge its signatures, as a quantum computer can for
//! Ed25519, can carry the trust to a key of their own. Where the old key may be
//! compromised, start fresh: hand out a new key, and for an operator's key make
//! a new approval. nettls keeps no record of a key change, so two changes from
//! the same old key both verify for as long as the old key is held;
//! `sent_at`, the signer's own clock, is there for the program to choose.
//!
//! A change from an Ed25519 key rests on krypto's Ed25519 functions, which
//! krypto marks as on the way out; it lasts as long as krypto has them.

use serde::{Deserialize, Serialize};

use crate::canonical::{self, OWNER_COMPONENT, OWNER_KEY_ID};
use crate::error::{TlsError, to_hex};
use crate::fingerprint::same_fingerprint;
use crate::signature::{
    SignatureKind, ed25519_public, exact_from_hex, kind_of_public_key, sign_hybrid, sign_with,
    signature_of_kind_from_hex, verify_hybrid_carried, verify_kind,
};

/// Who a key change is about *(0.12.0)*.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyOwner {
    /// A component, by its component name: the key that signs its receipts
    /// and handled messages. `component` on the wire.
    Component,
    /// A key id, such as `portal` or `op:<name>`: the key that signs
    /// approvals. `key-id` on the wire.
    KeyId,
}

impl KeyOwner {
    /// The owner kind as it is written in the canonical form and in JSON.
    fn token(self) -> &'static str {
        match self {
            KeyOwner::Component => OWNER_COMPONENT,
            KeyOwner::KeyId => OWNER_KEY_ID,
        }
    }

    /// The owner kind as it is named in an error.
    fn noun(self) -> &'static str {
        match self {
            KeyOwner::Component => "component",
            KeyOwner::KeyId => "key id",
        }
    }
}

/// Serialized key change *(0.12.0)*. A key the type does not know is refused
/// when the JSON is read.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyChangeJson {
    /// Always `"nettls-keychange/v1"`.
    pub v: String,
    /// `"component"` or `"key-id"`.
    pub owner_kind: String,
    /// The component name, or the key id.
    pub owner: String,
    /// The SHA-256 of the old public key, 64 lowercase hex characters.
    pub old_key_sha256: String,
    /// The SHA-256 of the new public key, 64 lowercase hex characters.
    pub new_key_sha256: String,
    /// The new ML-DSA-65 with Ed25519 public key, lowercase hex: exactly 3968
    /// characters. It is the key as the message states it, unverified; the
    /// key to store is the one [`KeyChange::verify`] returns.
    pub new_key: String,
    /// The signer's own clock, unix seconds UTC. Signed; no `verify` compares
    /// it with a clock.
    pub sent_at: i64,
    /// The old key's signature, lowercase hex: exactly 128 characters for an
    /// Ed25519 key, 6746 for an ML-DSA-65 with Ed25519 key.
    pub sig_old: String,
    /// The new key's ML-DSA-65 with Ed25519 signature, lowercase hex: exactly
    /// 6746 characters.
    pub sig_new: String,
}

/// "The key that was mine vouches for the key that is mine now" *(0.12.0)*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyChange {
    owner_kind: KeyOwner,
    owner: String,
    old_kind: SignatureKind,
    old_key_sha256: String,
    new_key_sha256: String,
    new_key: Vec<u8>,
    sent_at: i64,
    sig_old: Vec<u8>,
    sig_new: Vec<u8>,
}

impl KeyChange {
    /// Makes and signs a key change for `owner`, named by `owner_kind`
    /// *(0.12.0)*. `old_signing_key` is the old private key, of `old_kind`:
    /// 32 bytes for Ed25519, 64 for ML-DSA-65 with Ed25519. `new_signing_key`
    /// is the new private key, always ML-DSA-65 with Ed25519, 64 bytes, made
    /// with `krypto::sign::mldsa65_ed25519_keypair`.
    ///
    /// An `owner` outside its kind's rule, and an old and a new key that are
    /// the same key, are [`TlsError::Params`]. A key of the wrong length, and a
    /// failure inside krypto, are [`TlsError::Sign`] with krypto's text, naming
    /// the old or the new key; a random source that does not answer is
    /// [`TlsError::Random`]. krypto's stack for signing holds here as for a
    /// receipt.
    pub fn new(
        owner_kind: KeyOwner,
        owner: &str,
        sent_at: i64,
        old_signing_key: &krypto::SecretBuf,
        old_kind: SignatureKind,
        new_signing_key: &krypto::SecretBuf,
    ) -> Result<Self, TlsError> {
        canonical::require_owner(owner_kind.token(), owner, "owner")?;
        let old_public = match old_kind {
            SignatureKind::MlDsa65Ed25519 => krypto::sign::mldsa65_ed25519_public(old_signing_key),
            SignatureKind::Ed25519 => ed25519_public(old_signing_key),
        }
        .map_err(|e| TlsError::Sign(format!("the old signing key could not be used: {e}")))?;
        let new_key = krypto::sign::mldsa65_ed25519_public(new_signing_key)
            .map_err(|e| TlsError::Sign(format!("the new signing key could not be used: {e}")))?;
        let old_key_sha256 = key_sha256("the old key", &old_public)?;
        let new_key_sha256 = key_sha256("the new key", &new_key)?;
        let message = canonical::keychange_v1(
            owner_kind.token(),
            owner,
            &old_key_sha256,
            &new_key_sha256,
            sent_at,
        )?;
        let sig_old = sign_with(old_kind, old_signing_key, canonical::KEYCHANGE_V1, &message)
            .map_err(|e| which("the old key's signature", e))?;
        let sig_new = sign_hybrid(new_signing_key, canonical::KEYCHANGE_V1, &message)
            .map_err(|e| which("the new key's signature", e))?;
        Ok(Self {
            owner_kind,
            owner: owner.to_string(),
            old_kind,
            old_key_sha256,
            new_key_sha256,
            new_key,
            sent_at,
            sig_old,
            sig_new,
        })
    }

    /// The canonical string this key change signs.
    pub fn canonical(&self) -> Result<Vec<u8>, TlsError> {
        canonical::keychange_v1(
            self.owner_kind.token(),
            &self.owner,
            &self.old_key_sha256,
            &self.new_key_sha256,
            self.sent_at,
        )
    }

    /// Verifies the key change against `held_key`, the public key the caller
    /// holds for `expected_owner`, named by `expected_owner_kind`, and gives
    /// back the new ML-DSA-65 with Ed25519 public key, 1984 bytes, for the
    /// caller to store in the old one's place *(0.12.0)*.
    ///
    /// Checked in this order, and nothing is given back unless all hold:
    /// `expected_owner` by its kind's rule ([`TlsError::Params`]); the owner
    /// and its kind are the expected ones ([`TlsError::ProofInvalid`]);
    /// `held_key` is 32 bytes (Ed25519) or 1984 bytes (ML-DSA-65 with Ed25519),
    /// which decides its kind before any cryptography ([`TlsError::Params`]);
    /// its kind is that of the old key's signature, and its SHA-256 is the old
    /// key's the change names ([`TlsError::ProofInvalid`]); the old key's
    /// signature holds; the new key is the one whose SHA-256 the change names;
    /// the new key's signature holds. A held key krypto refuses is
    /// [`TlsError::Params`], and a new key krypto refuses is
    /// [`TlsError::ProofInvalid`], since it comes with the message.
    pub fn verify(
        &self,
        expected_owner_kind: KeyOwner,
        expected_owner: &str,
        held_key: &[u8],
    ) -> Result<Vec<u8>, TlsError> {
        canonical::require_owner(
            expected_owner_kind.token(),
            expected_owner,
            "expected_owner",
        )?;
        if self.owner_kind != expected_owner_kind || self.owner != expected_owner {
            return Err(TlsError::ProofInvalid(format!(
                "the key change is for the {} {:?}, but the {} {expected_owner:?} was expected — \
                 a key change for one owner says nothing about another",
                self.owner_kind.noun(),
                self.owner,
                expected_owner_kind.noun()
            )));
        }
        let Some(held_kind) = kind_of_public_key(held_key.len()) else {
            return Err(TlsError::Params(format!(
                "the held key is {} bytes, but a key is 32 bytes (Ed25519) or 1984 bytes \
                 (ML-DSA-65 with Ed25519)",
                held_key.len()
            )));
        };
        if held_kind != self.old_kind {
            return Err(TlsError::ProofInvalid(format!(
                "the old key's signature is made with {}, but the held key is {}: a message is \
                 verified only with the kind of key held for its sender",
                kind_name(self.old_kind),
                kind_name(held_kind)
            )));
        }
        let held_sha256 = key_sha256("the held key", held_key)?;
        if !same_fingerprint(&held_sha256, &self.old_key_sha256) {
            return Err(TlsError::ProofInvalid(format!(
                "the key change is from the key with SHA-256 {}, but the key held for {:?} has \
                 SHA-256 {held_sha256}: it is not from the key the program holds",
                self.old_key_sha256, self.owner
            )));
        }
        let message = self.canonical()?;
        verify_kind(
            self.old_kind,
            held_key,
            "the held key",
            canonical::KEYCHANGE_V1,
            &message,
            &self.sig_old,
        )
        .map_err(|e| which("the old key's signature", e))?;
        let new_sha256 = key_sha256("the new key", &self.new_key)?;
        if !same_fingerprint(&new_sha256, &self.new_key_sha256) {
            return Err(TlsError::ProofInvalid(format!(
                "the new key in the key change has SHA-256 {new_sha256}, but the change names \
                 {}: it is not the key the signatures are over",
                self.new_key_sha256
            )));
        }
        verify_hybrid_carried(
            &self.new_key,
            "the new key in the key change",
            canonical::KEYCHANGE_V1,
            &message,
            &self.sig_new,
        )
        .map_err(|e| which("the new key's signature", e))?;
        Ok(self.new_key.clone())
    }

    /// Who the key change is about: a component or a key id.
    pub fn owner_kind(&self) -> KeyOwner {
        self.owner_kind
    }
    /// The component name, or the key id.
    pub fn owner(&self) -> &str {
        &self.owner
    }
    /// The kind of the old key, which signed `sig_old`.
    pub fn old_kind(&self) -> SignatureKind {
        self.old_kind
    }
    /// The signer's clock.
    pub fn sent_at(&self) -> i64 {
        self.sent_at
    }

    /// To serialized form. Fails with [`TlsError::Encode`] when a key or a
    /// signature cannot be encoded as hex.
    pub fn to_json(&self) -> Result<KeyChangeJson, TlsError> {
        Ok(KeyChangeJson {
            v: canonical::KEYCHANGE_V1.to_string(),
            owner_kind: self.owner_kind.token().to_string(),
            owner: self.owner.clone(),
            old_key_sha256: self.old_key_sha256.clone(),
            new_key_sha256: self.new_key_sha256.clone(),
            new_key: to_hex("the new key", &self.new_key)?,
            sent_at: self.sent_at,
            sig_old: to_hex("the old key's signature", &self.sig_old)?,
            sig_new: to_hex("the new key's signature", &self.sig_new)?,
        })
    }

    /// From serialized form. Fail-closed: a `v` that is not
    /// `nettls-keychange/v1`, an unknown owner kind, an owner outside its
    /// kind's rule, a hash that is not 64 lowercase hex characters, two equal
    /// hashes, a `new_key` that is not exactly 3968 lowercase hex characters, a
    /// `sig_old` that is not exactly 128 or 6746, and a `sig_new` that is not
    /// exactly 6746, are [`TlsError::Proof`], each length before its field is
    /// decoded. The length of `sig_old` gives the old key's kind.
    pub fn from_json(j: &KeyChangeJson) -> Result<Self, TlsError> {
        canonical::require_version(&j.v, canonical::KEYCHANGE_V1)?;
        canonical::keychange_v1(
            &j.owner_kind,
            &j.owner,
            &j.old_key_sha256,
            &j.new_key_sha256,
            j.sent_at,
        )
        .map_err(TlsError::params_as_proof)?;
        let owner_kind = match j.owner_kind.as_str() {
            OWNER_COMPONENT => KeyOwner::Component,
            OWNER_KEY_ID => KeyOwner::KeyId,
            _ => {
                return Err(TlsError::Proof(
                    "owner_kind: the canonical form took an owner kind this type does not know"
                        .into(),
                ));
            }
        };
        let new_key = exact_from_hex(
            &j.new_key,
            "new_key",
            krypto::sign::MLDSA65_ED25519_PUBLIC_LEN,
            "an ML-DSA-65 with Ed25519 public key",
        )?;
        let old_kind = old_signature_kind(&j.sig_old)?;
        Ok(Self {
            owner_kind,
            owner: j.owner.clone(),
            old_kind,
            old_key_sha256: j.old_key_sha256.clone(),
            new_key_sha256: j.new_key_sha256.clone(),
            new_key,
            sent_at: j.sent_at,
            sig_old: signature_of_kind_from_hex(&j.sig_old, "sig_old", old_kind)?,
            sig_new: signature_of_kind_from_hex(
                &j.sig_new,
                "sig_new",
                SignatureKind::MlDsa65Ed25519,
            )?,
        })
    }
}

/// The SHA-256 of the public key `key`, named `what`, as 64 lowercase hex
/// characters.
fn key_sha256(what: &str, key: &[u8]) -> Result<String, TlsError> {
    to_hex(&format!("the SHA-256 of {what}"), &krypto::sha256(key))
}

/// The kind of the old key's signature `sig_old`, by its length in hex: 128
/// characters for Ed25519, 6746 for ML-DSA-65 with Ed25519. Any other length
/// is [`TlsError::Proof`].
fn old_signature_kind(sig_old: &str) -> Result<SignatureKind, TlsError> {
    let ed25519 = 2 * krypto::sign::ED25519_SIG_LEN;
    let hybrid = 2 * krypto::sign::MLDSA65_ED25519_SIG_LEN;
    match sig_old.len() {
        n if n == ed25519 => Ok(SignatureKind::Ed25519),
        n if n == hybrid => Ok(SignatureKind::MlDsa65Ed25519),
        n => {
            let found = if sig_old.is_ascii() {
                format!("sig_old is {n} characters")
            } else {
                "sig_old holds characters that are not hex".to_string()
            };
            Err(TlsError::Proof(format!(
                "{found}, but the old key's signature is {ed25519} characters of hex (Ed25519) \
                 or {hybrid} (ML-DSA-65 with Ed25519); it was not decoded"
            )))
        }
    }
}

/// The kind of a key, as an error names it.
fn kind_name(kind: SignatureKind) -> &'static str {
    match kind {
        SignatureKind::MlDsa65Ed25519 => "an ML-DSA-65 with Ed25519 key (1984 bytes)",
        SignatureKind::Ed25519 => "an Ed25519 key (32 bytes)",
    }
}

/// `e` with `signature`, the signature it is about, in front of its text,
/// when it is a refusal of that signature or a failure to make it.
fn which(signature: &str, e: TlsError) -> TlsError {
    match e {
        TlsError::ProofInvalid(s) => TlsError::ProofInvalid(format!("{signature}: {s}")),
        TlsError::Sign(s) => TlsError::Sign(format!("{signature}: {s}")),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use krypto::SecretBuf;

    /// An Ed25519 private key.
    fn ed25519_seed() -> SecretBuf {
        SecretBuf::from_vec(vec![3u8; 32]).unwrap()
    }

    /// An ML-DSA-65 with Ed25519 private key, made from `byte`.
    fn hybrid_key(byte: u8) -> SecretBuf {
        SecretBuf::from_vec(vec![byte; 64]).unwrap()
    }

    fn hybrid_public(key: &SecretBuf) -> Vec<u8> {
        krypto::sign::mldsa65_ed25519_public(key).unwrap()
    }

    /// A key change for the component "service", read back from its JSON.
    fn change(old: &SecretBuf, old_kind: SignatureKind, new: &SecretBuf) -> KeyChange {
        let k = KeyChange::new(KeyOwner::Component, "service", 100, old, old_kind, new).unwrap();
        KeyChange::from_json(&k.to_json().unwrap()).unwrap()
    }

    #[test]
    fn an_ed25519_key_vouches_for_a_hybrid_key_and_verify_gives_the_new_key() {
        let held = ed25519_public(&ed25519_seed()).unwrap();
        let k = change(&ed25519_seed(), SignatureKind::Ed25519, &hybrid_key(5));
        assert_eq!(k.old_kind(), SignatureKind::Ed25519);
        assert_eq!(k.to_json().unwrap().sig_old.len(), 128);
        let new_key = k.verify(KeyOwner::Component, "service", &held).unwrap();
        assert_eq!(new_key, hybrid_public(&hybrid_key(5)));
    }

    #[test]
    fn a_hybrid_key_vouches_for_a_new_hybrid_key() {
        let held = hybrid_public(&hybrid_key(4));
        let k = KeyChange::new(
            KeyOwner::KeyId,
            "op:alice",
            100,
            &hybrid_key(4),
            SignatureKind::MlDsa65Ed25519,
            &hybrid_key(5),
        )
        .unwrap();
        let k = KeyChange::from_json(&k.to_json().unwrap()).unwrap();
        let new_key = k.verify(KeyOwner::KeyId, "op:alice", &held).unwrap();
        assert_eq!(new_key, hybrid_public(&hybrid_key(5)));
    }

    #[test]
    fn a_key_change_by_key_id_read_with_an_owner_outside_the_free_text_rule_is_proof() {
        let k = KeyChange::new(
            KeyOwner::KeyId,
            "op:alice",
            100,
            &hybrid_key(4),
            SignatureKind::MlDsa65Ed25519,
            &hybrid_key(5),
        )
        .unwrap();
        let mut j = k.to_json().unwrap();
        j.owner = "op:al\u{202e}ice".into();
        let err = KeyChange::from_json(&j).unwrap_err();
        assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
        let text = err.to_string();
        assert!(
            text.contains("owner: holds a character that is not a Latin letter"),
            "{text}"
        );
        assert!(!text.contains("op:al"), "{text}");
    }

    #[test]
    fn a_key_change_not_from_the_held_key_is_refused() {
        let other = ed25519_public(&SecretBuf::from_vec(vec![9u8; 32]).unwrap()).unwrap();
        let k = change(&ed25519_seed(), SignatureKind::Ed25519, &hybrid_key(5));
        let err = k
            .verify(KeyOwner::Component, "service", &other)
            .unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("it is not from the key the program holds"),
            "{err}"
        );
    }

    #[test]
    fn an_old_signature_of_another_kind_than_the_held_key_is_refused() {
        // The old key named by its hash is the held hybrid key, but the old
        // signature is Ed25519: the kind of the key held decides.
        let held = hybrid_public(&hybrid_key(4));
        let ed25519 = change(&ed25519_seed(), SignatureKind::Ed25519, &hybrid_key(5));
        let mut j = change(
            &hybrid_key(4),
            SignatureKind::MlDsa65Ed25519,
            &hybrid_key(5),
        )
        .to_json()
        .unwrap();
        j.sig_old = ed25519.to_json().unwrap().sig_old;
        let err = KeyChange::from_json(&j)
            .unwrap()
            .verify(KeyOwner::Component, "service", &held)
            .unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            err.to_string().contains(
                "the old key's signature is made with an Ed25519 key (32 bytes), but the held key \
                 is an ML-DSA-65 with Ed25519 key (1984 bytes)"
            ),
            "{err}"
        );
    }

    #[test]
    fn a_key_change_whose_new_key_or_its_signature_is_not_the_signed_one_is_refused() {
        let held = ed25519_public(&ed25519_seed()).unwrap();
        let k = change(&ed25519_seed(), SignatureKind::Ed25519, &hybrid_key(5));
        let other = change(&ed25519_seed(), SignatureKind::Ed25519, &hybrid_key(6))
            .to_json()
            .unwrap();

        let mut swapped_key = k.to_json().unwrap();
        swapped_key.new_key = other.new_key.clone();
        let err = KeyChange::from_json(&swapped_key)
            .unwrap()
            .verify(KeyOwner::Component, "service", &held)
            .unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("it is not the key the signatures are over"),
            "{err}"
        );

        let mut swapped_sig = k.to_json().unwrap();
        swapped_sig.sig_new = other.sig_new;
        let err = KeyChange::from_json(&swapped_sig)
            .unwrap()
            .verify(KeyOwner::Component, "service", &held)
            .unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            err.to_string().contains(
                "the new key's signature: the ML-DSA-65 with Ed25519 signature does not hold"
            ),
            "{err}"
        );
    }

    #[test]
    fn a_key_change_for_another_owner_or_owner_kind_is_refused() {
        let held = ed25519_public(&ed25519_seed()).unwrap();
        let k = KeyChange::new(
            KeyOwner::Component,
            "portal",
            100,
            &ed25519_seed(),
            SignatureKind::Ed25519,
            &hybrid_key(5),
        )
        .unwrap();
        for (kind, owner, text) in [
            (
                KeyOwner::Component,
                "service",
                "the key change is for the component \"portal\", but the component \"service\" \
                 was expected",
            ),
            (
                KeyOwner::KeyId,
                "portal",
                "the key change is for the component \"portal\", but the key id \"portal\" was \
                 expected",
            ),
        ] {
            let err = k.verify(kind, owner, &held).unwrap_err();
            assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
            assert!(err.to_string().contains(text), "{err}");
        }
    }

    #[test]
    fn the_same_key_as_old_and_new_is_refused() {
        let err = KeyChange::new(
            KeyOwner::Component,
            "service",
            100,
            &hybrid_key(5),
            SignatureKind::MlDsa65Ed25519,
            &hybrid_key(5),
        )
        .unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("the old and the new key are the same key"),
            "{err}"
        );

        let mut j = change(&ed25519_seed(), SignatureKind::Ed25519, &hybrid_key(5))
            .to_json()
            .unwrap();
        j.new_key_sha256 = j.old_key_sha256.clone();
        let err = KeyChange::from_json(&j).unwrap_err();
        assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
    }

    /// Verifies `j` against `held` for the component "service", and requires
    /// a `ProofInvalid` from the old key's signature.
    fn refused_by_the_old_signature(j: &KeyChangeJson, held: &[u8]) -> String {
        let err = KeyChange::from_json(j)
            .unwrap()
            .verify(KeyOwner::Component, "service", held)
            .unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        let text = err.to_string();
        assert!(text.contains("the old key's signature: "), "{text}");
        text
    }

    #[test]
    fn an_old_signature_by_another_key_of_the_held_kind_does_not_hold() {
        // The change names the held key's SHA-256 and carries a new key whose
        // signature holds; only the old key's signature, made by another key
        // of the held key's kind, is wrong.
        for (old, other, kind, text) in [
            (
                ed25519_seed(),
                SecretBuf::from_vec(vec![9u8; 32]).unwrap(),
                SignatureKind::Ed25519,
                "the Ed25519 signature does not hold",
            ),
            (
                hybrid_key(4),
                hybrid_key(7),
                SignatureKind::MlDsa65Ed25519,
                "the ML-DSA-65 with Ed25519 signature does not hold",
            ),
        ] {
            let held = match kind {
                SignatureKind::Ed25519 => ed25519_public(&old).unwrap(),
                _ => hybrid_public(&old),
            };
            let k = change(&old, kind, &hybrid_key(5));
            let mut j = k.to_json().unwrap();
            let by_other = sign_with(
                kind,
                &other,
                canonical::KEYCHANGE_V1,
                &k.canonical().unwrap(),
            )
            .unwrap();
            j.sig_old = to_hex("the signature", &by_other).unwrap();
            let refusal = refused_by_the_old_signature(&j, &held);
            assert!(refusal.contains(text), "{refusal}");
        }
    }

    #[test]
    fn an_altered_owner_or_new_key_is_refused_by_the_old_signature() {
        let held = ed25519_public(&ed25519_seed()).unwrap();
        let k = change(&ed25519_seed(), SignatureKind::Ed25519, &hybrid_key(5));

        // The owner changed: the expected owner is the one the JSON names.
        let mut owner = k.to_json().unwrap();
        owner.owner = "portal".into();
        let err = KeyChange::from_json(&owner)
            .unwrap()
            .verify(KeyOwner::Component, "portal", &held)
            .unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("the old key's signature: the Ed25519 signature does not hold"),
            "{err}"
        );

        // Another new key, with its hash and a signature it makes again over
        // the changed form; the old key's signature is left as it was.
        let other = hybrid_key(6);
        let other_public = hybrid_public(&other);
        let mut new_key = k.to_json().unwrap();
        new_key.new_key = to_hex("the key", &other_public).unwrap();
        new_key.new_key_sha256 = key_sha256("the key", &other_public).unwrap();
        let message = canonical::keychange_v1(
            &new_key.owner_kind,
            &new_key.owner,
            &new_key.old_key_sha256,
            &new_key.new_key_sha256,
            new_key.sent_at,
        )
        .unwrap();
        let resigned = sign_hybrid(&other, canonical::KEYCHANGE_V1, &message).unwrap();
        new_key.sig_new = to_hex("the signature", &resigned).unwrap();
        let refusal = refused_by_the_old_signature(&new_key, &held);
        assert!(
            refusal.contains("the Ed25519 signature does not hold"),
            "{refusal}"
        );
    }

    #[test]
    fn a_held_key_of_neither_kind_is_params() {
        let k = change(&ed25519_seed(), SignatureKind::Ed25519, &hybrid_key(5));
        let err = k
            .verify(KeyOwner::Component, "service", &[7u8; 33])
            .unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string().contains(
                "the held key is 33 bytes, but a key is 32 bytes (Ed25519) or 1984 bytes"
            ),
            "{err}"
        );
    }

    #[test]
    fn a_key_change_read_with_a_field_outside_its_rule_is_proof() {
        let k = change(&ed25519_seed(), SignatureKind::Ed25519, &hybrid_key(5));
        let j = k.to_json().unwrap();

        let mut ed25519_length_new_key = j.clone();
        ed25519_length_new_key.new_key = "00".repeat(32);
        let mut unknown_owner_kind = j.clone();
        unknown_owner_kind.owner_kind = "service".into();
        let mut odd_sig_old = j.clone();
        odd_sig_old.sig_old = "00".repeat(65);
        for (j, text) in [
            (
                ed25519_length_new_key,
                "new_key is 64 characters, but an ML-DSA-65 with Ed25519 public key is 3968 \
                 characters of hex (1984 bytes); it was not decoded",
            ),
            (
                unknown_owner_kind,
                "owner_kind: unknown value \"service\" — known: component, key-id",
            ),
            (
                odd_sig_old,
                "sig_old is 130 characters, but the old key's signature is 128 characters of \
                 hex (Ed25519) or 6746 (ML-DSA-65 with Ed25519)",
            ),
        ] {
            let err = KeyChange::from_json(&j).unwrap_err();
            assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
            assert!(err.to_string().contains(text), "{err}");
        }
    }

    #[test]
    fn json_round_trip_and_an_unknown_key_is_refused() {
        let k = KeyChange::new(
            KeyOwner::Component,
            "service",
            1_700_000_000,
            &ed25519_seed(),
            SignatureKind::Ed25519,
            &hybrid_key(5),
        )
        .unwrap();
        let text = serde_json::to_string(&k.to_json().unwrap()).unwrap();
        let read_back: KeyChangeJson = serde_json::from_str(&text).unwrap();
        assert_eq!(KeyChange::from_json(&read_back).unwrap(), k);
        assert_eq!(k.owner_kind(), KeyOwner::Component);
        assert_eq!(k.owner(), "service");
        assert_eq!(k.sent_at(), 1_700_000_000);

        let mut j = serde_json::to_value(k.to_json().unwrap()).unwrap();
        j["extra"] = 1.into();
        let err = serde_json::from_str::<KeyChangeJson>(&j.to_string()).unwrap_err();
        assert!(err.to_string().contains("unknown field `extra`"), "{err}");
    }
}
