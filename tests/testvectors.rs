// SPDX-License-Identifier: MIT OR Apache-2.0
//! Test vectors — **normative** (SPEC-nettls §6.14).
//!
//! The vectors in `testvectors/canonical.json` are the answer key. Not the
//! code: **the file**. If a vector fails, the question is "what does the
//! specification say", not "what does the code do". These tests and
//! `nettls-py/tests/test_nettls.py` read the same file, from Rust and from
//! Python.
//!
//! `WRITE_VECTORS=1 cargo test --test testvectors` regenerates the file: the
//! test then writes what the code builds and returns without comparing. What
//! the committed file guarantees is therefore that the bytes stand still; a
//! regenerated file is a deliberate change of the format and must be read as
//! one.
//!
//! ## What they catch
//!
//! Code can agree with itself and still be wrong. The vectors show that it
//! agrees with **the contract** — and they cover the entire path from object
//! to bytes: field order, newlines, trailing newline, encoding.
//!
//! That is exactly where it broke once, when Python had its own
//! implementation: Rust picked hex, Python base64. Both were legal. Neither
//! was the contract, because the contract did not say.
//!
//! The vectors of the three messages signed with a key the caller holds —
//! the approval, the receipt and the handled message — carry a **signature**
//! too: ML-DSA-65 with Ed25519, krypto's hybrid, made with a fixed test key
//! under the message's first line as its context *(0.12.0)*. Its ML-DSA half
//! is randomized, so its bytes are never compared: the stored signature must
//! verify over the canonical bytes under the fixed key's public key.
//!
//! `testvectors/canonical-earlier.json` holds the same three messages in
//! their earlier form, signed with Ed25519 alone, as nettls made them before
//! the hybrid signature; the approval and the receipt were released in that
//! form *(0.12.0)*. Ed25519 is deterministic, so there the signature's bytes are
//! compared too, and each message nettls makes in that form must verify
//! through `from_json` and `verify`. That file is never written by a test.
//!
//! `testvectors/keychange.json` holds one key change as nettls writes it: the
//! Ed25519 key of the earlier vectors vouches for the hybrid key of these
//! *(0.12.0)*. Its old signature is Ed25519 over the canonical bytes alone, its
//! new signature the hybrid under the first line as its context, and each
//! SHA-256 is over the raw public key. It must verify through `from_json` and
//! `verify`, and nettls must make it again byte for byte, but for the new
//! signature, which is randomized. That file is never written by a test.
//!
//! The vector names, descriptions and JSON field names went English on
//! 2026-08-15 together with the wire keys, before first adoption. The
//! canonical BYTES and signatures are unchanged — only versioned — they are
//! data, not prose.

use std::collections::BTreeMap;

use nettls::announcement::{Handled, Receipt};
use nettls::approval::Approval;
use nettls::canonical;
use nettls::keychange::{KeyChange, KeyChangeJson, KeyOwner};
use nettls::signature::SignatureKind;

const VECTOR_FILE: &str = "testvectors/canonical.json";

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq, Debug)]
struct Vector {
    /// What the vector covers, in plain text.
    what: String,
    /// The canonical string as **hex** — not as text.
    ///
    /// Hex because a trailing newline, a CR or an invisible character would
    /// otherwise vanish in a JSON string read by eye. The point of the vector
    /// is exactly those bytes.
    canonical_hex: String,
    /// ML-DSA-65 with Ed25519 signature over the string, with the test key,
    /// under the string's first line as its context. Only for the messages
    /// signed with a key the caller holds *(0.12.0)*.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hybrid_sig_hex: Option<String>,
}

/// The hybrid private key the vectors are signed with: the bytes 1 to 64.
/// Fixed, public, test vectors only *(0.12.0)*.
fn signing_key() -> krypto::SecretBuf {
    krypto::SecretBuf::from_vec((1..=64).collect()).unwrap()
}

/// The first line of a canonical string: its version tag, the context its
/// hybrid signature is made under.
fn context(canonical: &[u8]) -> &[u8] {
    canonical.split(|b| *b == b'\n').next().unwrap_or_default()
}

const FP_A: &str = "aa00112233445566778899aabbccddeeff00112233445566778899aabbccddee";
const FP_B: &str = "bb00112233445566778899aabbccddeeff00112233445566778899aabbccddee";
const FP_C: &str = "cc00112233445566778899aabbccddeeff00112233445566778899aabbccddee";

/// All the vectors, built from the canonical module. Those of the approval,
/// the receipt and the handled message are signed with [`signing_key`].
fn build() -> BTreeMap<String, Vector> {
    let mut v = BTreeMap::new();
    let key = signing_key();

    let mut add = |name: &str, what: &str, bytes: Vec<u8>| {
        let signed = name.starts_with("approve-")
            || name.starts_with("ack-")
            || name.starts_with("handled-");
        let hybrid_sig_hex = signed.then(|| {
            let sig = krypto::sign::mldsa65_ed25519_sign(&key, context(&bytes), &bytes).unwrap();
            krypto::hex::encode(&sig).unwrap()
        });
        v.insert(
            name.to_string(),
            Vector {
                what: what.to_string(),
                canonical_hex: krypto::hex::encode(&bytes).unwrap(),
                hybrid_sig_hex,
            },
        );
    };

    add(
        "approve-01-plain",
        "operator approval, ASCII username",
        canonical::approve_v2("gateway", FP_A, "operator", 1_700_000_000).unwrap(),
    );
    add(
        "approve-02-non-ascii",
        "operator approval with Norwegian characters — UTF-8 must give the same bytes on both sides",
        canonical::approve_v2("gateway", FP_A, "bjørn-øyvind", 1_700_000_000).unwrap(),
    );
    add(
        "approve-03-time-zero",
        "timestamp 0 — serialized as «0», not as an empty string",
        canonical::approve_v2("service", FP_B, "a", 0).unwrap(),
    );
    add(
        "approve-04-time-negative",
        "negative timestamp — signed decimal",
        canonical::approve_v2("service", FP_B, "a", -1).unwrap(),
    );
    add(
        "approve-05-max-lengths",
        "peer 32 chars, approved_by 64 chars — the limits must be equal on both sides",
        canonical::approve_v2(&"p".repeat(32), FP_C, &"u".repeat(64), 1).unwrap(),
    );

    add(
        "rotate-01-double-signed",
        "announcement in steady state — prev exists",
        canonical::rotate_v2("gateway", Some(FP_A), FP_B, FP_C, 1_700_000_000).unwrap(),
    );
    add(
        "rotate-02-bootstrap",
        "the first rotation — prev serialized as «-», not omitted",
        canonical::rotate_v2("gateway", None, FP_B, FP_C, 1_700_000_000).unwrap(),
    );

    add(
        "ack-01-plain",
        "receipt",
        canonical::rotate_ack_v3("service", "gateway", FP_C, 1_700_000_000).unwrap(),
    );
    add(
        "handled-01-plain",
        "handled message — the receipt's fields under its own first line (0.12.0)",
        canonical::rotate_handled_v2("service", "gateway", FP_C, 1_700_000_000).unwrap(),
    );

    add(
        "keychange-01-component",
        "key change for a component — the old key vouches for the new one (0.12.0)",
        canonical::keychange_v1("component", "service", FP_A, FP_B, 1_700_000_000).unwrap(),
    );
    add(
        "keychange-02-key-id",
        "key change for a key id — the looser name rule, a colon included (0.12.0)",
        canonical::keychange_v1("key-id", "op:alice", FP_B, FP_C, 1_700_000_000).unwrap(),
    );

    add(
        "pairsecret-01-plain",
        "rotation of the pair secret — signed by both parties",
        canonical::pairsecret_v1("service", "gateway", FP_A, FP_B, 1_700_000_000).unwrap(),
    );

    // `algsupport_v1` is deprecated with the support statement; its bytes stay fixed by the vector.
    #[allow(deprecated)]
    add(
        "algsupport-01-python-bridge",
        "signed AEAD support statement — the Python bridge case: a party that only supports aes256gcm declares it (0.8.2)",
        canonical::algsupport_v1("service", "aes256gcm", 1_700_000_000).unwrap(),
    );

    v
}

#[test]
fn vectors_match_byte_for_byte() {
    let built = build();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTOR_FILE);

    if std::env::var("WRITE_VECTORS").is_ok() {
        let json = serde_json::to_string_pretty(&built).unwrap();
        std::fs::write(&path, format!("{json}\n")).unwrap();
        eprintln!("wrote {} vectors to {}", built.len(), path.display());
        return;
    }

    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "could not read {} ({e}). First time? Run:\n    \
             WRITE_VECTORS=1 cargo test --test testvectors",
            path.display()
        )
    });
    let reference: BTreeMap<String, Vector> = serde_json::from_str(&text).unwrap();

    // No vector may vanish in silence. A deleted vector is a contract change,
    // and it must be visible in a diff.
    let missing: Vec<_> = reference
        .keys()
        .filter(|k| !built.contains_key(*k))
        .collect();
    assert!(
        missing.is_empty(),
        "vectors in the file that the code no longer produces: {missing:?} — \
         has a message form been removed without the contract changing?"
    );

    let public = krypto::sign::mldsa65_ed25519_public(&signing_key()).unwrap();
    for (name, expected) in &reference {
        let actual = &built[name];
        assert_eq!(
            actual.canonical_hex, expected.canonical_hex,
            "\nvector '{name}' ({}) does not match.\n  reference: {}\n  actual:    {}\n",
            expected.what, expected.canonical_hex, actual.canonical_hex
        );
        assert_eq!(
            actual.hybrid_sig_hex.is_some(),
            expected.hybrid_sig_hex.is_some(),
            "\nvector '{name}': a signature is stored where none is made, or the reverse\n"
        );
        // The ML-DSA half is randomized: the stored signature is verified,
        // not compared.
        if let Some(sig) = &expected.hybrid_sig_hex {
            let bytes = krypto::hex::decode(&expected.canonical_hex).unwrap();
            let sig = krypto::hex::decode(sig).unwrap();
            krypto::sign::mldsa65_ed25519_verify(&public, context(&bytes), &bytes, &sig)
                .unwrap_or_else(|e| {
                    panic!(
                        "\nthe stored signature for '{name}' does not verify over its canonical \
                         bytes under the test key, with its first line as the context: {e}\n"
                    )
                });
        }
    }

    // And new vectors must be committed, not merely exist in memory.
    let new_ones: Vec<_> = built
        .keys()
        .filter(|k| !reference.contains_key(*k))
        .collect();
    assert!(
        new_ones.is_empty(),
        "new vectors that are not committed: {new_ones:?} — run:\n    \
         WRITE_VECTORS=1 cargo test --test testvectors"
    );
}

// --------------------------------------------------------------------------- //
// The earlier form
// --------------------------------------------------------------------------- //

/// The earlier form's vectors: the approval, the receipt and the handled
/// message signed with Ed25519 alone, as nettls made them before the hybrid
/// signature *(0.12.0)*.
const EARLIER_VECTOR_FILE: &str = "testvectors/canonical-earlier.json";

/// A vector of the earlier form.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EarlierVector {
    /// What the vector covers, in plain text.
    what: String,
    /// The canonical string as hex.
    canonical_hex: String,
    /// The Ed25519 signature over the string with [`ed25519_seed`], over the
    /// bytes alone, with no context. Ed25519 is deterministic, so its bytes are
    /// compared.
    ed25519_sig_hex: String,
}

/// The Ed25519 private key the earlier vectors are signed with: the bytes 1 to
/// 32. Fixed, public, test vectors only.
fn ed25519_seed() -> krypto::SecretBuf {
    krypto::SecretBuf::from_vec((1..=32).collect()).unwrap()
}

/// The public key of [`ed25519_seed`].
// krypto marks Ed25519 alone as deprecated; the earlier vectors are signed with it, and krypto has no other function for its public key.
#[allow(deprecated)]
fn ed25519_public() -> Vec<u8> {
    krypto::sign::ed25519_public(&ed25519_seed())
        .unwrap()
        .to_vec()
}

/// The earlier vectors as nettls makes them: (canonical bytes, signature
/// as hex), made with `new_with` and `SignatureKind::Ed25519` and checked to
/// verify through `from_json` and `verify` with the Ed25519 public key.
fn build_earlier() -> BTreeMap<String, (Vec<u8>, String)> {
    let seed = ed25519_seed();
    let public = ed25519_public();
    let ed25519 = SignatureKind::Ed25519;
    let mut v = BTreeMap::new();

    for (name, peer, fp, approved_by, timestamp) in [
        (
            "approve-01-plain",
            "gateway",
            FP_A,
            "operator".to_string(),
            1_700_000_000,
        ),
        (
            "approve-02-non-ascii",
            "gateway",
            FP_A,
            "bjørn-øyvind".to_string(),
            1_700_000_000,
        ),
        ("approve-03-time-zero", "service", FP_B, "a".to_string(), 0),
        (
            "approve-04-time-negative",
            "service",
            FP_B,
            "a".to_string(),
            -1,
        ),
        (
            "approve-05-max-lengths",
            &"p".repeat(32),
            FP_C,
            "u".repeat(64),
            1,
        ),
    ] {
        let made = Approval::new_with(peer, fp, &approved_by, timestamp, "portal", &seed, ed25519)
            .unwrap();
        let json = made.to_json().unwrap();
        let keys = |id: &str| (id == "portal").then(|| public.clone());
        Approval::from_json(&json)
            .unwrap()
            .verify(peer, &keys)
            .unwrap_or_else(|e| panic!("the earlier vector '{name}' does not verify: {e}"));
        v.insert(name.to_string(), (made.canonical().unwrap(), json.sig));
    }

    let receipt =
        Receipt::new_with("service", "gateway", FP_C, 1_700_000_000, &seed, ed25519).unwrap();
    let json = receipt.to_json().unwrap();
    Receipt::from_json(&json)
        .unwrap()
        .verify("service", &public, FP_C)
        .expect("the earlier receipt verifies");
    v.insert(
        "ack-01-plain".to_string(),
        (receipt.canonical().unwrap(), json.sig),
    );

    let handled =
        Handled::new_with("service", "gateway", FP_C, 1_700_000_000, &seed, ed25519).unwrap();
    let json = handled.to_json().unwrap();
    Handled::from_json(&json)
        .unwrap()
        .verify("service", &public, FP_C)
        .expect("the earlier handled message verifies");
    v.insert(
        "handled-01-plain".to_string(),
        (handled.canonical().unwrap(), json.sig),
    );

    v
}

/// A receipt as the released code made it in the earlier form, signed with
/// [`ed25519_seed`].
const RELEASED_RECEIPT: &str = r#"{"v":"nettls-rotate-ack/v2","acker":"core","announcer":"portal","new_fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sent_at":1700000000,"sig":"416eb8e3ca33befcb54792df4b80e219d1ff4d074d9ea6b3a90dbbee9688897b15f1b07ad7c1c9813bd9b14644ff83d8eea570fc4bb448c7f2cc089a5359920f"}"#;

/// An approval as the released code made it in the earlier form, signed with
/// [`ed25519_seed`].
const RELEASED_APPROVAL: &str = r#"{"v":"nettls-approve/v1","peer":"portal","fingerprint":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","approved_by":"alice","timestamp":1700000000,"key_id":"portal","sig":"7925c90a5e9d48867a7f83a79a0d4820d91fb93f0d2cc511f95e5b046bc9092ad099d8ef976b47646c0c60ea67e5a1c8195ab59b3d232abd4a6128a05df38901"}"#;

/// The Ed25519 public key the released code gave for [`ed25519_seed`].
const RELEASED_ED25519_PUBLIC: &str =
    "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";

#[test]
fn messages_the_released_code_made_in_the_earlier_form_verify() {
    let public = krypto::hex::decode(RELEASED_ED25519_PUBLIC).unwrap();
    assert_eq!(public, ed25519_public());

    let receipt: nettls::announcement::ReceiptJson =
        serde_json::from_str(RELEASED_RECEIPT).unwrap();
    let receipt = Receipt::from_json(&receipt).unwrap();
    assert_eq!(receipt.kind(), SignatureKind::Ed25519);
    receipt
        .verify("core", &public, &"a".repeat(64))
        .expect("the released receipt verifies with the 32-byte key");

    let approval: nettls::approval::ApprovalJson = serde_json::from_str(RELEASED_APPROVAL).unwrap();
    let approval = Approval::from_json(&approval).unwrap();
    assert_eq!(approval.kind(), SignatureKind::Ed25519);
    let keys = |id: &str| (id == "portal").then(|| public.clone());
    approval
        .verify("portal", &keys)
        .expect("the released approval verifies with the 32-byte key");
}

#[test]
fn the_earlier_vectors_match_byte_for_byte() {
    // The file is the earlier form as nettls made it before the hybrid
    // signature, and is not written by this test: what nettls makes must
    // give the same bytes.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(EARLIER_VECTOR_FILE);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("could not read {}: {e}", path.display()));
    let reference: BTreeMap<String, EarlierVector> = serde_json::from_str(&text).unwrap();
    let built = build_earlier();
    assert_eq!(
        reference.keys().collect::<Vec<_>>(),
        built.keys().collect::<Vec<_>>(),
        "the earlier vectors in the file and those nettls makes are not the same set"
    );
    for (name, expected) in &reference {
        let (bytes, sig) = &built[name];
        assert_eq!(
            krypto::hex::encode(bytes).unwrap(),
            expected.canonical_hex,
            "\nthe earlier vector '{name}' ({}) does not match\n",
            expected.what
        );
        assert_eq!(
            *sig, expected.ed25519_sig_hex,
            "\nthe Ed25519 signature of the earlier vector '{name}' does not match; Ed25519 is \
             deterministic, so the message or the signing changed\n"
        );
    }
}

// --------------------------------------------------------------------------- //
// The key change
// --------------------------------------------------------------------------- //

/// One key change as nettls writes it, from the Ed25519 key [`ed25519_seed`]
/// to the hybrid key [`signing_key`] *(0.12.0)*.
const KEYCHANGE_VECTOR_FILE: &str = "testvectors/keychange.json";

/// The stored key change.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyChangeVector {
    /// What the vector covers, in plain text.
    what: String,
    /// The key change in its JSON form.
    message: KeyChangeJson,
}

#[test]
// krypto marks Ed25519 alone as deprecated; the old key of the stored key change is Ed25519.
#[allow(deprecated)]
fn the_stored_key_change_verifies_and_nettls_makes_it_again() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(KEYCHANGE_VECTOR_FILE);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("could not read {}: {e}", path.display()));
    let stored: KeyChangeVector = serde_json::from_str(&text).unwrap();
    let what = &stored.what;
    let m = &stored.message;
    let old_public = ed25519_public();
    let new_public = krypto::sign::mldsa65_ed25519_public(&signing_key()).unwrap();

    // Through nettls: the held Ed25519 key gets the new key back.
    let read = KeyChange::from_json(m).unwrap();
    let given = read
        .verify(KeyOwner::Component, "service", &old_public)
        .unwrap_or_else(|e| panic!("the stored key change ({what}) does not verify: {e}"));
    assert_eq!(given, new_public);

    // The same against krypto: each SHA-256 is over the raw public key, the old
    // signature is Ed25519 over the canonical bytes alone, and the new one is
    // the hybrid under the first line as its context.
    let hash = |key: &[u8]| krypto::hex::encode(&krypto::sha256(key)).unwrap();
    assert_eq!(m.old_key_sha256, hash(&old_public));
    assert_eq!(m.new_key_sha256, hash(&new_public));
    let bytes = read.canonical().unwrap();
    let sig_old = krypto::hex::decode(&m.sig_old).unwrap();
    krypto::sign::ed25519_verify(&old_public, &bytes, &sig_old).expect("the old signature");
    let sig_new = krypto::hex::decode(&m.sig_new).unwrap();
    krypto::sign::mldsa65_ed25519_verify(&new_public, context(&bytes), &bytes, &sig_new)
        .expect("the new signature");

    // nettls makes it again byte for byte, but for the randomized new signature.
    let mut made = KeyChange::new(
        KeyOwner::Component,
        "service",
        1_700_000_000,
        &ed25519_seed(),
        SignatureKind::Ed25519,
        &signing_key(),
    )
    .unwrap()
    .to_json()
    .unwrap();
    made.sig_new = m.sig_new.clone();
    assert_eq!(
        serde_json::to_value(&made).unwrap(),
        serde_json::to_value(m).unwrap(),
        "\nnettls does not make the stored key change ({what}) again\n"
    );
}
