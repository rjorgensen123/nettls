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
//! The vector names, descriptions and JSON field names went English on
//! 2026-08-15 together with the wire keys, before first adoption. The
//! canonical BYTES and signatures are unchanged — only versioned — they are
//! data, not prose.

use std::collections::BTreeMap;

use nettls::canonical;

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
        "pairsecret-01-plain",
        "rotation of the pair secret — signed by both parties",
        canonical::pairsecret_v1("service", "gateway", FP_A, FP_B, 1_700_000_000).unwrap(),
    );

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
