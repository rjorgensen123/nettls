// SPDX-License-Identifier: MIT OR Apache-2.0
//! The error matrix, Rust side (SPEC-nettls §6.14b).
//!
//! `nettls-py/tests/test_errors.py` runs the same corpus from Python, and both read
//! **the same file**: `testvectors/errors.json`.
//!
//! ## Why the corpus is a file
//!
//! The vectors in `canonical.json` show the **valid** values. An attacker does
//! not live there. When Python had its own implementation, three divergences
//! got past every other test, because all of them sat in the handling of the
//! *invalid*:
//!
//! | Divergence | Rust | Python |
//! |---|---|---|
//! | Multi-byte UTF-8 in a hex field | **panic** | orderly error |
//! | C1 control character (U+0085) in a name | rejected | **accepted** |
//! | Broken PEM | wrapped error | **foreign exception type** |
//!
//! Since 0.11.0 Python runs this same code. The corpus stays one file, read by
//! both test suites, so the same cases are probed from Rust and from Python.
//!
//! ## Two levels, and the difference is not pedantry
//!
//! - **`parse`** — `from_json` must reject. Everything that goes into the
//!   canonical string: names, fingerprints, hex, version; and a
//!   `new_cert_pem` that is not exactly one CERTIFICATE block (0.12.0).
//! - **`verify`** — `from_json` may accept, but `verify` **must** reject.
//!   `new_cert_pem` is not part of the signed string — only the fingerprint
//!   is — so a block that is not the certificate is caught where the
//!   fingerprint is recomputed.
//!
//! A `parse` entry that is first stopped in `verify` would mean an invalid
//! value got to live as an object inside our program.
//!
//! ## Does a panic count as passing? No.
//!
//! A panic fails the test by itself in Rust. That is on purpose: it was
//! precisely a panic (`from_hex` on multi-byte UTF-8) that was the most severe
//! of the divergences, and it was reachable from `sig_curr` straight off the
//! network.
//!
//! The corpus vocabulary went fully English on 2026-08-15 together with the
//! wire keys (kinds `announcement`/`receipt`/`approval`, keys `name`/`field`/
//! `why`/`level`, levels `parse`/`verify`) — both suites read the same file and stay as they
//! are — data, not prose.

use nettls::announcement::{Announcement, AnnouncementJson, Receipt, ReceiptJson, der_from_pem};
use nettls::approval::{Approval, ApprovalJson};
use nettls::signature::from_hex;

const CORPUS_FILE: &str = "testvectors/errors.json";

fn corpus() -> serde_json::Value {
    let raw = std::fs::read_to_string(CORPUS_FILE)
        .unwrap_or_else(|e| panic!("could not read {CORPUS_FILE}: {e}"));
    serde_json::from_str(&raw).expect("the corpus must be valid JSON")
}

/// The outcome of reading **and** verifying one entry.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// `from_json` (or serde) rejected.
    RejectedAtParsing,
    /// Parsed fine, but `verify` rejected.
    RejectedAtVerification,
    /// Made it all the way through.
    Accepted,
}

fn baseline(k: &serde_json::Value) -> &serde_json::Value {
    &k["_valid"]
}

fn prev_curr_der(k: &serde_json::Value) -> (Vec<u8>, Vec<u8>) {
    let g = baseline(k);
    (
        der_from_pem(g["prev_cert_pem"].as_str().unwrap()).expect("the baseline's prev PEM"),
        der_from_pem(g["curr_cert_pem"].as_str().unwrap()).expect("the baseline's curr PEM"),
    )
}

fn public_key(k: &serde_json::Value) -> Vec<u8> {
    from_hex(baseline(k)["public_key"].as_str().unwrap()).expect("the baseline's public key")
}

/// The counterpart every entry of `kind` is verified for: the baseline's own
/// name in `field`, the peer whose keys the baseline carries. An entry is one
/// mutation of the baseline, so one that does not touch the name keeps it, and
/// the name check of `verify` (0.12.0) does not refuse it in place of its own
/// mutation.
fn expected_name<'a>(k: &'a serde_json::Value, kind: &str, field: &str) -> &'a str {
    baseline(k)[kind][field]
        .as_str()
        .unwrap_or_else(|| panic!("the baseline {kind} has no {field}"))
}

fn try_announcement(k: &serde_json::Value, j: &serde_json::Value) -> Outcome {
    let Ok(announcement_json) = serde_json::from_value::<AnnouncementJson>(j.clone()) else {
        return Outcome::RejectedAtParsing;
    };
    let Ok(obj) = Announcement::from_json(&announcement_json) else {
        return Outcome::RejectedAtParsing;
    };
    let (prev, curr) = prev_curr_der(k);
    let announcer = expected_name(k, "announcement", "announcer");
    match obj.verify(announcer, Some(&prev), &curr) {
        Ok(()) => Outcome::Accepted,
        Err(_) => Outcome::RejectedAtVerification,
    }
}

fn try_receipt(k: &serde_json::Value, j: &serde_json::Value) -> Outcome {
    let Ok(receipt_json) = serde_json::from_value::<ReceiptJson>(j.clone()) else {
        return Outcome::RejectedAtParsing;
    };
    let Ok(obj) = Receipt::from_json(&receipt_json) else {
        return Outcome::RejectedAtParsing;
    };
    let pk = public_key(k);
    let fp = obj.new_fingerprint().to_string();
    let acker = expected_name(k, "receipt", "acker");
    match obj.verify(acker, &pk, &fp) {
        Ok(()) => Outcome::Accepted,
        Err(_) => Outcome::RejectedAtVerification,
    }
}

fn try_approval(k: &serde_json::Value, j: &serde_json::Value) -> Outcome {
    let Ok(approval_json) = serde_json::from_value::<ApprovalJson>(j.clone()) else {
        return Outcome::RejectedAtParsing;
    };
    let Ok(obj) = Approval::from_json(&approval_json) else {
        return Outcome::RejectedAtParsing;
    };
    let pk = public_key(k);
    let lookup = move |id: &str| {
        if id == "portal" {
            Some(pk.clone())
        } else {
            None
        }
    };
    let peer = expected_name(k, "approval", "peer");
    match obj.verify(peer, &lookup) {
        Ok(()) => Outcome::Accepted,
        Err(_) => Outcome::RejectedAtVerification,
    }
}

// --------------------------------------------------------------------------- //
// Positive control — FIRST
// --------------------------------------------------------------------------- //

/// Without this, the whole corpus could pass for the wrong reason.
///
/// If the field names in the corpus file were wrong, **everything** would be
/// rejected — and a test that only demands rejection would look green while
/// probing nothing. Here the unmutated messages go all the way: parsed **and**
/// verified against real keys.
#[test]
fn the_baseline_is_accepted_and_verifies() {
    let k = corpus();
    let g = baseline(&k);
    for (kind, outcome) in [
        ("announcement", try_announcement(&k, &g["announcement"])),
        ("receipt", try_receipt(&k, &g["receipt"])),
        ("approval", try_approval(&k, &g["approval"])),
    ] {
        assert_eq!(
            outcome,
            Outcome::Accepted,
            "the baseline {kind} must go all the way through — otherwise the \
             error corpus probes nothing"
        );
    }
}

// --------------------------------------------------------------------------- //
// INCOMING Rust — the shared corpus
// --------------------------------------------------------------------------- //

fn run_kind(kind: &str, try_entry: fn(&serde_json::Value, &serde_json::Value) -> Outcome) {
    let k = corpus();
    let entries = k[kind]
        .as_array()
        .expect("the corpus must have a list here");
    assert!(
        !entries.is_empty(),
        "{kind}: an empty corpus probes nothing"
    );

    for p in entries {
        let name = p["name"].as_str().unwrap();
        let field = p["field"].as_str().unwrap();
        let why = p["why"].as_str().unwrap();
        let level = p["level"].as_str().unwrap();

        let outcome = try_entry(&k, &p["json"]);

        match (level, &outcome) {
            ("parse", Outcome::RejectedAtParsing) => {}
            ("verify", Outcome::RejectedAtVerification) => {}

            ("parse", Outcome::Accepted) | ("verify", Outcome::Accepted) => {
                panic!(
                    "{kind}/{name}: ACCEPTED. Should have been rejected because {why} (field: {field})"
                )
            }
            ("parse", Outcome::RejectedAtVerification) => panic!(
                "{kind}/{name}: slipped through the parser and was first stopped in \
                 verification. An invalid '{field}' thus got to live as an object \
                 inside the program — and verification was the only thing standing \
                 between it and a signed string."
            ),
            ("verify", Outcome::RejectedAtParsing) => panic!(
                "{kind}/{name}: rejected at PARSING, but is marked 'verify'. Either \
                 the marking is wrong, or something other than '{field}' failed first — \
                 and then the entry does not probe what it should."
            ),
            (other, _) => panic!("{kind}/{name}: unknown level '{other}' in the corpus"),
        }
    }
}

#[test]
fn incoming_announcement_is_rejected() {
    run_kind("announcement", try_announcement);
}

#[test]
fn incoming_receipt_is_rejected() {
    run_kind("receipt", try_receipt);
}

#[test]
fn incoming_approval_is_rejected() {
    run_kind("approval", try_approval);
}

// --------------------------------------------------------------------------- //
// OUTGOING Rust — the constructors must refuse to build anything invalid
// --------------------------------------------------------------------------- //

/// U+0085 NEL. Written as an escape on purpose: a raw control character is
/// invisible in an editor, and a constant nobody can see is a constant nobody
/// can review.
const NAME_WITH_NEL: &str = "gateway\u{0085}";
const NAME_WITH_LF: &str = "gateway\nfake";
const VALID_FP: &str = "abababababababababababababababababababababababababababababababab";

/// A name that cannot go into a canonical string must be stopped at the
/// source.
///
/// With a newline the field would become **two** lines, and an attacker could
/// thereby move content within the message without touching the signature.
#[test]
fn outgoing_names_are_rejected() {
    for (what, name) in [
        ("newline", NAME_WITH_LF),
        ("c1 control character", NAME_WITH_NEL),
        ("null byte", "gateway\u{0000}"),
        ("empty", ""),
        ("too long", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), // 33
        ("uppercase", "Gateway"),
        ("underscore", "gate_way"),
    ] {
        assert!(
            nettls::canonical::approve_v2(name, VALID_FP, "operator", 1).is_err(),
            "{what}: should have been rejected as a peer name"
        );
    }
}

#[test]
fn outgoing_fingerprints_are_rejected() {
    for (what, fp) in [
        ("uppercase", VALID_FP.to_uppercase()),
        ("too short", "abc".into()),
        ("too long", format!("{VALID_FP}ab")),
        ("with a 'sha256:' prefix", format!("sha256:{VALID_FP}")),
        ("not hex", "g".repeat(64)),
        ("empty", String::new()),
    ] {
        assert!(
            nettls::canonical::approve_v2("gateway", &fp, "operator", 1).is_err(),
            "{what}: should have been rejected as a fingerprint"
        );
    }
}

/// `from_hex` is fail-closed. The multi-byte entry is the regression: the
/// form that indexed `&s[i..i + 2]` panicked instead of returning an error,
/// and was reachable from `sig_curr` straight off the network.
#[test]
fn outgoing_hex_is_rejected() {
    for (what, s) in [
        ("multi-byte UTF-8", "a\u{20AC}"),
        ("uppercase", "ABCD"),
        ("odd count", "abc"),
        ("empty", ""),
        ("not hex", "zzzz"),
    ] {
        assert!(
            from_hex(s).is_err(),
            "{what}: should have been rejected as hex"
        );
    }
}
