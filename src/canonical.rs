// SPDX-License-Identifier: MIT OR Apache-2.0
//! Canonical strings — what actually gets signed (SPEC-nettls §6).
//!
//! One function for each message form. No I/O, no state, no keys: just
//! fields in and **bytes** out.
//!
//! ## Why this is its own module
//!
//! The contract is not the cryptographic core — it is **the entire path from
//! object to bytes**. The divergence we once had, when Python had its own
//! implementation (Rust picked hex, Python base64), sat in the serialization,
//! not in the signature. Gathering the byte construction in one place means it
//! can be tested against committed vectors without anything else being built.
//!
//! The approval, the receipt and the handled message each have two forms: the
//! newest, signed with the hybrid signature, and the earlier one, signed with
//! Ed25519 alone, with the same lines under its own first line *(0.12.0)*.
//!
//! ## The form, normative (§6.4, §6.5, §6.6, §8.5b)
//!
//! - **UTF-8**
//! - **LF** (`\n`) between lines — never CRLF
//! - **No trailing LF.** The last line ends where it ends.
//!
//! The last point is worth saying out loud: a trailing newline is invisible
//! in a text editor and changes the signature completely. The tests below
//! therefore compare **exact bytes**, not strings.

use crate::error::TlsError;
use crate::fingerprint::same_fingerprint;
use crate::signature::SignatureKind;

/// `nettls-approve/v2` — the operator approval (§6.4), signed with the hybrid
/// signature *(0.12.0)*.
pub const APPROVE_V2: &str = "nettls-approve/v2";
/// `nettls-approve/v1` — the operator approval in its earlier form, signed
/// with Ed25519 alone: read, and written only by choice *(0.12.0)*.
pub const APPROVE_V1: &str = "nettls-approve/v1";
/// `nettls-rotate/v2` — announcement of the next certificate (§6.5).
pub const ROTATE_V2: &str = "nettls-rotate/v2";
/// `nettls-rotate-ack/v3` — receipt confirming the announcement is stored
/// (§6.6), signed with the hybrid signature *(0.12.0)*.
pub const ROTATE_ACK_V3: &str = "nettls-rotate-ack/v3";
/// `nettls-rotate-ack/v2` — the receipt in its earlier form, signed with
/// Ed25519 alone: read, and written only by choice *(0.12.0)*.
pub const ROTATE_ACK_V2: &str = "nettls-rotate-ack/v2";
/// `nettls-rotate-handled/v2` — the acknowledgement once more, for an
/// announcement already handled, signed with the hybrid signature *(0.12.0)*.
pub const ROTATE_HANDLED_V2: &str = "nettls-rotate-handled/v2";
/// `nettls-rotate-handled/v1` — the handled message in its earlier form,
/// signed with Ed25519 alone: read, and written only by choice *(0.12.0)*.
pub const ROTATE_HANDLED_V1: &str = "nettls-rotate-handled/v1";
/// `nettls-keychange/v1` — a key change: the old signing key vouches for the
/// new one *(0.12.0)*.
pub const KEYCHANGE_V1: &str = "nettls-keychange/v1";
/// `nettls-pairsecret/v1` — rotation of the pair secret (§8.5b).
pub const PAIRSECRET_V1: &str = "nettls-pairsecret/v1";

/// Canonical prefix for the signed AEAD support statement (additive, 0.8.2).
/// Deprecated with the support statement *(0.12.0)*; its value is unchanged.
#[deprecated(
    note = "the signed support statement is retired and will be removed; nettls does not negotiate an algorithm between its ends, so choose the algorithm in the program"
)]
pub const ALGSUPPORT_V1: &str = "nettls-algsupport/v1";

/// A 64-character hex fingerprint, without a `sha256:` prefix.
///
/// Validated at construction and not at use: a value that ends up in a signed
/// string must never be able to carry a newline or an empty string into the
/// format. With a newline the field would become **two** lines, and an
/// attacker could thereby move content within the message without touching
/// the signature.
pub fn require_fingerprint(v: &str, field: &str) -> Result<(), TlsError> {
    if v.len() != 64 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TlsError::Params(format!(
            "{field}: expected 64 hex characters without a «sha256:» prefix, got {} bytes",
            v.len()
        )));
    }
    if v.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(TlsError::Params(format!(
            "{field}: fingerprints are written in lowercase"
        )));
    }
    Ok(())
}

/// A **component name** (`gateway`, `service`, `portal`) that goes into a signed
/// string — enforced exactly as SPEC-nettls §6.5 writes it: `[a-z0-9-]{1,32}`.
///
/// Stricter than [`require_name`], and on purpose (decided 2026-08-13): a
/// protocol where `Gateway` and `gateway` both get in is a protocol where two
/// implementations can produce different bytes for the same party. Usernames
/// (`approved_by`) are a different category and keep the looser rule.
pub fn require_component_name(v: &str, field: &str) -> Result<(), TlsError> {
    if v.is_empty() {
        return Err(TlsError::Params(format!("{field}: cannot be empty")));
    }
    if v.len() > 32 {
        return Err(TlsError::Params(format!(
            "{field}: too long (max 32 characters for a component name)"
        )));
    }
    if let Some(c) = v
        .chars()
        .find(|c| !matches!(c, 'a'..='z' | '0'..='9' | '-'))
    {
        return Err(TlsError::Params(format!(
            "{field}: the character {c:?} is outside [a-z0-9-] — component names are \
             lowercase ASCII, digits and hyphens (§6.5)"
        )));
    }
    Ok(())
}

/// A free-text name: an approval's `approved_by` and `key_id`, a key change's
/// `owner` of the kind `key-id`, and a peer's name in a status report and in
/// the operator messages.
///
/// The rule lists what is allowed, as ranges of code points, so a character
/// nobody thought of is refused *(0.12.0)*: 1 to `max` characters, counted
/// as characters, not bytes; each character is a Latin letter with case
/// (`A`–`Z`, `a`–`z`, U+00C0 to U+024F and U+1E00 to U+1EFF, which leaves out
/// the signs U+00D7 and U+00F7 and the five letters without case, U+01BB and
/// U+01C0 to U+01C3), an ASCII digit, the space U+0020 or printable ASCII
/// punctuation (U+0021 to U+007E); no space first or last. Everything else
/// is refused: letters and digits of other scripts, combining marks, control
/// characters, characters that turn the writing direction, zero-width
/// characters, the line and paragraph separators and every other space. A
/// refusal is [`TlsError::Params`], and its text says which part of the rule
/// was broken without repeating the name or the character.
///
/// More than `4 * max` bytes cannot be `max` characters, so such a value is
/// refused as too long before its characters are counted *(0.12.0)*.
pub fn require_name(v: &str, field: &str, max: usize) -> Result<(), TlsError> {
    if v.len() > max.saturating_mul(4) {
        return Err(TlsError::Params(format!(
            "{field}: too long (max {max} characters)"
        )));
    }
    if v.is_empty() {
        return Err(TlsError::Params(format!("{field}: cannot be empty")));
    }
    if v.chars().count() > max {
        return Err(TlsError::Params(format!(
            "{field}: too long (max {max} characters)"
        )));
    }
    if !v.chars().all(is_name_char) {
        return Err(TlsError::Params(format!(
            "{field}: holds a character that is not a Latin letter, an ASCII digit, the space or \
             printable ASCII punctuation"
        )));
    }
    if v.starts_with(' ') {
        return Err(TlsError::Params(format!("{field}: begins with a space")));
    }
    if v.ends_with(' ') {
        return Err(TlsError::Params(format!("{field}: ends with a space")));
    }
    Ok(())
}

/// A character [`require_name`] takes *(0.12.0)*. The ranges are written out,
/// so the rule does not follow the Unicode tables of the toolchain.
fn is_name_char(c: char) -> bool {
    matches!(
        c,
        // The space, then printable ASCII: punctuation, symbols, the ASCII
        // digits and the ASCII letters.
        ' ' | '!'..='~'
        // The Latin-1 letters, without the signs U+00D7 and U+00F7, then
        // Latin Extended-A and Latin Extended-B, without the five letters
        // without case, U+01BB and U+01C0 to U+01C3.
        | '\u{C0}'..='\u{D6}'
        | '\u{D8}'..='\u{F6}'
        | '\u{F8}'..='\u{1BA}'
        | '\u{1BC}'..='\u{1BF}'
        | '\u{1C4}'..='\u{24F}'
        // Latin Extended Additional.
        | '\u{1E00}'..='\u{1EFF}'
    )
}

/// The longest version field `v` a message read from JSON may carry, in bytes
/// *(0.12.0)*.
const MAX_VERSION_LEN: usize = 64;

/// Requires the version field `v` of a message read from JSON to be
/// `expected`, the first line of its canonical form. A `v` over 64 bytes is
/// [`TlsError::Proof`] whose text gives its length and not its content; a
/// shorter one that is not `expected` is shown escaped, as `{:?}` shows it
/// *(0.12.0)*. Every `from_json` of a signed message checks `v` here.
pub(crate) fn require_version(v: &str, expected: &str) -> Result<(), TlsError> {
    if v.len() > MAX_VERSION_LEN {
        return Err(TlsError::Proof(format!(
            "unknown message version: v is {} bytes, over the bound of {MAX_VERSION_LEN} bytes; \
             expected \"{expected}\"",
            v.len()
        )));
    }
    if v != expected {
        return Err(TlsError::Proof(format!(
            "unknown message version {v:?}, expected \"{expected}\""
        )));
    }
    Ok(())
}

/// The form of a message read from JSON, by its version field `v`: `newest`,
/// signed with the hybrid, or `earlier`, signed with Ed25519 alone
/// *(0.12.0)*. Any other `v` is [`TlsError::Proof`] naming both, by its length
/// when it is over 64 bytes and escaped otherwise, as [`require_version`]
/// gives it.
pub(crate) fn version_kind(
    v: &str,
    newest: &str,
    earlier: &str,
) -> Result<SignatureKind, TlsError> {
    if v.len() > MAX_VERSION_LEN {
        return Err(TlsError::Proof(format!(
            "unknown message version: v is {} bytes, over the bound of {MAX_VERSION_LEN} bytes; \
             expected \"{newest}\" or the earlier \"{earlier}\"",
            v.len()
        )));
    }
    if v == newest {
        Ok(SignatureKind::MlDsa65Ed25519)
    } else if v == earlier {
        Ok(SignatureKind::Ed25519)
    } else {
        Err(TlsError::Proof(format!(
            "unknown message version {v:?}, expected \"{newest}\" or the earlier \"{earlier}\""
        )))
    }
}

/// Joins the lines into canonical form: LF between, **no** trailing LF.
fn assemble(lines: &[&str]) -> Vec<u8> {
    lines.join("\n").into_bytes()
}

/// The most tokens a support statement lists: the three of [`algsupport_v1`]'s
/// order, `aegis256`, `xchacha20` and `aes256gcm` *(0.12.0)*.
pub(crate) const MAX_ALG_TOKENS: usize = 3;
/// The longest of those tokens, in bytes: `xchacha20` and `aes256gcm` are 9
/// *(0.12.0)*.
pub(crate) const MAX_ALG_TOKEN_LEN: usize = 9;

/// The signed AEAD support statement (0.8.2) — the string its signature
/// covers.
///
/// ```text
/// nettls-algsupport/v1
/// <component>
/// <algs>            (comma-joined tokens in the FIXED order aegis256,xchacha20,aes256gcm)
/// <timestamp>
/// ```
///
/// The token list is validated fail-closed: unknown tokens, duplicates, an
/// empty list or a non-canonical order are rejected — two spellings of the
/// same support set must not exist. A token over 9 bytes is refused by its
/// length, without being shown *(0.12.0)*. Deprecated with the support
/// statement *(0.12.0)*; its bytes are unchanged.
#[deprecated(
    note = "the signed support statement is retired and will be removed; nettls does not negotiate an algorithm between its ends, so choose the algorithm in the program"
)]
// `ALGSUPPORT_V1` is deprecated with this function.
#[allow(deprecated)]
pub fn algsupport_v1(component: &str, algs: &str, timestamp: i64) -> Result<Vec<u8>, TlsError> {
    require_component_name(component, "component")?;
    const ORDER: [&str; MAX_ALG_TOKENS] = ["aegis256", "xchacha20", "aes256gcm"];
    if algs.is_empty() {
        return Err(TlsError::Params("algs: cannot be empty".into()));
    }
    let mut last_pos: Option<usize> = None;
    for token in algs.split(',') {
        if token.len() > MAX_ALG_TOKEN_LEN {
            return Err(TlsError::Params(format!(
                "algs: a token is {} bytes, over the bound of {MAX_ALG_TOKEN_LEN} bytes — known: \
                 aegis256, xchacha20, aes256gcm",
                token.len()
            )));
        }
        let Some(pos) = ORDER.iter().position(|t| *t == token) else {
            return Err(TlsError::Params(format!(
                "algs: unknown token {token:?} — known: aegis256, xchacha20, aes256gcm"
            )));
        };
        if let Some(prev) = last_pos
            && pos <= prev
        {
            return Err(TlsError::Params(format!(
                "algs: token {token:?} out of canonical order (aegis256,xchacha20,aes256gcm) \
                 or duplicated — one spelling per support set"
            )));
        }
        last_pos = Some(pos);
    }
    let t = timestamp.to_string();
    Ok(assemble(&[ALGSUPPORT_V1, component, algs, &t]))
}

/// **§6.4** — the operator approval, generation 0 *(0.12.0)*.
///
/// ```text
/// nettls-approve/v2
/// <peer>
/// <fingerprint>
/// <approved_by>
/// <timestamp>
/// ```
///
/// `approved_by` sits **inside** the string on purpose: a signature that does
/// not cover who acted does not say who acted. Signed once, with the
/// approving party's ML-DSA-65 with Ed25519 key, krypto's hybrid signature,
/// under the first line as its context.
pub fn approve_v2(
    peer: &str,
    fingerprint: &str,
    approved_by: &str,
    timestamp: i64,
) -> Result<Vec<u8>, TlsError> {
    approve_lines(APPROVE_V2, peer, fingerprint, approved_by, timestamp)
}

/// **§6.4** — the operator approval in its earlier form *(0.12.0)*.
///
/// ```text
/// nettls-approve/v1
/// <peer>
/// <fingerprint>
/// <approved_by>
/// <timestamp>
/// ```
///
/// The fields of [`approve_v2`], validated the same way, under the earlier
/// first line. Signed once, with the approving party's Ed25519 key, over these
/// bytes alone, with no context.
pub fn approve_v1(
    peer: &str,
    fingerprint: &str,
    approved_by: &str,
    timestamp: i64,
) -> Result<Vec<u8>, TlsError> {
    approve_lines(APPROVE_V1, peer, fingerprint, approved_by, timestamp)
}

/// The approval's lines under the first line `version`.
fn approve_lines(
    version: &str,
    peer: &str,
    fingerprint: &str,
    approved_by: &str,
    timestamp: i64,
) -> Result<Vec<u8>, TlsError> {
    require_component_name(peer, "peer")?;
    require_fingerprint(fingerprint, "fingerprint")?;
    require_name(approved_by, "approved_by", 64)?;
    let t = timestamp.to_string();
    Ok(assemble(&[version, peer, fingerprint, approved_by, &t]))
}

/// **§6.5** — the announcement: "here is my next certificate".
///
/// ```text
/// nettls-rotate/v2
/// <announcer>
/// <prev_fp>
/// <curr_fp>
/// <new_fp>
/// <sent_at>
/// ```
///
/// Signed **twice**: with the `prev` key and with the `curr` key. Forging it
/// therefore requires two consecutive private keys.
///
/// `prev_fp` is `None` at the **first** rotation, where `cert0` is the only
/// key that exists (§6.3). It then serializes as `-`, so the line exists and
/// the format has a fixed line count — a field that vanished would make the
/// next line shift up and take on a different meaning.
pub fn rotate_v2(
    announcer: &str,
    prev_fp: Option<&str>,
    curr_fp: &str,
    new_fp: &str,
    sent_at: i64,
) -> Result<Vec<u8>, TlsError> {
    require_component_name(announcer, "announcer")?;
    if let Some(p) = prev_fp {
        require_fingerprint(p, "prev_fp")?;
    }
    require_fingerprint(curr_fp, "curr_fp")?;
    require_fingerprint(new_fp, "new_fp")?;
    // **The certificates of a rotation are different ones.** Nothing else
    // requires it: it is an assumption of the rotation, that every generation
    // is a new certificate, and this is where it is written down and checked.
    // The check matters on receipt, where the announcement comes from someone
    // else: it is verified over these bytes, so one that names the same
    // certificate twice is refused. An announcement is also made over these
    // bytes, so the sender gets the same check; it costs nothing there.
    let twice = if same_fingerprint(new_fp, curr_fp) {
        Some(("new_fp", "curr_fp"))
    } else if prev_fp.is_some_and(|p| same_fingerprint(p, new_fp)) {
        Some(("prev_fp", "new_fp"))
    } else if prev_fp.is_some_and(|p| same_fingerprint(p, curr_fp)) {
        Some(("prev_fp", "curr_fp"))
    } else {
        None
    };
    if let Some((a, b)) = twice {
        return Err(TlsError::Params(format!(
            "{a} and {b} are the same fingerprint: the certificates of a rotation must be different"
        )));
    }
    let t = sent_at.to_string();
    Ok(assemble(&[
        ROTATE_V2,
        announcer,
        prev_fp.unwrap_or("-"),
        curr_fp,
        new_fp,
        &t,
    ]))
}

/// **§6.6** — the receipt: "I have stored your next certificate"
/// *(0.12.0)*.
///
/// ```text
/// nettls-rotate-ack/v3
/// <acker>
/// <announcer>
/// <new_fp>
/// <sent_at>
/// ```
///
/// Signed **once**, with the acker's ML-DSA-65 with Ed25519 service key,
/// krypto's hybrid signature, under the first line as its context (§6.6b).
/// Two signatures protect continuity, and a receipt moves no identity — it
/// confirms storage. What it needs is authenticity.
pub fn rotate_ack_v3(
    acker: &str,
    announcer: &str,
    new_fp: &str,
    sent_at: i64,
) -> Result<Vec<u8>, TlsError> {
    ack_lines(ROTATE_ACK_V3, acker, announcer, new_fp, sent_at)
}

/// **§6.6** — the receipt in its earlier form *(0.12.0)*.
///
/// ```text
/// nettls-rotate-ack/v2
/// <acker>
/// <announcer>
/// <new_fp>
/// <sent_at>
/// ```
///
/// The fields of [`rotate_ack_v3`], validated the same way, under the earlier
/// first line. Signed once, with the acker's Ed25519 key, over these bytes
/// alone, with no context.
pub fn rotate_ack_v2(
    acker: &str,
    announcer: &str,
    new_fp: &str,
    sent_at: i64,
) -> Result<Vec<u8>, TlsError> {
    ack_lines(ROTATE_ACK_V2, acker, announcer, new_fp, sent_at)
}

/// The lines of a receipt or a handled message under the first line
/// `version`.
fn ack_lines(
    version: &str,
    acker: &str,
    announcer: &str,
    new_fp: &str,
    sent_at: i64,
) -> Result<Vec<u8>, TlsError> {
    require_component_name(acker, "acker")?;
    require_component_name(announcer, "announcer")?;
    require_fingerprint(new_fp, "new_fp")?;
    let t = sent_at.to_string();
    Ok(assemble(&[version, acker, announcer, new_fp, &t]))
}

/// The handled message: "this I have handled; here is the acknowledgement
/// once more" *(0.12.0)*.
///
/// ```text
/// nettls-rotate-handled/v2
/// <acker>
/// <announcer>
/// <new_fp>
/// <sent_at>
/// ```
///
/// The fields of [`rotate_ack_v3`], validated the same way, under a first
/// line of its own: a receipt's signature never holds for a handled message,
/// nor the other way round. Signed **once**, with the acker's ML-DSA-65 with
/// Ed25519 service key, under the first line as its context, as the receipt.
pub fn rotate_handled_v2(
    acker: &str,
    announcer: &str,
    new_fp: &str,
    sent_at: i64,
) -> Result<Vec<u8>, TlsError> {
    ack_lines(ROTATE_HANDLED_V2, acker, announcer, new_fp, sent_at)
}

/// The handled message in its earlier form *(0.12.0)*.
///
/// ```text
/// nettls-rotate-handled/v1
/// <acker>
/// <announcer>
/// <new_fp>
/// <sent_at>
/// ```
///
/// The fields of [`rotate_ack_v2`], validated the same way, under a first
/// line of its own. Signed once, with the acker's Ed25519 key, over these
/// bytes alone, with no context.
pub fn rotate_handled_v1(
    acker: &str,
    announcer: &str,
    new_fp: &str,
    sent_at: i64,
) -> Result<Vec<u8>, TlsError> {
    ack_lines(ROTATE_HANDLED_V1, acker, announcer, new_fp, sent_at)
}

/// The owner kind of a key change that names a component, whose name follows
/// [`require_component_name`] *(0.12.0)*.
pub(crate) const OWNER_COMPONENT: &str = "component";
/// The owner kind of a key change that names a key id, such as `portal` or
/// `op:<name>`, which follows [`require_name`] with at most 64 characters
/// *(0.12.0)*.
pub(crate) const OWNER_KEY_ID: &str = "key-id";
/// The longest owner kind shown in an error, in bytes; a longer one is given
/// by its length *(0.12.0)*.
const MAX_OWNER_KIND_SHOWN: usize = 16;

/// Requires `owner_kind` to be `component` or `key-id`, and `owner`, named
/// `field`, to follow that kind's rule: a component name, or a name of at most
/// 64 characters for a key id *(0.12.0)*. A value outside its rule is
/// [`TlsError::Params`]; an unknown owner kind over 16 bytes is given by its
/// length, a shorter one escaped.
pub(crate) fn require_owner(owner_kind: &str, owner: &str, field: &str) -> Result<(), TlsError> {
    match owner_kind {
        OWNER_COMPONENT => require_component_name(owner, field),
        OWNER_KEY_ID => require_name(owner, field, 64),
        other if other.len() > MAX_OWNER_KIND_SHOWN => Err(TlsError::Params(format!(
            "owner_kind is {} bytes, over the bound of {MAX_OWNER_KIND_SHOWN} bytes; known: \
             {OWNER_COMPONENT}, {OWNER_KEY_ID}",
            other.len()
        ))),
        other => Err(TlsError::Params(format!(
            "owner_kind: unknown value {other:?} — known: {OWNER_COMPONENT}, {OWNER_KEY_ID}"
        ))),
    }
}

/// The key change: "the key that was mine vouches for the key that is mine
/// now" *(0.12.0)*.
///
/// ```text
/// nettls-keychange/v1
/// <owner_kind>        component | key-id
/// <owner>
/// <old_key_sha256>
/// <new_key_sha256>
/// <sent_at>
/// ```
///
/// `owner` follows the rule of `owner_kind`: a component name, as an acker's,
/// or a key id of at most 64 characters, as an approval's `key_id`. The owner
/// kind is signed, so a change for the component `portal` is not one for the
/// key id `portal`. The two hashes are the SHA-256 of the old and of the new
/// public key, 64 lowercase hex characters each, and must differ. Signed
/// twice: by the old key, which vouches, and by the new key, which shows it is
/// held; a hybrid signature under the first line as its context, an Ed25519
/// one over these bytes alone.
pub fn keychange_v1(
    owner_kind: &str,
    owner: &str,
    old_key_sha256: &str,
    new_key_sha256: &str,
    sent_at: i64,
) -> Result<Vec<u8>, TlsError> {
    require_owner(owner_kind, owner, "owner")?;
    require_fingerprint(old_key_sha256, "old_key_sha256")?;
    require_fingerprint(new_key_sha256, "new_key_sha256")?;
    if same_fingerprint(old_key_sha256, new_key_sha256) {
        return Err(TlsError::Params(
            "old_key_sha256 and new_key_sha256 are the same: the old and the new key are the \
             same key"
                .into(),
        ));
    }
    let t = sent_at.to_string();
    Ok(assemble(&[
        KEYCHANGE_V1,
        owner_kind,
        owner,
        old_key_sha256,
        new_key_sha256,
        &t,
    ]))
}

/// **§8.5b** — rotation of the pair secret.
///
/// ```text
/// nettls-pairsecret/v1
/// <a>
/// <b>
/// <sealed_a_sha256>
/// <sealed_b_sha256>
/// <sent_at>
/// ```
///
/// Signed by **both** parties. Neither portal nor one party alone can change
/// the secret — a 2-of-2 authorization with a blind custodian.
///
/// The party names are **not** sorted here: the order is `(a, b)` as the call
/// site gives it, and both sides must use the same. Sorting covertly would
/// let two implementations disagree without anyone seeing it.
pub fn pairsecret_v1(
    a: &str,
    b: &str,
    sealed_a_sha256: &str,
    sealed_b_sha256: &str,
    sent_at: i64,
) -> Result<Vec<u8>, TlsError> {
    require_component_name(a, "a")?;
    require_component_name(b, "b")?;
    require_fingerprint(sealed_a_sha256, "sealed_a_sha256")?;
    require_fingerprint(sealed_b_sha256, "sealed_b_sha256")?;
    let t = sent_at.to_string();
    Ok(assemble(&[
        PAIRSECRET_V1,
        a,
        b,
        sealed_a_sha256,
        sealed_b_sha256,
        &t,
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP_A: &str = "aa00112233445566778899aabbccddeeff00112233445566778899aabbccddee";
    const FP_B: &str = "bb00112233445566778899aabbccddeeff00112233445566778899aabbccddee";
    const FP_C: &str = "cc00112233445566778899aabbccddeeff00112233445566778899aabbccddee";

    // --- field validation: everything that could break the line structure --- //

    #[test]
    fn newline_in_a_field_is_rejected() {
        // Without this check `rog\ner` would become two lines, and an
        // attacker could move content within the message without touching the
        // signature.
        assert!(approve_v2("gateway", FP_A, "rog\ner", 1).is_err());
        assert!(approve_v2("net\rgw", FP_A, "operator", 1).is_err());
        assert!(rotate_v2("net\ngw", Some(FP_A), FP_B, FP_C, 1).is_err());
    }

    #[test]
    fn a_rotation_naming_one_certificate_twice_is_rejected() {
        assert!(rotate_v2("gateway", Some(FP_A), FP_B, FP_C, 1).is_ok());
        assert!(rotate_v2("gateway", None, FP_B, FP_C, 1).is_ok());
        for (prev, curr, new, both) in [
            (Some(FP_A), FP_B, FP_B, "new_fp and curr_fp"),
            (None, FP_B, FP_B, "new_fp and curr_fp"),
            (Some(FP_A), FP_B, FP_A, "prev_fp and new_fp"),
            (Some(FP_A), FP_A, FP_C, "prev_fp and curr_fp"),
        ] {
            let e = rotate_v2("gateway", prev, curr, new, 1).unwrap_err();
            assert!(matches!(e, TlsError::Params(_)), "{e}");
            assert!(e.to_string().contains(both), "{e}");
        }
    }

    #[test]
    fn empty_name_is_rejected() {
        assert!(approve_v2("", FP_A, "operator", 1).is_err());
        assert!(approve_v2("gateway", FP_A, "", 1).is_err());
    }

    #[test]
    fn a_free_text_name_holds_only_what_the_rule_lists() {
        let punctuation: Vec<String> = ('!'..='~')
            .filter(|c| !c.is_ascii_alphanumeric())
            .map(|c| format!("a{c}b"))
            .collect();
        assert_eq!(punctuation.len(), 32);
        let at_bound = "ø".repeat(64);
        let taken = [
            "Ola Nordmann",
            "\u{e6}\u{f8}\u{e5}\u{c6}\u{d8}\u{c5}",
            "Jos\u{e9}",
            "Pe\u{f1}a",
            "M\u{fc}ller",
            "Stra\u{df}e",
            "\u{141}ukasz",
            "Erd\u{151}s",
            "\u{218}tefan",
            "Nguy\u{1ec5}n",
            "operator 0123456789",
            at_bound.as_str(),
            "\u{c0}",
            "\u{d6}",
            "\u{d8}",
            "\u{f6}",
            "\u{f8}",
            "\u{1ba}",
            "\u{1bc}",
            "\u{1bf}",
            "\u{1c4}",
            "\u{24f}",
            "\u{1e00}",
            "\u{1eff}",
            "!",
            "~",
        ];
        for name in taken
            .iter()
            .copied()
            .chain(punctuation.iter().map(String::as_str))
        {
            require_name(name, "approved_by", 64)
                .unwrap_or_else(|e| panic!("{name:?} should be taken: {e}"));
        }

        let character = "approved_by: holds a character that is not a Latin letter, an ASCII digit, \
                         the space or printable ASCII punctuation";
        let too_long = "ø".repeat(65);
        let refused = [
            ("\u{395}\u{3bb}\u{3ad}\u{3bd}\u{3b7}", character),
            ("\u{418}\u{432}\u{430}\u{43d}", character),
            ("\u{645}", character),
            ("\u{5d0}", character),
            ("\u{674e}", character),
            ("\u{d55c}", character),
            ("\u{930}", character),
            ("op\u{3164}erator", character),
            ("op\u{115f}erator", character),
            ("operator \u{1d7ce}", character),
            ("operator \u{663}", character),
            ("2\u{d7}3", character),
            ("6\u{f7}3", character),
            ("\u{1bb}", character),
            ("a\u{1c0}b", character),
            ("a\u{1c1}b", character),
            ("a\u{1c2}b", character),
            ("operator\u{1c3}", character),
            ("\u{1f}", character),
            ("\u{7f}", character),
            ("\u{bf}", character),
            ("\u{250}", character),
            ("\u{1dff}", character),
            ("\u{1f00}", character),
            ("a\u{345}", character),
            ("op\u{202e}erator", character),
            ("op\u{200b}erator", character),
            ("op\u{2028}erator", character),
            ("op\u{2029}erator", character),
            ("Ola\u{a0}Nordmann", character),
            ("Ola\tNordmann", character),
            ("Jose\u{301}", character),
            ("op\u{e000}erator", character),
            (" operator", "approved_by: begins with a space"),
            ("operator ", "approved_by: ends with a space"),
            ("   ", "approved_by: begins with a space"),
            (
                too_long.as_str(),
                "approved_by: too long (max 64 characters)",
            ),
            ("", "approved_by: cannot be empty"),
        ];
        for (name, text) in refused {
            let e = require_name(name, "approved_by", 64).unwrap_err();
            assert!(matches!(e, TlsError::Params(_)), "{name:?}: {e:?}");
            let shown = e.to_string();
            assert!(shown.contains(text), "{name:?}: {shown}");
            assert!(
                shown.chars().all(|c| c == ' ' || c.is_ascii_graphic()),
                "{name:?}: {shown}"
            );
            assert!(
                name.is_empty() || !shown.contains(name),
                "{name:?}: {shown}"
            );
        }
    }

    #[test]
    fn require_name_with_the_largest_max_takes_a_short_name_without_overflowing() {
        // 0.12.0: the byte bound, four bytes for each of `max` characters,
        // cannot overflow.
        require_name("operator", "approved_by", usize::MAX).unwrap();
    }
}
