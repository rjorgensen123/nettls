// SPDX-License-Identifier: MIT OR Apache-2.0
//! The announcement — "here is my next certificate" (SPEC-nettls §6.5).
//!
//! This is the message that makes the rotation **asynchronous**. The receiver
//! learns the counterpart's next identity *before* it is taken into use, and
//! thus never needs to know **when** the switch happens — it accepts both from
//! the moment the announcement is stored.
//!
//! ## Two signatures, and why
//!
//! The announcement is signed with the **previous** and the **current** key.
//! Forging it therefore requires *two consecutive* private keys. If an attacker
//! steals only the current one, he lacks the previous — and he cannot wait his
//! way to it either, for at the next generation he does own the "previous",
//! but lacks the new current one.
//!
//! By comparison, the model this replaced signed each proof with **only** the
//! outgoing key.
//! One stolen key was enough to sign one's way forward indefinitely, and it
//! looked like legitimate rotation.
//!
//! ## The exception: the very first rotation
//!
//! At rotation 1 only `cert0` exists. The anchor is the operator's approval
//! (generation 0), but it is signed with **portal's** own key, which the
//! announcer does not have. The first announcement is therefore **single-signed** (§6.3).
//!
//! This is not a tolerance, but a rule with a precise condition: a single
//! signature is accepted **only** when the receiver itself does not yet have a
//! previous certificate. The condition is tied to the **receiver's state**, not
//! to a flag in the message — otherwise an attacker could have asked to be let
//! through by omitting `prev`.

use serde::{Deserialize, Serialize};

use crate::KeyKind;
use crate::canonical;
use crate::error::{TlsError, to_hex};
use crate::fingerprint::same_fingerprint;
use crate::signature::{
    SignatureKind, certificate_key_kind, require_not_older, sign_with, sign_with_certificate_key,
    signature_from_hex, signature_of_kind_from_hex, signing_key_kind, verify_held,
    verify_with_certificate,
};
use krypto::sha256;

/// The fingerprint of a PEM certificate: SHA-256 over DER, hex without prefix.
/// The PEM is bounded as [`der_from_pem`] bounds it *(0.12.0)*.
pub fn fingerprint_from_pem(pem: &str) -> Result<String, TlsError> {
    to_hex("the certificate fingerprint", &sha256(&der_from_pem(pem)?))
}

/// PEM → DER. Fail-closed on anything that is not exactly one CERTIFICATE block.
///
/// The PEM must be exactly one PEM block labelled `CERTIFICATE` and nothing
/// else: no other PEM block, and nothing outside the block but ASCII white
/// space (space, tab, CR, LF). Anything else is [`TlsError::Pem`], with a text
/// that repeats no part of the PEM *(0.12.0)*. The bytes of the block are not
/// read as an X.509 certificate.
///
/// A PEM over [`MAX_CERT_PEM_LEN`] bytes is [`TlsError::Params`], refused
/// before it is parsed *(0.12.0)*. Every certificate PEM nettls parses for an
/// announcement, an identity or a [`Generation`](crate::generations::Generation)
/// goes through here.
pub fn der_from_pem(pem: &str) -> Result<Vec<u8>, TlsError> {
    use rustls_pki_types::pem::PemObject;
    check_cert_pem_len("the certificate PEM", pem)?;
    let mut found: Option<Vec<u8>> = None;
    for cert in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = cert
            .map_err(|e| TlsError::Pem(format!("invalid PEM: {}", crate::pem::read_fault(&e))))?;
        if found.is_some() {
            return Err(TlsError::Pem(
                "the PEM contains multiple certificates — an announcement carries exactly one"
                    .into(),
            ));
        }
        found = Some(cert.as_ref().to_vec());
    }
    let der = found.ok_or_else(|| TlsError::Pem("found no CERTIFICATE block in the PEM".into()))?;
    require_only_the_certificate_block(pem)?;
    Ok(der)
}

/// The first line of the one block a certificate PEM holds.
const CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
/// The last line of the one block a certificate PEM holds.
const CERT_END: &str = "-----END CERTIFICATE-----";

/// Requires `pem`, in which the reader found exactly one CERTIFICATE block, to
/// hold nothing else: with the space, tab, CR and LF around it taken away, it
/// begins with [`CERT_BEGIN`], ends with [`CERT_END`], and holds no other
/// `-----` between them. Anything else is [`TlsError::Pem`], in fixed words
/// that repeat no part of `pem`: it may hold a key *(0.12.0)*.
fn require_only_the_certificate_block(pem: &str) -> Result<(), TlsError> {
    let block = pem.trim_matches([' ', '\t', '\r', '\n']);
    let only_the_block = block
        .strip_prefix(CERT_BEGIN)
        .and_then(|rest| rest.strip_suffix(CERT_END))
        .is_some_and(|inside| !inside.contains("-----"));
    if only_the_block {
        return Ok(());
    }
    Err(TlsError::Pem(
        "the PEM is not exactly one CERTIFICATE block with only white space before and after it"
            .into(),
    ))
}

/// Refuses a certificate PEM (`what`) over [`MAX_CERT_PEM_LEN`] bytes with
/// [`TlsError::Params`] *(0.12.0)*.
pub(crate) fn check_cert_pem_len(what: &str, pem: &str) -> Result<(), TlsError> {
    if pem.len() > MAX_CERT_PEM_LEN {
        return Err(TlsError::Params(format!(
            "{what} is {} bytes, over the bound of {MAX_CERT_PEM_LEN} bytes; it was not parsed",
            pem.len()
        )));
    }
    Ok(())
}

/// Serialized form (§6.5). The field names are part of the contract. A key
/// the type does not know is refused when the JSON is read *(0.12.0)*.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnnouncementJson {
    /// Always `"nettls-rotate/v2"`.
    pub v: String,
    /// The service name of the announcer.
    pub announcer: String,
    /// The previous generation's fingerprint. `None` only at the first rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_fingerprint: Option<String>,
    /// The current generation's fingerprint.
    pub curr_fingerprint: String,
    /// The fingerprint of the new certificate.
    pub new_fingerprint: String,
    /// The new certificate, in its entirety.
    pub new_cert_pem: String,
    /// The sender's own clock, unix seconds UTC (§6.7b). Signed; no `verify`
    /// compares it with a clock.
    pub sent_at: i64,
    /// Signature with the previous key, hex. `None` only at the first rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_prev: Option<String>,
    /// Signature with the current key, hex.
    pub sig_curr: String,
}

/// An announcement, fully verified or under construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    announcer: String,
    prev_fp: Option<String>,
    curr_fp: String,
    new_fp: String,
    new_cert_pem: String,
    sent_at: i64,
    sig_prev: Option<Vec<u8>>,
    sig_curr: Vec<u8>,
}

impl Announcement {
    /// Builds and signs an announcement.
    ///
    /// `prev` is `None` at the very first rotation. If it is `Some`, both
    /// signatures **must** be made — it is not optional, and an announcement that
    /// could have been double-signed but is not, is a weakened announcement.
    ///
    /// A `new_cert_pem` over [`MAX_CERT_PEM_LEN`] bytes is [`TlsError::Params`],
    /// refused before it is parsed *(0.12.0)*.
    ///
    /// `new_cert_pem` must be an X.509 certificate whose key is of a kind
    /// nettls makes, ECDSA P-256 on the curve or ML-DSA-65 as RFC 9881 writes
    /// it, checked as [`Announcement::verify`] checks it, with the same class
    /// and text, before anything is signed *(0.12.0)*.
    ///
    /// Each key signs in its own kind, read from the key itself: an ECDSA
    /// P-256 key in PKCS#8 makes an ECDSA P-256 signature, an ML-DSA-65 key in
    /// the seed form an ML-DSA-65 signature. A key of the seed form's length,
    /// 54 bytes, is read as ML-DSA-65 alone, any other as ECDSA P-256 alone. A
    /// key the reader refuses is [`TlsError::Sign`], naming the key, the reader
    /// asked and krypto's reason *(0.12.0)*.
    ///
    /// A chain only moves forward: a `new_cert_pem` whose key is of an older
    /// kind than the current key, read from the key itself, is refused with
    /// [`TlsError::ProofInvalid`] in the words [`Announcement::verify`] gives,
    /// before anything is signed *(0.12.0)*.
    pub fn new(
        announcer: &str,
        prev: Option<(&str, &krypto::SecretBuf)>,
        curr: (&str, &krypto::SecretBuf),
        new_cert_pem: &str,
        sent_at: i64,
    ) -> Result<Self, TlsError> {
        let new_fp = fingerprint_from_pem(new_cert_pem)?;
        let new_kind = require_known_kind_new_cert(new_cert_pem)?;
        let (curr_fp, curr_pkcs8) = curr;
        let prev_fp = prev.map(|(fp, _)| fp.to_string());

        let message =
            canonical::rotate_v2(announcer, prev_fp.as_deref(), curr_fp, &new_fp, sent_at)?;

        let curr_kind =
            signing_key_kind(curr_pkcs8, "the current signing key").map_err(TlsError::Sign)?;
        require_new_kind_not_older(new_kind, curr_kind)?;

        let sig_curr = sign_with_certificate_key(curr_pkcs8, "the current signing key", &message)?;
        let sig_prev = match prev {
            Some((_, pkcs8)) => Some(sign_with_certificate_key(
                pkcs8,
                "the previous signing key",
                &message,
            )?),
            None => None,
        };

        Ok(Self {
            announcer: announcer.to_string(),
            prev_fp,
            curr_fp: curr_fp.to_string(),
            new_fp,
            new_cert_pem: new_cert_pem.to_string(),
            sent_at,
            sig_prev,
            sig_curr,
        })
    }

    /// The canonical string this announcement signs.
    pub fn canonical(&self) -> Result<Vec<u8>, TlsError> {
        canonical::rotate_v2(
            &self.announcer,
            self.prev_fp.as_deref(),
            &self.curr_fp,
            &self.new_fp,
            self.sent_at,
        )
    }

    /// Verify the announcement against the receiver's **own** state.
    ///
    /// `expected_announcer` is the peer the receiver expects the announcement
    /// from. `prev_cert_der` is the receiver's previous generation,
    /// `curr_cert_der` the current one. That the condition for a single
    /// signature is tied to the *receiver's* state and not to a field in the
    /// message is the whole point: otherwise an attacker could have asked to be
    /// let through by omitting `prev`.
    ///
    /// The order is not accidental either. The announcer is checked first: an
    /// announcement from another peer is refused before anything else
    /// *(0.12.0)*. Before it is compared, `expected_announcer` must be a
    /// component name, by [`canonical::require_component_name`]; one outside
    /// the rule is [`TlsError::Params`], and is not repeated *(0.12.0)*. **The
    /// fingerprint comes next**: if `new_cert_pem` was swapped in transit,
    /// that must be discovered before we use that key for anything at all.
    ///
    /// Right after it, `new_cert_pem` must be an X.509 certificate whose key is
    /// of a kind nettls makes, ECDSA P-256 or ML-DSA-65, the key the next
    /// announcement is signed with; a certificate of another kind is refused
    /// with [`TlsError::ProofInvalid`] before the rest is checked *(0.12.0)*.
    ///
    /// Each signature is verified in the kind of the receiver's certificate
    /// that holds its key: `sig_curr` with `curr_cert_der`, `sig_prev` with
    /// `prev_cert_der`. An ECDSA P-256 certificate takes an ECDSA P-256
    /// signature, an ML-DSA-65 certificate an ML-DSA-65 signature of 3309
    /// bytes. Nothing in the message names the kind and nothing is tried in
    /// the other kind: a signature of the other kind, of the wrong length or
    /// that does not verify is [`TlsError::ProofInvalid`] naming its field, and
    /// so is a receiver's certificate whose key is of neither kind *(0.12.0)*.
    ///
    /// A chain only moves forward: once the current signature holds, a
    /// `new_cert_pem` whose key is of an older kind, in the order of
    /// [`KeyKind`], than the key of `curr_cert_der` is refused with
    /// [`TlsError::ProofInvalid`], its text beginning with
    /// `new_cert_pem in the announcement:` *(0.12.0)*. The previous
    /// certificate plays no part in it.
    ///
    /// Each of the receiver's certificates is at most 1 MiB of DER: one over
    /// the bound is [`TlsError::Params`] naming it, refused at the step that
    /// first hashes it, before it is hashed *(0.12.0)*.
    ///
    /// An announcement that names one certificate twice among its
    /// fingerprints is refused by its canonical form with [`TlsError::Proof`];
    /// [`Announcement::new`] refuses the same with [`TlsError::Params`]
    /// *(0.12.0)*.
    pub fn verify(
        &self,
        expected_announcer: &str,
        prev_cert_der: Option<&[u8]>,
        curr_cert_der: &[u8],
    ) -> Result<(), TlsError> {
        // 0. The announcement must be from the peer we expect it from.
        canonical::require_component_name(expected_announcer, "expected_announcer")?;
        if self.announcer != expected_announcer {
            return Err(TlsError::ProofInvalid(format!(
                "the announcement is from the announcer {:?}, but {expected_announcer:?} was \
                 expected — an announcement from one peer says nothing about another",
                self.announcer
            )));
        }

        // 1. The certificate MUST hash to the stated fingerprint (§6.5).
        let actual = fingerprint_from_pem(&self.new_cert_pem)?;
        if !same_fingerprint(&actual, &self.new_fp) {
            return Err(TlsError::ProofInvalid(format!(
                "new_cert_pem hashes to {actual}, but the announcement says {} — \
                 the certificate was swapped in transit",
                self.new_fp
            )));
        }

        // 1b. The new certificate carries the key the next announcement is
        // signed with, so it must be X.509 with a key of a kind nettls makes.
        let new_kind = require_known_kind_new_cert(&self.new_cert_pem)?;

        // 2. The announcement must apply to the identity we actually have.
        let actual_curr = receiver_fingerprint("curr_cert_der", curr_cert_der)?;
        if !same_fingerprint(&actual_curr, &self.curr_fp) {
            return Err(TlsError::Chain(format!(
                "the announcement is issued by {}, but we know {actual_curr} as current — \
                 we have missed a rotation, or this is a different instance",
                self.curr_fp
            )));
        }

        // The announcement was received, so a field its canonical form refuses
        // was read, not given by the program.
        let message = self.canonical().map_err(TlsError::params_as_proof)?;

        // 3. The current signature is ALWAYS required, in the kind of the
        // current certificate the receiver holds.
        verify_with_certificate(curr_cert_der, &message, &self.sig_curr)
            .map_err(|e| signature_field("sig_curr", e))?;

        // 3b. A chain only moves forward: the new certificate's kind is not
        // older than the current certificate's, whose kind the current
        // signature has just been verified in (0.12.0).
        require_new_kind_not_older(new_kind, certificate_key_kind(curr_cert_der)?)?;

        // 4. The previous signature: required as soon as the receiver HAS a previous.
        match (prev_cert_der, &self.prev_fp, &self.sig_prev) {
            (Some(der), Some(fp), Some(sig)) => {
                let actual_prev = receiver_fingerprint("prev_cert_der", der)?;
                if !same_fingerprint(&actual_prev, fp) {
                    return Err(TlsError::Chain(format!(
                        "the announcement states {fp} as previous, we have {actual_prev}"
                    )));
                }
                verify_with_certificate(der, &message, sig)
                    .map_err(|e| signature_field("sig_prev", e))
            }
            // The receiver HAS a previous, but the announcement is single-signed.
            // This is the attempt to ask one's way through with fewer signatures.
            (Some(_), _, _) => Err(TlsError::ProofInvalid(
                "the announcement is single-signed, but we already have a previous certificate — \
                 two signatures are required from rotation 2 onwards (§6.3)"
                    .into(),
            )),
            // The receiver has NO previous: this is rotation 1 from OUR
            // perspective, and a single signature is the natural form.
            (None, None, None) => Ok(()),
            // The receiver holds only an anchor, but the announcement is
            // double-signed: the announcer is mid-life and does not know we
            // (re)anchored. A8 (decided 2026-08-14): the generation numbering
            // is LOCAL to the receiver — the chain belongs to the relation,
            // not the announcer. The operator's approval carries generation 0
            // exactly like a prev-signature carries generation n, so we
            // verify what we CAN verify — `sig_curr` against the anchor
            // (already done in step 3 above) — and the stated `prev`, which
            // we cannot check, is not grounds for rejection. Security equals
            // bootstrap: the operator just vouched for `curr`, an attacker
            // cannot induce the anchor-only state, and a replayed old
            // announcement fails the curr-vs-anchor check in step 2. This
            // also covers the late joiner: a fresh consumer meeting a
            // long-running announcer.
            (None, Some(_), Some(_)) => Ok(()),
            (None, _, _) => Err(TlsError::ProofInvalid(
                "prev_fingerprint and sig_prev must either both be present or both be absent"
                    .into(),
            )),
        }
    }

    /// To serialized form. Fails with [`TlsError::Encode`] when a signature
    /// cannot be encoded as hex *(0.12.0)*.
    pub fn to_json(&self) -> Result<AnnouncementJson, TlsError> {
        Ok(AnnouncementJson {
            v: canonical::ROTATE_V2.to_string(),
            announcer: self.announcer.clone(),
            prev_fingerprint: self.prev_fp.clone(),
            curr_fingerprint: self.curr_fp.clone(),
            new_fingerprint: self.new_fp.clone(),
            new_cert_pem: self.new_cert_pem.clone(),
            sent_at: self.sent_at,
            sig_prev: self
                .sig_prev
                .as_deref()
                .map(|sig| to_hex("the signature with the previous key", sig))
                .transpose()?,
            sig_curr: to_hex("the signature with the current key", &self.sig_curr)?,
        })
    }

    /// From serialized form. **Fail-closed** on anything that does not add up.
    ///
    /// A `v` over 64 bytes is [`TlsError::Proof`] whose text gives its length
    /// and not its content; a shorter wrong one is shown with its control
    /// characters escaped *(0.12.0)*.
    ///
    /// A field outside its rule in [`canonical`] and a `new_cert_pem` over
    /// [`MAX_CERT_PEM_LEN`] bytes are each [`TlsError::Proof`] with the text
    /// the check gives: the value was read, not given by the program *(0.12.0)*.
    ///
    /// `sig_prev` and `sig_curr` are each read up to 6618 characters of hex,
    /// the 3309 bytes of an ML-DSA-65 signature, the longer of the two kinds;
    /// a longer one is [`TlsError::Proof`], refused before it is decoded. Its
    /// length for the kind is checked by [`Announcement::verify`], against the
    /// certificate *(0.12.0)*.
    ///
    /// A `new_cert_pem` that is not exactly one CERTIFICATE block, by the rule
    /// of [`der_from_pem`], is [`TlsError::Pem`], as [`Announcement::verify`]
    /// refuses it; the block is not read as an X.509 certificate here
    /// *(0.12.0)*.
    pub fn from_json(j: &AnnouncementJson) -> Result<Self, TlsError> {
        canonical::require_version(&j.v, canonical::ROTATE_V2)?;
        // The fields are validated here, not at use: a value that cannot be part
        // of a canonical string must never get further than this.
        canonical::require_component_name(&j.announcer, "announcer")
            .map_err(TlsError::params_as_proof)?;
        // DoS surface (D-item, 2026-08-11 review): the PEM comes straight off
        // the network. A P-256 leaf is ~1 KiB and an ML-DSA-65 leaf ~7.5 KiB;
        // 16 KiB holds either, and anything beyond it is not a certificate.
        if j.new_cert_pem.len() > MAX_CERT_PEM_LEN {
            return Err(TlsError::Proof(format!(
                "new_cert_pem is {} bytes — above the cap of {MAX_CERT_PEM_LEN}; \
                 that is not a certificate",
                j.new_cert_pem.len()
            )));
        }
        der_from_pem(&j.new_cert_pem)?;
        canonical::require_fingerprint(&j.curr_fingerprint, "curr_fingerprint")
            .map_err(TlsError::params_as_proof)?;
        canonical::require_fingerprint(&j.new_fingerprint, "new_fingerprint")
            .map_err(TlsError::params_as_proof)?;
        if let Some(p) = &j.prev_fingerprint {
            canonical::require_fingerprint(p, "prev_fingerprint")
                .map_err(TlsError::params_as_proof)?;
        }
        // `prev_fingerprint` and `sig_prev` belong together: one without the other
        // is half an announcement, and we do not guess at what was meant.
        if j.prev_fingerprint.is_some() != j.sig_prev.is_some() {
            return Err(TlsError::Proof(
                "prev_fingerprint and sig_prev must either both be present or both be absent"
                    .into(),
            ));
        }
        Ok(Self {
            announcer: j.announcer.clone(),
            prev_fp: j.prev_fingerprint.clone(),
            curr_fp: j.curr_fingerprint.clone(),
            new_fp: j.new_fingerprint.clone(),
            new_cert_pem: j.new_cert_pem.clone(),
            sent_at: j.sent_at,
            sig_prev: j
                .sig_prev
                .as_deref()
                .map(|s| signature_from_hex(s, "sig_prev"))
                .transpose()?,
            sig_curr: signature_from_hex(&j.sig_curr, "sig_curr")?,
        })
    }

    /// The service name of the one who announced.
    pub fn announcer(&self) -> &str {
        &self.announcer
    }
    /// The fingerprint of the new certificate.
    pub fn new_fingerprint(&self) -> &str {
        &self.new_fp
    }
    /// The new certificate, in its entirety.
    pub fn new_cert_pem(&self) -> &str {
        &self.new_cert_pem
    }
    /// The sender's clock when the message was created.
    pub fn sent_at(&self) -> i64 {
        self.sent_at
    }
    /// Is this a first rotation (single-signed)?
    pub fn is_bootstrap(&self) -> bool {
        self.prev_fp.is_none()
    }
}

/// Refuses a `new_cert_pem` that is not an X.509 certificate whose key is of a
/// kind nettls makes, ECDSA P-256 on the curve or ML-DSA-65 as RFC 9881 writes
/// it, read with [`certificate_key_kind`]: the key the next announcement is
/// signed with. A [`TlsError::Certificate`] or [`TlsError::ProofInvalid`]
/// carries `new_cert_pem in the announcement:` in front of its text. Both
/// [`Announcement::new`] and [`Announcement::verify`] check it here *(0.12.0)*.
/// Returns the kind of the key.
fn require_known_kind_new_cert(new_cert_pem: &str) -> Result<KeyKind, TlsError> {
    certificate_key_kind(&der_from_pem(new_cert_pem)?).map_err(|e| match e {
        TlsError::Certificate(s) => {
            TlsError::Certificate(format!("new_cert_pem in the announcement: {s}"))
        }
        TlsError::ProofInvalid(s) => {
            TlsError::ProofInvalid(format!("new_cert_pem in the announcement: {s}"))
        }
        other => other,
    })
}

/// Refuses an announcement whose new certificate has a key of an older kind
/// than `current`, the kind of the current certificate's key, by
/// [`require_not_older`]: [`TlsError::ProofInvalid`] with
/// `new_cert_pem in the announcement:` in front of its text, as the new
/// certificate's other refusals. Both [`Announcement::new`] and
/// [`Announcement::verify`] check it here *(0.12.0)*.
fn require_new_kind_not_older(new: KeyKind, current: KeyKind) -> Result<(), TlsError> {
    require_not_older(new, current)
        .map_err(|s| TlsError::ProofInvalid(format!("new_cert_pem in the announcement: {s}")))
}

/// The fingerprint of the receiver's certificate `der`, given to
/// [`Announcement::verify`] as `field`. More than 1 MiB is
/// [`TlsError::Params`] naming `field`, refused before it is hashed, as
/// [`cert_fingerprint_sha256`](crate::material::cert_fingerprint_sha256)
/// refuses it *(0.12.0)*.
fn receiver_fingerprint(field: &str, der: &[u8]) -> Result<String, TlsError> {
    crate::material::cert_fingerprint_sha256(der).map_err(|e| match e {
        TlsError::Params(s) => TlsError::Params(format!("{field}: {s}")),
        other => other,
    })
}

/// A [`TlsError::ProofInvalid`] from [`verify_with_certificate`] for the
/// signature `field` of an announcement, with `field` in front of its text;
/// any other class as it is *(0.12.0)*.
fn signature_field(field: &str, e: TlsError) -> TlsError {
    match e {
        TlsError::ProofInvalid(s) => TlsError::ProofInvalid(format!("{field}: {s}")),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::material::TlsMaterial;
    use crate::{CertSource, SelfSignedParams};

    pub(super) struct Gen {
        pub(super) pem: String,
        der: Vec<u8>,
        pub(super) pkcs8: krypto::SecretBuf,
        pub(super) fp: String,
    }

    pub(super) fn generation(name: &str) -> Gen {
        generation_from(SelfSignedParams::new(name, [name]))
    }

    /// A generation whose certificate has a key of `kind` (0.12.0).
    pub(super) fn generation_of(name: &str, kind: crate::KeyKind) -> Gen {
        generation_from(SelfSignedParams::new(name, [name]).key(kind))
    }

    fn generation_from(params: SelfSignedParams) -> Gen {
        let m = TlsMaterial::load(&CertSource::self_signed(params)).expect("self-signed");
        let der = m.cert_chain()[0].as_ref().to_vec();
        let pkcs8 = crate::pkcs8::pkcs8_p256(m.key_der(), &der).expect("pkcs8");
        let pem = String::from_utf8(crate::pem::encode("CERTIFICATE", &der).unwrap()).unwrap();
        let fp = krypto::hex::encode(&sha256(&der)).unwrap();
        Gen {
            pem,
            der,
            pkcs8,
            fp,
        }
    }

    // --- bootstrap: rotation 1 ------------------------------------------------ //

    #[test]
    fn single_signature_rejected_when_receiver_has_a_previous() {
        // The emphasis is on HAS: it is the receiver's own state that decides,
        // not a field in the message. This is the attack the rule exists for —
        // asking one's way through with fewer signatures by omitting `prev`.
        let c0 = generation("c0");
        let c1 = generation("c1");
        let c2 = generation("c2");
        let k = Announcement::new("gateway", None, (&c1.fp, &c1.pkcs8), &c2.pem, 100).unwrap();

        let err = k.verify("gateway", Some(&c0.der), &c1.der).unwrap_err();
        assert!(
            format!("{err}").contains("single-signed"),
            "unexpected error: {err}"
        );
    }

    // --- steady state: two signatures ------------------------------------------ //

    #[test]
    fn wrong_previous_signature_rejected() {
        let c0 = generation("c0");
        let foreign = generation("foreign");
        let c1 = generation("c1");
        let c2 = generation("c2");
        // Signed with a FOREIGN key as "previous", but states c0's fingerprint.
        let k = Announcement::new(
            "gateway",
            Some((&c0.fp, &foreign.pkcs8)),
            (&c1.fp, &c1.pkcs8),
            &c2.pem,
            100,
        )
        .unwrap();
        assert!(k.verify("gateway", Some(&c0.der), &c1.der).is_err());
    }

    #[test]
    fn wrong_current_signature_rejected() {
        let c0 = generation("c0");
        let foreign = generation("foreign");
        let c1 = generation("c1");
        let c2 = generation("c2");
        let k = Announcement::new(
            "gateway",
            Some((&c0.fp, &c0.pkcs8)),
            (&c1.fp, &foreign.pkcs8),
            &c2.pem,
            100,
        )
        .unwrap();
        assert!(k.verify("gateway", Some(&c0.der), &c1.der).is_err());
    }

    #[test]
    fn a_signature_that_does_not_hold_names_its_field() {
        // 0.12.0
        let c0 = generation("c0");
        let c1 = generation("c1");
        let c2 = generation("c2");
        let k = Announcement::new(
            "gateway",
            Some((&c0.fp, &c0.pkcs8)),
            (&c1.fp, &c1.pkcs8),
            &c2.pem,
            100,
        )
        .unwrap();
        // The last hex digit of a signature, changed to another.
        let damage = |sig: &mut String| {
            let last = if sig.ends_with('0') { "1" } else { "0" };
            sig.pop();
            sig.push_str(last);
        };

        let mut j = k.to_json().unwrap();
        damage(&mut j.sig_curr);
        let err = Announcement::from_json(&j)
            .unwrap()
            .verify("gateway", Some(&c0.der), &c1.der)
            .unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            err.to_string().contains("does not hold: sig_curr: "),
            "{err}"
        );

        let mut j = k.to_json().unwrap();
        damage(j.sig_prev.as_mut().unwrap());
        let err = Announcement::from_json(&j)
            .unwrap()
            .verify("gateway", Some(&c0.der), &c1.der)
            .unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            err.to_string().contains("does not hold: sig_prev: "),
            "{err}"
        );
    }

    // --- the fingerprint is checked before the signatures --------------------- //

    #[test]
    fn a_received_announcement_naming_one_certificate_twice_is_rejected() {
        let c0 = generation("c0");
        let c1 = generation("c1");
        let c2 = generation("c2");
        let k = Announcement::new(
            "gateway",
            Some((&c0.fp, &c0.pkcs8)),
            (&c1.fp, &c1.pkcs8),
            &c2.pem,
            100,
        )
        .unwrap();

        // What a receiver can be sent: the current certificate named as the new one.
        let mut j = k.to_json().unwrap();
        j.new_cert_pem = c1.pem.clone();
        j.new_fingerprint = c1.fp.clone();
        let received = Announcement::from_json(&j).unwrap();

        let err = received
            .verify("gateway", Some(&c0.der), &c1.der)
            .unwrap_err();
        assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
        assert!(
            format!("{err}").contains("new_fp and curr_fp are the same fingerprint"),
            "unexpected error: {err}"
        );

        // 0.12.0: the program that makes such an announcement gave the values.
        let made = Announcement::new(
            "gateway",
            Some((&c0.fp, &c0.pkcs8)),
            (&c1.fp, &c1.pkcs8),
            &c1.pem,
            100,
        )
        .unwrap_err();
        assert!(matches!(made, TlsError::Params(_)), "{made:?}");
        assert!(
            format!("{made}").contains("new_fp and curr_fp are the same fingerprint"),
            "unexpected error: {made}"
        );
    }

    #[test]
    fn swapped_certificate_rejected_even_with_valid_signatures() {
        let c0 = generation("c0");
        let c1 = generation("c1");
        let c2 = generation("c2");
        let evil = generation("evil");

        let k = Announcement::new(
            "gateway",
            Some((&c0.fp, &c0.pkcs8)),
            (&c1.fp, &c1.pkcs8),
            &c2.pem,
            100,
        )
        .unwrap();

        // Swap out the PEM but keep everything else — the signatures cover the
        // fingerprint, not the certificate, so they are still valid.
        let mut j = k.to_json().unwrap();
        j.new_cert_pem = evil.pem.clone();
        let tampered = Announcement::from_json(&j).unwrap();

        let err = tampered
            .verify("gateway", Some(&c0.der), &c1.der)
            .unwrap_err();
        assert!(
            format!("{err}").contains("swapped in transit"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_new_certificate_of_a_kind_nettls_does_not_make_is_rejected() {
        // 0.12.0: it carries the key the next announcement must be signed with.
        // The chain is on ECDSA P-256, so no new certificate here is refused
        // for going back to an older kind.
        let c0 = generation_of("c0", crate::KeyKind::EcdsaP256);
        let c1 = generation_of("c1", crate::KeyKind::EcdsaP256);
        let c2 = generation_of("c2", crate::KeyKind::EcdsaP256);
        let ed25519 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let ed25519_cert = rcgen::CertificateParams::new(vec!["c2".to_string()])
            .unwrap()
            .self_signed(&ed25519)
            .unwrap();
        let not_a_certificate =
            String::from_utf8(crate::pem::encode("CERTIFICATE", b"not a certificate").unwrap())
                .unwrap();
        // The last bit of the point's y flipped: the key keeps its form but is
        // not on the curve.
        let point = crate::signature::p256_public_key(&c2.der).unwrap();
        let at = c2
            .der
            .windows(point.len())
            .position(|w| w == point.as_slice())
            .expect("the point in the certificate");
        let mut off_curve_der = c2.der.clone();
        off_curve_der[at + point.len() - 1] ^= 0x01;
        let off_curve =
            String::from_utf8(crate::pem::encode("CERTIFICATE", &off_curve_der).unwrap()).unwrap();

        for (new_cert_pem, reason) in [
            (
                ed25519_cert.pem(),
                "neither ECDSA (id-ecPublicKey) nor ML-DSA-65 (id-ml-dsa-65)",
            ),
            (not_a_certificate, "new_cert_pem in the announcement: "),
            (off_curve, "is not a point on the curve P-256"),
        ] {
            // What a receiver can be sent: an announcement signed with the
            // keys it trusts, made here without `new`, which refuses it.
            let new_fp = fingerprint_from_pem(&new_cert_pem).unwrap();
            let message =
                canonical::rotate_v2("gateway", Some(&c0.fp), &c1.fp, &new_fp, 100).unwrap();
            let received = Announcement {
                announcer: "gateway".to_string(),
                prev_fp: Some(c0.fp.clone()),
                curr_fp: c1.fp.clone(),
                new_fp,
                new_cert_pem: new_cert_pem.clone(),
                sent_at: 100,
                sig_prev: Some(sign_with_certificate_key(&c0.pkcs8, "prev", &message).unwrap()),
                sig_curr: sign_with_certificate_key(&c1.pkcs8, "curr", &message).unwrap(),
            };
            let refused = received
                .verify("gateway", Some(&c0.der), &c1.der)
                .unwrap_err();
            let text = format!("{refused}");
            assert!(
                text.contains("new_cert_pem in the announcement: ") && text.contains(reason),
                "unexpected error: {text}"
            );

            // The one who makes it is refused with the same class and text.
            let made = Announcement::new(
                "gateway",
                Some((&c0.fp, &c0.pkcs8)),
                (&c1.fp, &c1.pkcs8),
                &new_cert_pem,
                100,
            )
            .unwrap_err();
            assert_eq!(format!("{made:?}"), format!("{refused:?}"));
        }
    }

    #[test]
    fn a_receiver_on_ml_dsa_65_refuses_a_new_ecdsa_p256_certificate_and_stores_nothing() {
        // 0.12.0: a chain only moves forward. `new` refuses such an
        // announcement, so it is made here from its fields, each signature by
        // the key of a certificate the receiver holds.
        use crate::KeyKind::{EcdsaP256, MlDsa65};
        use crate::generations::{Generation, Generations};
        let c0 = generation_of("c0", MlDsa65);
        let c1 = generation_of("c1", MlDsa65);
        let c2 = generation_of("c2", EcdsaP256);
        let message = canonical::rotate_v2("gateway", Some(&c0.fp), &c1.fp, &c2.fp, 100).unwrap();
        let received = Announcement {
            announcer: "gateway".to_string(),
            prev_fp: Some(c0.fp.clone()),
            curr_fp: c1.fp.clone(),
            new_fp: c2.fp.clone(),
            new_cert_pem: c2.pem.clone(),
            sent_at: 100,
            sig_prev: Some(sign_with_certificate_key(&c0.pkcs8, "prev", &message).unwrap()),
            sig_curr: sign_with_certificate_key(&c1.pkcs8, "curr", &message).unwrap(),
        };
        let mut receiver = Generations::restore(
            Some(Generation::from_der(c0.der.clone()).unwrap()),
            Generation::from_der(c1.der.clone()).unwrap(),
            None,
        )
        .unwrap();
        let refused = receiver.receive(&received, "gateway").unwrap_err();
        assert!(matches!(refused, TlsError::ProofInvalid(_)), "{refused:?}");
        assert!(
            refused.to_string().contains(
                "new_cert_pem in the announcement: ECDSA P-256, the kind of the new key, is older \
                 than ML-DSA-65, the kind of the current one, and a rotation does not go back to \
                 an older kind"
            ),
            "{refused}"
        );
        assert!(receiver.next().is_none(), "the receiver stored it");

        // The one who makes it is refused with the same class and text.
        let made = Announcement::new(
            "gateway",
            Some((&c0.fp, &c0.pkcs8)),
            (&c1.fp, &c1.pkcs8),
            &c2.pem,
            100,
        )
        .unwrap_err();
        assert_eq!(format!("{made:?}"), format!("{refused:?}"));
    }

    #[test]
    fn announcement_from_another_generation_rejected() {
        let c0 = generation("c0");
        let c1 = generation("c1");
        let c2 = generation("c2");
        let c3 = generation("c3");
        // Announced by c2, but the receiver is on c1.
        let k = Announcement::new(
            "gateway",
            Some((&c1.fp, &c1.pkcs8)),
            (&c2.fp, &c2.pkcs8),
            &c3.pem,
            100,
        )
        .unwrap();
        let err = k.verify("gateway", Some(&c0.der), &c1.der).unwrap_err();
        assert!(
            format!("{err}").contains("missed a rotation"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn an_announcement_from_another_announcer_is_refused() {
        // 0.12.0: a genuine announcement from one peer says nothing about another.
        let c0 = generation("c0");
        let c1 = generation("c1");
        let k = Announcement::new("gateway", None, (&c0.fp, &c0.pkcs8), &c1.pem, 100).unwrap();
        let err = k.verify("service", None, &c0.der).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            format!("{err}")
                .contains("from the announcer \"gateway\", but \"service\" was expected"),
            "unexpected error: {err}"
        );
        k.verify("gateway", None, &c0.der)
            .expect("its own announcer");
    }

    // --- serialization ---------------------------------------------------------- //

    #[test]
    fn json_round_trip_preserves_everything() {
        let c0 = generation("c0");
        let c1 = generation("c1");
        let c2 = generation("c2");
        let k = Announcement::new(
            "gateway",
            Some((&c0.fp, &c0.pkcs8)),
            (&c1.fp, &c1.pkcs8),
            &c2.pem,
            1_700_000_000,
        )
        .unwrap();

        let text = serde_json::to_string(&k.to_json().unwrap()).unwrap();
        let read_back: AnnouncementJson = serde_json::from_str(&text).unwrap();
        assert_eq!(Announcement::from_json(&read_back).unwrap(), k);
    }

    #[test]
    fn bootstrap_omits_prev_fields_in_json() {
        let c0 = generation("c0");
        let c1 = generation("c1");
        let k = Announcement::new("gateway", None, (&c0.fp, &c0.pkcs8), &c1.pem, 100).unwrap();
        let text = serde_json::to_string(&k.to_json().unwrap()).unwrap();
        assert!(!text.contains("prev_fingerprint"), "{text}");
        assert!(!text.contains("sig_prev"), "{text}");
    }

    #[test]
    fn a_certificate_pem_over_the_bound_is_refused_before_it_is_parsed() {
        // 0.12.0: `der_from_pem` bounds every PEM parsed for an announcement or
        // an identity; `IdentityJson::new` stores its PEM and is bounded itself.
        let c = generation("c");
        let at_bound = format!("{}{}", c.pem, "\n".repeat(MAX_CERT_PEM_LEN - c.pem.len()));
        assert_eq!(der_from_pem(&at_bound).unwrap(), c.der);

        let over = format!("{at_bound}\n");
        let text = "is 16385 bytes, over the bound of 16384 bytes";
        for err in [
            der_from_pem(&over).unwrap_err(),
            IdentityJson::new(
                &c.fp,
                over.clone(),
                None,
                crate::announcer::Mode::Rolling,
                5,
                None,
            )
            .unwrap_err(),
        ] {
            assert!(matches!(err, TlsError::Params(_)), "{err:?}");
            assert!(err.to_string().contains(text), "{err}");
        }
        let mut read = serde_json::to_value(
            IdentityJson::new(
                &c.fp,
                c.pem.clone(),
                None,
                crate::announcer::Mode::Rolling,
                5,
                None,
            )
            .unwrap(),
        )
        .unwrap();
        read["cert_pem"] = over.into();
        let err = serde_json::from_value::<IdentityJson>(read).unwrap_err();
        assert!(err.to_string().contains(text), "{err}");
        assert!(!err.to_string().contains("invalid parameters"), "{err}");
    }

    /// A PRIVATE KEY block whose bytes are `marker key`.
    pub(super) fn key_block() -> String {
        String::from_utf8(crate::pem::encode("PRIVATE KEY", b"marker key").unwrap()).unwrap()
    }

    #[test]
    fn a_certificate_pem_is_one_certificate_block_and_white_space_only() {
        // 0.12.0
        let c = generation("c");
        for taken in [
            c.pem.clone(),
            c.pem.replace('\n', "\r\n"),
            format!("\n \t\r\n{}\n\r\n", c.pem),
        ] {
            assert_eq!(der_from_pem(&taken).unwrap(), c.der, "{taken:?}");
        }

        let text = "the PEM is not exactly one CERTIFICATE block with only white space before and \
                    after it";
        let first_line = c.pem.lines().nth(1).unwrap();
        let key_base64 = key_block().lines().nth(1).unwrap().to_string();
        for refused in [
            format!("{}{}", key_block(), c.pem),
            format!("{}{}", c.pem, key_block()),
            format!("marker\n{}", c.pem),
            format!("{}marker\n", c.pem),
        ] {
            let err = der_from_pem(&refused).unwrap_err();
            assert!(matches!(err, TlsError::Pem(_)), "{err:?}");
            let shown = err.to_string();
            assert!(shown.contains(text), "{shown}");
            for part in [
                "marker",
                key_base64.as_str(),
                first_line,
                CERT_BEGIN,
                CERT_END,
            ] {
                assert!(!shown.contains(part), "{shown}");
            }
        }
    }

    #[test]
    fn fingerprint_from_pem_refuses_a_certificate_pem_with_another_block() {
        // 0.12.0
        let c = generation("c");
        let err = fingerprint_from_pem(&format!("{}{}", key_block(), c.pem)).unwrap_err();
        assert!(matches!(err, TlsError::Pem(_)), "{err:?}");
    }

    #[test]
    fn announcement_new_refuses_a_certificate_pem_with_another_block() {
        // 0.12.0
        let c0 = generation("c0");
        let c1 = generation("c1");
        let pem = format!("{}{}", key_block(), c1.pem);
        let err = Announcement::new("gateway", None, (&c0.fp, &c0.pkcs8), &pem, 100).unwrap_err();
        assert!(matches!(err, TlsError::Pem(_)), "{err:?}");
    }

    #[test]
    fn announcement_from_json_refuses_a_certificate_pem_with_another_block() {
        // 0.12.0: when the message is read, with the class `verify` gives.
        let c0 = generation("c0");
        let c1 = generation("c1");
        let k = Announcement::new("gateway", None, (&c0.fp, &c0.pkcs8), &c1.pem, 100).unwrap();
        let mut j = k.to_json().unwrap();
        j.new_cert_pem = format!("{}{}", key_block(), c1.pem);
        let err = Announcement::from_json(&j).unwrap_err();
        assert!(matches!(err, TlsError::Pem(_)), "{err:?}");
    }

    #[test]
    fn a_signature_over_6618_hex_characters_is_refused_before_it_is_decoded() {
        // 0.12.0: the bound is an ML-DSA-65 signature, 3309 bytes; 3310 bytes
        // of valid lowercase hex are refused, in either field.
        let c0 = generation("c0");
        let c1 = generation("c1");
        let c2 = generation("c2");
        let k = Announcement::new(
            "gateway",
            Some((&c0.fp, &c0.pkcs8)),
            (&c1.fp, &c1.pkcs8),
            &c2.pem,
            100,
        )
        .unwrap();
        let at_bound = "00".repeat(3309);
        let mut j = k.to_json().unwrap();
        (j.sig_prev, j.sig_curr) = (Some(at_bound.clone()), at_bound);
        Announcement::from_json(&j).expect("a signature at the bound is read");

        let over = "00".repeat(3310);
        for (field, j) in [
            ("sig_curr", {
                let mut j = k.to_json().unwrap();
                j.sig_curr = over.clone();
                j
            }),
            ("sig_prev", {
                let mut j = k.to_json().unwrap();
                j.sig_prev = Some(over.clone());
                j
            }),
        ] {
            let err = Announcement::from_json(&j).unwrap_err();
            assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
            assert!(
                err.to_string().contains(&format!(
                    "{field} is 6620 bytes of hex, over the bound of 6618 for a signature"
                )),
                "{err}"
            );
        }
    }

    #[test]
    fn a_signature_of_the_other_kind_than_its_certificate_does_not_hold() {
        // 0.12.0: the receiver's certificate decides the kind, each way.
        use crate::KeyKind::{EcdsaP256, MlDsa65};
        for (held, signer) in [(MlDsa65, EcdsaP256), (EcdsaP256, MlDsa65)] {
            let c0 = generation_of("c0", held);
            let c1 = generation_of("c1", held);
            let c2 = generation("c2");
            let other = generation_of("other", signer);
            for (prev_key, curr_key, field) in [
                (&c0.pkcs8, &other.pkcs8, "sig_curr"),
                (&other.pkcs8, &c1.pkcs8, "sig_prev"),
            ] {
                let k = Announcement::new(
                    "gateway",
                    Some((&c0.fp, prev_key)),
                    (&c1.fp, curr_key),
                    &c2.pem,
                    100,
                )
                .unwrap();
                let err = k.verify("gateway", Some(&c0.der), &c1.der).unwrap_err();
                assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
                assert!(
                    err.to_string()
                        .contains(&format!("does not hold: {field}: ")),
                    "{err}"
                );
            }
        }
    }

    #[test]
    fn an_ml_dsa_65_signature_altered_or_of_the_wrong_length_is_refused() {
        // 0.12.0: krypto refuses a signature that is not 3309 bytes before it
        // verifies, and nettls gives that as a signature that does not hold.
        let c0 = generation_of("c0", crate::KeyKind::MlDsa65);
        let c1 = generation_of("c1", crate::KeyKind::MlDsa65);
        let k = Announcement::new("gateway", None, (&c0.fp, &c0.pkcs8), &c1.pem, 100).unwrap();
        k.verify("gateway", None, &c0.der)
            .expect("it holds as made");
        assert_eq!(k.sig_curr.len(), krypto::sign::MLDSA65_SIG_LEN);

        let mut altered = k.clone();
        altered.sig_curr[1000] ^= 0x01;
        let err = altered.verify("gateway", None, &c0.der).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            err.to_string().contains(
                "sig_curr: the ML-DSA-65 signature does not hold against the issuer's certificate"
            ),
            "{err}"
        );

        let mut short = k.clone();
        short.sig_curr.pop();
        let err = short.verify("gateway", None, &c0.der).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("an ML-DSA-65 signature must be 3309 bytes, got 3308"),
            "{err}"
        );
    }

    #[test]
    fn an_announcement_with_an_unknown_key_is_refused() {
        let c0 = generation("c0");
        let c1 = generation("c1");
        let k = Announcement::new("gateway", None, (&c0.fp, &c0.pkcs8), &c1.pem, 100).unwrap();
        let mut j = serde_json::to_value(k.to_json().unwrap()).unwrap();
        j["extra"] = 1.into();
        let err = serde_json::from_str::<AnnouncementJson>(&j.to_string()).unwrap_err();
        assert!(err.to_string().contains("unknown field `extra`"), "{err}");
    }

    #[test]
    fn a_version_over_64_bytes_is_refused_without_being_shown() {
        // 0.12.0: the four messages read `v` by one rule. Within the bound, a
        // wrong version is shown escaped, as `{:?}` shows it.
        let c0 = generation("c0");
        let c1 = generation("c1");
        let signing_key = krypto::SecretBuf::from_vec(vec![3u8; 64]).unwrap();
        let announcement = Announcement::new("gateway", None, (&c0.fp, &c0.pkcs8), &c1.pem, 100)
            .unwrap()
            .to_json()
            .unwrap();
        let receipt = Receipt::new("service", "gateway", &c1.fp, 100, &signing_key)
            .unwrap()
            .to_json()
            .unwrap();
        let handled = Handled::new("service", "gateway", &c1.fp, 100, &signing_key)
            .unwrap()
            .to_json()
            .unwrap();
        let approval = crate::approval::Approval::new(
            "gateway",
            &c1.fp,
            "operator",
            100,
            "portal",
            &signing_key,
        )
        .unwrap()
        .to_json()
        .unwrap();
        let refusals = |v: &str| {
            let (mut a, mut r, mut h, mut p) = (
                announcement.clone(),
                receipt.clone(),
                handled.clone(),
                approval.clone(),
            );
            (a.v, r.v, h.v, p.v) = (v.into(), v.into(), v.into(), v.into());
            [
                (
                    Announcement::from_json(&a).unwrap_err(),
                    canonical::ROTATE_V2,
                ),
                (
                    Receipt::from_json(&r).unwrap_err(),
                    canonical::ROTATE_ACK_V3,
                ),
                (
                    Handled::from_json(&h).unwrap_err(),
                    canonical::ROTATE_HANDLED_V2,
                ),
                (
                    crate::approval::Approval::from_json(&p).unwrap_err(),
                    canonical::APPROVE_V2,
                ),
            ]
        };

        for (err, expected) in refusals(&format!("{}marker", "x".repeat(59))) {
            assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
            let text = err.to_string();
            assert!(
                text.contains("v is 65 bytes, over the bound of 64 bytes"),
                "{text}"
            );
            assert!(text.contains(&format!("expected \"{expected}\"")), "{text}");
            assert!(!text.contains("marker"), "{text}");
        }
        for (err, expected) in refusals(&format!("{}\n", "x".repeat(63))) {
            assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
            let text = err.to_string();
            let shown = format!("unknown message version \"{}\\n\"", "x".repeat(63));
            assert!(text.contains(&shown), "{text}");
            assert!(text.contains(&format!("expected \"{expected}\"")), "{text}");
            assert!(!text.contains('\n'), "{text}");
        }
    }

    #[test]
    fn a_name_read_outside_its_rule_is_proof_and_given_by_the_program_params() {
        // 0.12.0: the same check and text for the four messages, the class
        // by where the value came from.
        use crate::approval::Approval;
        let c0 = generation("c0");
        let c1 = generation("c1");
        let signing_key = krypto::SecretBuf::from_vec(vec![3u8; 64]).unwrap();
        let text = "the character 'G' is outside [a-z0-9-]";

        let mut a = Announcement::new("gateway", None, (&c0.fp, &c0.pkcs8), &c1.pem, 100)
            .unwrap()
            .to_json()
            .unwrap();
        let mut r = Receipt::new("service", "gateway", &c1.fp, 100, &signing_key)
            .unwrap()
            .to_json()
            .unwrap();
        let mut h = Handled::new("service", "gateway", &c1.fp, 100, &signing_key)
            .unwrap()
            .to_json()
            .unwrap();
        let mut p = Approval::new("gateway", &c1.fp, "operator", 100, "portal", &signing_key)
            .unwrap()
            .to_json()
            .unwrap();
        a.announcer = "Gateway".into();
        r.announcer = "Gateway".into();
        h.announcer = "Gateway".into();
        p.peer = "Gateway".into();
        for err in [
            Announcement::from_json(&a).unwrap_err(),
            Receipt::from_json(&r).unwrap_err(),
            Handled::from_json(&h).unwrap_err(),
            Approval::from_json(&p).unwrap_err(),
        ] {
            assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
            assert!(err.to_string().contains(text), "{err}");
        }

        for err in [
            Announcement::new("Gateway", None, (&c0.fp, &c0.pkcs8), &c1.pem, 100).unwrap_err(),
            Receipt::new("service", "Gateway", &c1.fp, 100, &signing_key).unwrap_err(),
            Handled::new("service", "Gateway", &c1.fp, 100, &signing_key).unwrap_err(),
            Approval::new("Gateway", &c1.fp, "operator", 100, "portal", &signing_key).unwrap_err(),
        ] {
            assert!(matches!(err, TlsError::Params(_)), "{err:?}");
            assert!(err.to_string().contains(text), "{err}");
        }
    }

    #[test]
    fn a_receivers_certificate_over_1_mib_is_refused_before_it_is_hashed() {
        // 0.12.0: at the bound the certificate is hashed and compared as before.
        use crate::material::MAX_MATERIAL_LEN;
        let c0 = generation("c0");
        let c1 = generation("c1");
        let c2 = generation("c2");
        let k = Announcement::new(
            "gateway",
            Some((&c0.fp, &c0.pkcs8)),
            (&c1.fp, &c1.pkcs8),
            &c2.pem,
            100,
        )
        .unwrap();
        let text = "is 1048577 bytes, over the bound of 1048576 bytes; it was not hashed";

        let over = vec![0u8; MAX_MATERIAL_LEN + 1];
        let err = k.verify("gateway", Some(&c0.der), &over).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(err.to_string().contains("curr_cert_der"), "{err}");
        assert!(err.to_string().contains(text), "{err}");
        let err = k.verify("gateway", Some(&over), &c1.der).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(err.to_string().contains("prev_cert_der"), "{err}");
        assert!(err.to_string().contains(text), "{err}");

        let at_bound = vec![0u8; MAX_MATERIAL_LEN];
        let err = k.verify("gateway", Some(&c0.der), &at_bound).unwrap_err();
        assert!(err.to_string().contains("missed a rotation"), "{err}");
        let err = k.verify("gateway", Some(&at_bound), &c1.der).unwrap_err();
        assert!(matches!(err, TlsError::Chain(_)), "{err:?}");
    }
}

// --------------------------------------------------------------------------- //
// The receipt (§6.6)
// --------------------------------------------------------------------------- //

/// Serialized receipt (§6.6). A key the type does not know is refused when
/// the JSON is read *(0.12.0)*.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptJson {
    /// `"nettls-rotate-ack/v3"`, or `"nettls-rotate-ack/v2"` for the earlier
    /// form *(0.12.0)*.
    pub v: String,
    /// The one who acks.
    pub acker: String,
    /// The one who announced.
    pub announcer: String,
    /// The fingerprint being acked.
    pub new_fingerprint: String,
    /// The acker's own clock (§6.7b). Signed; no `verify` compares it with a
    /// clock.
    pub sent_at: i64,
    /// ML-DSA-65 with Ed25519 signature, lowercase hex: exactly 6746
    /// characters; in the earlier form an Ed25519 signature, exactly 128
    /// characters *(0.12.0)*.
    pub sig: String,
}

/// "I have stored your next certificate."
///
/// Without it we do not roll (§6.8a), unless the program has turned on
/// [`Schedule::set_roll_without_acks`](crate::announcer::Schedule::set_roll_without_acks)
/// *(0.12.0)*: if A rolls before B has stored the new
/// one, B's handshake fails that very moment — exactly the breakage §6 exists to
/// avoid. The receipt is not a courtesy; it is the condition that makes the
/// asynchronous rotation safe.
///
/// **One** signature, with the acker's ML-DSA-65 with Ed25519 key, krypto's
/// hybrid signature, under the version tag as its context (§6.6b, 0.12.0).
/// Two signatures protect *continuity*, and a receipt moves no identity — it
/// confirms receipt. Its requirement is authenticity, and one signature from a
/// pinned key covers that fully.
///
/// The earlier form, `nettls-rotate-ack/v2`, is signed with the acker's
/// Ed25519 key alone. It is read from a peer whose pinned key is an Ed25519
/// key, and written only by choice, with [`Receipt::new_with`] *(0.12.0)*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    kind: SignatureKind,
    acker: String,
    announcer: String,
    new_fp: String,
    sent_at: i64,
    sig: Vec<u8>,
}

impl Receipt {
    /// Create and sign a receipt with the acker's hybrid private key, 64
    /// bytes, made with `krypto::sign::mldsa65_ed25519_keypair` *(0.12.0)*.
    ///
    /// A key of another length is [`TlsError::Sign`] with krypto's text,
    /// which gives both lengths, and so is a failure inside krypto; a random
    /// source that does not answer is [`TlsError::Random`]. krypto states that
    /// signing runs on a thread with a stack of 320 KiB in an
    /// optimised build and 576 KiB in a debug build, as it measured them on
    /// x86-64 Linux; a thread with less may overflow its stack, which ends the
    /// process.
    pub fn new(
        acker: &str,
        announcer: &str,
        new_fp: &str,
        sent_at: i64,
        signing_key: &krypto::SecretBuf,
    ) -> Result<Self, TlsError> {
        Self::new_with(
            acker,
            announcer,
            new_fp,
            sent_at,
            signing_key,
            SignatureKind::MlDsa65Ed25519,
        )
    }

    /// Like [`Receipt::new`], but with the kind of the acker's key named
    /// *(0.12.0)*: `SignatureKind::Ed25519` makes the earlier form,
    /// `nettls-rotate-ack/v2`, signed with a 32-byte Ed25519 private key, for
    /// a peer that holds the acker's key in that kind. A key of another
    /// length than the kind takes is [`TlsError::Sign`] with krypto's text.
    pub fn new_with(
        acker: &str,
        announcer: &str,
        new_fp: &str,
        sent_at: i64,
        signing_key: &krypto::SecretBuf,
        kind: SignatureKind,
    ) -> Result<Self, TlsError> {
        let message = ack_canonical(kind, acker, announcer, new_fp, sent_at)?;
        let sig = sign_with(kind, signing_key, ack_version(kind), &message)?;
        Ok(Self {
            kind,
            acker: acker.to_string(),
            announcer: announcer.to_string(),
            new_fp: new_fp.to_string(),
            sent_at,
            sig,
        })
    }

    /// The canonical string this receipt signs.
    pub fn canonical(&self) -> Result<Vec<u8>, TlsError> {
        ack_canonical(
            self.kind,
            &self.acker,
            &self.announcer,
            &self.new_fp,
            self.sent_at,
        )
    }

    /// The kind of key the receipt is signed with: the hybrid, or Ed25519 for
    /// the earlier form *(0.12.0)*.
    pub fn kind(&self) -> SignatureKind {
        self.kind
    }

    /// Verify that the receipt is from `expected_acker`, against the acker's
    /// **pinned** key, and against the fingerprint we actually announced.
    ///
    /// All three are required. The acker is checked first: a receipt from
    /// another peer is refused before anything else *(0.12.0)*. A receipt that
    /// is genuine but applies to a *different* rotation is a replay — and it
    /// must not make us roll.
    ///
    /// Before anything is compared, `expected_acker` must be a component name,
    /// by [`canonical::require_component_name`], and `expected_new_fp` 64
    /// lowercase hex characters, by [`canonical::require_fingerprint`]; a
    /// value outside its rule is [`TlsError::Params`], and is not repeated
    /// *(0.12.0)*.
    ///
    /// `pinned_pubkey` is the acker's key: an ML-DSA-65 with Ed25519 public
    /// key, 1984 bytes, or an Ed25519 public key, 32 bytes, for a peer whose
    /// key is held in the earlier kind. Its length decides before the
    /// signature is checked. A receipt whose form does not fit the kind of the
    /// key, one in the earlier form against a hybrid key or a hybrid one
    /// against an Ed25519 key, is [`TlsError::ProofInvalid`]; a key of another
    /// length is [`TlsError::Params`]. A signature that does not hold is
    /// [`TlsError::ProofInvalid`] *(0.12.0)*.
    pub fn verify(
        &self,
        expected_acker: &str,
        pinned_pubkey: &[u8],
        expected_new_fp: &str,
    ) -> Result<(), TlsError> {
        canonical::require_component_name(expected_acker, "expected_acker")?;
        canonical::require_fingerprint(expected_new_fp, "expected_new_fp")?;
        if self.acker != expected_acker {
            return Err(TlsError::ProofInvalid(format!(
                "the receipt is from the acker {:?}, but {expected_acker:?} was expected — \
                 this is a receipt from another peer",
                self.acker
            )));
        }
        if !same_fingerprint(&self.new_fp, expected_new_fp) {
            return Err(TlsError::ProofInvalid(format!(
                "the receipt covers {}, but we announced {expected_new_fp} — \
                 this is a receipt for a different rotation",
                self.new_fp
            )));
        }
        let message = self.canonical()?;
        verify_held(
            self.kind,
            pinned_pubkey,
            "the pinned key",
            "the receipt",
            ack_version(self.kind),
            &message,
            &self.sig,
        )
    }

    /// To serialized form, with the version of its form. Fails with
    /// [`TlsError::Encode`] when the signature cannot be encoded as hex
    /// *(0.12.0)*.
    pub fn to_json(&self) -> Result<ReceiptJson, TlsError> {
        Ok(ReceiptJson {
            v: ack_version(self.kind).to_string(),
            acker: self.acker.clone(),
            announcer: self.announcer.clone(),
            new_fingerprint: self.new_fp.clone(),
            sent_at: self.sent_at,
            sig: to_hex("the signature", &self.sig)?,
        })
    }

    /// From serialized form. Fail-closed. `v` must be
    /// `nettls-rotate-ack/v3` or the earlier `nettls-rotate-ack/v2`, and
    /// decides the form; another `v` is [`TlsError::Proof`], checked as
    /// [`Announcement::from_json`] checks its own *(0.12.0)*. A field outside
    /// its rule is [`TlsError::Proof`] as there *(0.12.0)*. So is a `sig`
    /// that is not exactly the length of the form's signature in lowercase
    /// hex, 6746 characters for the hybrid and 128 for Ed25519 *(0.12.0)*.
    pub fn from_json(j: &ReceiptJson) -> Result<Self, TlsError> {
        let kind =
            canonical::version_kind(&j.v, canonical::ROTATE_ACK_V3, canonical::ROTATE_ACK_V2)?;
        canonical::require_component_name(&j.acker, "acker").map_err(TlsError::params_as_proof)?;
        canonical::require_component_name(&j.announcer, "announcer")
            .map_err(TlsError::params_as_proof)?;
        canonical::require_fingerprint(&j.new_fingerprint, "new_fingerprint")
            .map_err(TlsError::params_as_proof)?;
        Ok(Self {
            kind,
            acker: j.acker.clone(),
            announcer: j.announcer.clone(),
            new_fp: j.new_fingerprint.clone(),
            sent_at: j.sent_at,
            sig: signature_of_kind_from_hex(&j.sig, "sig", kind)?,
        })
    }

    /// Who acked.
    pub fn acker(&self) -> &str {
        &self.acker
    }
    /// The one who announced *(0.12.0)*.
    pub fn announcer(&self) -> &str {
        &self.announcer
    }
    /// The fingerprint that was acked.
    pub fn new_fingerprint(&self) -> &str {
        &self.new_fp
    }
    /// The acker's clock.
    pub fn sent_at(&self) -> i64 {
        self.sent_at
    }
}

/// The first line of a receipt in the form of `kind` *(0.12.0)*.
fn ack_version(kind: SignatureKind) -> &'static str {
    match kind {
        SignatureKind::MlDsa65Ed25519 => canonical::ROTATE_ACK_V3,
        SignatureKind::Ed25519 => canonical::ROTATE_ACK_V2,
    }
}

/// The canonical bytes of a receipt in the form of `kind` *(0.12.0)*.
fn ack_canonical(
    kind: SignatureKind,
    acker: &str,
    announcer: &str,
    new_fp: &str,
    sent_at: i64,
) -> Result<Vec<u8>, TlsError> {
    match kind {
        SignatureKind::MlDsa65Ed25519 => {
            canonical::rotate_ack_v3(acker, announcer, new_fp, sent_at)
        }
        SignatureKind::Ed25519 => canonical::rotate_ack_v2(acker, announcer, new_fp, sent_at),
    }
}

#[cfg(test)]
mod receipt_tests {
    use super::*;
    use krypto::SecretBuf;

    const FP: &str = "aa00112233445566778899aabbccddeeff00112233445566778899aabbccddee";
    const OTHER_FP: &str = "bb00112233445566778899aabbccddeeff00112233445566778899aabbccddee";

    /// The acker's hybrid private key in these tests.
    fn signing_key() -> SecretBuf {
        SecretBuf::from_vec(vec![3u8; 64]).unwrap()
    }

    fn public(s: &SecretBuf) -> Vec<u8> {
        krypto::sign::mldsa65_ed25519_public(s).unwrap()
    }

    #[test]
    fn receipt_for_another_rotation_rejected() {
        // Replay: the receipt is genuine, but applies to something else. It
        // must not make us roll.
        let pk = public(&signing_key());
        let k = Receipt::new("service", "gateway", OTHER_FP, 100, &signing_key()).unwrap();
        let err = k.verify("service", &pk, FP).unwrap_err();
        assert!(
            format!("{err}").contains("a different rotation"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn a_receipt_from_another_acker_is_refused() {
        // 0.12.0: a genuine receipt from one peer says nothing about another.
        let pk = public(&signing_key());
        let k = Receipt::new("service", "gateway", FP, 100, &signing_key()).unwrap();
        let err = k.verify("portal", &pk, FP).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            format!("{err}").contains("from the acker \"service\", but \"portal\" was expected"),
            "unexpected: {err}"
        );
        k.verify("service", &pk, FP).expect("its own acker");
    }

    #[test]
    fn tampered_field_breaks_signature() {
        let pk = public(&signing_key());
        let k = Receipt::new("service", "gateway", FP, 100, &signing_key()).unwrap();
        let mut j = k.to_json().unwrap();
        j.sent_at = 101;
        let tampered = Receipt::from_json(&j).unwrap();
        assert!(tampered.verify("service", &pk, FP).is_err());

        let mut j2 = k.to_json().unwrap();
        j2.acker = "portal".into();
        let tampered2 = Receipt::from_json(&j2).unwrap();
        assert!(tampered2.verify("portal", &pk, FP).is_err());
    }

    #[test]
    fn json_round_trip_preserves_everything() {
        let k = Receipt::new("service", "gateway", FP, 1_700_000_000, &signing_key()).unwrap();
        let text = serde_json::to_string(&k.to_json().unwrap()).unwrap();
        let read_back: ReceiptJson = serde_json::from_str(&text).unwrap();
        assert_eq!(Receipt::from_json(&read_back).unwrap(), k);
        assert_eq!(k.announcer(), "gateway");
    }

    #[test]
    fn a_receipt_with_an_unknown_key_is_refused() {
        let k = Receipt::new("service", "gateway", FP, 100, &signing_key()).unwrap();
        let mut j = serde_json::to_value(k.to_json().unwrap()).unwrap();
        j["extra"] = 1.into();
        let err = serde_json::from_str::<ReceiptJson>(&j.to_string()).unwrap_err();
        assert!(err.to_string().contains("unknown field `extra`"), "{err}");
    }
}

// --------------------------------------------------------------------------- //
// The handled message (0.12.0)
// --------------------------------------------------------------------------- //

/// Serialized handled message *(0.12.0)*. A key the type does not know is
/// refused when the JSON is read.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandledJson {
    /// `"nettls-rotate-handled/v2"`, or `"nettls-rotate-handled/v1"` for the
    /// earlier form *(0.12.0)*.
    pub v: String,
    /// The one who acks.
    pub acker: String,
    /// The one who announced.
    pub announcer: String,
    /// The fingerprint being acked.
    pub new_fingerprint: String,
    /// The acker's own clock (§6.7b). Signed; no `verify` compares it with a
    /// clock.
    pub sent_at: i64,
    /// ML-DSA-65 with Ed25519 signature, lowercase hex: exactly 6746
    /// characters; in the earlier form an Ed25519 signature, exactly 128
    /// characters *(0.12.0)*.
    pub sig: String,
}

/// "This I have handled; here is the acknowledgement once more" *(0.12.0)*.
///
/// The one who receives an announcement it has already handled
/// ([`Received::Known`](crate::generations::Received::Known)) sends the
/// ordinary [`Receipt`] first, unchanged, and then this. Verified, it counts as
/// a receipt: an earlier receipt may have been lost, but the peer is ready. The
/// announcer hands it to
/// [`Announcer::acked_handled`](crate::announcer::Announcer::acked_handled),
/// which verifies it before it strikes the peer from the waiting list
/// *(0.12.0)*.
///
/// The announcer takes the receipt and this in either order: once the peer is
/// struck, another valid acknowledgement from it changes nothing. A nettls
/// from before the hybrid signature refuses both in their newest form by their
/// version.
///
/// **One** signature, with the acker's ML-DSA-65 with Ed25519 key, as the
/// receipt, over a canonical form of its own
/// ([`canonical::rotate_handled_v2`]) and under its own version tag as the
/// context: a receipt's signature never holds for it, nor the other way round
/// *(0.12.0)*. The earlier form, `nettls-rotate-handled/v1`, is signed with the
/// acker's Ed25519 key alone, as the earlier receipt is, read from a peer whose
/// pinned key is an Ed25519 key and written only by choice, with
/// [`Handled::new_with`] *(0.12.0)*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handled {
    kind: SignatureKind,
    acker: String,
    announcer: String,
    new_fp: String,
    sent_at: i64,
    sig: Vec<u8>,
}

impl Handled {
    /// Create and sign a handled message with the acker's hybrid private key,
    /// 64 bytes, as [`Receipt::new`] signs a receipt *(0.12.0)*.
    pub fn new(
        acker: &str,
        announcer: &str,
        new_fp: &str,
        sent_at: i64,
        signing_key: &krypto::SecretBuf,
    ) -> Result<Self, TlsError> {
        Self::new_with(
            acker,
            announcer,
            new_fp,
            sent_at,
            signing_key,
            SignatureKind::MlDsa65Ed25519,
        )
    }

    /// Like [`Handled::new`], but with the kind of the acker's key named, as
    /// [`Receipt::new_with`] does *(0.12.0)*: `SignatureKind::Ed25519` makes
    /// the earlier form, `nettls-rotate-handled/v1`.
    pub fn new_with(
        acker: &str,
        announcer: &str,
        new_fp: &str,
        sent_at: i64,
        signing_key: &krypto::SecretBuf,
        kind: SignatureKind,
    ) -> Result<Self, TlsError> {
        let message = handled_canonical(kind, acker, announcer, new_fp, sent_at)?;
        let sig = sign_with(kind, signing_key, handled_version(kind), &message)?;
        Ok(Self {
            kind,
            acker: acker.to_string(),
            announcer: announcer.to_string(),
            new_fp: new_fp.to_string(),
            sent_at,
            sig,
        })
    }

    /// The canonical string this handled message signs.
    pub fn canonical(&self) -> Result<Vec<u8>, TlsError> {
        handled_canonical(
            self.kind,
            &self.acker,
            &self.announcer,
            &self.new_fp,
            self.sent_at,
        )
    }

    /// The kind of key the handled message is signed with: the hybrid, or
    /// Ed25519 for the earlier form *(0.12.0)*.
    pub fn kind(&self) -> SignatureKind {
        self.kind
    }

    /// Verify that the handled message is from `expected_acker`, against the
    /// acker's **pinned** key, and against the fingerprint we actually
    /// announced.
    ///
    /// All three are required, as for a [`Receipt`]. The acker is checked
    /// first: a handled message from another peer is refused before anything
    /// else *(0.12.0)*. A handled message that is genuine but applies to a
    /// *different* rotation is a replay — and it must not make us roll.
    ///
    /// `expected_acker` and `expected_new_fp` are checked by their rules
    /// before anything is compared, and `pinned_pubkey` and the signature as
    /// [`Receipt::verify`] checks them *(0.12.0)*.
    pub fn verify(
        &self,
        expected_acker: &str,
        pinned_pubkey: &[u8],
        expected_new_fp: &str,
    ) -> Result<(), TlsError> {
        canonical::require_component_name(expected_acker, "expected_acker")?;
        canonical::require_fingerprint(expected_new_fp, "expected_new_fp")?;
        if self.acker != expected_acker {
            return Err(TlsError::ProofInvalid(format!(
                "the handled message is from the acker {:?}, but {expected_acker:?} was \
                 expected — this is a handled message from another peer",
                self.acker
            )));
        }
        if !same_fingerprint(&self.new_fp, expected_new_fp) {
            return Err(TlsError::ProofInvalid(format!(
                "the handled message covers {}, but we announced {expected_new_fp} — \
                 this is a handled message for a different rotation",
                self.new_fp
            )));
        }
        let message = self.canonical()?;
        verify_held(
            self.kind,
            pinned_pubkey,
            "the pinned key",
            "the handled message",
            handled_version(self.kind),
            &message,
            &self.sig,
        )
    }

    /// To serialized form, with the version of its form. Fails with
    /// [`TlsError::Encode`] when the signature cannot be encoded as hex.
    pub fn to_json(&self) -> Result<HandledJson, TlsError> {
        Ok(HandledJson {
            v: handled_version(self.kind).to_string(),
            acker: self.acker.clone(),
            announcer: self.announcer.clone(),
            new_fingerprint: self.new_fp.clone(),
            sent_at: self.sent_at,
            sig: to_hex("the signature", &self.sig)?,
        })
    }

    /// From serialized form. Fail-closed. `v` must be
    /// `nettls-rotate-handled/v2` or the earlier `nettls-rotate-handled/v1`,
    /// and decides the form, as for [`Receipt::from_json`] *(0.12.0)*. A field
    /// outside its rule is [`TlsError::Proof`] as there *(0.12.0)*, and so is a
    /// `sig` that is not exactly the length of the form's signature in
    /// lowercase hex *(0.12.0)*.
    pub fn from_json(j: &HandledJson) -> Result<Self, TlsError> {
        let kind = canonical::version_kind(
            &j.v,
            canonical::ROTATE_HANDLED_V2,
            canonical::ROTATE_HANDLED_V1,
        )?;
        canonical::require_component_name(&j.acker, "acker").map_err(TlsError::params_as_proof)?;
        canonical::require_component_name(&j.announcer, "announcer")
            .map_err(TlsError::params_as_proof)?;
        canonical::require_fingerprint(&j.new_fingerprint, "new_fingerprint")
            .map_err(TlsError::params_as_proof)?;
        Ok(Self {
            kind,
            acker: j.acker.clone(),
            announcer: j.announcer.clone(),
            new_fp: j.new_fingerprint.clone(),
            sent_at: j.sent_at,
            sig: signature_of_kind_from_hex(&j.sig, "sig", kind)?,
        })
    }

    /// Who acked.
    pub fn acker(&self) -> &str {
        &self.acker
    }
    /// The one who announced *(0.12.0)*.
    pub fn announcer(&self) -> &str {
        &self.announcer
    }
    /// The fingerprint that was acked.
    pub fn new_fingerprint(&self) -> &str {
        &self.new_fp
    }
    /// The acker's clock.
    pub fn sent_at(&self) -> i64 {
        self.sent_at
    }
}

/// The first line of a handled message in the form of `kind` *(0.12.0)*.
fn handled_version(kind: SignatureKind) -> &'static str {
    match kind {
        SignatureKind::MlDsa65Ed25519 => canonical::ROTATE_HANDLED_V2,
        SignatureKind::Ed25519 => canonical::ROTATE_HANDLED_V1,
    }
}

/// The canonical bytes of a handled message in the form of `kind`
/// *(0.12.0)*.
fn handled_canonical(
    kind: SignatureKind,
    acker: &str,
    announcer: &str,
    new_fp: &str,
    sent_at: i64,
) -> Result<Vec<u8>, TlsError> {
    match kind {
        SignatureKind::MlDsa65Ed25519 => {
            canonical::rotate_handled_v2(acker, announcer, new_fp, sent_at)
        }
        SignatureKind::Ed25519 => canonical::rotate_handled_v1(acker, announcer, new_fp, sent_at),
    }
}

#[cfg(test)]
mod handled_tests {
    use super::*;
    use krypto::SecretBuf;

    const FP: &str = "aa00112233445566778899aabbccddeeff00112233445566778899aabbccddee";
    const OTHER_FP: &str = "bb00112233445566778899aabbccddeeff00112233445566778899aabbccddee";

    /// The acker's hybrid private key in these tests.
    fn signing_key() -> SecretBuf {
        SecretBuf::from_vec(vec![3u8; 64]).unwrap()
    }

    fn public(s: &SecretBuf) -> Vec<u8> {
        krypto::sign::mldsa65_ed25519_public(s).unwrap()
    }

    #[test]
    fn handled_round_trip_verifies_and_refuses_another_rotation_or_key() {
        let pk = public(&signing_key());
        let h = Handled::new("service", "gateway", FP, 1_700_000_000, &signing_key()).unwrap();
        let text = serde_json::to_string(&h.to_json().unwrap()).unwrap();
        let read_back = Handled::from_json(&serde_json::from_str(&text).unwrap()).unwrap();
        assert_eq!(read_back, h);
        assert_eq!(read_back.announcer(), "gateway");
        read_back.verify("service", &pk, FP).expect("must hold");

        let other_rotation =
            Handled::new("service", "gateway", OTHER_FP, 100, &signing_key()).unwrap();
        let err = other_rotation.verify("service", &pk, FP).unwrap_err();
        assert!(
            format!("{err}").contains("a different rotation"),
            "unexpected: {err}"
        );

        let other_key = public(&SecretBuf::from_vec(vec![9u8; 64]).unwrap());
        assert!(read_back.verify("service", &other_key, FP).is_err());

        // Read as a receipt, the fields being the same, it is refused by its
        // version.
        let as_receipt: ReceiptJson = serde_json::from_str(&text).unwrap();
        let err = Receipt::from_json(&as_receipt).unwrap_err();
        assert!(
            format!("{err}").contains("unknown message version"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn a_receipt_signature_does_not_hold_for_a_handled_message_nor_the_reverse() {
        let pk = public(&signing_key());
        let receipt = Receipt::new("service", "gateway", FP, 100, &signing_key())
            .unwrap()
            .to_json()
            .unwrap();
        let handled = Handled::new("service", "gateway", FP, 100, &signing_key())
            .unwrap()
            .to_json()
            .unwrap();

        let mut handled_with_receipt_sig = handled.clone();
        handled_with_receipt_sig.sig = receipt.sig.clone();
        let err = Handled::from_json(&handled_with_receipt_sig)
            .unwrap()
            .verify("service", &pk, FP)
            .unwrap_err();
        assert!(format!("{err}").contains("does not hold"), "{err}");

        let mut receipt_with_handled_sig = receipt;
        receipt_with_handled_sig.sig = handled.sig;
        let err = Receipt::from_json(&receipt_with_handled_sig)
            .unwrap()
            .verify("service", &pk, FP)
            .unwrap_err();
        assert!(format!("{err}").contains("does not hold"), "{err}");
    }

    #[test]
    fn a_handled_message_from_another_acker_is_refused() {
        // 0.12.0: a genuine handled message from one peer says nothing about another.
        let pk = public(&signing_key());
        let h = Handled::new("service", "gateway", FP, 100, &signing_key()).unwrap();
        let err = h.verify("portal", &pk, FP).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            format!("{err}").contains("from the acker \"service\", but \"portal\" was expected"),
            "unexpected: {err}"
        );
        h.verify("service", &pk, FP).expect("its own acker");
    }

    #[test]
    fn a_handled_message_with_an_unknown_key_is_refused() {
        let h = Handled::new("service", "gateway", FP, 100, &signing_key()).unwrap();
        let mut j = serde_json::to_value(h.to_json().unwrap()).unwrap();
        j["extra"] = 1.into();
        let err = serde_json::from_str::<HandledJson>(&j.to_string()).unwrap_err();
        assert!(err.to_string().contains("unknown field `extra`"), "{err}");
    }
}

/// The three messages signed with a key the caller holds — the receipt, the
/// handled message and the approval — and the hybrid signature they carry
/// *(0.12.0)*.
#[cfg(test)]
mod hybrid_signature_tests {
    use super::*;
    use crate::approval::Approval;
    use krypto::SecretBuf;

    const FP: &str = "aa00112233445566778899aabbccddeeff00112233445566778899aabbccddee";

    fn signing_key() -> SecretBuf {
        SecretBuf::from_vec(vec![3u8; 64]).unwrap()
    }

    #[test]
    fn a_version_neither_form_knows_is_refused_naming_both() {
        let key = signing_key();
        let mut r = Receipt::new("service", "gateway", FP, 100, &key)
            .unwrap()
            .to_json()
            .unwrap();
        let mut h = Handled::new("service", "gateway", FP, 100, &key)
            .unwrap()
            .to_json()
            .unwrap();
        let mut p = Approval::new("gateway", FP, "operator", 100, "portal", &key)
            .unwrap()
            .to_json()
            .unwrap();
        r.v = "nettls-rotate-ack/v9".into();
        h.v = "nettls-rotate-handled/v9".into();
        p.v = "nettls-approve/v9".into();
        for (err, text) in [
            (
                Receipt::from_json(&r).unwrap_err(),
                "unknown message version \"nettls-rotate-ack/v9\", expected \
                 \"nettls-rotate-ack/v3\" or the earlier \"nettls-rotate-ack/v2\"",
            ),
            (
                Handled::from_json(&h).unwrap_err(),
                "unknown message version \"nettls-rotate-handled/v9\", expected \
                 \"nettls-rotate-handled/v2\" or the earlier \"nettls-rotate-handled/v1\"",
            ),
            (
                Approval::from_json(&p).unwrap_err(),
                "unknown message version \"nettls-approve/v9\", expected \
                 \"nettls-approve/v2\" or the earlier \"nettls-approve/v1\"",
            ),
        ] {
            assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
            assert!(err.to_string().contains(text), "{err}");
        }
    }

    #[test]
    fn a_hybrid_signature_under_the_earlier_version_is_proof() {
        let key = signing_key();
        let mut r = Receipt::new("service", "gateway", FP, 100, &key)
            .unwrap()
            .to_json()
            .unwrap();
        let mut h = Handled::new("service", "gateway", FP, 100, &key)
            .unwrap()
            .to_json()
            .unwrap();
        let mut p = Approval::new("gateway", FP, "operator", 100, "portal", &key)
            .unwrap()
            .to_json()
            .unwrap();
        r.v = canonical::ROTATE_ACK_V2.into();
        h.v = canonical::ROTATE_HANDLED_V1.into();
        p.v = canonical::APPROVE_V1.into();
        for err in [
            Receipt::from_json(&r).unwrap_err(),
            Handled::from_json(&h).unwrap_err(),
            Approval::from_json(&p).unwrap_err(),
        ] {
            assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
            assert!(
                err.to_string().contains(
                    "sig is 6746 characters, but an Ed25519 signature is 128 characters of hex \
                     (64 bytes); it was not decoded"
                ),
                "{err}"
            );
        }
    }

    #[test]
    fn a_signature_not_of_the_hybrid_length_or_not_lowercase_hex_is_proof() {
        let key = signing_key();
        let receipt = Receipt::new("service", "gateway", FP, 100, &key)
            .unwrap()
            .to_json()
            .unwrap();
        let mut ed25519_length = receipt.clone();
        ed25519_length.sig = "00".repeat(64);
        let err = Receipt::from_json(&ed25519_length).unwrap_err();
        assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
        assert!(
            err.to_string().contains(
                "sig is 128 characters, but an ML-DSA-65 with Ed25519 signature is 6746 \
                 characters of hex (3373 bytes); it was not decoded"
            ),
            "{err}"
        );
        let mut not_ascii = receipt.clone();
        not_ascii.sig = "a€".into();
        let err = Receipt::from_json(&not_ascii).unwrap_err();
        assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("sig holds characters that are not hex, but an ML-DSA-65 with Ed25519"),
            "{err}"
        );
        let mut uppercase = receipt;
        uppercase.sig = uppercase.sig.to_uppercase();
        let err = Receipt::from_json(&uppercase).unwrap_err();
        assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
        assert!(err.to_string().contains("invalid hex"), "{err}");
    }

    #[test]
    fn a_signature_under_another_key_does_not_hold() {
        let key = signing_key();
        let other =
            krypto::sign::mldsa65_ed25519_public(&SecretBuf::from_vec(vec![9u8; 64]).unwrap())
                .unwrap();
        let receipt = Receipt::new("service", "gateway", FP, 100, &key).unwrap();
        let handled = Handled::new("service", "gateway", FP, 100, &key).unwrap();
        let approval = Approval::new("gateway", FP, "operator", 100, "portal", &key).unwrap();
        let keys = |id: &str| (id == "portal").then(|| other.clone());
        for err in [
            receipt.verify("service", &other, FP).unwrap_err(),
            handled.verify("service", &other, FP).unwrap_err(),
            approval.verify("gateway", &keys).unwrap_err(),
        ] {
            assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
            assert!(
                err.to_string()
                    .contains("the ML-DSA-65 with Ed25519 signature does not hold"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_public_key_of_neither_kind_is_params() {
        // 33 bytes is neither an Ed25519 key (32) nor a hybrid one (1984); the
        // text names the length the message's form takes.
        let key = signing_key();
        let seed = SecretBuf::from_vec(vec![3u8; 32]).unwrap();
        let neither = [7u8; 33];
        let keys = |id: &str| (id == "portal").then(|| neither.to_vec());
        for (kind, length) in [
            (
                SignatureKind::MlDsa65Ed25519,
                "an ML-DSA-65 with Ed25519 public key is 1984 bytes",
            ),
            (SignatureKind::Ed25519, "an Ed25519 public key is 32 bytes"),
        ] {
            let key = match kind {
                SignatureKind::MlDsa65Ed25519 => &key,
                SignatureKind::Ed25519 => &seed,
            };
            let receipt = Receipt::new_with("service", "gateway", FP, 100, key, kind).unwrap();
            let handled = Handled::new_with("service", "gateway", FP, 100, key, kind).unwrap();
            let approval =
                Approval::new_with("gateway", FP, "operator", 100, "portal", key, kind).unwrap();
            for (err, what) in [
                (
                    receipt.verify("service", &neither, FP).unwrap_err(),
                    "the pinned key",
                ),
                (
                    handled.verify("service", &neither, FP).unwrap_err(),
                    "the pinned key",
                ),
                (
                    approval.verify("gateway", &keys).unwrap_err(),
                    "the key for \"portal\"",
                ),
            ] {
                assert!(matches!(err, TlsError::Params(_)), "{err:?}");
                let text = format!("{what} is 33 bytes, but {length}");
                assert!(err.to_string().contains(&text), "{err}");
            }
        }
    }

    #[test]
    fn a_public_key_whose_ed25519_half_krypto_refuses_is_params_without_key_bytes() {
        // 1952 zero bytes, then an Ed25519 half whose y is 2^255 - 1, not
        // below the field prime.
        let mut pinned = vec![0u8; 1952];
        pinned.extend_from_slice(&[0xff; 31]);
        pinned.push(0x7f);
        let receipt = Receipt::new("service", "gateway", FP, 100, &signing_key()).unwrap();
        let err = receipt.verify("service", &pinned, FP).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        let text = err.to_string();
        assert!(
            text.contains("the pinned key is not a usable ML-DSA-65 with Ed25519 public key"),
            "{text}"
        );
        for key_bytes in ["ffff", "0000", "[0, 0", "255, 255"] {
            assert!(!text.contains(key_bytes), "{text}");
        }
    }

    #[test]
    fn a_signing_key_not_of_64_bytes_is_sign_with_both_lengths() {
        let ed25519_length = SecretBuf::from_vec(vec![3u8; 32]).unwrap();
        for err in [
            Receipt::new("service", "gateway", FP, 100, &ed25519_length).unwrap_err(),
            Handled::new("service", "gateway", FP, 100, &ed25519_length).unwrap_err(),
            Approval::new("gateway", FP, "operator", 100, "portal", &ed25519_length).unwrap_err(),
        ] {
            assert!(matches!(err, TlsError::Sign(_)), "{err:?}");
            assert!(
                err.to_string().contains("must be 64 bytes, got 32"),
                "{err}"
            );
        }
    }

    #[test]
    fn a_receipt_signs_and_verifies_on_a_640_kib_thread_stack() {
        // krypto states 576 KiB for signing in a debug build; the test profile
        // is one.
        std::thread::Builder::new()
            .stack_size(640 * 1024)
            .spawn(|| {
                let key = signing_key();
                let public = krypto::sign::mldsa65_ed25519_public(&key).unwrap();
                let receipt = Receipt::new("service", "gateway", FP, 100, &key).unwrap();
                receipt.verify("service", &public, FP).unwrap();
            })
            .unwrap()
            .join()
            .unwrap();
    }
}

/// The earlier form of the receipt, the handled message and the approval,
/// signed with Ed25519 alone: read from a peer whose key is held in that kind,
/// written only by choice, and never confused with the hybrid *(0.12.0)*.
#[cfg(test)]
mod earlier_form_tests {
    use super::*;
    use crate::approval::Approval;
    use crate::signature::ed25519_public;
    use krypto::SecretBuf;

    const FP: &str = "aa00112233445566778899aabbccddeeff00112233445566778899aabbccddee";

    /// A hybrid private key: its last 32 bytes are its Ed25519 half.
    fn hybrid_key() -> SecretBuf {
        SecretBuf::from_vec(vec![3u8; 64]).unwrap()
    }

    /// The Ed25519 private key that is the hybrid key's own Ed25519 half.
    fn ed25519_seed() -> SecretBuf {
        SecretBuf::from_vec(vec![3u8; 32]).unwrap()
    }

    /// The three messages, signed with `key` in the form of `kind`, each read
    /// back from its JSON.
    fn messages(key: &SecretBuf, kind: SignatureKind) -> (Receipt, Handled, Approval) {
        let r = Receipt::new_with("service", "gateway", FP, 100, key, kind).unwrap();
        let h = Handled::new_with("service", "gateway", FP, 100, key, kind).unwrap();
        let p = Approval::new_with("gateway", FP, "operator", 100, "portal", key, kind).unwrap();
        (
            Receipt::from_json(&r.to_json().unwrap()).unwrap(),
            Handled::from_json(&h.to_json().unwrap()).unwrap(),
            Approval::from_json(&p.to_json().unwrap()).unwrap(),
        )
    }

    #[test]
    fn the_newest_is_the_default_and_the_earlier_form_is_written_by_choice() {
        let key = hybrid_key();
        let r = Receipt::new("service", "gateway", FP, 100, &key).unwrap();
        let h = Handled::new("service", "gateway", FP, 100, &key).unwrap();
        let p = Approval::new("gateway", FP, "operator", 100, "portal", &key).unwrap();
        assert_eq!(r.kind(), SignatureKind::MlDsa65Ed25519);
        assert_eq!(r.to_json().unwrap().v, canonical::ROTATE_ACK_V3);
        assert_eq!(h.to_json().unwrap().v, canonical::ROTATE_HANDLED_V2);
        assert_eq!(p.to_json().unwrap().v, canonical::APPROVE_V2);

        let (r, h, p) = messages(&ed25519_seed(), SignatureKind::Ed25519);
        assert_eq!([r.kind(), h.kind(), p.kind()], [SignatureKind::Ed25519; 3]);
        assert_eq!(r.to_json().unwrap().v, canonical::ROTATE_ACK_V2);
        assert_eq!(h.to_json().unwrap().v, canonical::ROTATE_HANDLED_V1);
        assert_eq!(p.to_json().unwrap().v, canonical::APPROVE_V1);
        assert_eq!(r.to_json().unwrap().sig.len(), 128);
    }

    #[test]
    fn an_earlier_message_verifies_with_the_ed25519_key_held() {
        let public = ed25519_public(&ed25519_seed()).unwrap();
        let keys = |id: &str| (id == "portal").then(|| public.clone());
        let (r, h, p) = messages(&ed25519_seed(), SignatureKind::Ed25519);
        r.verify("service", &public, FP).unwrap();
        h.verify("service", &public, FP).unwrap();
        p.verify("gateway", &keys).unwrap();
    }

    #[test]
    fn an_earlier_message_is_refused_for_a_sender_whose_held_key_is_the_hybrid() {
        // The Ed25519 signatures are made with the hybrid key's own Ed25519
        // half, whose public key is the last 32 bytes of the hybrid public
        // key: the half is never used to check them.
        let hybrid_public = krypto::sign::mldsa65_ed25519_public(&hybrid_key()).unwrap();
        let half = ed25519_public(&ed25519_seed()).unwrap();
        assert_eq!(hybrid_public[1952..], half[..]);
        let keys = |id: &str| (id == "portal").then(|| hybrid_public.clone());
        let (r, h, p) = messages(&ed25519_seed(), SignatureKind::Ed25519);
        for (err, text) in [
            (
                r.verify("service", &hybrid_public, FP).unwrap_err(),
                "the receipt is in the earlier form, nettls-rotate-ack/v2, signed with Ed25519 \
                 alone, but the pinned key is an ML-DSA-65 with Ed25519 key (1984 bytes): a \
                 message weaker than the key held is not accepted",
            ),
            (
                h.verify("service", &hybrid_public, FP).unwrap_err(),
                "the handled message is in the earlier form, nettls-rotate-handled/v1",
            ),
            (
                p.verify("gateway", &keys).unwrap_err(),
                "the approval is in the earlier form, nettls-approve/v1, signed with Ed25519 \
                 alone, but the key for \"portal\" is an ML-DSA-65 with Ed25519 key",
            ),
        ] {
            assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
            assert!(err.to_string().contains(text), "{err}");
        }
    }

    #[test]
    fn a_hybrid_message_is_refused_for_a_sender_whose_held_key_is_ed25519() {
        let held = ed25519_public(&ed25519_seed()).unwrap();
        let keys = |id: &str| (id == "portal").then(|| held.clone());
        let (r, h, p) = messages(&hybrid_key(), SignatureKind::MlDsa65Ed25519);
        for (err, text) in [
            (
                r.verify("service", &held, FP).unwrap_err(),
                "the receipt is signed with ML-DSA-65 with Ed25519 (nettls-rotate-ack/v3), but \
                 the pinned key is an Ed25519 key (32 bytes): a message is verified only with \
                 the kind of key held for its sender",
            ),
            (
                h.verify("service", &held, FP).unwrap_err(),
                "the handled message is signed with ML-DSA-65 with Ed25519 \
                 (nettls-rotate-handled/v2)",
            ),
            (
                p.verify("gateway", &keys).unwrap_err(),
                "the approval is signed with ML-DSA-65 with Ed25519 (nettls-approve/v2), but \
                 the key for \"portal\" is an Ed25519 key (32 bytes)",
            ),
        ] {
            assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
            assert!(err.to_string().contains(text), "{err}");
        }
    }

    #[test]
    fn an_earlier_receipt_signature_does_not_hold_for_an_earlier_handled_message_nor_the_reverse() {
        let public = ed25519_public(&ed25519_seed()).unwrap();
        let ed25519 = SignatureKind::Ed25519;
        let receipt = Receipt::new_with("service", "gateway", FP, 100, &ed25519_seed(), ed25519)
            .unwrap()
            .to_json()
            .unwrap();
        let handled = Handled::new_with("service", "gateway", FP, 100, &ed25519_seed(), ed25519)
            .unwrap()
            .to_json()
            .unwrap();
        assert_eq!(handled.v, canonical::ROTATE_HANDLED_V1);

        let mut handled_with_receipt_sig = handled.clone();
        handled_with_receipt_sig.sig = receipt.sig.clone();
        let mut receipt_with_handled_sig = receipt;
        receipt_with_handled_sig.sig = handled.sig;
        for err in [
            Handled::from_json(&handled_with_receipt_sig)
                .unwrap()
                .verify("service", &public, FP)
                .unwrap_err(),
            Receipt::from_json(&receipt_with_handled_sig)
                .unwrap()
                .verify("service", &public, FP)
                .unwrap_err(),
        ] {
            assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
            assert!(
                err.to_string()
                    .contains("the Ed25519 signature does not hold"),
                "{err}"
            );
        }
    }

    #[test]
    fn an_earlier_message_under_another_ed25519_key_does_not_hold() {
        let other = ed25519_public(&SecretBuf::from_vec(vec![9u8; 32]).unwrap()).unwrap();
        let keys = |id: &str| (id == "portal").then(|| other.clone());
        let (r, h, p) = messages(&ed25519_seed(), SignatureKind::Ed25519);
        for err in [
            r.verify("service", &other, FP).unwrap_err(),
            h.verify("service", &other, FP).unwrap_err(),
            p.verify("gateway", &keys).unwrap_err(),
        ] {
            assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
            assert!(
                err.to_string()
                    .contains("the Ed25519 signature does not hold"),
                "{err}"
            );
        }
    }

    #[test]
    fn an_ed25519_key_krypto_refuses_is_params_without_key_bytes() {
        // A y of 2^255 - 1, not below the field prime.
        let mut held = vec![0xffu8; 31];
        held.push(0x7f);
        let (r, _, _) = messages(&ed25519_seed(), SignatureKind::Ed25519);
        let err = r.verify("service", &held, FP).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        let text = err.to_string();
        assert!(
            text.contains("the pinned key is not a usable Ed25519 public key"),
            "{text}"
        );
        assert!(!text.contains("ffff"), "{text}");
    }

    #[test]
    fn an_earlier_message_signed_with_a_key_not_of_32_bytes_is_sign() {
        let err = Receipt::new_with(
            "service",
            "gateway",
            FP,
            100,
            &hybrid_key(),
            SignatureKind::Ed25519,
        )
        .unwrap_err();
        assert!(matches!(err, TlsError::Sign(_)), "{err:?}");
        assert!(
            err.to_string().contains(
                "Ed25519 signing failed: format error: an Ed25519 seed must be 32 bytes, got 64"
            ),
            "{err}"
        );
    }
}

// --------------------------------------------------------------------------- //
// The archive (§6.9) — audit trail, not a recovery mechanism
// --------------------------------------------------------------------------- //

/// Upper bound for an incoming certificate PEM (D-item, 2026-08-11 review).
pub const MAX_CERT_PEM_LEN: usize = 16 * 1024;

/// The append-only archive of sent announcements, next to the material.
pub const ARCHIVE_FILE: &str = "announcements.jsonl";

/// Put an announcement in the archive, **append-only**.
///
/// # Why the archive exists now
///
/// In the model this replaced, the archive was a **recovery mechanism**: a client that had been
/// down read its way forward through the proofs. With §6 that job is gone —
/// the counterpart knows the next certificate before it is taken into use, so
/// there is nothing to catch up on.
///
/// What the archive does now is something else, and narrower: **an operator who
/// must decide whether a deviation is a bug or an attack must be able to see
/// what was actually announced and when.** Without that she is left with a
/// fingerprint she does not recognize and no history to hold it up against.
///
/// Append-only on purpose: a log that can be edited is not an audit trail.
/// We do not enforce it in the filesystem — that belongs in operations — but the
/// code here never writes anywhere but at the end.
///
/// The file is created for the owner only (0600), like the other state files,
/// with the mode set explicitly; a file that exists keeps the mode it has. A
/// `dir` that is not there is [`TlsError::Io`] naming it, and nothing is
/// created *(0.12.0)*. Each record is written in one call, so
/// two calls at the same time give two whole lines *(0.12.0)*, and is synced
/// *(0.12.0)*. When the file does not end in a line break, as when a record was
/// cut short, the record is written after one, so the piece that was cut short
/// stays a line of its own, which [`read_archive`] skips and counts *(0.12.0)*.
/// The archive is one of nettls' own files: a symbolic link, or anything else
/// that is not a regular file, where it lies is refused with
/// [`TlsError::Io`] *(0.12.0)*.
///
/// A record longer than [`read_archive`] reads, 64 KiB, is [`TlsError::Params`],
/// and nothing is written; the file is not even opened *(0.12.0)*. A record that
/// would take the file past the 64 MiB [`read_archive`] reads is
/// [`TlsError::Io`] naming the file, and nothing is written *(0.12.0)*. A
/// record that cannot be serialized is [`TlsError::Encode`] *(0.12.0)*.
pub fn archive(dir: &std::path::Path, k: &Announcement) -> Result<(), TlsError> {
    let mut line = serde_json::to_string(&k.to_json()?)
        .map_err(|e| TlsError::Encode(format!("the announcement as JSON: {e}")))?;
    if line.len() > MAX_ARCHIVE_LINE_LEN {
        return Err(TlsError::Params(format!(
            "the archive record is {} bytes, over the bound of {MAX_ARCHIVE_LINE_LEN} bytes a \
             line may have to be read back; nothing was written",
            line.len()
        )));
    }
    line.push('\n');
    // The record and its line break go in one write. The file is opened for
    // appending, so the system puts each write at the end as one piece.
    crate::files::append(
        &dir.join(ARCHIVE_FILE),
        "the archive",
        MAX_ARCHIVE_LEN,
        line.as_bytes(),
    )
}

/// The longest archive [`read_archive`] reads, in bytes *(0.12.0)*.
const MAX_ARCHIVE_LEN: usize = 64 * 1024 * 1024;
/// The longest line [`read_archive`] parses, in bytes *(0.12.0)*.
const MAX_ARCHIVE_LINE_LEN: usize = 64 * 1024;

/// Read the archive, oldest first.
///
/// **Skips lines that cannot be parsed**, and reports how many. An archive is an
/// audit trail: one broken line must not make the rest unreadable precisely when
/// someone needs to read it. A line that is not valid UTF-8 is skipped and
/// counted like any other *(0.12.0)*.
///
/// What comes back is checked for form only, as [`Announcement::from_json`]
/// does: no signature is verified. [`Announcement::verify`] is the call for that.
///
/// An archive over 64 MiB is [`TlsError::Io`], refused before it is read, and
/// so is one that grows past 64 MiB while it is read. A line over 64 KiB is
/// skipped and counted without being parsed *(0.12.0)*. A symbolic link, or
/// anything else that is not a regular file, where the archive lies is refused
/// with [`TlsError::Io`] *(0.12.0)*.
pub fn read_archive(dir: &std::path::Path) -> Result<(Vec<Announcement>, usize), TlsError> {
    let path = dir.join(ARCHIVE_FILE);
    let Some(bytes) = crate::files::read(
        &path,
        "the archive",
        MAX_ARCHIVE_LEN,
        crate::files::Whose::Own,
    )?
    else {
        return Ok((Vec::new(), 0));
    };
    let mut out = Vec::new();
    let mut skipped = 0usize;
    for line in bytes
        .split(|b| *b == b'\n')
        .filter(|l| !l.iter().all(u8::is_ascii_whitespace))
    {
        if line.len() > MAX_ARCHIVE_LINE_LEN {
            skipped += 1;
            continue;
        }
        match std::str::from_utf8(line)
            .ok()
            .and_then(|l| serde_json::from_str::<AnnouncementJson>(l).ok())
            .and_then(|j| Announcement::from_json(&j).ok())
        {
            Some(k) => out.push(k),
            None => skipped += 1,
        }
    }
    Ok((out, skipped))
}

#[cfg(test)]
mod archive_tests {
    use super::*;
    use crate::material::TlsMaterial;
    use crate::{CertSource, SelfSignedParams};

    fn announcement(n: &str) -> Announcement {
        let m = TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::new(n, [n]))).unwrap();
        let der = m.cert_chain()[0].as_ref().to_vec();
        let pkcs8 = crate::pkcs8::pkcs8_p256(m.key_der(), &der).unwrap();
        let fp = krypto::hex::encode(&sha256(&der)).unwrap();
        let m2 = TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::new(
            "fresh",
            ["fresh"],
        )))
        .unwrap();
        let pem = String::from_utf8(
            crate::pem::encode("CERTIFICATE", m2.cert_chain()[0].as_ref()).unwrap(),
        )
        .unwrap();
        Announcement::new("gateway", None, (&fp, &pkcs8), &pem, 1).unwrap()
    }

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nettls-archive-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn empty_archive_is_not_an_error() {
        let d = tmpdir("empty");
        let (v, skipped) = read_archive(&d).unwrap();
        assert!(v.is_empty());
        assert_eq!(skipped, 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn archive_preserves_order() {
        let d = tmpdir("order");
        let a = announcement("a");
        let b = announcement("b");
        archive(&d, &a).unwrap();
        archive(&d, &b).unwrap();
        let (v, _) = read_archive(&d).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], a);
        assert_eq!(v[1], b);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_announcement_with_two_ml_dsa_65_signatures_fits_every_bound_it_meets() {
        // 0.12.0: two signatures of 3309 bytes each and an ML-DSA-65
        // certificate, in the archive and, for the certificate, in the
        // identity document.
        use super::tests::generation_of;
        let ml_dsa = crate::KeyKind::MlDsa65;
        let c0 = generation_of("c0", ml_dsa);
        let c1 = generation_of("c1", ml_dsa);
        let c2 = generation_of("c2", ml_dsa);
        let k = Announcement::new(
            "gateway",
            Some((&c0.fp, &c0.pkcs8)),
            (&c1.fp, &c1.pkcs8),
            &c2.pem,
            1,
        )
        .unwrap();
        let line = serde_json::to_string(&k.to_json().unwrap()).unwrap();
        assert!(line.len() <= MAX_ARCHIVE_LINE_LEN, "{}", line.len());
        let d = tmpdir("ml-dsa");
        archive(&d, &k).unwrap();
        assert_eq!(read_archive(&d).unwrap(), (vec![k], 0));

        assert!(c2.pem.len() <= MAX_CERT_PEM_LEN, "{}", c2.pem.len());
        IdentityJson::new(
            &c2.fp,
            c2.pem.clone(),
            None,
            crate::announcer::Mode::Rolling,
            5,
            None,
        )
        .unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn the_archive_is_created_for_the_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmpdir("mode");
        archive(&d, &announcement("a")).unwrap();
        let mode = std::fs::metadata(d.join(ARCHIVE_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn one_corrupt_line_does_not_make_the_rest_unreadable() {
        // An audit trail must be readable WHEN someone needs it, and then "one
        // line is corrupt, hence everything is lost" is the worst conceivable answer.
        let d = tmpdir("corrupt");
        archive(&d, &announcement("a")).unwrap();
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(d.join(ARCHIVE_FILE))
                .unwrap();
            writeln!(f, "{{ this is not valid json").unwrap();
            // And one that is not even text.
            f.write_all(&[0xff, 0xfe, b'\n']).unwrap();
        }
        archive(&d, &announcement("b")).unwrap();

        let (v, skipped) = read_archive(&d).unwrap();
        assert_eq!(v.len(), 2, "the valid lines must be read");
        assert_eq!(skipped, 2, "and the broken ones must be counted");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn records_appended_from_several_threads_at_once_all_read_back_whole() {
        // 0.12.0: each record goes in one write.
        let d = tmpdir("threads");
        let k = announcement("a");
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..4 {
                        archive(&d, &k).unwrap();
                    }
                });
            }
        });
        let (v, skipped) = read_archive(&d).unwrap();
        assert_eq!((v.len(), skipped), (32, 0));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn an_archive_that_exists_keeps_its_mode() {
        // 0.12.0: the mode is set only when the file is created.
        use std::os::unix::fs::PermissionsExt;
        let d = tmpdir("keeps-mode");
        let path = d.join(ARCHIVE_FILE);
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        archive(&d, &announcement("a")).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_record_cut_short_is_skipped_and_the_next_one_is_read() {
        // 0.12.0: the next record starts on a line of its own.
        let d = tmpdir("torn");
        archive(&d, &announcement("a")).unwrap();
        let path = d.join(ARCHIVE_FILE);
        let whole = std::fs::read(&path).unwrap();
        std::fs::write(&path, [&whole[..], &whole[..whole.len() / 2]].concat()).unwrap();
        archive(&d, &announcement("b")).unwrap();
        let (v, skipped) = read_archive(&d).unwrap();
        assert_eq!((v.len(), skipped), (2, 1));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_record_that_would_take_the_archive_past_64_mib_is_io_and_not_written() {
        // 0.12.0: the file is full; `read_archive` would refuse it.
        let d = tmpdir("full");
        let path = d.join(ARCHIVE_FILE);
        std::fs::File::create(&path)
            .unwrap()
            .set_len(MAX_ARCHIVE_LEN as u64 - 10)
            .unwrap();
        let err = archive(&d, &announcement("a")).unwrap_err();
        match &err {
            TlsError::Io { path: p, .. } => assert_eq!(p.as_deref(), Some(path.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(
            err.to_string().contains(&format!(
                "the archive is {} bytes, and the record of",
                MAX_ARCHIVE_LEN - 10
            )),
            "{err}"
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            MAX_ARCHIVE_LEN as u64 - 10
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn an_archive_that_is_a_link_is_refused() {
        // 0.12.0: the archive is one of nettls' own files.
        let d = tmpdir("link");
        let elsewhere = d.join("elsewhere.jsonl");
        std::fs::write(&elsewhere, b"").unwrap();
        std::os::unix::fs::symlink(&elsewhere, d.join(ARCHIVE_FILE)).unwrap();
        for err in [
            archive(&d, &announcement("a")).unwrap_err(),
            read_archive(&d).unwrap_err(),
        ] {
            assert!(matches!(err, TlsError::Io { .. }), "{err:?}");
            assert!(err.to_string().contains("is a symbolic link"), "{err}");
        }
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_record_over_the_line_bound_is_not_archived_and_the_file_is_not_created() {
        // 0.12.0: vertical tabs inside the certificate block, which the PEM
        // reader passes over as white space, keep the PEM under its own bound,
        // and JSON writes each as six bytes.
        let m =
            TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::new("a", ["a"]))).unwrap();
        let der = m.cert_chain()[0].as_ref().to_vec();
        let pkcs8 = crate::pkcs8::pkcs8_p256(m.key_der(), &der).unwrap();
        let fp = krypto::hex::encode(&sha256(&der)).unwrap();
        let fresh = TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::new(
            "fresh",
            ["fresh"],
        )))
        .unwrap();
        let pem = String::from_utf8(
            crate::pem::encode("CERTIFICATE", fresh.cert_chain()[0].as_ref()).unwrap(),
        )
        .unwrap();
        let tabs = "\u{b}".repeat(MAX_CERT_PEM_LEN - pem.len());
        let pem = pem.replacen(
            &format!("{CERT_BEGIN}\n"),
            &format!("{CERT_BEGIN}\n{tabs}"),
            1,
        );
        assert_eq!(pem.len(), MAX_CERT_PEM_LEN);
        let k = Announcement::new("gateway", None, (&fp, &pkcs8), &pem, 1).unwrap();

        let d = tmpdir("record-over-bound");
        let err = archive(&d, &k).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string().contains(
                "over the bound of 65536 bytes a line may have to be read back; nothing was written"
            ),
            "{err}"
        );
        assert!(!d.join(ARCHIVE_FILE).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_archive_over_64_mib_is_refused_and_a_line_over_64_kib_is_skipped() {
        // 0.12.0: a valid record padded with spaces to the line bound is read;
        // one byte more and it is skipped and counted without being parsed.
        use std::io::Write;
        let d = tmpdir("bounds");
        let record = serde_json::to_string(&announcement("a").to_json().unwrap()).unwrap();
        let padded = |len: usize| format!("{record}{}\n", " ".repeat(len - record.len()));
        std::fs::File::create(d.join(ARCHIVE_FILE))
            .unwrap()
            .write_all(
                format!(
                    "{}{}",
                    padded(MAX_ARCHIVE_LINE_LEN),
                    padded(MAX_ARCHIVE_LINE_LEN + 1)
                )
                .as_bytes(),
            )
            .unwrap();
        let (v, skipped) = read_archive(&d).unwrap();
        assert_eq!((v.len(), skipped), (1, 1));

        // The file is made longer with a hole, without writing data.
        std::fs::OpenOptions::new()
            .write(true)
            .open(d.join(ARCHIVE_FILE))
            .unwrap()
            .set_len(MAX_ARCHIVE_LEN as u64 + 1)
            .unwrap();
        let err = read_archive(&d).unwrap_err();
        assert!(matches!(err, TlsError::Io { .. }), "{err:?}");
        assert!(
            err.to_string()
                .contains("the archive is 67108865 bytes, over the bound of 67108864 bytes"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

// --------------------------------------------------------------------------- //
// `GET /v1/tls/identity` — the entire response shape (§6.14)
// --------------------------------------------------------------------------- //

/// The response to `GET /v1/tls/identity`.
///
/// # Why the crate owns the whole shape, not just the announcement
///
/// `nettls` owns the communication, and thereby **the contract** (§6.14). If we
/// let each service assemble the rest of the response itself — mode here,
/// `sent_at` there — we would have three places that must be kept identical, and
/// that is exactly the drift §6.14 is meant to prevent. The hex-versus-base64
/// discrepancy arose in exactly that way: two sides each filling in their part
/// of a shape nobody owned.
///
/// # Reading it
///
/// Deserializing requires `fingerprint`, written as lowercase hex with or
/// without its `sha256:` prefix, to be the SHA-256 of the one certificate in
/// `cert_pem`. A mismatch, or a `cert_pem` that is not exactly one X.509
/// certificate, fails the read *(0.12.0)*. So does a key the type does not
/// know, in `announcement` as well *(0.12.0)*, and a `cert_pem` over
/// [`MAX_CERT_PEM_LEN`] bytes *(0.12.0)*. A `fingerprint` over 71 bytes is
/// refused before `cert_pem` is parsed, without being shown, and a
/// `not_after` is held to the rule [`IdentityJson::new`] holds it to
/// *(0.12.0)*. The `announcement`, when present, is checked as
/// [`Announcement::from_json`] checks it, and a failure fails the read with
/// `announcement:` and the reason that check gives; that is its form only,
/// and its signatures are not verified *(0.12.0)*.
#[derive(Debug, Clone, Serialize)]
pub struct IdentityJson {
    /// The fingerprint being served right now: 64 lowercase hex characters,
    /// with or without a `sha256:` prefix *(0.12.0)*.
    pub fingerprint: String,
    /// The certificate in its entirety.
    pub cert_pem: String,
    /// Expiry (ISO 8601), when it can be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    /// The mode **this** instance is configured with (§6.9b).
    ///
    /// Announced, never negotiated. The client compares against its own and
    /// reports disagreement as an active error.
    pub mode: crate::announcer::Mode,
    /// The sender's own clock (§6.7b).
    pub sent_at: i64,
    /// Pending announcement, if a rotation has been prepared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub announcement: Option<AnnouncementJson>,
}

impl IdentityJson {
    /// Build the response.
    ///
    /// `fingerprint` and `cert_pem` must be read **from what is actually being
    /// served**, not from a cached startup value. An advertised identity that
    /// lags one step behind what the server presents makes the client pin
    /// something it will never get to see — and then every single handshake
    /// fails. (That was not hypothetical: the first draft of the rotation did
    /// exactly that.)
    ///
    /// Fails with [`TlsError::Encode`] when the announcement's signatures
    /// cannot be encoded as hex *(0.12.0)*. A `cert_pem` over
    /// [`MAX_CERT_PEM_LEN`] bytes is [`TlsError::Params`] *(0.12.0)*. A
    /// `cert_pem` that is not exactly one CERTIFICATE block, by the rule of
    /// [`der_from_pem`], is [`TlsError::Pem`], as [`Announcement::new`]
    /// refuses such a text; the block is not read as an X.509 certificate
    /// here *(0.12.0)*.
    ///
    /// `fingerprint` must have the form a reader takes: an optional `sha256:`
    /// and then 64 lowercase hex characters, the test
    /// [`canonical::require_fingerprint`] makes. `not_after`, when given, must
    /// not be empty (leave it out with `None` instead), must be at most 64
    /// characters and must hold no control character. Either outside its rule
    /// is [`TlsError::Params`], refused before anything is stored, and is not
    /// shown *(0.12.0)*.
    pub fn new(
        fingerprint: impl Into<String>,
        cert_pem: impl Into<String>,
        not_after: Option<String>,
        mode: crate::announcer::Mode,
        sent_at: i64,
        announcement: Option<&Announcement>,
    ) -> Result<Self, TlsError> {
        let fingerprint = fingerprint.into();
        let hex = fingerprint.strip_prefix("sha256:").unwrap_or(&fingerprint);
        canonical::require_fingerprint(hex, "fingerprint").map_err(|_| {
            let wrong = if hex.len() == 64 {
                "a character is not lowercase hex".to_string()
            } else {
                format!(
                    "{} bytes were given, not counting a «sha256:» prefix",
                    hex.len()
                )
            };
            TlsError::Params(format!(
                "fingerprint: must be 64 lowercase hex characters, with or without a «sha256:» \
                 prefix; {wrong}"
            ))
        })?;
        let cert_pem = cert_pem.into();
        check_cert_pem_len("cert_pem", &cert_pem)?;
        der_from_pem(&cert_pem)?;
        check_not_after(not_after.as_deref())?;
        Ok(Self {
            fingerprint,
            cert_pem,
            not_after,
            mode,
            sent_at,
            announcement: announcement.map(Announcement::to_json).transpose()?,
        })
    }
}

/// The fields of [`IdentityJson`] as they come off the wire, before the
/// fingerprint is checked against the certificate.
#[derive(Deserialize)]
#[serde(rename = "IdentityJson")]
#[serde(deny_unknown_fields)]
struct IdentityJsonWire {
    fingerprint: String,
    cert_pem: String,
    #[serde(default)]
    not_after: Option<String>,
    mode: crate::announcer::Mode,
    sent_at: i64,
    #[serde(default)]
    announcement: Option<AnnouncementJson>,
}

impl<'de> Deserialize<'de> for IdentityJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let w = IdentityJsonWire::deserialize(deserializer)?;
        require_served_fingerprint(&w.fingerprint, &w.cert_pem)
            .map_err(serde::de::Error::custom)?;
        check_not_after(w.not_after.as_deref())
            .map_err(|e| serde::de::Error::custom(e.params_as_proof()))?;
        if let Some(announcement) = &w.announcement {
            Announcement::from_json(announcement)
                .map_err(|e| serde::de::Error::custom(format_args!("announcement: {e}")))?;
        }
        Ok(Self {
            fingerprint: w.fingerprint,
            cert_pem: w.cert_pem,
            not_after: w.not_after,
            mode: w.mode,
            sent_at: w.sent_at,
            announcement: w.announcement,
        })
    }
}

/// The longest `fingerprint` an [`IdentityJson`] is read with, in bytes:
/// `sha256:` and 64 hex characters *(0.12.0)*.
const MAX_SERVED_FINGERPRINT_LEN: usize = 71;

/// The most characters the `not_after` of an [`IdentityJson`] has *(0.12.0)*.
const MAX_NOT_AFTER_CHARS: usize = 64;

/// Requires `not_after`, when present, to be at most 64 characters, not
/// empty, and without control characters, with [`TlsError::Params`] that does
/// not show it *(0.12.0)*. More than 4 bytes for each of the 64 characters is
/// refused before the characters are counted.
fn check_not_after(not_after: Option<&str>) -> Result<(), TlsError> {
    let Some(t) = not_after else {
        return Ok(());
    };
    let max_bytes = 4 * MAX_NOT_AFTER_CHARS;
    if t.len() > max_bytes {
        return Err(TlsError::Params(format!(
            "not_after is {} bytes, over the bound of {max_bytes} bytes for at most \
             {MAX_NOT_AFTER_CHARS} characters",
            t.len()
        )));
    }
    if t.is_empty() {
        return Err(TlsError::Params(
            "not_after is empty; leave it out when there is no expiry to give".into(),
        ));
    }
    let chars = t.chars().count();
    if chars > MAX_NOT_AFTER_CHARS {
        return Err(TlsError::Params(format!(
            "not_after is {chars} characters, over the bound of {MAX_NOT_AFTER_CHARS} characters"
        )));
    }
    if let Some(c) = t.chars().find(|c| c.is_control()) {
        return Err(TlsError::Params(format!(
            "not_after contains the control character U+{:04X}",
            c as u32
        )));
    }
    Ok(())
}

/// Requires `fingerprint`, as lowercase hex with or without its `sha256:`
/// prefix, to be the SHA-256 of the one certificate in `cert_pem`. The error
/// says which of the two is wrong. A `cert_pem` over [`MAX_CERT_PEM_LEN`]
/// bytes is refused by [`der_from_pem`] before it is parsed *(0.12.0)*.
///
/// A `fingerprint` over 71 bytes is refused first, by its length, before
/// `cert_pem` is parsed, and is not shown; a shorter one that is not the
/// certificate's is shown escaped, as `{:?}` shows it *(0.12.0)*.
fn require_served_fingerprint(fingerprint: &str, cert_pem: &str) -> Result<(), String> {
    if fingerprint.len() > MAX_SERVED_FINGERPRINT_LEN {
        return Err(format!(
            "fingerprint is {} bytes, over the bound of {MAX_SERVED_FINGERPRINT_LEN} bytes for \
             «sha256:» and 64 hex characters; it was not compared",
            fingerprint.len()
        ));
    }
    let not_one = |e: TlsError| {
        format!(
            "cert_pem is not exactly one X.509 certificate: {}",
            e.params_as_proof()
        )
    };
    let der = der_from_pem(cert_pem).map_err(not_one)?;
    crate::material::read_certificate(&der).map_err(not_one)?;
    let actual = to_hex("the certificate fingerprint", &sha256(&der)).map_err(|e| e.to_string())?;
    let stated = fingerprint.strip_prefix("sha256:").unwrap_or(fingerprint);
    if !same_fingerprint(stated, &actual) {
        return Err(format!(
            "the fingerprint {fingerprint:?} is not the SHA-256 of cert_pem, which is {actual}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod identity_tests {
    use super::tests::{generation, key_block};
    use super::*;
    use crate::announcer::Mode;

    #[test]
    fn without_pending_rotation_announcement_is_omitted() {
        let c = generation("gateway");
        let i = IdentityJson::new(
            format!("sha256:{}", c.fp),
            c.pem.clone(),
            None,
            Mode::Rolling,
            100,
            None,
        )
        .unwrap();
        let t = serde_json::to_string(&i).unwrap();
        assert!(!t.contains("announcement"), "{t}");
        assert!(!t.contains("not_after"), "{t}");
    }

    #[test]
    fn mode_and_sent_at_are_always_present() {
        // Both are part of the contract: mode because the client must compare
        // (§6.9b), sent_at because drift must be measurable (§6.7b).
        let c = generation("gateway");
        let i = IdentityJson::new(
            format!("sha256:{}", c.fp),
            c.pem.clone(),
            None,
            Mode::Pinning,
            1_700_000_000,
            None,
        )
        .unwrap();
        let t = serde_json::to_string(&i).unwrap();
        assert!(t.contains("\"mode\":\"pinning\""), "{t}");
        assert!(t.contains("\"sent_at\":1700000000"), "{t}");
    }

    #[test]
    fn round_trip_preserves_everything() {
        let c = generation("gateway");
        let i = IdentityJson::new(
            format!("sha256:{}", c.fp),
            c.pem.clone(),
            Some("2026-09-10T12:00:00Z".into()),
            Mode::Rolling,
            5,
            None,
        )
        .unwrap();
        let t = serde_json::to_string(&i).unwrap();
        let out: IdentityJson = serde_json::from_str(&t).unwrap();
        assert_eq!(out.fingerprint, i.fingerprint);
        assert_eq!(out.mode, Mode::Rolling);
        assert_eq!(out.not_after.as_deref(), Some("2026-09-10T12:00:00Z"));
    }

    #[test]
    fn reading_requires_the_fingerprint_of_cert_pem() {
        // 0.12.0: the identity read must describe the certificate it carries.
        let c = generation("gateway");
        let other = generation("other");
        let not_a_certificate =
            String::from_utf8(crate::pem::encode("CERTIFICATE", b"not a certificate").unwrap())
                .unwrap();
        let read = |fingerprint: String, cert_pem: &str| {
            let i = IdentityJson::new(fingerprint, cert_pem, None, Mode::Rolling, 5, None).unwrap();
            serde_json::from_str::<IdentityJson>(&serde_json::to_string(&i).unwrap())
        };

        assert!(read(format!("sha256:{}", c.fp), &c.pem).is_ok());
        assert!(read(c.fp.clone(), &c.pem).is_ok());

        let err = read(format!("sha256:{}", other.fp), &c.pem).unwrap_err();
        assert!(
            err.to_string().contains("is not the SHA-256 of cert_pem"),
            "{err}"
        );

        let own = krypto::hex::encode(&sha256(b"not a certificate")).unwrap();
        let err = read(own, &not_a_certificate).unwrap_err();
        assert!(
            err.to_string()
                .contains("cert_pem is not exactly one X.509 certificate"),
            "{err}"
        );
    }

    #[test]
    fn identity_new_refuses_a_certificate_pem_with_another_block() {
        // 0.12.0: with the class `Announcement::new` gives for the same text.
        let c = generation("gateway");
        let pem = format!("{}{}", key_block(), c.pem);
        let err = IdentityJson::new(c.fp.clone(), pem, None, Mode::Rolling, 5, None).unwrap_err();
        assert!(matches!(err, TlsError::Pem(_)), "{err:?}");
    }

    #[test]
    fn reading_an_identity_refuses_a_certificate_pem_with_another_block() {
        // 0.12.0
        let c = generation("gateway");
        let made = IdentityJson::new(c.fp.clone(), c.pem.clone(), None, Mode::Rolling, 5, None);
        let mut wire = serde_json::to_value(made.unwrap()).unwrap();
        wire["cert_pem"] = format!("{}{}", key_block(), c.pem).into();
        let err = serde_json::from_value::<IdentityJson>(wire).unwrap_err();
        assert!(
            err.to_string().contains(
                "cert_pem is not exactly one X.509 certificate: the PEM could not be parsed: the \
                 PEM is not exactly one CERTIFICATE block with only white space before and after \
                 it"
            ),
            "{err}"
        );
    }

    #[test]
    fn an_identity_with_an_unknown_key_is_refused() {
        let c = generation("gateway");
        let i =
            IdentityJson::new(c.fp.clone(), c.pem.clone(), None, Mode::Rolling, 5, None).unwrap();
        let mut j = serde_json::to_value(&i).unwrap();
        j["extra"] = 1.into();
        let err = serde_json::from_str::<IdentityJson>(&j.to_string()).unwrap_err();
        assert!(err.to_string().contains("unknown field `extra`"), "{err}");
    }

    #[test]
    fn an_identity_whose_announcement_has_an_unknown_key_is_refused() {
        let c = generation("gateway");
        let next = generation("next");
        let k = Announcement::new("gateway", None, (&c.fp, &c.pkcs8), &next.pem, 5).unwrap();
        let i = IdentityJson::new(
            c.fp.clone(),
            c.pem.clone(),
            None,
            Mode::Rolling,
            5,
            Some(&k),
        )
        .unwrap();
        let mut j = serde_json::to_value(&i).unwrap();
        j["announcement"]["extra"] = 1.into();
        let err = serde_json::from_str::<IdentityJson>(&j.to_string()).unwrap_err();
        assert!(err.to_string().contains("unknown field `extra`"), "{err}");
    }

    #[test]
    fn an_identity_whose_announcement_has_an_unknown_version_or_an_invalid_announcer_is_refused() {
        let c = generation("gateway");
        let next = generation("next");
        let k = Announcement::new("gateway", None, (&c.fp, &c.pkcs8), &next.pem, 5).unwrap();
        let i = IdentityJson::new(
            c.fp.clone(),
            c.pem.clone(),
            None,
            Mode::Rolling,
            5,
            Some(&k),
        )
        .unwrap();
        let j = serde_json::to_value(&i).unwrap();
        let read = serde_json::from_str::<IdentityJson>(&j.to_string()).unwrap();
        assert_eq!(serde_json::to_value(&read).unwrap(), j);

        for (key, value, cause) in [
            (
                "v",
                "nettls-rotate/v3",
                "unknown message version \"nettls-rotate/v3\"",
            ),
            (
                "announcer",
                "Gateway",
                "announcer: the character 'G' is outside [a-z0-9-]",
            ),
        ] {
            let mut wrong = j.clone();
            wrong["announcement"][key] = value.into();
            let err = serde_json::from_str::<IdentityJson>(&wrong.to_string()).unwrap_err();
            assert!(err.to_string().starts_with("announcement: "), "{err}");
            assert!(err.to_string().contains(cause), "{err}");
        }
    }

    #[test]
    fn a_fingerprint_over_71_bytes_or_not_of_the_read_form_is_refused_without_being_shown() {
        // 0.12.0: `sha256:` and 64 hex characters are 71 bytes.
        let c = generation("gateway");
        let other = generation("other");
        let made = IdentityJson::new(c.fp.clone(), c.pem.clone(), None, Mode::Rolling, 5, None);
        let mut wire = serde_json::to_value(made.unwrap()).unwrap();
        let mut read = |fingerprint: String| {
            wire["fingerprint"] = fingerprint.into();
            serde_json::from_value::<IdentityJson>(wire.clone())
        };

        let over = format!("sha256:{}marker", &c.fp[..59]);
        let err = read(over.clone()).unwrap_err().to_string();
        assert!(
            err.contains("fingerprint is 72 bytes, over the bound of 71 bytes"),
            "{err}"
        );
        assert!(!err.contains("marker"), "{err}");
        assert!(read(format!("sha256:{}", c.fp)).is_ok());
        let err = read(format!("sha256:{}", other.fp))
            .unwrap_err()
            .to_string();
        assert!(err.contains("is not the SHA-256 of cert_pem"), "{err}");

        let make = |fingerprint: &str| {
            IdentityJson::new(fingerprint, c.pem.clone(), None, Mode::Rolling, 5, None)
        };
        let marked = format!("{}marker", &c.fp[..58]);
        let rule = "fingerprint: must be 64 lowercase hex characters, with or without a «sha256:» \
                    prefix; ";
        for (refused, wrong) in [
            (over, "65 bytes were given, not counting a «sha256:» prefix"),
            (marked, "a character is not lowercase hex"),
            (
                format!("sha256:{}", c.fp.to_uppercase()),
                "a character is not lowercase hex",
            ),
        ] {
            let err = make(&refused).unwrap_err();
            assert!(matches!(err, TlsError::Params(_)), "{err:?}");
            assert!(err.to_string().contains(&format!("{rule}{wrong}")), "{err}");
            assert!(!err.to_string().contains("marker"), "{err}");
        }
        make(&c.fp).unwrap();
        make(&format!("sha256:{}", c.fp)).unwrap();
    }

    #[test]
    fn a_not_after_empty_over_64_characters_or_with_a_control_character_is_refused() {
        // 0.12.0: in `new` and when it is read; the bytes are counted first.
        let c = generation("gateway");
        let make = |not_after: &str| {
            IdentityJson::new(
                c.fp.clone(),
                c.pem.clone(),
                Some(not_after.to_string()),
                Mode::Rolling,
                5,
                None,
            )
        };
        let at_bound = format!("2026-09-10T12:00:00Z{}", " ".repeat(44));
        let mut wire = serde_json::to_value(make(&at_bound).unwrap()).unwrap();
        assert!(serde_json::from_value::<IdentityJson>(wire.clone()).is_ok());

        let over = format!("{at_bound}marker");
        let over_bytes = format!("marker{}", "x".repeat(251));
        for (value, text) in [
            (
                over.as_str(),
                "not_after is 70 characters, over the bound of 64 characters",
            ),
            (
                over_bytes.as_str(),
                "not_after is 257 bytes, over the bound of 256 bytes for at most 64 characters",
            ),
            (
                "",
                "not_after is empty; leave it out when there is no expiry to give",
            ),
            (
                "2026-09-10\n12:00:00Z",
                "not_after contains the control character U+000A",
            ),
        ] {
            let err = make(value).unwrap_err();
            assert!(matches!(err, TlsError::Params(_)), "{err:?}");
            assert!(err.to_string().contains(text), "{err}");
            assert!(!err.to_string().contains("marker"), "{err}");
            wire["not_after"] = value.into();
            let err = serde_json::from_value::<IdentityJson>(wire.clone()).unwrap_err();
            assert!(err.to_string().contains(text), "{err}");
            assert!(!err.to_string().contains("marker"), "{err}");
            // 0.12.0: a value that was read is not called a parameter.
            assert!(
                err.to_string().starts_with("a value could not be parsed: "),
                "{err}"
            );
        }
    }
}
