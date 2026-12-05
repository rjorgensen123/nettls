// SPDX-License-Identifier: MIT OR Apache-2.0
//! Minimal PEM encoding (DER → PEM).
//!
//! We *read* PEM with `rustls-pki-types` (its `pem` feature, 0.8.1); writing
//! lives here. The base64 body is `krypto::base64` (0.8.1: own variants go
//! away once krypto has the building block). Writing PEM to disk is the
//! `files` module's *(0.12.0)*.

use zeroize::Zeroizing;

use crate::error::TlsError;

/// The longest label [`encode`] takes, in bytes: the characters a label may
/// hold are ASCII *(0.12.0)*.
const MAX_LABEL_LEN: usize = 64;

/// Encodes DER as a PEM block with the given label, 64 chars per line (RFC 7468).
///
/// **Public since 0.8.1:** PEM is TLS domain, so building it lives
/// here — consumers that used to build PEM by hand use this instead. The
/// base64 body is the canonical `krypto::base64`. The intermediate is
/// zeroized: the DER may be a private key. (The returned buffer is the
/// caller's to protect; `save_pem` holds a key's PEM in a `SecretBuf`.)
///
/// Fails with [`TlsError::Encode`] when the DER is over krypto's size limit,
/// or the memory for the base64 or the PEM text could not be reserved
/// *(0.12.0)*.
///
/// The label is 1 to 64 characters: capital letters `A`–`Z`, digits and
/// single spaces, with no space first or last. Any other label is
/// [`TlsError::Params`], refused before the DER is encoded *(0.12.0)*.
pub fn encode(label: &str, der: &[u8]) -> Result<Vec<u8>, TlsError> {
    check_label(label)?;
    // Wiped when it goes out of scope, on the error path too.
    let b64 = Zeroizing::new(base64_of(der)?);
    pem_from_base64(label, &b64)
}

/// [`encode`] for a private key, held in locked memory *(0.12.0)*: the base64
/// goes into a `SecretBuf` as soon as it is made, and the PEM is assembled from
/// it in one buffer of its exact final size, which `secret::hold` wipes as it
/// moves it into a `SecretBuf`. The bytes are the ones [`encode`] gives for the
/// same label and DER.
///
/// Fails as [`encode`] does, and with [`TlsError::LockedMemory`] or
/// [`TlsError::Params`] by the rule of `secret::hold` when the base64 or the
/// PEM cannot be held in locked memory.
pub(crate) fn encode_secret(label: &str, der: &[u8]) -> Result<krypto::SecretBuf, TlsError> {
    check_label(label)?;
    let b64 = crate::secret::hold(base64_of(der)?)?;
    b64.expose(|b| crate::secret::hold(pem_from_base64(label, b)?))
}

/// The base64 of `der`, as krypto's canonical encoding. DER over krypto's size
/// limit is [`TlsError::Encode`].
fn base64_of(der: &[u8]) -> Result<Vec<u8>, TlsError> {
    Ok(krypto::base64::encode(der)
        .map_err(|e| TlsError::Encode(format!("the DER as base64: {e}")))?
        .into_bytes())
}

/// The PEM block with `label` around the base64 body `b64`, 64 characters per
/// line, in one buffer reserved to its exact final size. The caller has checked
/// the label. Memory that cannot be reserved is [`TlsError::Encode`].
fn pem_from_base64(label: &str, b64: &[u8]) -> Result<Vec<u8>, TlsError> {
    // Exactly what is written below: the two label lines are 32 bytes apart
    // from the labels, and every body line ends in a newline. Saturating, so a
    // size that does not fit fails the reservation instead of wrapping.
    let len = b64
        .len()
        .saturating_add(b64.len().div_ceil(64))
        .saturating_add(label.len().saturating_mul(2))
        .saturating_add(32);
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| TlsError::Encode(format!("the DER as PEM: cannot reserve {len} bytes")))?;
    out.extend_from_slice(b"-----BEGIN ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");
    for line in b64.chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END ");
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(b"-----\n");

    Ok(out)
}

/// Refuses a PEM label that is empty, over [`MAX_LABEL_LEN`] bytes, or
/// not capital letters, digits and single spaces with no space first or last
/// *(0.12.0)*. The length is checked before the characters are looked at.
fn check_label(label: &str) -> Result<(), TlsError> {
    if label.is_empty() {
        return Err(TlsError::Params(
            "the PEM label is empty; a label is 1 to 64 characters".to_string(),
        ));
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(TlsError::Params(format!(
            "the PEM label is {} bytes, over the bound of {MAX_LABEL_LEN} bytes",
            label.len()
        )));
    }
    if let Some(c) = label
        .chars()
        .find(|c| !(c.is_ascii_uppercase() || c.is_ascii_digit() || *c == ' '))
    {
        return Err(TlsError::Params(format!(
            "the PEM label {label:?} has the character {c:?}; a label is capital letters A to Z, \
             digits and single spaces"
        )));
    }
    if label.starts_with(' ') || label.ends_with(' ') || label.contains("  ") {
        return Err(TlsError::Params(format!(
            "the PEM label {label:?} has a space first, last or beside another space; spaces in a \
             label are single and between other characters"
        )));
    }
    Ok(())
}

/// The kind of fault in `e`, an error from the PEM reader, in fixed words
/// *(0.12.0)*. The reader's own text shows the line or label it stopped at,
/// and in a damaged key file that is the key itself, so it is never used.
pub(crate) fn read_fault(e: &rustls_pki_types::pem::Error) -> &'static str {
    use rustls_pki_types::pem::Error;
    match e {
        Error::MissingSectionEnd { .. } => "a BEGIN line has no matching END line",
        Error::IllegalSectionStart { .. } => "a BEGIN line is malformed",
        Error::Base64Decode(_) => "the base64 inside a block could not be decoded",
        Error::NoItemsFound => "no block of the expected kind was found",
        Error::SectionTooLarge => "a block is too large",
        _ => "the PEM reader gave a fault of another kind",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // (The base64 vectors live in krypto::base64 now — the body is its output;
    // the tests in `tests/files_and_auto.rs` read written PEM blocks back
    // end-to-end.)

    /// DER one byte over krypto's limit is `TlsError::Encode`, and the message
    /// carries krypto's own reason (0.12.0).
    #[test]
    fn der_over_the_limit_is_an_encode_error() {
        let der = vec![0u8; krypto::MAX_DATA_BYTES + 1];
        let krypto_reason = krypto::base64::encode(&der).unwrap_err().to_string();
        let err = encode("CERTIFICATE", &der).unwrap_err();
        let TlsError::Encode(msg) = &err else {
            panic!("expected TlsError::Encode, got {err:?}");
        };
        assert_eq!(*msg, format!("the DER as base64: {krypto_reason}"));
    }

    /// A label is 1 to 64 capital letters, digits and single spaces (0.12.0).
    #[test]
    fn a_label_outside_the_rule_is_params() {
        let at_bound = "A".repeat(MAX_LABEL_LEN);
        assert!(encode(&at_bound, b"x").is_ok());
        assert!(encode("X509 CRL", b"x").is_ok());

        let err = encode(&format!("{at_bound}A"), b"x").unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("is 65 bytes, over the bound of 64 bytes"),
            "{err}"
        );
        for label in ["", "certificate", " CERTIFICATE", "PRIVATE  KEY", "KEY-1"] {
            let err = encode(label, b"x").unwrap_err();
            assert!(matches!(err, TlsError::Params(_)), "{label:?}: {err:?}");
        }
    }
}
