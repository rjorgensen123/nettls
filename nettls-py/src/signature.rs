// SPDX-License-Identifier: MIT OR Apache-2.0
//! `nettls::signature`: ECDSA P-256 and ML-DSA-65 (0.12.0) signatures with a
//! certificate's key, hex, and the kind of a signing key the caller holds
//! (0.12.0).

use pyo3::prelude::*;
use pyo3::types::PyModule;

use crate::{Bytes, bytes, err, hold};
use nettls::signature as s;

/// `nettls::signature::SignatureKind`: the kind of a signing key the caller
/// holds (0.12.0).
#[pyclass(
    eq,
    eq_int,
    frozen,
    hash,
    from_py_object,
    module = "nettls_py.signature",
    name = "SignatureKind"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SignatureKind {
    MlDsa65Ed25519,
    Ed25519,
}

impl From<SignatureKind> for s::SignatureKind {
    fn from(k: SignatureKind) -> Self {
        match k {
            SignatureKind::MlDsa65Ed25519 => s::SignatureKind::MlDsa65Ed25519,
            SignatureKind::Ed25519 => s::SignatureKind::Ed25519,
        }
    }
}

impl SignatureKind {
    /// `nettls::signature::SignatureKind` is `#[non_exhaustive]`: a kind this
    /// binding does not know is an error, never a guess.
    pub(crate) fn from_rust(k: s::SignatureKind) -> PyResult<Self> {
        match k {
            s::SignatureKind::MlDsa65Ed25519 => Ok(Self::MlDsa65Ed25519),
            s::SignatureKind::Ed25519 => Ok(Self::Ed25519),
            other => Err(err(nettls::TlsError::Params(format!(
                "nettls_py does not know the signature kind {other:?}; update nettls-py"
            )))),
        }
    }
}

#[pyfunction]
fn from_hex(s: &str) -> PyResult<Bytes> {
    nettls::signature::from_hex(s).map(bytes).map_err(err)
}

#[pyfunction]
fn p256_public_key(cert_der: &[u8]) -> PyResult<Bytes> {
    nettls::signature::p256_public_key(cert_der)
        .map(bytes)
        .map_err(err)
}

#[pyfunction]
fn verify_p256(cert_der: &[u8], message: &[u8], signature: &[u8]) -> PyResult<()> {
    nettls::signature::verify_p256(cert_der, message, signature).map_err(err)
}

/// `pkcs8` goes straight into locked memory; the `bytes` stays as Python keeps it.
#[pyfunction]
fn sign_p256(pkcs8: &[u8], message: &[u8]) -> PyResult<Bytes> {
    let key = hold(pkcs8, "a private key")?;
    nettls::signature::sign_p256(&key, message)
        .map(bytes)
        .map_err(err)
}

/// `nettls::signature::mldsa65_public_key` (0.12.0).
#[pyfunction]
fn mldsa65_public_key(cert_der: &[u8]) -> PyResult<Bytes> {
    nettls::signature::mldsa65_public_key(cert_der)
        .map(bytes)
        .map_err(err)
}

/// `nettls::signature::verify_mldsa65` (0.12.0).
#[pyfunction]
fn verify_mldsa65(cert_der: &[u8], message: &[u8], signature: &[u8]) -> PyResult<()> {
    nettls::signature::verify_mldsa65(cert_der, message, signature).map_err(err)
}

/// `nettls::signature::sign_mldsa65` (0.12.0). `pkcs8` goes straight into
/// locked memory; the `bytes` stays as Python keeps it.
#[pyfunction]
fn sign_mldsa65(pkcs8: &[u8], message: &[u8]) -> PyResult<Bytes> {
    let key = hold(pkcs8, "a private key")?;
    nettls::signature::sign_mldsa65(&key, message)
        .map(bytes)
        .map_err(err)
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<SignatureKind>()?;
    m.add_function(wrap_pyfunction!(from_hex, m)?)?;
    m.add_function(wrap_pyfunction!(p256_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(verify_p256, m)?)?;
    m.add_function(wrap_pyfunction!(sign_p256, m)?)?;
    m.add_function(wrap_pyfunction!(mldsa65_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(verify_mldsa65, m)?)?;
    m.add_function(wrap_pyfunction!(sign_mldsa65, m)?)?;
    Ok(())
}
