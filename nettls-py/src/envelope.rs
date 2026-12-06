// SPDX-License-Identifier: MIT OR Apache-2.0
//! `nettls::envelope`: a sealed envelope to one recipient, krypto's HPKE
//! envelope with X-Wing by default (0.12.0).

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyModule};

use crate::{Bytes, Kem, bytes, err, hold, reveal};

/// `nettls::envelope::RecipientKey`. The private key stays in locked memory.
#[pyclass(frozen, module = "nettls_py.envelope", name = "RecipientKey")]
pub(crate) struct RecipientKey {
    inner: nettls::envelope::RecipientKey,
}

#[pymethods]
impl RecipientKey {
    /// An X-Wing key pair from its private and its public key.
    #[staticmethod]
    fn from_bytes(private: &[u8], public: &[u8]) -> PyResult<Self> {
        let key = hold(private, "a recipient key")?;
        nettls::envelope::RecipientKey::from_bytes(key, public)
            .map(|inner| Self { inner })
            .map_err(err)
    }

    /// A key pair for the named KEM from its private and its public key.
    #[staticmethod]
    fn from_bytes_with(private: &[u8], public: &[u8], kem: Kem) -> PyResult<Self> {
        let key = hold(private, "a recipient key")?;
        nettls::envelope::RecipientKey::from_bytes_with(key, public, kem.into())
            .map(|inner| Self { inner })
            .map_err(err)
    }

    /// An X-Wing key from its private key alone; the public key is computed
    /// from it.
    #[staticmethod]
    fn from_private(private: &[u8]) -> PyResult<Self> {
        let key = hold(private, "a recipient key")?;
        nettls::envelope::RecipientKey::from_private(key)
            .map(|inner| Self { inner })
            .map_err(err)
    }

    /// A key for the named KEM from its private key alone.
    #[staticmethod]
    fn from_private_with(private: &[u8], kem: Kem) -> PyResult<Self> {
        let key = hold(private, "a recipient key")?;
        nettls::envelope::RecipientKey::from_private_with(key, kem.into())
            .map(|inner| Self { inner })
            .map_err(err)
    }

    /// A new X-Wing key and its public part.
    #[staticmethod]
    fn generate() -> PyResult<(Self, Bytes)> {
        nettls::envelope::RecipientKey::generate()
            .map(|(inner, public)| (Self { inner }, bytes(public)))
            .map_err(err)
    }

    /// A new key for the named KEM and its public part.
    #[staticmethod]
    fn generate_with(kem: Kem) -> PyResult<(Self, Bytes)> {
        nettls::envelope::RecipientKey::generate_with(kem.into())
            .map(|(inner, public)| (Self { inner }, bytes(public)))
            .map_err(err)
    }

    fn public(&self) -> Bytes {
        bytes(self.inner.public().to_vec())
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

#[pyfunction]
fn seal(recipient_public: &[u8], plaintext: &[u8]) -> PyResult<Bytes> {
    nettls::envelope::seal(recipient_public, plaintext)
        .map(bytes)
        .map_err(err)
}

#[pyfunction]
fn seal_with(recipient_public: &[u8], plaintext: &[u8], kem: Kem) -> PyResult<Bytes> {
    nettls::envelope::seal_with(recipient_public, plaintext, kem.into())
        .map(bytes)
        .map_err(err)
}

/// The plaintext comes back as `bytes`: a copy Python holds, neither locked
/// nor wiped.
#[pyfunction]
fn open<'py>(
    py: Python<'py>,
    key: &RecipientKey,
    envelope: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    nettls::envelope::open(&key.inner, envelope)
        .map(|s| reveal(py, &s))
        .map_err(err)
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("X25519_LEN", nettls::envelope::X25519_LEN)?;
    m.add("XWING_PUBLIC_LEN", nettls::envelope::XWING_PUBLIC_LEN)?;
    m.add_class::<RecipientKey>()?;
    m.add_function(wrap_pyfunction!(seal, m)?)?;
    m.add_function(wrap_pyfunction!(seal_with, m)?)?;
    m.add_function(wrap_pyfunction!(open, m)?)?;
    Ok(())
}
