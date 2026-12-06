// SPDX-License-Identifier: MIT OR Apache-2.0
//! `nettls::transport`: the TLS channel's versions, key-exchange groups and
//! cipher, the consumer's choice (§6.0b).

use pyo3::prelude::*;
use pyo3::types::PyModule;

use crate::err;

/// `nettls::TransportCipher`.
#[pyclass(
    eq,
    eq_int,
    frozen,
    hash,
    from_py_object,
    module = "nettls_py.transport",
    name = "TransportCipher"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum TransportCipher {
    Aes256Gcm,
    ChaCha20Poly1305,
    Aegis256,
}

impl From<TransportCipher> for nettls::TransportCipher {
    fn from(c: TransportCipher) -> Self {
        match c {
            TransportCipher::Aes256Gcm => nettls::TransportCipher::Aes256Gcm,
            TransportCipher::ChaCha20Poly1305 => nettls::TransportCipher::ChaCha20Poly1305,
            TransportCipher::Aegis256 => nettls::TransportCipher::Aegis256,
        }
    }
}

impl TransportCipher {
    /// `TransportCipher` is `#[non_exhaustive]`: a cipher this binding does
    /// not know is an error, never a guess.
    fn from_rust(c: nettls::TransportCipher) -> PyResult<Self> {
        match c {
            nettls::TransportCipher::Aes256Gcm => Ok(Self::Aes256Gcm),
            nettls::TransportCipher::ChaCha20Poly1305 => Ok(Self::ChaCha20Poly1305),
            nettls::TransportCipher::Aegis256 => Ok(Self::Aegis256),
            other => Err(err(nettls::TlsError::Params(format!(
                "nettls_py does not know the transport cipher {other:?}; update nettls-py"
            )))),
        }
    }
}

#[pymethods]
impl TransportCipher {
    fn token(&self) -> &'static str {
        nettls::TransportCipher::from(*self).token()
    }
}

/// `nettls::TransportVersion` (0.12.0).
#[pyclass(
    eq,
    eq_int,
    frozen,
    hash,
    from_py_object,
    module = "nettls_py.transport",
    name = "TransportVersion"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum TransportVersion {
    Tls13,
    Tls12,
}

impl From<TransportVersion> for nettls::TransportVersion {
    fn from(v: TransportVersion) -> Self {
        match v {
            TransportVersion::Tls13 => nettls::TransportVersion::Tls13,
            TransportVersion::Tls12 => nettls::TransportVersion::Tls12,
        }
    }
}

impl TransportVersion {
    /// `TransportVersion` is `#[non_exhaustive]`: a version this binding does
    /// not know is an error, never a guess.
    fn from_rust(v: nettls::TransportVersion) -> PyResult<Self> {
        match v {
            nettls::TransportVersion::Tls13 => Ok(Self::Tls13),
            nettls::TransportVersion::Tls12 => Ok(Self::Tls12),
            other => Err(err(nettls::TlsError::Params(format!(
                "nettls_py does not know the TLS version {other:?}; update nettls-py"
            )))),
        }
    }
}

#[pymethods]
impl TransportVersion {
    fn token(&self) -> &'static str {
        nettls::TransportVersion::from(*self).token()
    }
}

/// `nettls::TransportGroup` (0.12.0).
#[pyclass(
    eq,
    eq_int,
    frozen,
    hash,
    from_py_object,
    module = "nettls_py.transport",
    name = "TransportGroup"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum TransportGroup {
    X25519Mlkem768,
    X25519,
    Secp256r1,
    Secp384r1,
}

impl From<TransportGroup> for nettls::TransportGroup {
    fn from(g: TransportGroup) -> Self {
        match g {
            TransportGroup::X25519Mlkem768 => nettls::TransportGroup::X25519Mlkem768,
            TransportGroup::X25519 => nettls::TransportGroup::X25519,
            TransportGroup::Secp256r1 => nettls::TransportGroup::Secp256r1,
            TransportGroup::Secp384r1 => nettls::TransportGroup::Secp384r1,
        }
    }
}

impl TransportGroup {
    /// `TransportGroup` is `#[non_exhaustive]`: a group this binding does not
    /// know is an error, never a guess.
    fn from_rust(g: nettls::TransportGroup) -> PyResult<Self> {
        match g {
            nettls::TransportGroup::X25519Mlkem768 => Ok(Self::X25519Mlkem768),
            nettls::TransportGroup::X25519 => Ok(Self::X25519),
            nettls::TransportGroup::Secp256r1 => Ok(Self::Secp256r1),
            nettls::TransportGroup::Secp384r1 => Ok(Self::Secp384r1),
            other => Err(err(nettls::TlsError::Params(format!(
                "nettls_py does not know the key-exchange group {other:?}; update nettls-py"
            )))),
        }
    }
}

#[pymethods]
impl TransportGroup {
    fn token(&self) -> &'static str {
        nettls::TransportGroup::from(*self).token()
    }
}

/// `nettls::BrowserSupport` (0.12.0).
#[pyclass(
    eq,
    eq_int,
    frozen,
    hash,
    from_py_object,
    module = "nettls_py.transport",
    name = "BrowserSupport"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum BrowserSupport {
    Strict,
    Normal,
    Legacy,
}

impl From<BrowserSupport> for nettls::BrowserSupport {
    fn from(b: BrowserSupport) -> Self {
        match b {
            BrowserSupport::Strict => nettls::BrowserSupport::Strict,
            BrowserSupport::Normal => nettls::BrowserSupport::Normal,
            BrowserSupport::Legacy => nettls::BrowserSupport::Legacy,
        }
    }
}

#[pymethods]
impl BrowserSupport {
    fn token(&self) -> &'static str {
        nettls::BrowserSupport::from(*self).token()
    }
}

/// `nettls::TransportPolicy`. `TransportPolicy()` is the default policy.
#[pyclass(
    eq,
    frozen,
    from_py_object,
    module = "nettls_py.transport",
    name = "TransportPolicy"
)]
#[derive(Clone, PartialEq)]
pub(crate) struct TransportPolicy {
    pub(crate) inner: nettls::TransportPolicy,
}

#[pymethods]
impl TransportPolicy {
    #[new]
    fn default_policy() -> Self {
        Self {
            inner: nettls::TransportPolicy::default(),
        }
    }

    #[staticmethod]
    fn only(cipher: TransportCipher) -> Self {
        Self {
            inner: nettls::TransportPolicy::only(cipher.into()),
        }
    }

    #[staticmethod]
    fn new(ciphers: Vec<TransportCipher>) -> PyResult<Self> {
        let ciphers: Vec<nettls::TransportCipher> = ciphers.into_iter().map(Into::into).collect();
        nettls::TransportPolicy::new(&ciphers)
            .map(|inner| Self { inner })
            .map_err(err)
    }

    /// The three lists, each in the consumer's order (0.12.0).
    #[staticmethod]
    fn exactly(
        versions: Vec<TransportVersion>,
        groups: Vec<TransportGroup>,
        ciphers: Vec<TransportCipher>,
    ) -> PyResult<Self> {
        let versions: Vec<nettls::TransportVersion> =
            versions.into_iter().map(Into::into).collect();
        let groups: Vec<nettls::TransportGroup> = groups.into_iter().map(Into::into).collect();
        let ciphers: Vec<nettls::TransportCipher> = ciphers.into_iter().map(Into::into).collect();
        nettls::TransportPolicy::exactly(&versions, &groups, &ciphers)
            .map(|inner| Self { inner })
            .map_err(err)
    }

    /// The ready-made policy for a server that browsers reach (0.12.0).
    #[staticmethod]
    fn browsers(mode: BrowserSupport) -> Self {
        Self {
            inner: nettls::TransportPolicy::browsers(mode.into()),
        }
    }

    fn versions(&self) -> PyResult<Vec<TransportVersion>> {
        self.inner
            .versions()
            .iter()
            .map(|v| TransportVersion::from_rust(*v))
            .collect()
    }

    fn groups(&self) -> PyResult<Vec<TransportGroup>> {
        self.inner
            .groups()
            .iter()
            .map(|g| TransportGroup::from_rust(*g))
            .collect()
    }

    fn ciphers(&self) -> PyResult<Vec<TransportCipher>> {
        self.inner
            .ciphers()
            .iter()
            .map(|c| TransportCipher::from_rust(*c))
            .collect()
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<BrowserSupport>()?;
    m.add_class::<TransportCipher>()?;
    m.add_class::<TransportGroup>()?;
    m.add_class::<TransportPolicy>()?;
    m.add_class::<TransportVersion>()?;
    Ok(())
}
