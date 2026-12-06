// SPDX-License-Identifier: MIT OR Apache-2.0
//! `nettls::keychange`: the key change, in which the old signing key vouches
//! for the new one (0.12.0).

use pyo3::prelude::*;
use pyo3::types::PyModule;

use crate::signature::SignatureKind;
use crate::{Bytes, bytes, err, hold, json_err};
use nettls::keychange as kc;

/// `nettls::keychange::KeyOwner`: who a key change is about.
#[pyclass(
    eq,
    eq_int,
    frozen,
    hash,
    from_py_object,
    module = "nettls_py.keychange",
    name = "KeyOwner"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum KeyOwner {
    Component,
    KeyId,
}

impl From<KeyOwner> for kc::KeyOwner {
    fn from(o: KeyOwner) -> Self {
        match o {
            KeyOwner::Component => kc::KeyOwner::Component,
            KeyOwner::KeyId => kc::KeyOwner::KeyId,
        }
    }
}

impl KeyOwner {
    /// `nettls::keychange::KeyOwner` is `#[non_exhaustive]`: an owner kind
    /// this binding does not know is an error, never a guess.
    fn from_rust(o: kc::KeyOwner) -> PyResult<Self> {
        match o {
            kc::KeyOwner::Component => Ok(Self::Component),
            kc::KeyOwner::KeyId => Ok(Self::KeyId),
            other => Err(err(nettls::TlsError::Params(format!(
                "nettls_py does not know the owner kind {other:?}; update nettls-py"
            )))),
        }
    }
}

/// `nettls::keychange::KeyChangeJson`. `dumps` and `loads` are what serde does
/// with it in Rust.
#[pyclass(
    get_all,
    set_all,
    from_py_object,
    module = "nettls_py.keychange",
    name = "KeyChangeJson"
)]
#[derive(Clone)]
pub(crate) struct KeyChangeJson {
    v: String,
    owner_kind: String,
    owner: String,
    old_key_sha256: String,
    new_key_sha256: String,
    new_key: String,
    sent_at: i64,
    sig_old: String,
    sig_new: String,
}

impl KeyChangeJson {
    fn from_rust(j: kc::KeyChangeJson) -> Self {
        Self {
            v: j.v,
            owner_kind: j.owner_kind,
            owner: j.owner,
            old_key_sha256: j.old_key_sha256,
            new_key_sha256: j.new_key_sha256,
            new_key: j.new_key,
            sent_at: j.sent_at,
            sig_old: j.sig_old,
            sig_new: j.sig_new,
        }
    }

    fn to_rust(&self) -> kc::KeyChangeJson {
        kc::KeyChangeJson {
            v: self.v.clone(),
            owner_kind: self.owner_kind.clone(),
            owner: self.owner.clone(),
            old_key_sha256: self.old_key_sha256.clone(),
            new_key_sha256: self.new_key_sha256.clone(),
            new_key: self.new_key.clone(),
            sent_at: self.sent_at,
            sig_old: self.sig_old.clone(),
            sig_new: self.sig_new.clone(),
        }
    }
}

#[pymethods]
impl KeyChangeJson {
    #[new]
    #[allow(clippy::too_many_arguments)]
    fn py_new(
        v: String,
        owner_kind: String,
        owner: String,
        old_key_sha256: String,
        new_key_sha256: String,
        new_key: String,
        sent_at: i64,
        sig_old: String,
        sig_new: String,
    ) -> Self {
        Self {
            v,
            owner_kind,
            owner,
            old_key_sha256,
            new_key_sha256,
            new_key,
            sent_at,
            sig_old,
            sig_new,
        }
    }

    /// The JSON serde writes in Rust.
    fn dumps(&self) -> PyResult<String> {
        serde_json::to_string(&self.to_rust()).map_err(json_err)
    }

    /// Reads the JSON serde reads in Rust. A text over 1 MiB is a
    /// `ValueError`, refused before it is parsed.
    #[staticmethod]
    fn loads(s: &str) -> PyResult<Self> {
        crate::check_json_text(s)?;
        serde_json::from_str(s)
            .map(Self::from_rust)
            .map_err(json_err)
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.to_rust())
    }
}

/// `nettls::keychange::KeyChange`.
#[pyclass(
    eq,
    frozen,
    from_py_object,
    module = "nettls_py.keychange",
    name = "KeyChange"
)]
#[derive(Clone, PartialEq)]
pub(crate) struct KeyChange {
    inner: kc::KeyChange,
}

#[pymethods]
impl KeyChange {
    /// The two private keys go straight into locked memory; the `bytes` stay
    /// as Python keeps them.
    #[staticmethod]
    fn new(
        owner_kind: KeyOwner,
        owner: &str,
        sent_at: i64,
        old_signing_key: &[u8],
        old_kind: SignatureKind,
        new_signing_key: &[u8],
    ) -> PyResult<Self> {
        let old = hold(old_signing_key, "the old signing key")?;
        let new = hold(new_signing_key, "the new signing key")?;
        kc::KeyChange::new(
            owner_kind.into(),
            owner,
            sent_at,
            &old,
            old_kind.into(),
            &new,
        )
        .map(|inner| Self { inner })
        .map_err(err)
    }

    fn canonical(&self) -> PyResult<Bytes> {
        self.inner.canonical().map(bytes).map_err(err)
    }

    /// Gives the new public key (1984 bytes) as `bytes` when the change
    /// verifies against `held_key`, the key held for `expected_owner`.
    fn verify(
        &self,
        expected_owner_kind: KeyOwner,
        expected_owner: &str,
        held_key: &[u8],
    ) -> PyResult<Bytes> {
        self.inner
            .verify(expected_owner_kind.into(), expected_owner, held_key)
            .map(bytes)
            .map_err(err)
    }

    fn owner_kind(&self) -> PyResult<KeyOwner> {
        KeyOwner::from_rust(self.inner.owner_kind())
    }

    fn owner(&self) -> String {
        self.inner.owner().to_string()
    }

    fn old_kind(&self) -> PyResult<SignatureKind> {
        SignatureKind::from_rust(self.inner.old_kind())
    }

    fn sent_at(&self) -> i64 {
        self.inner.sent_at()
    }

    fn to_json(&self) -> PyResult<KeyChangeJson> {
        self.inner
            .to_json()
            .map(KeyChangeJson::from_rust)
            .map_err(err)
    }

    #[staticmethod]
    fn from_json(j: &KeyChangeJson) -> PyResult<Self> {
        kc::KeyChange::from_json(&j.to_rust())
            .map(|inner| Self { inner })
            .map_err(err)
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<KeyOwner>()?;
    m.add_class::<KeyChangeJson>()?;
    m.add_class::<KeyChange>()?;
    Ok(())
}
