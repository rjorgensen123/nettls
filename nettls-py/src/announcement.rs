// SPDX-License-Identifier: MIT OR Apache-2.0
//! `nettls::announcement`: the rotation announcement and its receipt (§6.5,
//! §6.6), the archive, and the identity document.

use std::path::PathBuf;

use pyo3::prelude::*;
use pyo3::types::PyModule;

use crate::announcer::Mode;
use crate::signature::SignatureKind;
use crate::{Bytes, bytes, err, hold, json_err};
use nettls::announcement as a;

#[pyfunction]
fn fingerprint_from_pem(pem: &str) -> PyResult<String> {
    a::fingerprint_from_pem(pem).map_err(err)
}

#[pyfunction]
fn der_from_pem(pem: &str) -> PyResult<Bytes> {
    a::der_from_pem(pem).map(bytes).map_err(err)
}

/// `nettls::announcement::AnnouncementJson`. `dumps` and `loads` are what
/// serde does with it in Rust.
#[pyclass(
    get_all,
    set_all,
    from_py_object,
    module = "nettls_py.announcement",
    name = "AnnouncementJson"
)]
#[derive(Clone)]
pub(crate) struct AnnouncementJson {
    v: String,
    announcer: String,
    prev_fingerprint: Option<String>,
    curr_fingerprint: String,
    new_fingerprint: String,
    new_cert_pem: String,
    sent_at: i64,
    sig_prev: Option<String>,
    sig_curr: String,
}

impl AnnouncementJson {
    fn from_rust(j: a::AnnouncementJson) -> Self {
        Self {
            v: j.v,
            announcer: j.announcer,
            prev_fingerprint: j.prev_fingerprint,
            curr_fingerprint: j.curr_fingerprint,
            new_fingerprint: j.new_fingerprint,
            new_cert_pem: j.new_cert_pem,
            sent_at: j.sent_at,
            sig_prev: j.sig_prev,
            sig_curr: j.sig_curr,
        }
    }

    fn to_rust(&self) -> a::AnnouncementJson {
        a::AnnouncementJson {
            v: self.v.clone(),
            announcer: self.announcer.clone(),
            prev_fingerprint: self.prev_fingerprint.clone(),
            curr_fingerprint: self.curr_fingerprint.clone(),
            new_fingerprint: self.new_fingerprint.clone(),
            new_cert_pem: self.new_cert_pem.clone(),
            sent_at: self.sent_at,
            sig_prev: self.sig_prev.clone(),
            sig_curr: self.sig_curr.clone(),
        }
    }
}

#[pymethods]
impl AnnouncementJson {
    #[new]
    #[allow(clippy::too_many_arguments)]
    fn py_new(
        v: String,
        announcer: String,
        prev_fingerprint: Option<String>,
        curr_fingerprint: String,
        new_fingerprint: String,
        new_cert_pem: String,
        sent_at: i64,
        sig_prev: Option<String>,
        sig_curr: String,
    ) -> Self {
        Self {
            v,
            announcer,
            prev_fingerprint,
            curr_fingerprint,
            new_fingerprint,
            new_cert_pem,
            sent_at,
            sig_prev,
            sig_curr,
        }
    }

    /// The JSON serde writes in Rust.
    fn dumps(&self) -> PyResult<String> {
        serde_json::to_string(&self.to_rust()).map_err(json_err)
    }

    /// Reads the JSON serde reads in Rust. A text over 1 MiB is a
    /// `ValueError`, refused before it is parsed (0.12.0).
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

/// `nettls::announcement::Announcement`.
#[pyclass(
    eq,
    frozen,
    from_py_object,
    module = "nettls_py.announcement",
    name = "Announcement"
)]
#[derive(Clone, PartialEq)]
pub(crate) struct Announcement {
    pub(crate) inner: a::Announcement,
}

#[pymethods]
impl Announcement {
    /// `prev` and `curr` are `(fingerprint, pkcs8)`. The keys go straight into
    /// locked memory; the `bytes` stay as Python keeps them.
    #[staticmethod]
    fn new(
        announcer: &str,
        prev: Option<(String, Vec<u8>)>,
        curr: (String, Vec<u8>),
        new_cert_pem: &str,
        sent_at: i64,
    ) -> PyResult<Self> {
        // Both buffers are given away, and so wiped, before either result is
        // looked at: a key that cannot be held leaves no copy of the other.
        let prev = prev.map(|(fp, k)| (fp, hold(k, "a private key")));
        let (curr_fp, curr_key) = curr;
        let curr_key = hold(curr_key, "a private key");
        let prev = match prev {
            Some((fp, k)) => Some((fp, k?)),
            None => None,
        };
        let curr_key = curr_key?;
        a::Announcement::new(
            announcer,
            prev.as_ref().map(|(fp, k)| (fp.as_str(), k)),
            (curr_fp.as_str(), &curr_key),
            new_cert_pem,
            sent_at,
        )
        .map(|inner| Self { inner })
        .map_err(err)
    }

    fn canonical(&self) -> PyResult<Bytes> {
        self.inner.canonical().map(bytes).map_err(err)
    }

    /// `expected_announcer` is the peer the announcement must be from (0.12.0).
    fn verify(
        &self,
        expected_announcer: &str,
        prev_cert_der: Option<Vec<u8>>,
        curr_cert_der: &[u8],
    ) -> PyResult<()> {
        self.inner
            .verify(expected_announcer, prev_cert_der.as_deref(), curr_cert_der)
            .map_err(err)
    }

    fn to_json(&self) -> PyResult<AnnouncementJson> {
        self.inner
            .to_json()
            .map(AnnouncementJson::from_rust)
            .map_err(err)
    }

    #[staticmethod]
    fn from_json(j: &AnnouncementJson) -> PyResult<Self> {
        a::Announcement::from_json(&j.to_rust())
            .map(|inner| Self { inner })
            .map_err(err)
    }

    fn announcer(&self) -> String {
        self.inner.announcer().to_string()
    }

    fn new_fingerprint(&self) -> String {
        self.inner.new_fingerprint().to_string()
    }

    fn new_cert_pem(&self) -> String {
        self.inner.new_cert_pem().to_string()
    }

    fn sent_at(&self) -> i64 {
        self.inner.sent_at()
    }

    fn is_bootstrap(&self) -> bool {
        self.inner.is_bootstrap()
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

/// `nettls::announcement::ReceiptJson`. `dumps` and `loads` are what serde
/// does with it in Rust.
#[pyclass(
    get_all,
    set_all,
    from_py_object,
    module = "nettls_py.announcement",
    name = "ReceiptJson"
)]
#[derive(Clone)]
pub(crate) struct ReceiptJson {
    v: String,
    acker: String,
    announcer: String,
    new_fingerprint: String,
    sent_at: i64,
    sig: String,
}

impl ReceiptJson {
    fn from_rust(j: a::ReceiptJson) -> Self {
        Self {
            v: j.v,
            acker: j.acker,
            announcer: j.announcer,
            new_fingerprint: j.new_fingerprint,
            sent_at: j.sent_at,
            sig: j.sig,
        }
    }

    fn to_rust(&self) -> a::ReceiptJson {
        a::ReceiptJson {
            v: self.v.clone(),
            acker: self.acker.clone(),
            announcer: self.announcer.clone(),
            new_fingerprint: self.new_fingerprint.clone(),
            sent_at: self.sent_at,
            sig: self.sig.clone(),
        }
    }
}

#[pymethods]
impl ReceiptJson {
    #[new]
    fn py_new(
        v: String,
        acker: String,
        announcer: String,
        new_fingerprint: String,
        sent_at: i64,
        sig: String,
    ) -> Self {
        Self {
            v,
            acker,
            announcer,
            new_fingerprint,
            sent_at,
            sig,
        }
    }

    /// The JSON serde writes in Rust.
    fn dumps(&self) -> PyResult<String> {
        serde_json::to_string(&self.to_rust()).map_err(json_err)
    }

    /// Reads the JSON serde reads in Rust. A text over 1 MiB is a
    /// `ValueError`, refused before it is parsed (0.12.0).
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

/// `nettls::announcement::Receipt`.
#[pyclass(
    eq,
    frozen,
    from_py_object,
    module = "nettls_py.announcement",
    name = "Receipt"
)]
#[derive(Clone, PartialEq)]
pub(crate) struct Receipt {
    pub(crate) inner: a::Receipt,
}

#[pymethods]
impl Receipt {
    /// `signing_key`, the hybrid private key (64 bytes), goes straight into
    /// locked memory; the `bytes` stays as Python keeps it (0.12.0).
    #[staticmethod]
    fn new(
        acker: &str,
        announcer: &str,
        new_fp: &str,
        sent_at: i64,
        signing_key: &[u8],
    ) -> PyResult<Self> {
        let key = hold(signing_key, "a signing key")?;
        a::Receipt::new(acker, announcer, new_fp, sent_at, &key)
            .map(|inner| Self { inner })
            .map_err(err)
    }

    /// `kind` names the kind of the acker's key; `SignatureKind.Ed25519`
    /// makes the earlier form with a 32-byte key (0.12.0).
    #[staticmethod]
    fn new_with(
        acker: &str,
        announcer: &str,
        new_fp: &str,
        sent_at: i64,
        signing_key: &[u8],
        kind: SignatureKind,
    ) -> PyResult<Self> {
        let key = hold(signing_key, "a signing key")?;
        a::Receipt::new_with(acker, announcer, new_fp, sent_at, &key, kind.into())
            .map(|inner| Self { inner })
            .map_err(err)
    }

    fn canonical(&self) -> PyResult<Bytes> {
        self.inner.canonical().map(bytes).map_err(err)
    }

    fn kind(&self) -> PyResult<SignatureKind> {
        SignatureKind::from_rust(self.inner.kind())
    }

    /// `expected_acker` is the peer the receipt must be from (0.12.0).
    fn verify(
        &self,
        expected_acker: &str,
        pinned_pubkey: &[u8],
        expected_new_fp: &str,
    ) -> PyResult<()> {
        self.inner
            .verify(expected_acker, pinned_pubkey, expected_new_fp)
            .map_err(err)
    }

    fn to_json(&self) -> PyResult<ReceiptJson> {
        self.inner
            .to_json()
            .map(ReceiptJson::from_rust)
            .map_err(err)
    }

    #[staticmethod]
    fn from_json(j: &ReceiptJson) -> PyResult<Self> {
        a::Receipt::from_json(&j.to_rust())
            .map(|inner| Self { inner })
            .map_err(err)
    }

    fn acker(&self) -> String {
        self.inner.acker().to_string()
    }

    fn announcer(&self) -> String {
        self.inner.announcer().to_string()
    }

    fn new_fingerprint(&self) -> String {
        self.inner.new_fingerprint().to_string()
    }

    fn sent_at(&self) -> i64 {
        self.inner.sent_at()
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

/// `nettls::announcement::HandledJson`. `dumps` and `loads` are what serde
/// does with it in Rust.
#[pyclass(
    get_all,
    set_all,
    from_py_object,
    module = "nettls_py.announcement",
    name = "HandledJson"
)]
#[derive(Clone)]
pub(crate) struct HandledJson {
    v: String,
    acker: String,
    announcer: String,
    new_fingerprint: String,
    sent_at: i64,
    sig: String,
}

impl HandledJson {
    fn from_rust(j: a::HandledJson) -> Self {
        Self {
            v: j.v,
            acker: j.acker,
            announcer: j.announcer,
            new_fingerprint: j.new_fingerprint,
            sent_at: j.sent_at,
            sig: j.sig,
        }
    }

    fn to_rust(&self) -> a::HandledJson {
        a::HandledJson {
            v: self.v.clone(),
            acker: self.acker.clone(),
            announcer: self.announcer.clone(),
            new_fingerprint: self.new_fingerprint.clone(),
            sent_at: self.sent_at,
            sig: self.sig.clone(),
        }
    }
}

#[pymethods]
impl HandledJson {
    #[new]
    fn py_new(
        v: String,
        acker: String,
        announcer: String,
        new_fingerprint: String,
        sent_at: i64,
        sig: String,
    ) -> Self {
        Self {
            v,
            acker,
            announcer,
            new_fingerprint,
            sent_at,
            sig,
        }
    }

    /// The JSON serde writes in Rust.
    fn dumps(&self) -> PyResult<String> {
        serde_json::to_string(&self.to_rust()).map_err(json_err)
    }

    /// Reads the JSON serde reads in Rust. A text over 1 MiB is a
    /// `ValueError`, refused before it is parsed (0.12.0).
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

/// `nettls::announcement::Handled`.
#[pyclass(
    eq,
    frozen,
    from_py_object,
    module = "nettls_py.announcement",
    name = "Handled"
)]
#[derive(Clone, PartialEq)]
pub(crate) struct Handled {
    pub(crate) inner: a::Handled,
}

#[pymethods]
impl Handled {
    /// `signing_key`, the hybrid private key (64 bytes), goes straight into
    /// locked memory; the `bytes` stays as Python keeps it (0.12.0).
    #[staticmethod]
    fn new(
        acker: &str,
        announcer: &str,
        new_fp: &str,
        sent_at: i64,
        signing_key: &[u8],
    ) -> PyResult<Self> {
        let key = hold(signing_key, "a signing key")?;
        a::Handled::new(acker, announcer, new_fp, sent_at, &key)
            .map(|inner| Self { inner })
            .map_err(err)
    }

    /// `kind` names the kind of the acker's key; `SignatureKind.Ed25519`
    /// makes the earlier form with a 32-byte key (0.12.0).
    #[staticmethod]
    fn new_with(
        acker: &str,
        announcer: &str,
        new_fp: &str,
        sent_at: i64,
        signing_key: &[u8],
        kind: SignatureKind,
    ) -> PyResult<Self> {
        let key = hold(signing_key, "a signing key")?;
        a::Handled::new_with(acker, announcer, new_fp, sent_at, &key, kind.into())
            .map(|inner| Self { inner })
            .map_err(err)
    }

    fn canonical(&self) -> PyResult<Bytes> {
        self.inner.canonical().map(bytes).map_err(err)
    }

    fn kind(&self) -> PyResult<SignatureKind> {
        SignatureKind::from_rust(self.inner.kind())
    }

    /// `expected_acker` is the peer the handled message must be from (0.12.0).
    fn verify(
        &self,
        expected_acker: &str,
        pinned_pubkey: &[u8],
        expected_new_fp: &str,
    ) -> PyResult<()> {
        self.inner
            .verify(expected_acker, pinned_pubkey, expected_new_fp)
            .map_err(err)
    }

    fn to_json(&self) -> PyResult<HandledJson> {
        self.inner
            .to_json()
            .map(HandledJson::from_rust)
            .map_err(err)
    }

    #[staticmethod]
    fn from_json(j: &HandledJson) -> PyResult<Self> {
        a::Handled::from_json(&j.to_rust())
            .map(|inner| Self { inner })
            .map_err(err)
    }

    fn acker(&self) -> String {
        self.inner.acker().to_string()
    }

    fn announcer(&self) -> String {
        self.inner.announcer().to_string()
    }

    fn new_fingerprint(&self) -> String {
        self.inner.new_fingerprint().to_string()
    }

    fn sent_at(&self) -> i64 {
        self.inner.sent_at()
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.inner)
    }
}

/// Appends the announcement to the archive file in `dir`.
#[pyfunction]
fn archive(py: Python<'_>, dir: PathBuf, k: &Announcement) -> PyResult<()> {
    py.detach(|| a::archive(&dir, &k.inner)).map_err(err)
}

/// The announcements, and how many lines could not be read. They are checked
/// for form only; no signature is verified.
#[pyfunction]
fn read_archive(py: Python<'_>, dir: PathBuf) -> PyResult<(Vec<Announcement>, usize)> {
    let (list, skipped) = py.detach(|| a::read_archive(&dir)).map_err(err)?;
    Ok((
        list.into_iter()
            .map(|inner| Announcement { inner })
            .collect(),
        skipped,
    ))
}

/// `nettls::announcement::IdentityJson`. `dumps` and `loads` are what serde
/// does with it in Rust.
#[pyclass(
    get_all,
    set_all,
    from_py_object,
    module = "nettls_py.announcement",
    name = "IdentityJson"
)]
#[derive(Clone)]
pub(crate) struct IdentityJson {
    fingerprint: String,
    cert_pem: String,
    not_after: Option<String>,
    mode: Mode,
    sent_at: i64,
    announcement: Option<AnnouncementJson>,
}

impl IdentityJson {
    fn from_rust(j: a::IdentityJson) -> Self {
        Self {
            fingerprint: j.fingerprint,
            cert_pem: j.cert_pem,
            not_after: j.not_after,
            mode: j.mode.into(),
            sent_at: j.sent_at,
            announcement: j.announcement.map(AnnouncementJson::from_rust),
        }
    }

    fn to_rust(&self) -> a::IdentityJson {
        a::IdentityJson {
            fingerprint: self.fingerprint.clone(),
            cert_pem: self.cert_pem.clone(),
            not_after: self.not_after.clone(),
            mode: self.mode.into(),
            sent_at: self.sent_at,
            announcement: self.announcement.as_ref().map(AnnouncementJson::to_rust),
        }
    }
}

#[pymethods]
impl IdentityJson {
    #[staticmethod]
    fn new(
        fingerprint: String,
        cert_pem: String,
        not_after: Option<String>,
        mode: Mode,
        sent_at: i64,
        announcement: Option<PyRef<'_, Announcement>>,
    ) -> PyResult<Self> {
        a::IdentityJson::new(
            fingerprint,
            cert_pem,
            not_after,
            mode.into(),
            sent_at,
            announcement.as_ref().map(|k| &k.inner),
        )
        .map(Self::from_rust)
        .map_err(err)
    }

    /// The JSON serde writes in Rust.
    fn dumps(&self) -> PyResult<String> {
        serde_json::to_string(&self.to_rust()).map_err(json_err)
    }

    /// Reads the JSON serde reads in Rust. A text over 1 MiB is a
    /// `ValueError`, refused before it is parsed (0.12.0).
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

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("MAX_CERT_PEM_LEN", a::MAX_CERT_PEM_LEN)?;
    m.add("ARCHIVE_FILE", a::ARCHIVE_FILE)?;
    m.add_function(wrap_pyfunction!(fingerprint_from_pem, m)?)?;
    m.add_function(wrap_pyfunction!(der_from_pem, m)?)?;
    m.add_class::<AnnouncementJson>()?;
    m.add_class::<Announcement>()?;
    m.add_class::<ReceiptJson>()?;
    m.add_class::<Receipt>()?;
    m.add_class::<HandledJson>()?;
    m.add_class::<Handled>()?;
    m.add_function(wrap_pyfunction!(archive, m)?)?;
    m.add_function(wrap_pyfunction!(read_archive, m)?)?;
    m.add_class::<IdentityJson>()?;
    Ok(())
}
