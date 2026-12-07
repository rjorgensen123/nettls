// SPDX-License-Identifier: MIT OR Apache-2.0
//! `nettls_py`: the Python binding for nettls (0.11.0).
//!
//! It is the Rust crate, run from Python: the same modules, names and types,
//! with the same Rust code inside. The binding has no nettls logic of its own.
//! What differs is what can be guaranteed, never what a function does. Private
//! keys are held as the crate holds them: in locked memory, except the key
//! inside a `TlsMaterial`, a key given as PEM to `CertSource.pem`, and the
//! copies rustls makes, which are ordinary memory; what Python itself holds
//! (`bytes` and `str` passed in, and the copies handed out) is ordinary
//! Python memory, neither locked nor wiped.
//!
//! `Result<T, TlsError>` becomes a return value or an exception: `TlsError`,
//! with one subclass per variant (`TlsError::Pem` is `PemError`, and so on).
//!
//! Two parts exist only in Python: `nettls_py.stream`, which runs a rustls
//! connection over a Python socket or over bytes the caller moves, and
//! `nettls_py.sslcontext`, an `ssl.SSLContext` built on it. Rust consumers
//! drive rustls themselves.

// One marked exception: taking over the socket's descriptor in `stream`.
#![deny(unsafe_code)]

mod aegis;
mod announcement;
mod announcer;
mod approval;
mod canonical;
mod capability;
mod envelope;
mod error;
mod generations;
mod keychange;
mod lockbox;
mod material;
mod pem;
mod pin;
mod provider;
mod resolver;
mod signature;
mod status;
mod stream;
mod transport;

use std::borrow::Cow;
use std::sync::{Mutex, MutexGuard};

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyModule};

pub(crate) use error::err;

/// What Python gets for Rust's `Vec<u8>`: `bytes`, not a list of ints.
pub(crate) type Bytes = Cow<'static, [u8]>;

pub(crate) fn bytes(v: Vec<u8>) -> Bytes {
    Cow::Owned(v)
}

/// A secret from Python, held the way nettls holds its own: in locked memory.
/// A slice is copied in; a `Vec` given by value is wiped as it is taken in
/// (0.12.0). A failure is the error nettls gives for the same thing
/// (`src/secret.rs`).
pub(crate) fn hold(b: impl Into<Vec<u8>>, what: &str) -> PyResult<krypto::SecretBuf> {
    krypto::SecretBuf::from_vec(b.into()).map_err(|e| err(not_held(what, e)))
}

/// A password from Python, held in locked memory. A password over
/// `krypto::password::MAX_PASSWORD_BYTES` is `Params`, with the text krypto
/// gives for it, refused before anything is locked, so a long password under a
/// low memlock limit is not reported as locked memory (0.12.0).
pub(crate) fn hold_str(s: &str, what: &str) -> PyResult<krypto::SecretString> {
    check_password_len(s, what)?;
    krypto::SecretString::from_string(s.to_owned()).map_err(|e| err(not_held(what, e)))
}

/// Refuses a password over `krypto::password::MAX_PASSWORD_BYTES` as
/// [`hold_str`] does, without holding it (0.12.0).
pub(crate) fn check_password_len(s: &str, what: &str) -> PyResult<()> {
    let max = krypto::password::MAX_PASSWORD_BYTES;
    if s.len() > max {
        let refused = krypto::Error::Format(format!("password is {} bytes — max {max}", s.len()));
        return Err(err(not_held(what, refused)));
    }
    Ok(())
}

/// The error nettls gives when krypto will not hold a secret (`src/error.rs`):
/// content krypto refuses, such as one over its size limit, is `Params`; any
/// other failure is `LockedMemory` (0.12.0).
fn not_held(what: &str, e: krypto::Error) -> nettls::TlsError {
    match e {
        krypto::Error::Format(_) => {
            nettls::TlsError::Params(format!("{what} was not accepted: {e}"))
        }
        _ => nettls::TlsError::LockedMemory(format!("{what} ({e})")),
    }
}

/// A copy of a secret for Python. The copy is ordinary Python memory. It is
/// made straight from the locked memory, so no copy is left on the Rust side
/// (0.12.0).
pub(crate) fn reveal<'py>(py: Python<'py>, s: &krypto::SecretBuf) -> Bound<'py, PyBytes> {
    s.expose(|b| PyBytes::new(py, b))
}

/// JSON that serde cannot read is a `ValueError`, as `json.loads` gives.
pub(crate) fn json_err(e: serde_json::Error) -> PyErr {
    pyo3::exceptions::PyValueError::new_err(format!("invalid JSON: {e}"))
}

/// The longest JSON text a `loads` takes, in bytes (0.12.0).
const MAX_JSON_TEXT_LEN: usize = 1024 * 1024;

/// Refuses a JSON text for `loads` over `MAX_JSON_TEXT_LEN` bytes with a
/// `ValueError`, the class `loads` gives for JSON it does not take, before the
/// text is parsed (0.12.0).
pub(crate) fn check_json_text(s: &str) -> PyResult<()> {
    if s.len() > MAX_JSON_TEXT_LEN {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "the JSON text is {} bytes, over the bound of {MAX_JSON_TEXT_LEN} bytes; it was not \
             parsed",
            s.len()
        )));
    }
    Ok(())
}

/// The guard of `m`, or `LockPoisonedError` when `m` is poisoned: a thread
/// then panicked while holding the lock, so the state behind it may be
/// half-updated. A poisoned lock is reported, never used (0.12.0).
pub(crate) fn lock<T>(m: &Mutex<T>) -> PyResult<MutexGuard<'_, T>> {
    lock_unpoisoned(m).map_err(err)
}

/// `lock` without Python: a poisoned `m` is `TlsError::LockPoisoned`.
fn lock_unpoisoned<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>, nettls::TlsError> {
    m.lock()
        .map_err(|_| nettls::TlsError::LockPoisoned("this object's lock".to_owned()))
}

/// `krypto::Alg`, which `lockbox` and `capability` take. nettls does not
/// re-export it, so in Python it lives at the root.
#[pyclass(
    eq,
    eq_int,
    frozen,
    hash,
    from_py_object,
    module = "nettls_py",
    name = "Alg"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Alg {
    Aegis256,
    XChaCha20Poly1305,
    Aes256Gcm,
}

impl From<Alg> for krypto::Alg {
    fn from(a: Alg) -> Self {
        match a {
            Alg::Aegis256 => krypto::Alg::Aegis256,
            Alg::XChaCha20Poly1305 => krypto::Alg::XChaCha20Poly1305,
            Alg::Aes256Gcm => krypto::Alg::Aes256Gcm,
        }
    }
}

impl Alg {
    /// `krypto::Alg` is `#[non_exhaustive]`: an algorithm this binding does
    /// not know is an error, never a guess.
    pub(crate) fn from_rust(a: krypto::Alg) -> PyResult<Self> {
        match a {
            krypto::Alg::Aegis256 => Ok(Alg::Aegis256),
            krypto::Alg::XChaCha20Poly1305 => Ok(Alg::XChaCha20Poly1305),
            krypto::Alg::Aes256Gcm => Ok(Alg::Aes256Gcm),
            other => Err(err(nettls::TlsError::Params(format!(
                "nettls_py does not know the algorithm {other:?}; update nettls-py"
            )))),
        }
    }
}

/// `krypto::hpke::Kem`, which `envelope` takes (0.12.0). nettls does not
/// re-export it, so in Python it lives at the root, as `Alg` does.
#[pyclass(
    eq,
    eq_int,
    frozen,
    hash,
    from_py_object,
    module = "nettls_py",
    name = "Kem"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kem {
    XWing,
    X25519,
}

impl From<Kem> for krypto::hpke::Kem {
    fn from(k: Kem) -> Self {
        match k {
            Kem::XWing => krypto::hpke::Kem::XWing,
            Kem::X25519 => krypto::hpke::Kem::X25519,
        }
    }
}

/// The submodule `nettls_py.<name>`: an attribute of the parent, and importable.
fn submodule<'py>(
    parent: &Bound<'py, PyModule>,
    name: &str,
    fill: impl FnOnce(&Bound<'py, PyModule>) -> PyResult<()>,
) -> PyResult<()> {
    let py = parent.py();
    let full = format!("nettls_py.{name}");
    let m = PyModule::new(py, &full)?;
    fill(&m)?;
    parent.add(name, &m)?;
    py.import("sys")?.getattr("modules")?.set_item(&full, &m)?;
    Ok(())
}

#[pymodule]
fn nettls_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("VERSION", nettls::VERSION)?;
    m.add("__version__", nettls::VERSION)?;
    m.add_class::<Alg>()?;
    m.add_class::<Kem>()?;

    // The root re-exports, as `src/lib.rs` has them.
    error::register(m)?;
    material::register_root(m)?;
    pin::register(m)?;
    provider::register(m)?;
    m.add_class::<resolver::RotatingResolver>()?;
    m.add_class::<transport::BrowserSupport>()?;
    m.add_class::<transport::TransportCipher>()?;
    m.add_class::<transport::TransportGroup>()?;
    m.add_class::<transport::TransportPolicy>()?;
    m.add_class::<transport::TransportVersion>()?;

    submodule(m, "aegis", aegis::register)?;
    submodule(m, "announcement", announcement::register)?;
    submodule(m, "announcer", announcer::register)?;
    submodule(m, "approval", approval::register)?;
    submodule(m, "canonical", canonical::register)?;
    submodule(m, "capability", capability::register)?;
    submodule(m, "envelope", envelope::register)?;
    submodule(m, "error", error::register)?;
    submodule(m, "generations", generations::register)?;
    submodule(m, "keychange", keychange::register)?;
    submodule(m, "lockbox", lockbox::register)?;
    submodule(m, "material", material::register)?;
    submodule(m, "pem", pem::register)?;
    submodule(m, "pin", pin::register)?;
    submodule(m, "provider", provider::register)?;
    submodule(m, "resolver", resolver::register)?;
    submodule(m, "signature", signature::register)?;
    submodule(m, "status", status::register)?;
    submodule(m, "stream", stream::register)?;
    submodule(m, "transport", transport::register)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::lock_unpoisoned;

    #[test]
    fn a_poisoned_lock_gives_an_error_and_not_its_state() {
        let m = Arc::new(Mutex::new(7u8));
        assert_eq!(*lock_unpoisoned(&m).unwrap(), 7);

        let held = Arc::clone(&m);
        let _ = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            panic!("poison the lock");
        })
        .join();

        let err = lock_unpoisoned(&m).unwrap_err();
        assert!(
            matches!(&err, nettls::TlsError::LockPoisoned(what) if what == "this object's lock"),
            "{err:?}"
        );
    }
}
