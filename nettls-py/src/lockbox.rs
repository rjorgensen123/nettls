// SPDX-License-Identifier: MIT OR Apache-2.0
//! `nettls::lockbox`: a password lock for files at rest (§8.4). Argon2 runs
//! without the GIL.
//!
//! Each call checks the password's length, then the plaintext's size or the
//! locked file's length, its header and the header of the krypto blob after
//! the salt with nettls's own check, before it holds the password in locked
//! memory, so such an input is refused as from Rust also when locked memory
//! cannot be had (0.12.0).

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyModule};

use crate::{Alg, Bytes, bytes, check_password_len, err, hold_str, reveal};

#[pyfunction]
fn lock(py: Python<'_>, password: &str, plaintext: &[u8]) -> PyResult<Bytes> {
    check_password_len(password, "the password")?;
    nettls::lockbox::check_plaintext(plaintext).map_err(err)?;
    let pw = hold_str(password, "the password")?;
    py.detach(|| nettls::lockbox::lock(&pw, plaintext))
        .map(bytes)
        .map_err(err)
}

#[pyfunction]
fn lock_with(py: Python<'_>, password: &str, plaintext: &[u8], alg: Alg) -> PyResult<Bytes> {
    check_password_len(password, "the password")?;
    nettls::lockbox::check_plaintext(plaintext).map_err(err)?;
    let pw = hold_str(password, "the password")?;
    py.detach(|| nettls::lockbox::lock_with(&pw, plaintext, alg.into()))
        .map(bytes)
        .map_err(err)
}

/// The plaintext comes back as `bytes`: a copy Python holds, neither locked
/// nor wiped.
#[pyfunction]
fn unlock<'py>(py: Python<'py>, password: &str, file: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    check_password_len(password, "the password")?;
    nettls::lockbox::check_locked_file(file).map_err(err)?;
    let pw = hold_str(password, "the password")?;
    py.detach(|| nettls::lockbox::unlock(&pw, file))
        .map(|s| reveal(py, &s))
        .map_err(err)
}

pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(lock, m)?)?;
    m.add_function(wrap_pyfunction!(lock_with, m)?)?;
    m.add_function(wrap_pyfunction!(unlock, m)?)?;
    Ok(())
}
