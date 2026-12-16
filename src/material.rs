// SPDX-License-Identifier: MIT OR Apache-2.0
//! Certificate + key: where it comes from, and what we can say about it.

use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use x509_parser::prelude::FromDer;
use zeroize::Zeroizing;

use crate::error::{TlsError, to_hex};
use crate::files::{self, Target, Whose};
use crate::pem;
use crate::provider::provider;
use crate::transport::TransportPolicy;
use krypto::sha256;

/// The file names `CertSource::auto` and [`TlsMaterial::save_pem`] use.
pub const CERT_FILE: &str = "cert.pem";
/// The file name for the private key.
pub const KEY_FILE: &str = "key.pem";

/// Upper bound on the lifetime of self-generated certificates.
///
/// Safari and Chrome reject certificates with a lifetime longer than 398
/// days — self-signed included. We cap it at 397 for margin. If the consumer
/// asks for more, that is an error we should report at generation time, not a
/// surprise in the browser months later.
pub const MAX_VALID_DAYS: u32 = 397;

/// The most bytes nettls reads or takes for a certificate or a key: a
/// certificate or key file, PEM given to [`CertSource::pem`], the DER given to
/// [`cert_fingerprint_sha256`], and a certificate given as DER to be parsed
/// *(0.12.0)*.
pub(crate) const MAX_MATERIAL_LEN: usize = 1024 * 1024;

/// The most names [`SelfSignedParams::sans`] may hold when a certificate is
/// generated *(0.12.0)*.
const MAX_SANS: usize = 100;

/// Where the material came from. Pure information for the consumer — in
/// particular [`CertOrigin::Ephemeral`], which the consumer **should log as a
/// warning**.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertOrigin {
    /// Loaded from PEM files on disk.
    Files,
    /// Loaded from PEM bytes the consumer had in memory (e.g. an upload).
    Pem,
    /// Freshly generated self-signed: by `self_signed`, or by `auto` when the
    /// directory held no identity. `auto` writes it there, so the fingerprint
    /// survives a restart.
    Generated,
    /// Valid certificate found in the `auto` directory and reused. No new
    /// browser warning for the operator.
    Reused,
    /// **Expired (or not yet valid) certificate found in the `auto`
    /// directory — and deliberately KEPT.** The service comes up and works;
    /// clients will complain about the date.
    ///
    /// An operator may choose to run the whole service on these generated
    /// certificates and approve them. When they expire, the service must still
    /// work, and the warning must be impossible to overlook.
    ///
    /// We therefore do **not** replace the certificate automatically: a new
    /// certificate has a new fingerprint, and that would silently break every
    /// pinned pairing — the operator would see an inexplicable 502 instead of
    /// a date error she can act on. Regeneration must be a **deliberate
    /// action**. The consumer **MUST** log this very clearly.
    ReusedExpired,
    /// Freshly generated self-signed whose save failed, for any reason. When
    /// the certificate was not put in place, the next start generates another,
    /// with a new fingerprint, and so does every start while the save keeps
    /// failing: pinning does not work across those restarts, and the operator
    /// gets a new browser warning each time. When it was put in place, the
    /// pair is settled and reused at the next start. The consumer should log
    /// this clearly.
    Ephemeral,
}

/// The kind of key in a certificate *(0.12.0)*: what [`SelfSignedParams::key`]
/// asks a generated certificate to carry, and what [`KeyKind::of_certificate`]
/// reads from one.
///
/// An ML-DSA-65 certificate is served in TLS 1.3 only, and only to a peer that
/// offers ML-DSA-65 among its signature schemes. A server that browsers reach,
/// and one whose transport policy allows TLS 1.2, names ECDSA P-256.
///
/// The announcement is signed with the certificates' keys, each in its own
/// kind, so a chain moves from one kind to the other by ordinary rotations
/// *(0.12.0)*.
///
/// The kinds are ordered from older to newer, in the order they are declared:
/// `EcdsaP256 < MlDsa65` *(0.12.0)*. A rotation only moves forward in that
/// order: the new certificate's kind is never older than the current
/// certificate's, so a chain that has reached a kind stays on it or moves to a
/// newer one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum KeyKind {
    /// ECDSA on the curve P-256: an `id-ecPublicKey` key on `prime256v1`.
    EcdsaP256,
    /// ML-DSA-65 (FIPS 204) alone, as RFC 9881 puts it in a certificate: an
    /// `id-ml-dsa-65` key of 1952 bytes. A key nettls generates is PKCS#8 in
    /// the seed form. The default.
    MlDsa65,
}

impl fmt::Display for KeyKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyKind::EcdsaP256 => "ECDSA P-256",
            KeyKind::MlDsa65 => "ML-DSA-65",
        })
    }
}

/// `id-ecPublicKey` (1.2.840.10045.2.1), the key type of an EC key.
pub(crate) const ID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
/// `id-ml-dsa-65` (2.16.840.1.101.3.4.3.18), the key type of an ML-DSA-65 key.
pub(crate) const ID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";

impl KeyKind {
    /// The kind of the key in the X.509 certificate `cert_der` *(0.12.0)*:
    /// `Some(EcdsaP256)` for a key that
    /// [`p256_public_key`](crate::signature::p256_public_key) takes, an
    /// `id-ecPublicKey` key on the curve P-256; `Some(MlDsa65)` for an
    /// `id-ml-dsa-65` key as RFC 9881 writes it: no parameters, no unused bits
    /// in the key's BIT STRING, and a key of 1952 bytes; `None` for any other
    /// key, also an `id-ml-dsa-65` key that breaks one of those three rules.
    ///
    /// The bytes must be exactly one certificate: bytes that do not parse, and
    /// bytes after the certificate, are [`TlsError::Certificate`], and more
    /// than 1 MiB is [`TlsError::Params`], refused before it is parsed.
    pub fn of_certificate(cert_der: &[u8]) -> Result<Option<KeyKind>, TlsError> {
        let cert = read_certificate(cert_der)?;
        let spki = cert.public_key();
        match spki.algorithm.algorithm.to_id_string().as_str() {
            ID_EC_PUBLIC_KEY => match crate::signature::p256_public_key(cert_der) {
                Ok(_) => Ok(Some(KeyKind::EcdsaP256)),
                // The certificate was read above, so a refusal is about the
                // key: another curve, unused bits, or not a P-256 point.
                Err(TlsError::ProofInvalid(_)) => Ok(None),
                Err(e) => Err(e),
            },
            ID_ML_DSA_65 => match crate::signature::mldsa65_public_key(cert_der) {
                Ok(_) => Ok(Some(KeyKind::MlDsa65)),
                // The certificate was read above, so a refusal is about the
                // key: one of the three rules of RFC 9881 is broken.
                Err(TlsError::ProofInvalid(_)) => Ok(None),
                Err(e) => Err(e),
            },
            _ => Ok(None),
        }
    }
}

/// Parameters for a self-generated certificate.
#[derive(Debug, Clone)]
pub struct SelfSignedParams {
    /// CN in the subject. Cosmetic for modern browsers (they read the SAN,
    /// not the CN), but it is what the operator sees in the certificate viewer.
    pub common_name: String,
    /// SAN list: DNS names **and** IP addresses. Strings that parse as an
    /// IP address automatically become IP SANs, the rest become DNS SANs.
    /// At most 100 names *(0.12.0)*.
    ///
    /// **Without an IP SAN, `https://<ip>:8080` fails** with
    /// `ERR_CERT_COMMON_NAME_INVALID`, which is considerably harder for the
    /// operator to click past than an ordinary self-signed warning. Include
    /// everything the operators actually type into the address bar.
    pub sans: Vec<String>,
    /// Lifetime in days. Must be `1..=`[`MAX_VALID_DAYS`].
    pub valid_days: u32,
    /// The kind of key the certificate carries *(0.12.0)*;
    /// [`KeyKind::MlDsa65`] unless set. A certificate that browsers, or peers
    /// on TLS 1.2, must accept names [`KeyKind::EcdsaP256`].
    pub key: KeyKind,
}

impl Default for SelfSignedParams {
    fn default() -> Self {
        Self {
            common_name: "nettls self-signed".to_string(),
            sans: vec!["localhost".to_string(), "127.0.0.1".to_string()],
            valid_days: 365,
            key: KeyKind::MlDsa65,
        }
    }
}

impl SelfSignedParams {
    /// Builds parameters with CN and SAN list; lifetime 365 days, an
    /// ML-DSA-65 key *(0.12.0)*.
    pub fn new(
        common_name: impl Into<String>,
        sans: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            common_name: common_name.into(),
            sans: sans.into_iter().map(Into::into).collect(),
            valid_days: 365,
            key: KeyKind::MlDsa65,
        }
    }

    /// Sets the lifetime.
    pub fn valid_days(mut self, days: u32) -> Self {
        self.valid_days = days;
        self
    }

    /// Sets the kind of key *(0.12.0)*.
    pub fn key(mut self, key: KeyKind) -> Self {
        self.key = key;
        self
    }
}

#[derive(Clone)]
enum Kind {
    Files {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    Pem {
        cert_pem: Vec<u8>,
        /// The consumer's bytes, as handed in — wiped on drop, not locked.
        /// `load` parses the key from them (see `secret.rs`).
        key_pem: Zeroizing<Vec<u8>>,
    },
    SelfSigned(SelfSignedParams),
    Auto {
        dir: PathBuf,
        params: SelfSignedParams,
    },
}

/// Where the certificate comes from.
///
/// Construct with [`CertSource::files`], [`CertSource::pem`],
/// [`CertSource::self_signed`] or [`CertSource::auto`], and pass to
/// [`TlsMaterial::load`].
#[derive(Clone)]
pub struct CertSource {
    kind: Kind,
}

impl fmt::Debug for CertSource {
    /// Deliberately redacted: the `Pem` variant carries the private key, and
    /// a `{:?}` in a log line is enough to leak it (the redaction rule (never secret contents in Debug/Display)).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            Kind::Files {
                cert_path,
                key_path,
            } => f
                .debug_struct("CertSource::Files")
                .field("cert_path", cert_path)
                .field("key_path", key_path)
                .finish(),
            Kind::Pem { cert_pem, key_pem } => f
                .debug_struct("CertSource::Pem")
                .field("cert_pem", &format_args!("[{} bytes]", cert_pem.len()))
                .field(
                    "key_pem",
                    &format_args!("[REDACTED], len={}", key_pem.len()),
                )
                .finish(),
            Kind::SelfSigned(p) => f.debug_tuple("CertSource::SelfSigned").field(p).finish(),
            Kind::Auto { dir, params } => f
                .debug_struct("CertSource::Auto")
                .field("dir", dir)
                .field("params", params)
                .finish(),
        }
    }
}

impl CertSource {
    /// Read cert chain and private key from two PEM files.
    ///
    /// The leaf certificate must come **first** in the chain file. rustls does
    /// not build the chain itself — with the intermediate missing, some
    /// clients fail and others don't, which is the classic "works on my
    /// machine" trap.
    ///
    /// Each file is at most 1 MiB: a longer one is [`TlsError::Io`] at
    /// [`TlsMaterial::load`], refused before it is read, and a file that grows
    /// past 1 MiB while it is read is refused too *(0.12.0)*. A path may be a
    /// symbolic link, but what it leads to must be a regular file: a named
    /// pipe, a device or a directory is [`TlsError::Io`] saying what it is,
    /// refused before it is opened *(0.12.0)*.
    pub fn files(cert_path: impl Into<PathBuf>, key_path: impl Into<PathBuf>) -> Self {
        Self {
            kind: Kind::Files {
                cert_path: cert_path.into(),
                key_path: key_path.into(),
            },
        }
    }

    /// Same as [`CertSource::files`], but from PEM the consumer has in
    /// memory — e.g. a certificate the operator just uploaded.
    ///
    /// Validate **before** anything is written to disk: `TlsMaterial::load`
    /// checks in memory that the chain is not empty, that the provider accepts
    /// the key type and that the key belongs to the leaf certificate, and
    /// [`TlsMaterial::save_pem`] is called only once those checks have passed.
    /// A rejected certificate must never be able to replace a working one.
    /// `load` does not compare the validity dates with the clock, so an expired
    /// certificate loads: [`TlsMaterial::is_valid_now`] and
    /// [`TlsMaterial::days_until_expiry`] are the calls for the dates.
    ///
    /// The certificate PEM and the key PEM are each at most 1 MiB: a longer
    /// one is [`TlsError::Params`] at `load`, refused before it is parsed
    /// *(0.12.0)*.
    pub fn pem(cert_pem: impl Into<Vec<u8>>, key_pem: impl Into<Vec<u8>>) -> Self {
        Self {
            kind: Kind::Pem {
                cert_pem: cert_pem.into(),
                key_pem: Zeroizing::new(key_pem.into()),
            },
        }
    }

    /// Generate a new self-signed certificate in memory. Writes nothing.
    ///
    /// The fingerprint changes on every generation. For a service that gets
    /// restarted, you almost always want [`CertSource::auto`] instead.
    pub fn self_signed(params: SelfSignedParams) -> Self {
        Self {
            kind: Kind::SelfSigned(params),
        }
    }

    /// Load the identity stored in `dir`; generate and save a new one only if
    /// none is stored there.
    ///
    /// This is the variant services should use. The point is that the
    /// fingerprint is stable across restarts: without that, the operator gets
    /// a new browser warning every time, and warnings you learn to stop
    /// reading don't work the day there is a real MITM.
    ///
    /// The identity is the pair `cert.pem` + `key.pem`; one is worthless
    /// without the other. Both there: loaded and reused, also when expired
    /// ([`CertOrigin::ReusedExpired`]). Neither there: a new pair. Anything
    /// else is an error that names the directory, and the files are left
    /// untouched *(0.10.0)*.
    ///
    /// What an interrupted save left in the directory is settled before the
    /// pair is looked at *(0.12.0)*: temp files from a save that put nothing in
    /// place are removed, and a key left between the two renames is put in
    /// place if it belongs to the certificate there. A key left there that does
    /// not belong to it, or has no certificate beside it, is an error that names
    /// it, and it is left untouched: it may be the only copy of a key. A temp
    /// file that cannot be read or removed is an error that names it. What was
    /// done is listed by [`TlsMaterial::repaired`]; when the load fails after
    /// it has repaired something, the error ends with "; before this, " and
    /// those sentences, and keeps its class.
    ///
    /// `cert.pem` and `key.pem` in `dir` are nettls' own files: each must be a
    /// regular file, not a symbolic link or anything else, and is refused with
    /// [`TlsError::Io`] when it is not *(0.12.0)*.
    ///
    /// If the generated pair cannot be saved, for any reason, the certificate
    /// is used from memory and [`TlsMaterial::origin`] becomes
    /// [`CertOrigin::Ephemeral`]. The consumer **should log a warning** in
    /// that case.
    pub fn auto(dir: impl Into<PathBuf>, params: SelfSignedParams) -> Self {
        Self {
            kind: Kind::Auto {
                dir: dir.into(),
                params,
            },
        }
    }
}

/// A validated certificate with its private key.
///
/// The construction is the validation itself: a `TlsMaterial` that exists has
/// a non-empty chain, a key the provider accepts, and a key that provably
/// belongs to the leaf certificate.
pub struct TlsMaterial {
    chain: Vec<CertificateDer<'static>>,
    /// rustls' type, because rustls needs it — wiped on drop, but ordinary
    /// heap. The honest limit is written down in `secret.rs`.
    key: Zeroizing<PrivateKeyDer<'static>>,
    origin: CertOrigin,
    fingerprint: String,
    not_before: i64,
    not_after: i64,
    sans: Vec<String>,
    subject: String,
    /// What the load repaired in the directory, one sentence each.
    repaired: Vec<String>,
}

impl fmt::Debug for TlsMaterial {
    /// The key is **never** included. Everything else here is public
    /// information any TLS client gets to see in the handshake anyway.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsMaterial")
            .field("origin", &self.origin)
            .field("subject", &self.subject)
            .field("sans", &self.sans)
            .field("fingerprint_sha256", &self.fingerprint)
            .field("not_after", &self.not_after)
            .field("chain_len", &self.chain.len())
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl TlsMaterial {
    /// Fetches, validates and (for `auto`) possibly generates and saves.
    ///
    /// A leaf certificate whose SAN extension cannot be read, or that has a
    /// control character in its subject or in a name in its SAN list, is
    /// refused with [`TlsError::Certificate`] *(0.12.0)*.
    pub fn load(src: &CertSource) -> Result<Self, TlsError> {
        match &src.kind {
            Kind::Files {
                cert_path,
                key_path,
            } => {
                let cert_pem = files::read(
                    cert_path,
                    "the certificate file",
                    MAX_MATERIAL_LEN,
                    Whose::Caller,
                )?
                .ok_or_else(|| files::missing(cert_path))?;
                // Straight into locked memory, through a buffer that is never
                // reallocated and is wiped.
                let key_pem =
                    files::read_secret(key_path, "the key file", MAX_MATERIAL_LEN, Whose::Caller)?
                        .ok_or_else(|| files::missing(key_path))?;
                key_pem
                    .expose(|k| Self::from_pem(&cert_pem, k, CertOrigin::Files))
                    .map_err(|e| in_pair(e, cert_path, key_path))
            }
            Kind::Pem { cert_pem, key_pem } => Self::from_pem(cert_pem, key_pem, CertOrigin::Pem),
            Kind::SelfSigned(params) => {
                let (chain, key) = generate(params)?;
                Self::from_der(chain, key, CertOrigin::Generated)
            }
            Kind::Auto { dir, params } => Self::load_auto(dir, params),
        }
    }

    /// [`CertSource::auto`]. What was repaired in `dir` is kept for
    /// [`TlsMaterial::repaired`], and is added to the error when the load
    /// fails after it *(0.12.0)*.
    fn load_auto(dir: &Path, params: &SelfSignedParams) -> Result<Self, TlsError> {
        let mut repaired = Vec::new();
        match Self::settle_and_load_auto(dir, params, &mut repaired) {
            Ok(mut m) => {
                m.repaired = repaired;
                Ok(m)
            }
            Err(e) => Err(files::after_repairs(e, &repaired)),
        }
    }

    /// [`TlsMaterial::load_auto`], with what was repaired added to `repaired`.
    fn settle_and_load_auto(
        dir: &Path,
        params: &SelfSignedParams,
        repaired: &mut Vec<String>,
    ) -> Result<Self, TlsError> {
        settle_interrupted_save(dir, repaired)?;
        match load_own_pair(dir) {
            Ok(None) => {}
            Ok(Some(mut m)) => {
                // Valid → reuse. Expired → reuse ANYWAY, but mark it.
                //
                // We deliberately do NOT replace the certificate automatically on
                // expiry: a new certificate has a new fingerprint, and would have
                // silently broken every pinned pairing. The operator would then see
                // an inexplicable 502 instead of a date error she can act on.
                // Regenerating is a deliberate action — see `CertOrigin::ReusedExpired`.
                m.origin = if m.is_valid_now() {
                    CertOrigin::Reused
                } else {
                    CertOrigin::ReusedExpired
                };
                return Ok(m);
            }
            // The pair is one identity: a fault in either is reported, never
            // replaced (0.10.0).
            Err(e) => return Err(left_untouched(e, dir)),
        }

        let (chain, key) = generate(params)?;
        let mut m = Self::from_der(chain, key, CertOrigin::Generated)?;
        if m.save_pem(dir).is_err() {
            // The save failed. The service must still come up with TLS — but the
            // consumer has to know that the fingerprint may not survive a restart.
            m.origin = CertOrigin::Ephemeral;
        }
        Ok(m)
    }

    /// Parses the chain and the key. Either PEM over [`MAX_MATERIAL_LEN`] is
    /// [`TlsError::Params`], refused before it is parsed *(0.12.0)*.
    pub(crate) fn from_pem(
        cert_pem: &[u8],
        key_pem: &[u8],
        origin: CertOrigin,
    ) -> Result<Self, TlsError> {
        use rustls_pki_types::pem::PemObject;
        for (what, len) in [
            ("the certificate PEM", cert_pem.len()),
            ("the key PEM", key_pem.len()),
        ] {
            if len > MAX_MATERIAL_LEN {
                return Err(TlsError::Params(format!(
                    "{what} is {len} bytes, over the bound of {MAX_MATERIAL_LEN} bytes; it was not \
                     parsed"
                )));
            }
        }
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<_, _>>()
            .map_err(|e| {
                TlsError::Pem(format!(
                    "could not read CERTIFICATE blocks: {}",
                    pem::read_fault(&e)
                ))
            })?;
        if chain.is_empty() {
            return Err(TlsError::Pem(
                "found no CERTIFICATE block — is this a PEM file, and is the leaf certificate first?"
                    .to_string(),
            ));
        }

        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| {
            TlsError::Pem(format!(
                "could not read private key (expected PRIVATE KEY, RSA PRIVATE KEY or EC PRIVATE KEY): {}",
                pem::read_fault(&e)
            ))
        })?;

        Self::from_der(chain, key, origin)
    }

    fn from_der(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        origin: CertOrigin,
    ) -> Result<Self, TlsError> {
        // Under a guaranteed wipe from the first line (0.12.0): the key is
        // then wiped on every way out, also when a check below refuses the
        // pair.
        let key = Zeroizing::new(key);
        // This call IS the cross-check "does the key belong to the
        // certificate" — and at the same time "does the provider support the
        // key type". A wrong pair gives `InconsistentKeys(KeyMismatch)`. No
        // separate check needed.
        rustls::sign::CertifiedKey::from_der(chain.clone(), key.clone_key(), &provider())
            .map_err(|e| pair_refused(e, chain.first()))?;

        let leaf = chain.first().ok_or_else(no_certificate)?;
        let fingerprint = to_hex("the certificate fingerprint", &sha256(leaf.as_ref()))?;
        let (not_before, not_after, sans, subject) = inspect(leaf)?;

        Ok(Self {
            chain,
            key,
            origin,
            fingerprint,
            not_before,
            not_after,
            sans,
            subject,
            repaired: Vec::new(),
        })
    }

    /// SHA-256 of the leaf certificate's DER, lowercase hexadecimal without
    /// separators. **This is the value clients pin.**
    ///
    /// Same value as `openssl x509 -noout -fingerprint -sha256` (without the
    /// colons).
    pub fn fingerprint_sha256(&self) -> String {
        self.fingerprint.clone()
    }

    /// `notAfter` as unix time — for expiry warnings and `/status`.
    ///
    /// Returns `Option` because the API must tolerate one day meeting a
    /// certificate we cannot get a sensible time out of; in practice it is
    /// always `Some` for anything that made it through [`TlsMaterial::load`].
    pub fn not_after(&self) -> Option<i64> {
        Some(self.not_after)
    }

    /// `notBefore` as unix time.
    pub fn not_before(&self) -> Option<i64> {
        Some(self.not_before)
    }

    /// Days until expiry, rounded down: negative from the first second after
    /// expiry *(0.11.0; it rounded towards zero, so the first day after expiry
    /// read 0)*.
    ///
    /// The consumer should `warn!` below 30 days and `error!` below 7 — the
    /// crate does not log by itself.
    pub fn days_until_expiry(&self) -> i64 {
        (self.not_after - now_unix()).div_euclid(86_400)
    }

    /// Is the certificate within its validity window right now?
    pub fn is_valid_now(&self) -> bool {
        let now = now_unix();
        now >= self.not_before && now <= self.not_after
    }

    /// The SAN list, as it appears in the certificate (DNS names and IPs as
    /// text).
    pub fn sans(&self) -> &[String] {
        &self.sans
    }

    /// The subject DN as text — what the operator sees in the browser's
    /// certificate viewer.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Where the material came from. See in particular [`CertOrigin::Ephemeral`].
    pub fn origin(&self) -> CertOrigin {
        self.origin
    }

    /// What loading the material repaired in its directory, one plain
    /// sentence each with the path: what was done, and why it was the only
    /// right answer *(0.12.0)*. Only [`CertSource::auto`] repairs anything,
    /// when it settles what an interrupted save left; empty otherwise, and
    /// when nothing was left. A load that fails after it has repaired
    /// something says so in its error.
    pub fn repaired(&self) -> &[String] {
        &self.repaired
    }

    /// The cert chain in DER, leaf first.
    pub fn cert_chain(&self) -> &[CertificateDer<'static>] {
        &self.chain
    }

    /// The kind of the key in the leaf certificate, as
    /// [`KeyKind::of_certificate`] reads it *(0.12.0)*: `None` for a key of
    /// another kind, such as RSA.
    pub fn key_kind(&self) -> Result<Option<KeyKind>, TlsError> {
        KeyKind::of_certificate(self.leaf_der()?)
    }

    /// The leaf certificate's DER *(0.12.0)*. A `TlsMaterial` always has
    /// one, since a chain without it is refused when the material is made;
    /// this access says so with [`TlsError::Certificate`] rather than panic.
    pub(crate) fn leaf_der(&self) -> Result<&[u8], TlsError> {
        self.chain
            .first()
            .map(|c| c.as_ref())
            .ok_or_else(no_certificate)
    }

    /// Chain + key as rustls' `CertifiedKey`.
    ///
    /// Used by [`crate::RotatingResolver`] to swap certificates without a
    /// restart. The call is also the cross-check "does the key belong to the
    /// certificate" — the same one as in [`TlsMaterial::load`], repeated here
    /// because a swap must never be able to install something inconsistent.
    pub fn certified_key(&self) -> Result<Arc<rustls::sign::CertifiedKey>, TlsError> {
        rustls::sign::CertifiedKey::from_der(self.chain.clone(), self.key.clone_key(), &provider())
            .map(Arc::new)
            .map_err(|e| pair_refused(e, self.chain.first()))
    }

    /// The identity anchor as PKCS#8 — for the anchor of
    /// [`Announcer::new`](crate::announcer::Announcer::new). **Public since 0.8.1.**
    ///
    /// This is the ONE documented place the key CROSSES from the TLS domain
    /// into the §6 domain: the announcer signs announcements with the same
    /// identity the server serves. The first consumer to adopt §6 used the
    /// hidden test helper for this in production — the function did
    /// the right thing; the name and visibility lied. Now the crossing has a
    /// name. It is still not a general key-export: the output is PKCS#8 for
    /// the anchor construction, nothing else.
    ///
    /// **0.8.3:** the key is returned in locked memory (`krypto::SecretBuf`),
    /// never as a `Vec<u8>`. It is `Debug`-redacted, wiped on drop, and read
    /// only through `expose` — the secret-types rule applied to our own
    /// crossing.
    ///
    /// A key in PKCS#8 is passed through whatever its kind, an ML-DSA-65 key
    /// too *(0.12.0)*. [`Announcer::prepare`](crate::announcer::Announcer::prepare)
    /// signs with an ECDSA P-256 key or an ML-DSA-65 key in the seed form, each
    /// in its own kind, and refuses another with [`TlsError::Sign`]
    /// *(0.12.0)*.
    pub fn anchor_pkcs8(&self) -> Result<krypto::SecretBuf, TlsError> {
        let der = self.leaf_der()?.to_vec();
        crate::pkcs8::pkcs8_p256(self.key_der(), &der)
    }

    /// The private key in DER. **Crate-internal only** — the key must not
    /// leave `TlsMaterial`; it is meant to be used in here (the secret-types rule (secrets cross APIs only as krypto types)).
    pub(crate) fn key_der(&self) -> &PrivateKeyDer<'static> {
        &self.key
    }

    /// Checks that the PKCS#8 key `pkcs8` is the private key of the
    /// certificate `cert_der` by building the pair as every pair nettls loads
    /// is built, with [`TlsMaterial::from_der`], and dropping it *(0.12.0)*:
    /// a key that is not the certificate's is [`TlsError::KeyMismatch`], a
    /// certificate rustls cannot use [`TlsError::Certificate`], and a key the
    /// provider cannot load [`TlsError::Pem`]. For the check the key is copied
    /// into rustls' type, ordinary memory that is wiped when the pair is
    /// dropped, as for every pair nettls loads.
    pub(crate) fn require_key_of_certificate(
        cert_der: &[u8],
        pkcs8: &krypto::SecretBuf,
    ) -> Result<(), TlsError> {
        let key = pkcs8.expose(|k| PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(k.to_vec())));
        Self::from_der(
            vec![CertificateDer::from(cert_der.to_vec())],
            key,
            CertOrigin::Pem,
        )
        .map(|_| ())
    }

    /// `ServerConfig` with ALPN `h2, http/1.1` and the default transport
    /// policy: **TLS 1.3, X25519MLKEM768 and AES-256-GCM, each alone**
    /// ([`TransportPolicy`]) *(0.12.0)*.
    ///
    /// **The cipher is the consumer's choice, not rustls' list** (SPEC-nettls
    /// §6.0b, decided 2026-09-04). The default offers one AEAD, the one every
    /// peer speaks — browsers included, since 2014. To offer
    /// more, or something else, use [`TlsMaterial::server_config_with`]. Up to
    /// 0.8.2 this was ring's full list (nine suites, AES-128 included).
    ///
    /// The default is made for another nettls end: a peer without TLS 1.3 or
    /// without the hybrid, such as an older browser, is refused. A server that
    /// also answers such peers gives [`TlsMaterial::server_config_with`] a
    /// policy that allows them: `Normal` or `Legacy` from
    /// [`TransportPolicy::browsers`], or lists of its own from
    /// [`TransportPolicy::exactly`] *(0.12.0)*.
    ///
    /// [`TransportPolicy`]: crate::transport::TransportPolicy
    pub fn server_config(&self) -> Result<Arc<ServerConfig>, TlsError> {
        self.server_config_with_alpn(&[b"h2".to_vec(), b"http/1.1".to_vec()])
    }

    /// Like [`TlsMaterial::server_config`], but with a custom ALPN list.
    ///
    /// Pass an empty list to turn ALPN off. To serve HTTP/1.1 without h2, use
    /// `&[b"http/1.1".to_vec()]` — but always keep `http/1.1` in the list if
    /// browsers are to reach the service.
    ///
    /// The list is checked as [`TlsMaterial::server_config_with`] checks it.
    pub fn server_config_with_alpn(&self, alpn: &[Vec<u8>]) -> Result<Arc<ServerConfig>, TlsError> {
        self.server_config_with(alpn, &TransportPolicy::default())
    }

    /// Like [`TlsMaterial::server_config_with_alpn`], with an explicit
    /// [`TransportPolicy`] (0.8.3).
    ///
    /// The ALPN list holds at most 16 entries of 1 to 255 bytes each; any
    /// other list is [`TlsError::Params`] *(0.12.0)*.
    ///
    /// The config offers no session resumption: no TLS 1.3 session tickets,
    /// and no session kept for resuming. Under a policy from
    /// [`TransportPolicy::browsers`] it leaves session resumption as rustls
    /// sets it *(0.12.0)*.
    pub fn server_config_with(
        &self,
        alpn: &[Vec<u8>],
        transport: &TransportPolicy,
    ) -> Result<Arc<ServerConfig>, TlsError> {
        crate::transport::check_alpn(alpn)?;
        // `builder_with_provider`, NEVER `builder()`: that keeps the provider
        // choice local and explicit instead of depending on process-global
        // state that a transitive dependency may have broken.
        let mut cfg = ServerConfig::builder_with_provider(transport.provider()?)
            .with_protocol_versions(&transport.protocol_versions())
            .map_err(|e| TlsError::Rustls(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(self.chain.clone(), self.key.clone_key())
            .map_err(|e| TlsError::Rustls(e.to_string()))?;
        cfg.alpn_protocols = alpn.to_vec();
        // The consumer's order decides, not the peer's (SPEC-nettls §6.0b,
        // rule 3). rustls' default is to honour the CLIENT's preference.
        cfg.ignore_client_order = true;
        transport.set_server_resumption(&mut cfg);
        Ok(Arc::new(cfg))
    }

    /// Writes `cert.pem` (0644) and `key.pem` (0600) to `dir`, atomically.
    ///
    /// The directory is created 0700 if missing. Neither file is ever more open
    /// than its final mode.
    ///
    /// Both files are written to temp files beside them, and the directory is
    /// synced, before either is put in place: the certificate is renamed first
    /// and the directory synced, then
    /// the key is renamed and the directory synced again *(0.12.0)*. A failure
    /// before the first rename leaves the stored pair as it was. If the sync
    /// after the first rename or the key's rename fails, the new certificate is
    /// in place, its key is left in the temp file, and the error says so. What
    /// an earlier, interrupted save left in `dir` is settled first, by the rule
    /// of [`CertSource::auto`]. A symbolic link, or anything else that is not a
    /// regular file, where `cert.pem` or `key.pem` goes is refused with
    /// [`TlsError::Io`] *(0.12.0)*.
    ///
    /// A chain or a key whose PEM would be over 1 MiB, which the next load
    /// refuses, is [`TlsError::Params`], and nothing is written or changed on
    /// disk *(0.12.0)*.
    pub fn save_pem(&self, dir: &Path) -> Result<(), TlsError> {
        self.save_pair(dir, Setup::CreateDir)
    }

    /// [`TlsMaterial::save_pem`], which creates `dir` when `setup` says so;
    /// otherwise a `dir` that is not there is [`TlsError::Io`] naming it, and
    /// nothing is created *(0.12.0)*. The announcer saves through it, and
    /// creates its directory only when it sets the directory up.
    pub(crate) fn save_pair(&self, dir: &Path, setup: Setup) -> Result<(), TlsError> {
        // Both PEMs are built and checked before the directory or either file
        // is touched, so a failure here leaves the stored pair as it was.
        let (cert_pem, key_pem) = self.pem_pair()?;
        let (cert_path, key_path) = (dir.join(CERT_FILE), dir.join(KEY_FILE));
        files::check_fits(&cert_path, CHAIN, cert_pem.len(), MAX_MATERIAL_LEN)?;
        files::check_fits(&key_path, KEY, key_pem.len(), MAX_MATERIAL_LEN)?;
        if setup == Setup::CreateDir {
            files::make_dir(dir, Whose::Caller)?;
        }
        settle_interrupted_save(dir, &mut Vec::new())?;
        key_pem.expose(|k| {
            files::write_pair(
                Target {
                    path: &cert_path,
                    what: CHAIN,
                    bytes: &cert_pem,
                    mode: 0o644,
                },
                Target {
                    path: &key_path,
                    what: KEY,
                    bytes: k,
                    mode: 0o600,
                },
                MAX_MATERIAL_LEN,
            )
        })
    }

    /// The certificate chain and the private key as PEM, built in memory
    /// *(0.11.0)*: the key by `pem::encode_secret`, which holds its base64 in
    /// locked memory and moves its PEM there from one buffer of its final
    /// size, wiped as it is moved *(0.12.0)*. What `save_pem` writes, and what
    /// `Announcer` locks with a password without the key ever touching the
    /// disk in cleartext.
    pub(crate) fn pem_pair(&self) -> Result<(Vec<u8>, krypto::SecretBuf), TlsError> {
        let (label, der) = match &*self.key {
            PrivateKeyDer::Pkcs8(k) => ("PRIVATE KEY", k.secret_pkcs8_der()),
            PrivateKeyDer::Pkcs1(k) => ("RSA PRIVATE KEY", k.secret_pkcs1_der()),
            PrivateKeyDer::Sec1(k) => ("EC PRIVATE KEY", k.secret_sec1_der()),
            // `PrivateKeyDer` is #[non_exhaustive]; an unknown variant must
            // give an honest error, not a half-written key file.
            _ => {
                return Err(TlsError::Pem(
                    "unknown private key format — cannot be written as PEM".to_string(),
                ));
            }
        };
        // The base64 and the PEM form of the key are held in locked memory
        // (0.12.0).
        let key_pem = pem::encode_secret(label, der)?;

        let mut cert_pem = Vec::new();
        for c in &self.chain {
            cert_pem.extend_from_slice(&pem::encode("CERTIFICATE", c.as_ref())?);
        }
        Ok((cert_pem, key_pem))
    }
}

/// Whether a save may create the directory it writes to *(0.12.0)*: only the
/// operations that set a directory up do; a write into a directory that
/// vanished while it was in use finds it gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Setup {
    /// Create the directory, and any missing parent, when it is not there.
    CreateDir,
    /// The directory must be there.
    DirMustExist,
}

/// The [`TlsError::Certificate`] for a chain that holds no certificate.
fn no_certificate() -> TlsError {
    TlsError::Certificate("the chain holds no certificate".to_string())
}

/// How `save_pem` names the certificate chain and the key in its errors.
const CHAIN: &str = "the certificate chain";
/// How `save_pem` names the key in its errors.
const KEY: &str = "the key";

/// `e`, an error from parsing the pair read from `cert` and `key`, with both
/// paths added to its text; its class is kept. An error about memory is
/// returned as it is.
fn in_pair(e: TlsError, cert: &Path, key: &Path) -> TlsError {
    let at = |s: String| {
        format!(
            "{s}; the certificate was read from {} and the key from {}",
            cert.display(),
            key.display()
        )
    };
    match e {
        TlsError::Pem(s) => TlsError::Pem(at(s)),
        TlsError::Certificate(s) => TlsError::Certificate(at(s)),
        TlsError::KeyMismatch(s) => TlsError::KeyMismatch(at(s)),
        TlsError::Params(s) => TlsError::Params(at(s)),
        TlsError::Sign(s) => TlsError::Sign(at(s)),
        TlsError::Encode(s) => TlsError::Encode(at(s)),
        other => other,
    }
}

/// Loads the pair `cert.pem` + `key.pem` in `dir`, a directory nettls writes
/// to itself *(0.12.0)*. `None` when neither is there; one without the other is
/// [`TlsError::Io`] naming the missing one. Each must be a regular file of
/// nettls' own and is read with the bound of [`MAX_MATERIAL_LEN`], the key into
/// locked memory. A parse error names both files.
pub(crate) fn load_own_pair(dir: &Path) -> Result<Option<TlsMaterial>, TlsError> {
    let cert_path = dir.join(CERT_FILE);
    let key_path = dir.join(KEY_FILE);
    let cert = files::read(
        &cert_path,
        "the certificate file",
        MAX_MATERIAL_LEN,
        Whose::Own,
    )?;
    let key = files::read_secret(&key_path, "the key file", MAX_MATERIAL_LEN, Whose::Own)?;
    match (cert, key) {
        (None, None) => Ok(None),
        (Some(cert), Some(key)) => key
            .expose(|k| TlsMaterial::from_pem(&cert, k, CertOrigin::Files))
            .map(Some)
            .map_err(|e| in_pair(e, &cert_path, &key_path)),
        (cert, _) => {
            let (there, missing) = if cert.is_some() {
                (CERT_FILE, &key_path)
            } else {
                (KEY_FILE, &cert_path)
            };
            Err(TlsError::Io {
                path: Some(missing.clone()),
                detail: format!("it is missing while {there} is there, so the pair is incomplete"),
            })
        }
    }
}

/// Settles what an interrupted [`TlsMaterial::save_pem`] left in `dir`, by one
/// rule *(0.12.0)*, and adds what was done to `repaired`. A save writes
/// `cert.tmp` and `key.tmp` in full and syncs the directory, then renames the
/// certificate into place, then the key, and syncs the directory after each
/// rename, so what is left tells how far it came:
///
/// - No temp file: nothing was interrupted, and nothing is done.
/// - A temp certificate, with or without a temp key: the save stopped before
///   anything was put in place, so the stored pair is whole. The temp files are
///   removed.
/// - Only a temp key: the save stopped between the two renames, so the new
///   certificate is in place and its key is not. If the temp key belongs to the
///   certificate in place, by the check every load of a pair makes, it is
///   given mode 0600, synced and renamed into place, and the directory is
///   synced. If it
///   does not, or no certificate is in place, the save cannot explain it: it is
///   an error that names it, and it is left untouched, since it may be the only
///   copy of a key.
///
/// A temp entry that is a symbolic link is removed and never read through. A
/// temp entry that is not a regular file, or that cannot be read or removed, is
/// an error that names it, and so is a certificate in place that cannot be
/// read. A temp key, or a certificate in place, over 1 MiB is such an error
/// too, and is not read. Called before every save of the pair, by
/// [`CertSource::auto`] before it loads the pair, and by `Announcer::new` at
/// start.
pub(crate) fn settle_interrupted_save(
    dir: &Path,
    repaired: &mut Vec<String>,
) -> Result<(), TlsError> {
    let cert_path = dir.join(CERT_FILE);
    let key_path = dir.join(KEY_FILE);
    let cert_tmp = files::temp_path(&cert_path);
    let key_tmp = files::temp_path(&key_path);
    let cert_left = files::temp_file(&cert_tmp, repaired)?;
    let key_left = files::temp_file(&key_tmp, repaired)?;
    match (cert_left, key_left) {
        (None, None) => Ok(()),
        (Some(_), key_left) => {
            // The key first, so a crash in between cannot leave a lone temp key.
            if key_left.is_some() {
                files::remove_temp(&key_tmp)?;
            }
            files::remove_temp(&cert_tmp)?;
            let removed = if key_left.is_some() {
                format!("{} and {}", cert_tmp.display(), key_tmp.display())
            } else {
                cert_tmp.display().to_string()
            };
            // What is in place now is what was there before the save: a pair,
            // or nothing when it was the first save (0.12.0).
            let before = if files::exists(&cert_path)? {
                "the pair in place is the one from before that save"
            } else {
                "no pair was in place before that save, and none is now"
            };
            repaired.push(format!(
                "removed {removed}, left by a save of the pair that stopped before anything was \
                 put in place: {before}"
            ));
            Ok(())
        }
        (None, Some(seen)) => {
            let unexplained = |found: String| TlsError::Io {
                path: Some(key_tmp.clone()),
                detail: format!(
                    "{found}; an interrupted save cannot leave that, and it may be the only \
                     copy of a key, so nettls left it untouched; remove it to start"
                ),
            };
            let Some(cert) = files::read(
                &cert_path,
                "the certificate file",
                MAX_MATERIAL_LEN,
                Whose::Own,
            )?
            else {
                return Err(unexplained(format!(
                    "no certificate is in place beside it at {}, so it was not read",
                    cert_path.display()
                )));
            };
            let key = files::read_temp(
                &key_tmp,
                &seen,
                "the temp key file an interrupted save left",
                MAX_MATERIAL_LEN,
            )?;
            match key.expose(|k| TlsMaterial::from_pem(&cert, k, CertOrigin::Files)) {
                Ok(_) => {}
                Err(TlsError::KeyMismatch(_)) => {
                    return Err(unexplained(format!(
                        "it holds a key that does not belong to the certificate in {}",
                        cert_path.display()
                    )));
                }
                Err(e) => {
                    return Err(unexplained(format!(
                        "what it holds cannot be put in place beside the certificate in {}: {e}",
                        cert_path.display()
                    )));
                }
            }
            // A key is put in place for the owner only, whatever mode the temp
            // file was left with.
            files::place_temp(&key_tmp, &seen, &key_path, 0o600)?;
            repaired.push(format!(
                "put {} in place as {}: a save of the pair stopped between its two renames, and \
                 the key belongs to the certificate in place",
                key_tmp.display(),
                key_path.display()
            ));
            Ok(())
        }
    }
}

/// The error for a chain and key rustls would not take together, by what
/// rustls found *(0.12.0)*: a key that does not belong to the certificate is
/// [`TlsError::KeyMismatch`]; a leaf certificate that cannot be read is
/// [`TlsError::Certificate`]; a key that cannot be loaded, damaged or of a kind
/// the provider does not take, is [`TlsError::Pem`], the class for the content
/// of the key's PEM. rustls' reason is in fixed words and shows no key.
fn pair_refused(reason: rustls::Error, leaf: Option<&CertificateDer<'_>>) -> TlsError {
    match reason {
        rustls::Error::InconsistentKeys(_) => key_mismatch(reason, leaf),
        rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented => {
            TlsError::Certificate(format!(
                "the leaf certificate is damaged or cannot be used ({reason})"
            ))
        }
        _ => TlsError::Pem(format!(
            "the private key could not be loaded: it is damaged, or of a kind the provider does \
             not take ({reason})"
        )),
    }
}

/// [`TlsError::KeyMismatch`] with rustls' reason and the SHA-256 fingerprint of
/// the certificate the key was checked against *(0.12.0)*.
fn key_mismatch(reason: rustls::Error, leaf: Option<&CertificateDer<'_>>) -> TlsError {
    let Some(leaf) = leaf else {
        return TlsError::KeyMismatch(format!("{reason}; there is no certificate in the chain"));
    };
    match cert_fingerprint_sha256(leaf.as_ref()) {
        Ok(fp) => TlsError::KeyMismatch(format!(
            "{reason}; the certificate's SHA-256 fingerprint is {fp}"
        )),
        Err(e) => TlsError::KeyMismatch(format!(
            "{reason}; the certificate's fingerprint could not be given: {e}"
        )),
    }
}

/// Adds where the stored identity is, and that it was left untouched.
fn left_untouched(e: TlsError, dir: &Path) -> TlsError {
    let ctx = |s: String| format!("the identity in {} was left untouched: {s}", dir.display());
    match e {
        TlsError::Pem(s) => TlsError::Pem(ctx(s)),
        TlsError::KeyMismatch(s) => TlsError::KeyMismatch(ctx(s)),
        TlsError::Certificate(s) => TlsError::Certificate(ctx(s)),
        TlsError::Sign(s) => TlsError::Sign(ctx(s)),
        TlsError::Io { path, detail } => TlsError::Io {
            path,
            detail: format!(
                "{detail}; the identity in {} was left untouched",
                dir.display()
            ),
        },
        TlsError::Params(s) => TlsError::Params(ctx(s)),
        TlsError::LockedMemory(s) => TlsError::LockedMemory(format!(
            "{s} for the identity in {} (left untouched)",
            dir.display()
        )),
        TlsError::Encode(s) => TlsError::Encode(format!(
            "{s}; the identity in {} was left untouched",
            dir.display()
        )),
        other => other,
    }
}

pub(crate) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Reads `der` as exactly one X.509 certificate. Bytes that do not parse, and
/// bytes left over after the certificate, are a [`TlsError::Certificate`].
///
/// More than [`MAX_MATERIAL_LEN`] bytes is [`TlsError::Params`], refused before
/// they are parsed *(0.12.0)*. Every public call that takes a certificate as
/// DER and parses it comes through here.
pub(crate) fn read_certificate(
    der: &[u8],
) -> Result<x509_parser::certificate::X509Certificate<'_>, TlsError> {
    if der.len() > MAX_MATERIAL_LEN {
        return Err(TlsError::Params(format!(
            "the certificate DER is {} bytes, over the bound of {MAX_MATERIAL_LEN} bytes; it was \
             not parsed",
            der.len()
        )));
    }
    let (rest, cert) = x509_parser::certificate::X509Certificate::from_der(der)
        .map_err(|e| TlsError::Certificate(e.to_string()))?;
    if !rest.is_empty() {
        return Err(TlsError::Certificate(format!(
            "there is data after the certificate ({} of {} bytes) — the input must be exactly \
             one DER-encoded certificate",
            rest.len(),
            der.len()
        )));
    }
    Ok(cert)
}

/// `notBefore` and `notAfter` of a certificate, as Unix seconds — what the
/// client verifiers check the peer's certificate against *(0.11.0)*. The
/// certificate is read with [`read_certificate`] *(0.12.0)*.
pub(crate) fn validity(der: &[u8]) -> Result<(i64, i64), TlsError> {
    let cert = read_certificate(der)?;
    Ok((
        cert.validity().not_before.timestamp(),
        cert.validity().not_after.timestamp(),
    ))
}

/// Extracts the validity window, SAN list and subject from the leaf DER, read
/// with [`read_certificate`] *(0.12.0)*.
///
/// A SAN extension that cannot be read, and a control character in the
/// subject or in a SAN, are errors: both end up in logs and on screens. Only
/// control characters are refused here, not the stricter rules for names
/// nettls generates itself, so certificates made by others keep loading.
fn inspect(leaf: &CertificateDer<'_>) -> Result<(i64, i64, Vec<String>, String), TlsError> {
    let cert = read_certificate(leaf.as_ref())?;

    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    let subject = cert.subject().to_string();
    if let Some(c) = subject.chars().find(|c| c.is_control()) {
        return Err(TlsError::Certificate(format!(
            "the subject {subject:?} contains the control character {c:?}"
        )));
    }

    let mut sans = Vec::new();
    let san_extension = cert.subject_alternative_name().map_err(|e| {
        TlsError::Certificate(format!(
            "the subject alternative name extension cannot be read: {e}"
        ))
    })?;
    if let Some(ext) = san_extension {
        for name in &ext.value.general_names {
            use x509_parser::extensions::GeneralName;
            let text = match name {
                GeneralName::DNSName(s) => (*s).to_string(),
                GeneralName::IPAddress(b) => format_ip(b),
                other => format!("{other}"),
            };
            if let Some(c) = text.chars().find(|c| c.is_control()) {
                return Err(TlsError::Certificate(format!(
                    "the subject alternative name {text:?} contains the control character {c:?}"
                )));
            }
            sans.push(text);
        }
    }

    Ok((not_before, not_after, sans, subject))
}

fn format_ip(bytes: &[u8]) -> String {
    match bytes.len() {
        4 => {
            let mut a = [0u8; 4];
            a.copy_from_slice(bytes);
            IpAddr::from(a).to_string()
        }
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(bytes);
            IpAddr::from(a).to_string()
        }
        n => format!("<IP SAN with {n} bytes>"),
    }
}

/// Generates a self-signed certificate with a key of the kind
/// [`SelfSignedParams::key`] asks for *(0.12.0)*.
///
/// More than [`MAX_SANS`] names is [`TlsError::Params`], refused before a name
/// is looked at, and so is a certificate whose PEM would be over
/// [`MAX_CERT_PEM_LEN`](crate::announcement::MAX_CERT_PEM_LEN), the most an
/// announcement carries *(0.12.0)*.
fn generate(
    params: &SelfSignedParams,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsError> {
    if params.sans.is_empty() {
        return Err(TlsError::Params(
            "the SAN list is empty — modern browsers ignore the CN and require SANs, so such a \
             certificate would be rejected. Include every name and every IP the operators use."
                .to_string(),
        ));
    }
    if params.sans.len() > MAX_SANS {
        return Err(TlsError::Params(format!(
            "the SAN list has {} names, over the bound of {MAX_SANS}",
            params.sans.len()
        )));
    }
    if params.valid_days == 0 || params.valid_days > MAX_VALID_DAYS {
        return Err(TlsError::Params(format!(
            "valid_days = {} is outside 1..={MAX_VALID_DAYS} (Safari/Chrome reject longer \
             lifetimes, self-signed included)",
            params.valid_days
        )));
    }
    // The minimum requirement in SPEC-nettls also applies to configuration input,
    // not just data from the network. Without this, an empty string, 300 characters,
    // spaces and `..` went straight into the certificate — and the result was a
    // certificate that silently matched nothing, where the operator met a cryptic
    // browser error instead of a clear startup error.
    validate_common_name(&params.common_name)?;
    for san in &params.sans {
        validate_san_name(san, "SAN")?;
    }

    let mut p = rcgen::CertificateParams::new(params.sans.clone())
        .map_err(|e| TlsError::Generate(e.to_string()))?;
    p.distinguished_name
        .push(rcgen::DnType::CommonName, params.common_name.clone());

    let now = time::OffsetDateTime::now_utc();
    // One hour backwards: clock skew between container and client must not
    // give "certificate is not yet valid" right after generation.
    p.not_before = now - time::Duration::hours(1);
    p.not_after = now + time::Duration::days(i64::from(params.valid_days));

    // ECDSA P-256 and not RSA, because ECDSA gives BETTER backwards
    // compatibility: Win7/IE11 has ECDHE_ECDSA+GCM, but not ECDHE_RSA+GCM.
    // Ed25519 would have been tempting, but is not supported by any mainstream
    // browser. ML-DSA-65 is served in TLS 1.3 only, to a peer that offers it.
    let algorithm = match params.key {
        KeyKind::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        KeyKind::MlDsa65 => &rcgen::PKCS_ML_DSA_65,
    };
    let key =
        rcgen::KeyPair::generate_for(algorithm).map_err(|e| TlsError::Generate(e.to_string()))?;
    let cert = p
        .self_signed(&key)
        .map_err(|e| TlsError::Generate(e.to_string()))?;
    // A certificate nettls generates must fit in the announcement that carries
    // it at a rotation, as the PEM `Announcer::prepare` builds.
    let max_pem = crate::announcement::MAX_CERT_PEM_LEN;
    let pem_len = pem::encode("CERTIFICATE", cert.der())?.len();
    if pem_len > max_pem {
        return Err(TlsError::Params(format!(
            "the generated certificate is {pem_len} bytes as PEM, over the bound of {max_pem} \
             bytes an announcement carries; use fewer or shorter names"
        )));
    }

    let chain = vec![cert.der().clone()];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    Ok((chain, key_der))
}

/// Maximum total length of a DNS name in a certificate (RFC 1035).
const MAX_DNS_NAME: usize = 253;
/// Maximum length of a single label between the dots (RFC 1035).
const MAX_DNS_LABEL: usize = 63;

/// Is this a name that can appear as a SAN in a certificate?
///
/// Exists for consumers that **auto-detect** names themselves (the container's
/// hostname, the machine's IPs) and need to discard an unusable find silently.
/// The asymmetry is the point: a name the *operator* supplied must fail loudly
/// at startup, while our own best-effort guess must never be able to stop a
/// service from starting. Without this, the consumer would have to duplicate
/// the rules, and two copies of a rule is one copy that sooner or later drifts.
///
/// Validates one name that is to go into a certificate — SAN or CN.
///
/// **IP addresses are accepted without further checks.** They are not a
/// special case we tolerate, but a supported and necessary usage: without an
/// IP SAN, `https://<ip>:8443` fails with `ERR_CERT_COMMON_NAME_INVALID`, and
/// that is considerably harder for the operator to get past than an ordinary
/// self-signed warning. A validation that only accepted DNS names would break
/// something that works today.
///
/// For everything else, RFC 1035/1123 applies: 1–253 characters in total,
/// labels of 1–63 characters with ASCII letters (either case), digits and
/// hyphens, and no hyphen first or last in a label. A wildcard is accepted
/// as the **first** label (`*.example.no`)
/// because that is legitimate and in use; `*` anywhere else is meaningless in
/// a certificate name. At least two labels must follow it *(0.12.0)*: `*`, `*.`
/// and `*.no` are refused, since a wildcard alone or directly under a
/// top-level name matches far more than one party's names. The rule counts
/// labels and knows no list of two-part top-level names, so `*.co.uk` is
/// accepted.
///
/// We check **syntax, not existence** — no DNS lookups. A service that must
/// resolve names in order to start is a service that does not start when name
/// resolution is down.
pub fn is_valid_san(name: &str) -> bool {
    validate_san_name(name, "SAN").is_ok()
}

fn validate_san_name(name: &str, field: &str) -> Result<(), TlsError> {
    if name.is_empty() {
        return Err(TlsError::Params(format!(
            "{field} is an empty string — a name must have content to be able to match anything"
        )));
    }
    // IPs (both `127.0.0.1` and `::1`) are already fully validated by the parser itself.
    if name.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    // Refused for its length, the name is not shown (0.12.0).
    if name.len() > MAX_DNS_NAME {
        return Err(TlsError::Params(format!(
            "{field} is {} bytes, over the bound of {MAX_DNS_NAME} bytes for a DNS name",
            name.len()
        )));
    }
    // A single trailing dot (absolute name, "example.no.") is legal in DNS,
    // but yields an empty last label. We strip it before the label check
    // instead of rejecting a name that is formally correct.
    let body = name.strip_suffix('.').unwrap_or(name);
    if body.is_empty() {
        return Err(TlsError::Params(format!(
            "{field} {name:?} consists only of dots"
        )));
    }
    let parts = body.split('.').count();
    for (i, label) in body.split('.').enumerate() {
        if label.is_empty() {
            return Err(TlsError::Params(format!(
                "{field} {name:?} has an empty part between the dots — two dots in a row, \
                 or a leading dot"
            )));
        }
        if label.len() > MAX_DNS_LABEL {
            return Err(TlsError::Params(format!(
                "{field} {name:?}: the part {label:?} is {} characters — at most {MAX_DNS_LABEL} \
                 between the dots",
                label.len()
            )));
        }
        // Wildcard: only as the entire first label, with at least two labels
        // after it. `*.example.no` is valid and in use; `ap*.example.no` and
        // `example.*.no` are not, and neither is a wildcard alone (`*`) or
        // directly under a top-level name (`*.no`).
        if label == "*" {
            if i != 0 {
                return Err(TlsError::Params(format!(
                    "{field} {name:?}: a wildcard is only legal as the first part (`*.example.no`)"
                )));
            }
            if parts < 3 {
                return Err(TlsError::Params(format!(
                    "{field} {name:?}: a wildcard must have at least two parts after it, as in \
                     `*.example.no` — alone, or directly under a top-level name, it is not \
                     accepted"
                )));
            }
            continue;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(TlsError::Params(format!(
                "{field} {name:?}: the part {label:?} starts or ends with a hyphen"
            )));
        }
        if let Some(c) = label
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || *c == '-'))
        {
            return Err(TlsError::Params(format!(
                "{field} {name:?} contains the illegal character {c:?} — a DNS name can only \
                 have letters, digits, hyphens and dots. (If this is meant as an \
                 IP address, it must be written so that it parses as one.)"
            )));
        }
    }
    Ok(())
}

/// Maximum length of the CN in X.509 (`ub-common-name`, RFC 5280).
const MAX_COMMON_NAME: usize = 64;

/// Validates the CN — which is something **other** than a SAN.
///
/// The CN is a human-readable subject field, not a hostname. Modern browsers
/// read the SAN and ignore the CN completely; what the CN does is be the text
/// the operator sees in the certificate viewer. The crate's own default is
/// therefore `"nettls self-signed"` — with a space, and fully legal.
///
/// (The first attempt validated the CN with DNS rules. That toppled seven
/// existing tests immediately, and rightly so: `"example portal"` is a
/// perfectly fine CN. The rule is strict where the name has to *match*
/// something, and loose where it only has to be *read*.)
///
/// We therefore only require that it is something sensible: not empty, within
/// X.509's length limit, and without control characters — the latter because
/// they do not belong in a subject and can do ugly things in a terminal that
/// displays the certificate.
fn validate_common_name(cn: &str) -> Result<(), TlsError> {
    if cn.trim().is_empty() {
        return Err(TlsError::Params(
            "common_name is empty — this is the text the operator sees in the certificate viewer"
                .to_string(),
        ));
    }
    if cn.chars().count() > MAX_COMMON_NAME {
        return Err(TlsError::Params(format!(
            "common_name is {} characters — X.509 allows at most {MAX_COMMON_NAME}",
            cn.chars().count()
        )));
    }
    if let Some(c) = cn.chars().find(|c| c.is_control()) {
        return Err(TlsError::Params(format!(
            "common_name contains the control character {c:?} — it does not belong in a subject, \
             and can distort the display wherever the certificate is shown"
        )));
    }
    Ok(())
}

/// The SHA-256 fingerprint of a certificate in DER — the same value as
/// [`TlsMaterial::fingerprint_sha256`], but for a certificate we have merely
/// seen.
///
/// Used when we connect **unverified just to read** the peer's identity and
/// show it to the operator (observing an identity is not trusting it —
/// the certificate is sent in cleartext in every handshake anyway).
///
/// Fails with [`TlsError::Encode`] when the fingerprint cannot be encoded as
/// hex *(0.12.0)*. More than 1 MiB of DER is [`TlsError::Params`], refused
/// before it is hashed *(0.12.0)*.
pub fn cert_fingerprint_sha256(cert_der: &[u8]) -> Result<String, TlsError> {
    if cert_der.len() > MAX_MATERIAL_LEN {
        return Err(TlsError::Params(format!(
            "the certificate DER is {} bytes, over the bound of {MAX_MATERIAL_LEN} bytes; it was \
             not hashed",
            cert_der.len()
        )));
    }
    to_hex("the certificate fingerprint", &sha256(cert_der))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A self-signed P-256 certificate and its key as PEM, with the rcgen
    /// parameters changed by `edit`. `SelfSignedParams` refuses the names
    /// these tests need, so rcgen builds them.
    fn built(edit: impl FnOnce(&mut rcgen::CertificateParams)) -> CertSource {
        let mut p = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        edit(&mut p);
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = p.self_signed(&key).unwrap();
        CertSource::pem(cert.pem(), key.serialize_pem())
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nettls-material-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// Makes the file at `path` `len` bytes long without writing data: a file
    /// that grows is extended with a hole of zero bytes.
    fn set_len(path: &Path, len: usize) {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(len as u64)
            .unwrap();
    }

    #[test]
    fn a_certificate_or_key_over_1_mib_is_refused_before_it_is_read() {
        // 0.12.0: the two files of a pair, the temp key an interrupted save
        // left and the certificate it is checked against, and PEM given
        // directly.
        let d = scratch("over-1-mib");
        let m = TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::default())).unwrap();
        m.save_pem(&d).unwrap();
        let (cert, key) = (d.join(CERT_FILE), d.join(KEY_FILE));
        let key_pem = fs::read(&key).unwrap();
        let files = CertSource::files(&cert, &key);
        let over = MAX_MATERIAL_LEN + 1;
        let refused = |err: TlsError, what: &str| {
            let text =
                format!("{what} is {over} bytes, over the bound of {MAX_MATERIAL_LEN} bytes");
            assert!(err.to_string().contains(&text), "{err}");
            err
        };

        // At the bound the file is read; the hole after the PEM is not a block.
        set_len(&cert, MAX_MATERIAL_LEN);
        TlsMaterial::load(&files).unwrap();
        set_len(&cert, over);
        let err = refused(
            TlsMaterial::load(&files).unwrap_err(),
            "the certificate file",
        );
        assert!(matches!(err, TlsError::Io { .. }), "{err:?}");

        m.save_pem(&d).unwrap();
        set_len(&key, over);
        let err = refused(TlsMaterial::load(&files).unwrap_err(), "the key file");
        assert!(matches!(err, TlsError::Io { .. }), "{err:?}");

        // A temp key alone is read when the pair is settled, and so is the
        // certificate in place.
        let auto = CertSource::auto(&d, SelfSignedParams::default());
        fs::write(&key, &key_pem).unwrap();
        let key_tmp = files::temp_path(&key);
        fs::write(&key_tmp, &key_pem).unwrap();
        set_len(&key_tmp, over);
        refused(
            TlsMaterial::load(&auto).unwrap_err(),
            "the temp key file an interrupted save left",
        );
        fs::write(&key_tmp, &key_pem).unwrap();
        set_len(&cert, over);
        refused(
            TlsMaterial::load(&auto).unwrap_err(),
            "the certificate file",
        );

        let (cert_pem, _) = m.pem_pair().unwrap();
        let err = refused(
            TlsMaterial::load(&CertSource::pem(vec![b'\n'; over], key_pem.clone())).unwrap_err(),
            "the certificate PEM",
        );
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        let err = refused(
            TlsMaterial::load(&CertSource::pem(cert_pem, vec![b'\n'; over])).unwrap_err(),
            "the key PEM",
        );
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_chain_over_1_mib_as_pem_is_not_saved_and_nothing_changes_on_disk() {
        // 0.12.0: only the leaf of a chain is checked against the key, so a
        // filler block after it makes the chain as long as the test needs.
        let (mut chain, key) = generate(&SelfSignedParams::default()).unwrap();
        let leaf_len = pem::encode("CERTIFICATE", chain[0].as_ref()).unwrap().len();
        // What `pem::encode` writes for `n` bytes of DER: the base64, a newline
        // after every 64 characters of it, and the two label lines.
        let block = |n: usize| {
            let b64 = n.div_ceil(3) * 4;
            b64 + b64.div_ceil(64) + 2 * "CERTIFICATE".len() + 32
        };
        let (mut lo, mut hi) = (0, MAX_MATERIAL_LEN);
        while lo < hi {
            let mid = (lo + hi) / 2;
            if leaf_len + block(mid) > MAX_MATERIAL_LEN {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        let total = leaf_len + block(lo);
        assert!(total > MAX_MATERIAL_LEN && total <= MAX_MATERIAL_LEN + 5);
        chain.push(CertificateDer::from(vec![0u8; lo]));
        let long = TlsMaterial::from_der(chain, key, CertOrigin::Generated).unwrap();

        let d = scratch("save-over-1-mib");
        TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::default()))
            .unwrap()
            .save_pem(&d)
            .unwrap();
        let on_disk = || {
            let mut names = fs::read_dir(&d)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect::<Vec<_>>();
            names.sort();
            (
                names,
                fs::read(d.join(CERT_FILE)).unwrap(),
                fs::read(d.join(KEY_FILE)).unwrap(),
            )
        };
        let before = on_disk();
        let err = long.save_pem(&d).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string().contains(&format!(
                "the certificate chain is {total} bytes, over the bound of 1048576 bytes {} is \
                 read back with; nothing was written",
                d.join(CERT_FILE).display()
            )),
            "{err}"
        );
        assert_eq!(on_disk(), before);
        let missing = d.join("missing");
        long.save_pem(&missing).unwrap_err();
        assert!(!missing.exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn more_than_100_names_or_a_pem_over_the_announcement_bound_is_refused_at_generation() {
        // 0.12.0
        let generated = |sans: Vec<String>| {
            TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::new("x", sans)))
        };
        let short = |n: usize| (0..n).map(|i| format!("n{i}.example.test")).collect();
        generated(short(MAX_SANS)).unwrap();
        let err = generated(short(MAX_SANS + 1)).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("the SAN list has 101 names, over the bound of 100"),
            "{err}"
        );

        // Sixty names of 253 bytes make a certificate of about 21 KiB as PEM.
        let long = (0..60)
            .map(|i| {
                format!(
                    "{}.{}.{}.{i:0>61}",
                    "a".repeat(63),
                    "b".repeat(63),
                    "c".repeat(63)
                )
            })
            .collect();
        let err = generated(long).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("as PEM, over the bound of 16384 bytes"),
            "{err}"
        );
    }

    #[test]
    fn a_san_over_253_bytes_is_refused_without_being_shown() {
        // 0.12.0: a name of 253 bytes is taken as before.
        let labels = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63));
        validate_san_name(&format!("{labels}.{}", "d".repeat(61)), "SAN").unwrap();

        let over = format!("{labels}.marker{}", "d".repeat(56));
        let err = validate_san_name(&over, "SAN").unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("SAN is 254 bytes, over the bound of 253 bytes for a DNS name"),
            "{err}"
        );
        assert!(!err.to_string().contains("marker"), "{err}");
    }

    #[test]
    fn der_over_1_mib_is_not_fingerprinted() {
        // 0.12.0
        cert_fingerprint_sha256(&vec![0u8; MAX_MATERIAL_LEN]).unwrap();
        let err = cert_fingerprint_sha256(&vec![0u8; MAX_MATERIAL_LEN + 1]).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("the certificate DER is 1048577 bytes, over the bound of 1048576 bytes"),
            "{err}"
        );
    }

    #[test]
    fn a_san_list_that_cannot_be_read_is_an_error_at_load() {
        // 0.12.0. The one entry in the list is an OCTET STRING, which is not a
        // general name.
        let src = built(|p| {
            p.subject_alt_names.clear();
            p.custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[2, 5, 29, 17],
                    vec![0x30, 0x03, 0x04, 0x01, 0x00],
                ));
        });
        let err = TlsMaterial::load(&src).unwrap_err();
        assert!(matches!(err, TlsError::Certificate(_)), "{err:?}");
        assert!(
            format!("{err}").contains("the subject alternative name extension cannot be read"),
            "{err}"
        );
    }

    #[test]
    fn a_control_character_in_the_subject_or_a_san_is_an_error_at_load() {
        // 0.12.0
        let subject = built(|p| {
            p.distinguished_name
                .push(rcgen::DnType::CommonName, "example\u{7}portal");
        });
        let err = TlsMaterial::load(&subject).unwrap_err();
        assert!(
            format!("{err}").contains(
                "the subject \"CN=example\\u{7}portal\" contains the control character '\\u{7}'"
            ),
            "{err}"
        );

        let san = built(|p| {
            p.subject_alt_names = vec![rcgen::SanType::DnsName(
                "example\u{7}.test".try_into().unwrap(),
            )];
        });
        let err = TlsMaterial::load(&san).unwrap_err();
        assert!(
            format!("{err}").contains(
                "the subject alternative name \"example\\u{7}.test\" contains the control character"
            ),
            "{err}"
        );
    }

    fn ml_dsa_params() -> SelfSignedParams {
        SelfSignedParams::new("gateway", ["gateway"]).key(KeyKind::MlDsa65)
    }

    #[test]
    fn a_generated_certificate_has_an_ml_dsa_65_key_unless_asked_otherwise() {
        // 0.12.0: the key is PKCS#8 in the seed form.
        assert_eq!(SelfSignedParams::default().key, KeyKind::MlDsa65);
        let m =
            TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::new("a", ["a"]))).unwrap();
        assert_eq!(m.key_kind().unwrap(), Some(KeyKind::MlDsa65));
        let PrivateKeyDer::Pkcs8(key) = m.key_der() else {
            panic!("a generated key is PKCS#8");
        };
        assert_eq!(
            key.secret_pkcs8_der().len(),
            krypto::sign::MLDSA65_PKCS8_LEN
        );
    }

    #[test]
    fn a_generated_certificate_has_an_ecdsa_p256_key_when_asked() {
        // 0.12.0
        let m = TlsMaterial::load(&CertSource::self_signed(
            SelfSignedParams::new("a", ["a"]).key(KeyKind::EcdsaP256),
        ))
        .unwrap();
        assert_eq!(m.key_kind().unwrap(), Some(KeyKind::EcdsaP256));
    }

    #[test]
    fn the_generated_ml_dsa_65_key_gives_krypto_the_key_in_the_certificate() {
        // 0.12.0
        let m = TlsMaterial::load(&CertSource::self_signed(ml_dsa_params())).unwrap();
        let public = krypto::sign::mldsa65_public(&m.anchor_pkcs8().unwrap()).unwrap();
        let leaf = m.leaf_der().unwrap();
        let cert = read_certificate(leaf).unwrap();
        assert_eq!(public, cert.public_key().subject_public_key.data.as_ref());
        assert_eq!(public.len(), krypto::sign::MLDSA65_PUBLIC_LEN);
    }

    #[test]
    fn the_key_kind_of_a_certificate() {
        // 0.12.0
        let kind = |alg: &'static rcgen::SignatureAlgorithm| {
            let key = rcgen::KeyPair::generate_for(alg).unwrap();
            let p = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            KeyKind::of_certificate(p.self_signed(&key).unwrap().der())
        };
        assert_eq!(
            kind(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(),
            Some(KeyKind::EcdsaP256)
        );
        assert_eq!(
            kind(&rcgen::PKCS_ML_DSA_65).unwrap(),
            Some(KeyKind::MlDsa65)
        );
        assert_eq!(kind(&rcgen::PKCS_ED25519).unwrap(), None);
        assert_eq!(kind(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap(), None);
        assert_eq!(kind(&rcgen::PKCS_ML_DSA_44).unwrap(), None);

        let err = KeyKind::of_certificate(b"not a certificate").unwrap_err();
        assert!(matches!(err, TlsError::Certificate(_)), "{err:?}");
        assert_eq!(KeyKind::MlDsa65.to_string(), "ML-DSA-65");
        assert_eq!(KeyKind::EcdsaP256.to_string(), "ECDSA P-256");
    }

    #[test]
    fn an_id_ml_dsa_65_key_that_breaks_rfc_9881_is_no_kind() {
        // 0.12.0
        let der = |alg: &'static rcgen::SignatureAlgorithm| {
            let key = rcgen::KeyPair::generate_for(alg).unwrap();
            let p = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            p.self_signed(&key).unwrap().der().to_vec()
        };
        let find = |der: &[u8], what: &[u8]| der.windows(what.len()).position(|w| w == what);
        // The key's AlgorithmIdentifier, id-ml-dsa-65 without parameters, and
        // the head of its BIT STRING: 1953 bytes, the first the unused bits.
        const SPKI_65: [u8; 18] = [
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03,
            0x82, 0x07, 0xa1, 0x00,
        ];
        let ml_dsa = der(&rcgen::PKCS_ML_DSA_65);
        let at = find(&ml_dsa, &SPKI_65).unwrap();

        // One unused bit, the key's last bit cleared as DER wants it.
        let mut unused = ml_dsa.clone();
        unused[at + SPKI_65.len() - 1] = 0x01;
        unused[at + SPKI_65.len() + 1951] &= 0xfe;
        assert_eq!(KeyKind::of_certificate(&unused).unwrap(), None);

        // NULL parameters: two bytes more after the OID, and in each SEQUENCE
        // around them, the SPKI, the TBS part and the certificate.
        let mut with_null = ml_dsa.clone();
        with_null.splice(at + 13..at + 13, [0x05, 0x00]);
        with_null[at + 1] += 2;
        for head in [at - 4, 4, 0] {
            assert_eq!(with_null[head..head + 2], [0x30, 0x82]);
            let len = u16::from_be_bytes([with_null[head + 2], with_null[head + 3]]) + 2;
            with_null[head + 2..head + 4].copy_from_slice(&len.to_be_bytes());
        }
        assert_eq!(KeyKind::of_certificate(&with_null).unwrap(), None);

        // An ML-DSA-44 key, 1312 bytes, under the id-ml-dsa-65 OID.
        let mut other_length = der(&rcgen::PKCS_ML_DSA_44);
        let spki_44 = [&SPKI_65[..12], &[0x11, 0x03, 0x82, 0x05, 0x21, 0x00]].concat();
        let at = find(&other_length, &spki_44).unwrap();
        other_length[at + 12] = 0x12;
        assert_eq!(KeyKind::of_certificate(&other_length).unwrap(), None);
    }

    #[test]
    fn validity_refuses_a_byte_after_the_certificate() {
        // 0.12.0: the certificate is read through `read_certificate`.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let p = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let mut der = p.self_signed(&key).unwrap().der().to_vec();
        assert!(validity(&der).is_ok());
        der.push(0);
        let err = validity(&der).unwrap_err();
        assert!(matches!(err, TlsError::Certificate(_)), "{err:?}");
        assert!(
            format!("{err}").contains("there is data after the certificate (1 of"),
            "{err}"
        );
    }

    #[test]
    fn an_ml_dsa_65_pair_is_saved_and_loaded_again() {
        // 0.12.0: `auto` generates and saves the pair, then loads it.
        let d = scratch("ml-dsa-pair");
        let made = TlsMaterial::load(&CertSource::auto(&d, ml_dsa_params())).unwrap();
        assert_eq!(made.origin(), CertOrigin::Generated);
        let again = TlsMaterial::load(&CertSource::auto(&d, ml_dsa_params())).unwrap();
        assert_eq!(again.origin(), CertOrigin::Reused);
        assert_eq!(again.fingerprint_sha256(), made.fingerprint_sha256());
        assert_eq!(again.key_kind().unwrap(), Some(KeyKind::MlDsa65));
        let _ = fs::remove_dir_all(&d);
    }
}
