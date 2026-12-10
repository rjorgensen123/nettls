// SPDX-License-Identifier: MIT OR Apache-2.0
//! Error model.
//!
//! The principle from First Preview applies: **never empty error messages**.
//! Every variant carries enough context for the operator to see *what* is
//! wrong — "the key does not belong to the certificate", "the locked file is
//! too short to contain header and salt" — not just that something failed.
//!
//! No variant contains key material. That is an invariant, not a coincidence:
//! `TlsError` gets logged, and a logged private key is a compromised private
//! key.

use std::fmt;
use std::path::PathBuf;

/// Error from `nettls`. `#[non_exhaustive]` — new variants may appear.
#[derive(Debug)]
#[non_exhaustive]
pub enum TlsError {
    /// A file or a directory could not be used: file I/O failed, or it is not
    /// what it should be. `path` is included when we know which file it
    /// concerned. The message reads "could not use {path}: …" *(0.12.0)*. Also
    /// memory that could not be reserved to read a file or to build what is
    /// written to it, naming the file and the size *(0.12.0)*.
    /// Also a file or directory of the announcer's whose content it cannot use
    /// as it stands, named by `path` *(0.12.0)*. Also a file or directory of
    /// nettls' own that is not what it should be, was replaced while it was
    /// opened, is over its bound or is missing where it must be there, and a
    /// path nettls cannot tell is there or not *(0.12.0)*.
    Io {
        /// The file the operation concerned, if known.
        path: Option<PathBuf>,
        /// What went wrong.
        detail: String,
    },
    /// The PEM could not be parsed (empty file, wrong block type, truncated base64 …),
    /// or the private key in it could not be loaded: damaged, or of a kind the
    /// provider does not take *(0.12.0)*.
    Pem(String),
    /// The private key does not belong to the certificate. This is the classic
    /// upload error. The message gives the certificate's SHA-256 fingerprint,
    /// and both file names when the pair was read from files *(0.12.0)*. A key
    /// that cannot be loaded, damaged or of a kind the provider does not take,
    /// is [`TlsError::Pem`] *(0.12.0)*.
    KeyMismatch(String),
    /// The certificate could not be parsed as X.509.
    Certificate(String),
    /// Generating a self-signed certificate failed (rcgen).
    Generate(String),
    /// rustls rejected the configuration.
    Rustls(String),
    /// Invalid parameters from the consumer (empty SAN list, `valid_days` outside
    /// 1..=397, …), or a password or a secret over krypto's size limit
    /// *(0.12.0)*. Also a pinned or looked-up public key of neither 32 bytes
    /// (Ed25519) nor 1984 bytes (ML-DSA-65 with Ed25519), or one krypto refuses
    /// *(0.12.0)*.
    Params(String),
    /// The fingerprint string could not be parsed as 32 bytes of hexadecimal.
    Fingerprint(String),
    /// A signed or serialized value could not be **parsed**: an unknown version
    /// prefix, the wrong number of lines, invalid hex, a field that does not
    /// resolve, a signature of the wrong length for the message's form. Covers
    /// announcements, receipts, handled messages, approvals, key changes
    /// *(0.12.0)* and the raw hex forms.
    ///
    /// **Fail-closed** — a value we cannot read is a value we do not trust. The
    /// distinction from [`TlsError::ProofInvalid`] is deliberate: this one never
    /// got as far as checking a signature.
    Proof(String),
    /// A value that was read but **does not hold**: a signature that does not
    /// verify against the key it should, a sealed blob that does not authenticate,
    /// or a statement issued for a different party than the one being checked.
    /// Also a message whose form does not fit the kind of the key held for its
    /// sender, and a key change that is not from the key held *(0.12.0)*.
    /// A sealed value, the blob in a locked file or *(0.12.0)* the envelope, that
    /// starts with krypto's magic but was cut short, or altered so that it no
    /// longer authenticates, is this too, and so is an envelope within
    /// `krypto::hpke::MAX_HPKE_ENVELOPE_BYTES` but over the limit for the KEM it
    /// names *(0.12.0)*. An envelope that names another KEM than the key's, or is
    /// over `MAX_HPKE_ENVELOPE_BYTES`, is [`TlsError::Envelope`].
    ///
    /// The difference from [`TlsError::Proof`] is where it failed. That one could
    /// not read the value; this one read it and found it untrue, or could not
    /// open a sealed value.
    ProofInvalid(String),
    /// **The continuity chain is broken**: the issuer is not among the
    /// fingerprints we currently trust. The message names the state
    /// and includes both fingerprints — this is the failure that should be the
    /// best explained in the entire system, because its consequence is that
    /// communication stays down until an operator approves anew.
    Chain(String),
    /// Could not produce a signature: a key krypto cannot sign with — a
    /// certificate key that is neither ECDSA P-256 nor ML-DSA-65 in the seed
    /// form, or a hybrid private key that is not 64 bytes *(0.12.0)* — or a
    /// failure inside krypto, with krypto's reason. A random source that does
    /// not answer as the hybrid or ML-DSA-65 signs is [`TlsError::Random`]
    /// *(0.12.0)*.
    Sign(String),
    /// A call of the retired signed support statement *(0.12.0)*:
    /// [`SupportStatement::signed`](crate::capability::SupportStatement::signed),
    /// [`SupportStatement::verify`](crate::capability::SupportStatement::verify)
    /// and [`choose`](crate::capability::choose) return it, saying that nettls
    /// does not negotiate an algorithm between its ends and that the program
    /// chooses the algorithm in its own code. Nothing else in nettls gives it.
    /// Its message is that text alone, without a prefix.
    Negotiation(String),
    /// The sealed envelope ([`crate::envelope`]) or the password lock
    /// ([`crate::lockbox`]) failed: an input of the wrong format, a locked file
    /// too short for its header and salt, or a key, derivation or sealing step
    /// that did not succeed *(0.11.0)*, or an input longer than krypto allows for
    /// a blob, or an envelope over `krypto::hpke::MAX_HPKE_ENVELOPE_BYTES`
    /// *(0.12.0)*, or *(0.12.0)* an envelope that names
    /// another KEM than the key's. The blob in a locked file, or *(0.12.0)* an envelope,
    /// that starts with krypto's magic but was cut short, or altered so that it
    /// no longer authenticates, and *(0.12.0)* an envelope made longer than the
    /// limit for the KEM it names, are [`TlsError::ProofInvalid`].
    /// Memory that cannot be had for a key or a secret, in the password lock and
    /// as an envelope's key pair is made or an envelope sealed or opened, is
    /// [`TlsError::LockedMemory`], and a random source that does not answer, for
    /// the nonce of the password lock, a new key pair or a seal, is
    /// [`TlsError::Random`] *(0.12.0)*;
    /// also content krypto refuses as too large after opening *(0.12.0)*. A
    /// wrong key or password is [`TlsError::ProofInvalid`]. A locked file on
    /// disk over the bound is [`TlsError::Io`], before it is read *(0.12.0)*.
    Envelope(String),
    /// A secret could not be held in locked memory — typically `mlock` against
    /// a low `RLIMIT_MEMLOCK` *(0.11.0)*.
    LockedMemory(String),
    /// Random numbers could not be obtained *(0.11.0)*. The message says why.
    Random(String),
    /// A thread panicked while holding one of the crate's locks, so the state
    /// it guards may be half-updated *(0.11.0)*. A bug, not an input error.
    LockPoisoned(String),
    /// A value could not be encoded as hex, base64 or PEM: it is over krypto's
    /// size limit, or the memory for the text could not be reserved *(0.12.0)*.
    /// Also the announcer's previous key, its pending rotation or an archive
    /// record, which could not be serialized as JSON *(0.12.0)*. Memory that
    /// cannot be reserved to read or write a file is [`TlsError::Io`]
    /// *(0.12.0)*.
    Encode(String),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsError::Io {
                path: Some(p),
                detail,
            } => {
                write!(f, "could not use {}: {detail}", p.display())
            }
            TlsError::Io { path: None, detail } => write!(f, "could not use a file: {detail}"),
            TlsError::Pem(s) => write!(f, "the PEM could not be parsed: {s}"),
            TlsError::KeyMismatch(s) => {
                write!(f, "key and certificate do not belong together: {s}")
            }
            TlsError::Certificate(s) => write!(f, "the certificate could not be parsed: {s}"),
            TlsError::Generate(s) => write!(f, "could not generate self-signed certificate: {s}"),
            TlsError::Rustls(s) => write!(f, "rustls rejected the configuration: {s}"),
            TlsError::Params(s) => write!(f, "invalid parameters: {s}"),
            TlsError::Fingerprint(s) => write!(f, "invalid SHA-256 fingerprint: {s}"),
            TlsError::Proof(s) => write!(f, "a value could not be parsed: {s}"),
            TlsError::ProofInvalid(s) => {
                write!(f, "a signature or sealed value does not hold: {s}")
            }
            TlsError::Chain(s) => write!(f, "{s}"),
            TlsError::Sign(s) => write!(f, "could not sign: {s}"),
            TlsError::Negotiation(s) => write!(f, "{s}"),
            TlsError::Envelope(s) => write!(f, "sealing or opening failed: {s}"),
            TlsError::LockedMemory(s) => write!(
                f,
                "could not hold {s} in locked memory (mlock — check RLIMIT_MEMLOCK)"
            ),
            TlsError::Random(s) => write!(f, "random numbers could not be obtained: {s}"),
            TlsError::LockPoisoned(s) => write!(
                f,
                "{s} is poisoned: a thread panicked while holding it, so the state it guards may be half-updated"
            ),
            TlsError::Encode(s) => write!(f, "could not encode {s}"),
        }
    }
}

impl std::error::Error for TlsError {}

impl TlsError {
    pub(crate) fn io(path: impl Into<PathBuf>, e: std::io::Error) -> Self {
        TlsError::Io {
            path: Some(path.into()),
            detail: e.to_string(),
        }
    }

    /// A secret (`what`) that krypto would not take into locked memory, with
    /// krypto's reason *(0.11.0)*. Content krypto refuses, such as one over
    /// its size limit, is [`TlsError::Params`]; any other failure is
    /// [`TlsError::LockedMemory`] *(0.12.0)*.
    pub(crate) fn not_held(what: &str, e: krypto::Error) -> Self {
        match e {
            krypto::Error::Format(_) => TlsError::Params(format!("{what} was not accepted: {e}")),
            _ => TlsError::LockedMemory(format!("{what} ({e})")),
        }
    }

    /// The named lock is poisoned *(0.11.0)*.
    pub(crate) fn poisoned(lock: &str) -> Self {
        TlsError::LockPoisoned(lock.to_string())
    }

    /// A [`TlsError::Params`] from a check on a value that was read, not given
    /// by the program, as [`TlsError::Proof`] with the same text; any other
    /// class as it is *(0.12.0)*. The checks, such as those in
    /// [`crate::canonical`], are shared with the paths where the program gives
    /// the value, and give `Params` there.
    pub(crate) fn params_as_proof(self) -> Self {
        match self {
            TlsError::Params(s) => TlsError::Proof(s),
            other => other,
        }
    }
}

/// `bytes` as krypto's canonical lowercase hex. `what` names the value, with
/// its article, for the [`TlsError::Encode`] a failure gives *(0.12.0)*.
pub(crate) fn to_hex(what: &str, bytes: &[u8]) -> Result<String, TlsError> {
    krypto::hex::encode(bytes).map_err(|e| TlsError::Encode(format!("{what} as hex: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each new variant says what actually failed (0.11.0).
    #[test]
    fn the_new_variants_say_what_failed() {
        let e = TlsError::not_held(
            "a private key",
            krypto::Error::LockedMemory("mlock refused".into()),
        );
        assert_eq!(
            e.to_string(),
            "could not hold a private key (locked memory error: mlock refused) in locked memory (mlock — check RLIMIT_MEMLOCK)"
        );
        let e = TlsError::Random("getrandom failed".into());
        assert!(
            e.to_string()
                .contains("random numbers could not be obtained: getrandom failed")
        );
        let e = TlsError::poisoned("the rotation lock");
        assert!(
            e.to_string()
                .starts_with("the rotation lock is poisoned: a thread panicked")
        );
        let e = TlsError::Envelope("the envelope is too short".into());
        assert_eq!(
            e.to_string(),
            "sealing or opening failed: the envelope is too short"
        );
    }

    /// Content krypto refuses to hold is `Params`, with krypto's text; only
    /// another failure is `LockedMemory` (0.12.0).
    #[test]
    fn not_held_tells_refused_content_from_locked_memory() {
        let e = TlsError::not_held(
            "the plaintext",
            krypto::Error::Format("secret is 67108865 bytes — max 67108864".into()),
        );
        assert!(matches!(e, TlsError::Params(_)), "{e:?}");
        assert_eq!(
            e.to_string(),
            "invalid parameters: the plaintext was not accepted: format error: secret is 67108865 bytes — max 67108864"
        );
        let e = TlsError::not_held(
            "the plaintext",
            krypto::Error::LockedMemory("mlock failed".into()),
        );
        assert!(matches!(e, TlsError::LockedMemory(_)), "{e:?}");
    }

    /// `Io` says it could not use the path, and then why (0.12.0).
    #[test]
    fn io_says_it_could_not_use_the_path() {
        let e = TlsError::io(
            "state/cert.pem",
            std::io::Error::from(std::io::ErrorKind::NotFound),
        );
        assert!(
            e.to_string().starts_with("could not use state/cert.pem: "),
            "{e}"
        );
    }

    /// `Encode` says what could not be encoded, and how (0.12.0).
    #[test]
    fn encode_says_what_could_not_be_encoded() {
        let e = TlsError::Encode("the signature as hex: format error: too long".into());
        assert_eq!(
            e.to_string(),
            "could not encode the signature as hex: format error: too long"
        );
    }
}
