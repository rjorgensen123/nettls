// SPDX-License-Identifier: MIT OR Apache-2.0
//! AEAD capability — the signed support statement, retired *(0.12.0)*.
//!
//! The module let one party declare, in a statement signed with its TLS
//! anchor, which AEAD algorithms it supports, and [`choose`] fell back to the
//! best algorithm the peer declared. nettls does not negotiate an algorithm
//! between its ends: a program that uses nettls controls all of them and
//! chooses the algorithm in its own code. The mechanism is therefore retired:
//! [`SupportStatement::signed`], [`SupportStatement::verify`] and [`choose`]
//! return [`TlsError::Negotiation`] before they look at their arguments, and
//! will be removed. [`alg_token`], [`alg_from_token`] and
//! [`canonical::algsupport_v1`] work as before and are deprecated with it.

use krypto::Alg;
use serde::{Deserialize, Serialize};

use crate::canonical::{self, MAX_ALG_TOKEN_LEN, MAX_ALG_TOKENS};
// `algsupport_v1` is deprecated with this module; only the dead code below uses it.
#[allow(deprecated)]
use crate::canonical::algsupport_v1;
use crate::error::{TlsError, to_hex};
use crate::signature::{sign_p256, verify_p256};

/// The fixed preference order — also the canonical token order on the wire.
const PREFERENCE: [Alg; 3] = [Alg::Aegis256, Alg::XChaCha20Poly1305, Alg::Aes256Gcm];

/// The error every call of the retired mechanism returns.
fn retired() -> TlsError {
    TlsError::Negotiation(
        "nettls does not negotiate an algorithm between its ends, and the program chooses the \
         algorithm in its own code; the signed support statement is retired, and its calls will \
         be removed"
            .into(),
    )
}

/// The wire token for an algorithm (same tokens as krypto's cli). Deprecated
/// with the support statement *(0.12.0)*; its answer is unchanged.
#[deprecated(
    note = "the signed support statement is retired and will be removed; nettls does not negotiate an algorithm between its ends, so choose the algorithm in the program"
)]
pub fn alg_token(alg: Alg) -> &'static str {
    match alg {
        Alg::Aegis256 => "aegis256",
        Alg::XChaCha20Poly1305 => "xchacha20",
        Alg::Aes256Gcm => "aes256gcm",
        // `Alg` is #[non_exhaustive]: an algorithm without a token here answers `unknown`.
        _ => "unknown",
    }
}

/// Parse a wire token — fail-closed on anything unknown. A token over 9 bytes
/// is refused by its length, without being shown *(0.12.0)*. Deprecated with
/// the support statement *(0.12.0)*; its answer is unchanged.
#[deprecated(
    note = "the signed support statement is retired and will be removed; nettls does not negotiate an algorithm between its ends, so choose the algorithm in the program"
)]
pub fn alg_from_token(token: &str) -> Result<Alg, TlsError> {
    if token.len() > MAX_ALG_TOKEN_LEN {
        return Err(TlsError::Params(format!(
            "the AEAD token is {} bytes, over the bound of {MAX_ALG_TOKEN_LEN} bytes — known: \
             aegis256, xchacha20, aes256gcm",
            token.len()
        )));
    }
    match token {
        "aegis256" => Ok(Alg::Aegis256),
        "xchacha20" => Ok(Alg::XChaCha20Poly1305),
        "aes256gcm" => Ok(Alg::Aes256Gcm),
        other => Err(TlsError::Params(format!(
            "unknown AEAD token {other:?} — known: aegis256, xchacha20, aes256gcm"
        ))),
    }
}

/// The signed support statement: "this is what I actually support". Retired
/// *(0.12.0)*: [`SupportStatement::signed`] and [`SupportStatement::verify`]
/// return [`TlsError::Negotiation`]; the type and its JSON form remain until
/// the mechanism is removed. A key the type does not know is refused when the
/// JSON is read *(0.12.0)*.
#[deprecated(
    note = "the signed support statement is retired and will be removed; nettls does not negotiate an algorithm between its ends, so choose the algorithm in the program"
)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupportStatement {
    /// Who declares: a component name.
    pub component: String,
    /// The supported algorithms, as wire tokens in canonical order.
    pub supported: Vec<String>,
    /// Unix seconds when the statement was made: the signer's own clock. Signed;
    /// no `verify` compares it with a clock.
    pub timestamp: i64,
    /// Hex ECDSA P-256 signature over the canonical bytes.
    pub signature: String,
}

// The type and everything in this module are deprecated; the impl names the type.
#[allow(deprecated)]
impl SupportStatement {
    /// Retired *(0.12.0)*: returns [`TlsError::Negotiation`] before it looks at
    /// its arguments. It built and signed a statement with the declarer's TLS
    /// anchor.
    #[deprecated(
        note = "the signed support statement is retired and will be removed; nettls does not negotiate an algorithm between its ends, so choose the algorithm in the program"
    )]
    #[allow(unused_variables)]
    pub fn signed(
        component: &str,
        supported: &[Alg],
        timestamp: i64,
        anchor_pkcs8: &krypto::SecretBuf,
    ) -> Result<SupportStatement, TlsError> {
        Err(retired())
    }

    /// Retired *(0.12.0)*: returns [`TlsError::Negotiation`] before it looks at
    /// the statement or its arguments. It verified a statement against the
    /// signer's certificate and returned the declared algorithms.
    #[deprecated(
        note = "the signed support statement is retired and will be removed; nettls does not negotiate an algorithm between its ends, so choose the algorithm in the program"
    )]
    #[allow(unused_variables)]
    pub fn verify(
        &self,
        expected_component: &str,
        signer_cert_der: &[u8],
    ) -> Result<Vec<Alg>, TlsError> {
        Err(retired())
    }

    /// What [`SupportStatement::signed`] did. Dead code, kept until the
    /// mechanism is removed.
    #[allow(dead_code)]
    fn retired_signed(
        component: &str,
        supported: &[Alg],
        timestamp: i64,
        anchor_pkcs8: &krypto::SecretBuf,
    ) -> Result<SupportStatement, TlsError> {
        if supported.is_empty() {
            return Err(TlsError::Params(
                "a support statement must declare at least one algorithm".into(),
            ));
        }
        let tokens: Vec<String> = PREFERENCE
            .iter()
            .filter(|a| supported.contains(a))
            .map(|a| alg_token(*a).to_string())
            .collect();
        if tokens.len() != supported.len() {
            return Err(TlsError::Params(
                "a support statement may only declare known algorithms, once each".into(),
            ));
        }
        let csv = tokens.join(",");
        let bytes = algsupport_v1(component, &csv, timestamp)?;
        let signature = to_hex("the signature", &sign_p256(anchor_pkcs8, &bytes)?)?;
        Ok(SupportStatement {
            component: component.to_string(),
            supported: tokens,
            timestamp,
            signature,
        })
    }

    /// What [`SupportStatement::verify`] did. Dead code, kept until the
    /// mechanism is removed.
    #[allow(dead_code)]
    fn retired_verify(
        &self,
        expected_component: &str,
        signer_cert_der: &[u8],
    ) -> Result<Vec<Alg>, TlsError> {
        canonical::require_component_name(expected_component, "expected_component")?;
        canonical::require_component_name(&self.component, "component")
            .map_err(TlsError::params_as_proof)?;
        if self.component != expected_component {
            return Err(TlsError::ProofInvalid(format!(
                "support statement: it is from the component {:?}, but {expected_component:?} \
                 was expected — a statement from another component authorizes nothing here",
                self.component
            )));
        }
        if self.supported.len() > MAX_ALG_TOKENS {
            return Err(TlsError::Proof(format!(
                "support statement: supported has {} entries, over the bound of {MAX_ALG_TOKENS}",
                self.supported.len()
            )));
        }
        if let Some((i, token)) = self
            .supported
            .iter()
            .enumerate()
            .find(|(_, t)| t.len() > MAX_ALG_TOKEN_LEN)
        {
            return Err(TlsError::Proof(format!(
                "support statement: supported entry {i} is {} bytes, over the bound of \
                 {MAX_ALG_TOKEN_LEN} bytes for a token",
                token.len()
            )));
        }
        let csv = self.supported.join(",");
        let bytes = algsupport_v1(&self.component, &csv, self.timestamp)
            .map_err(TlsError::params_as_proof)?;
        let sig = canonical_hex(&self.signature)?;
        verify_p256(signer_cert_der, &bytes, &sig)
            .map_err(|e| TlsError::ProofInvalid(format!("support statement: {e}")))?;
        self.supported
            .iter()
            .map(|t| alg_from_token(t))
            .collect::<Result<Vec<Alg>, TlsError>>()
    }
}

fn canonical_hex(s: &str) -> Result<Vec<u8>, TlsError> {
    crate::signature::signature_from_hex(s, "signature")
}

/// Retired *(0.12.0)*: returns [`TlsError::Negotiation`] before it looks at
/// its arguments. It chose between the requested algorithm and those a peer
/// had declared in a verified support statement.
#[deprecated(
    note = "the signed support statement is retired and will be removed; nettls does not negotiate an algorithm between its ends, so choose the algorithm in the program"
)]
// `retired` is deprecated with this module.
#[allow(unused_variables, deprecated)]
pub fn choose(requested: Alg, verified_supported: Option<&[Alg]>) -> Result<Alg, TlsError> {
    Err(retired())
}

/// What [`choose`] did. Dead code, kept until the mechanism is removed.
// `alg_token` is deprecated with this module.
#[allow(dead_code, deprecated)]
fn retired_choose(requested: Alg, verified_supported: Option<&[Alg]>) -> Result<Alg, TlsError> {
    let Some(supported) = verified_supported else {
        return Ok(requested);
    };
    if supported.contains(&requested) {
        return Ok(requested);
    }
    for candidate in PREFERENCE {
        if supported.contains(&candidate) {
            return Ok(candidate);
        }
    }
    Err(TlsError::Negotiation(format!(
        "the peer's signed statement declares no acceptable algorithm \
         (requested {}; declared: {})",
        alg_token(requested),
        supported
            .iter()
            .map(|a| alg_token(*a))
            .collect::<Vec<_>>()
            .join(", ")
    )))
}

// Keep the canonical module linked for rustdoc readers.
#[allow(unused_imports, deprecated)]
use canonical::ALGSUPPORT_V1 as _DOC_ANCHOR;
