// SPDX-License-Identifier: MIT OR Apache-2.0
//! Client side: fingerprint pinning instead of a CA chain.
//!
//! # What this module deliberately does NOT do
//!
//! [`pinned_client_config`] builds a `ClientConfig` that does **not** build any
//! CA chain and does **not** check the hostname against the SAN. It accepts
//! exactly one certificate: the one whose SHA-256 over the DER matches the
//! pinned value.
//!
//! That is not a shortcut — it is the right model for an internal setup
//! without a CA, and it is identical to SSH host-key pinning: the identity is
//! *exactly this key*. A CA
//! chain would have required a CA we do not have, and a name check would have
//! been meaningless when the peer is designated by fingerprint anyway.
//!
//! # What it still does — and what makes it safe
//!
//! The handshake signature is **verified in full** against the provider, for
//! both TLS 1.2 and TLS 1.3. Without that the pinning would be worthless:
//! anyone could replay a copied certificate they do not hold the private key
//! for. The comparison of the fingerprint itself is constant-time.
//!
//! # Consequence for the consumer
//!
//! Since the hostname is not checked, it does not matter which `ServerName`
//! you give `TlsConnector::connect` — but rustls requires that you give *one*.
//! Use the service name (e.g. `"gateway"`), so the SNI in the handshake is
//! something that makes sense in a packet capture.
//!
//! **If the server changes certificate, the pinned value must be updated.**
//! That is the price of pinning, and it is intentional: a silent swap should
//! stop the traffic, not pass.
//!
//! # Dates *(0.11.0)*
//!
//! After the identity, the certificate's dates are checked against the
//! handshake's time: one that is expired or not yet valid is refused with
//! rustls' own error, which carries the dates. An unknown certificate is
//! "untrusted" whatever its dates. [`Expiry::Ignore`] turns the date check off,
//! as an explicit choice in the `_with` forms; the short forms always check.
//! [`classify`] tells the consumer which of these refused a connection — the
//! same check runs in [`crate::generations::Trust`].
//!
//! # Refused handshakes *(0.12.0)*
//!
//! [`classify`] also names a handshake that failed because the two ends have
//! no TLS version, key-exchange group or cipher suite in common, on a client
//! or a server: what this end found itself, or the alert the peer sent.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, DigitallySignedStruct, Error,
    PeerIncompatible, SignatureScheme,
};

use crate::error::TlsError;
use crate::fingerprint::parse_fingerprint;
use krypto::{ct_eq, sha256};

/// `ClientConfig` that only accepts the server with this SHA-256 fingerprint.
///
/// `fingerprint_sha256` is the value [`crate::TlsMaterial::fingerprint_sha256`]
/// gives. The format is tolerant (colons, uppercase and a `sha256:` prefix are
/// fine), but the length is not — a typo yields an error, never a config that
/// accepts more than it should. A text over 256 bytes is
/// [`TlsError::Fingerprint`], refused before it is read *(0.12.0)*.
///
/// No ALPN is set. If you need that, use
/// [`pinned_client_config_with_alpn`].
pub fn pinned_client_config(fingerprint_sha256: &str) -> Result<Arc<ClientConfig>, TlsError> {
    pinned_client_config_with_alpn(fingerprint_sha256, &[])
}

/// Like [`pinned_client_config`], but with an ALPN list, checked as
/// [`pinned_client_config_with`] checks it.
pub fn pinned_client_config_with_alpn(
    fingerprint_sha256: &str,
    alpn: &[Vec<u8>],
) -> Result<Arc<ClientConfig>, TlsError> {
    pinned_client_config_with(
        fingerprint_sha256,
        alpn,
        &crate::transport::TransportPolicy::default(),
        Expiry::Enforce,
    )
}

/// Like [`pinned_client_config_with_alpn`], with an explicit
/// [`TransportPolicy`](crate::transport::TransportPolicy) (0.8.3) and an
/// explicit [`Expiry`] (0.11.0). Without a policy, the client offers the
/// default: **TLS 1.3, X25519MLKEM768 and AES-256-GCM, each alone**
/// *(0.12.0)*; the short forms use [`Expiry::Enforce`].
///
/// The ALPN list holds at most 16 entries of 1 to 255 bytes each; any other
/// list is [`TlsError::Params`] *(0.12.0)*.
pub fn pinned_client_config_with(
    fingerprint_sha256: &str,
    alpn: &[Vec<u8>],
    transport: &crate::transport::TransportPolicy,
    expiry: Expiry,
) -> Result<Arc<ClientConfig>, TlsError> {
    let expected = parse_fingerprint(fingerprint_sha256)?;
    let provider = transport.provider()?;
    let verifier = PinnedServerCertVerifier {
        expected,
        provider: provider.clone(),
        expiry,
    };

    build(provider, transport, Arc::new(verifier), alpn)
}

/// A `ClientConfig` that accepts **any** server certificate — for enrollment
/// only *(0.11.0)*.
///
/// Before a peer is approved there is nothing to pin, and its certificate has
/// to be fetched so the operator can see its fingerprint. This config does
/// that. It accepts whatever certificate the server shows, whatever its dates,
/// but still verifies the handshake signature in full: the server must hold
/// the key for the certificate it shows, so a copied certificate does not get
/// through. Read the certificate from the connection once the handshake is
/// done (`peer_certificates()`, or `Stream.peer_fingerprint()` in Python).
///
/// **For looking, never for transferring** — the enrollment rule in
/// `docs/API.md`: no secrets, no changes and no data over a connection made
/// with this config. The operator compares the fingerprint out of band and
/// approves it; from then on the peer is pinned.
pub fn unverified_client_config() -> Result<Arc<ClientConfig>, TlsError> {
    unverified_client_config_with(&[], &crate::transport::TransportPolicy::default())
}

/// Like [`unverified_client_config`], with ALPN and an explicit
/// [`TransportPolicy`](crate::transport::TransportPolicy), for a peer that
/// does not use the default policy *(0.11.0)*.
///
/// The ALPN list is checked as [`pinned_client_config_with`] checks it
/// *(0.12.0)*.
pub fn unverified_client_config_with(
    alpn: &[Vec<u8>],
    transport: &crate::transport::TransportPolicy,
) -> Result<Arc<ClientConfig>, TlsError> {
    let provider = transport.provider()?;
    let verifier = UnverifiedServerCertVerifier {
        provider: provider.clone(),
    };
    build(provider, transport, Arc::new(verifier), alpn)
}

/// A client config over `verifier`: the policy's TLS versions *(0.12.0)*, no
/// client authentication, no resumption. The ALPN list is checked by
/// `transport::check_alpn` first *(0.12.0)*.
fn build(
    provider: Arc<CryptoProvider>,
    transport: &crate::transport::TransportPolicy,
    verifier: Arc<dyn ServerCertVerifier>,
    alpn: &[Vec<u8>],
) -> Result<Arc<ClientConfig>, TlsError> {
    crate::transport::check_alpn(alpn)?;
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&transport.protocol_versions())
        .map_err(|e| TlsError::Rustls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.to_vec();
    cfg.resumption = no_resumption();
    Ok(Arc::new(cfg))
}

/// **Session resumption is turned off on the client side — deliberately.**
///
/// Discovered 2026-08-10, during the work on rolling pinning: if the client
/// resumes an earlier session (TLS 1.3 PSK), the server does **not** send the
/// certificate again, and then our verifier does not run either. The pinning
/// then becomes a check performed on the *first* connection and thereafter
/// implied on all later ones — until the ticket expires.
///
/// That is not a hole in itself (whoever resumes must prove they hold the
/// secret from an already authenticated session), but it breaks two things we
/// depend on:
///
/// 1. **The rotation must bite immediately.** With resumption, a client that
///    has not yet seen the new identity could keep connecting on the old one —
///    directly contrary to the fact that the key's lifetime *is* the security
///    mechanism.
/// 2. **"Pinned" must mean checked at every handshake**, without exception. An
///    invariant with an exception is not an invariant, it is a footnote.
///
/// The price is one extra round trip on an internal network with very few new
/// connections — and our clients keep their connections open anyway. A
/// server config offers resumption only under a policy from
/// [`crate::TransportPolicy::browsers`]: there it is useful for the browsers,
/// and there is no pinning to undermine *(0.12.0)*.
pub(crate) fn no_resumption() -> rustls::client::Resumption {
    rustls::client::Resumption::disabled()
}

/// The verifier behind [`unverified_client_config`] *(0.11.0)*: any
/// certificate, but the handshake signature must hold.
#[derive(Debug)]
struct UnverifiedServerCertVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for UnverifiedServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Looking, not trusting: the certificate is what we came to read.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // The one check that stays: the server holds the key for the
        // certificate it shows, so what the operator sees is that server's.
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Whether a client refuses a certificate outside its validity window
/// *(0.11.0)*.
///
/// The short forms ([`pinned_client_config`], `Trust::client_config`) always
/// use [`Expiry::Enforce`]. [`Expiry::Ignore`] exists for a consumer that must
/// keep talking to a peer whose certificate has run out — an explicit choice,
/// never a default. The identity is checked either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Expiry {
    /// Refuse a certificate that is expired or not yet valid.
    #[default]
    Enforce,
    /// Accept it anyway.
    Ignore,
}

/// The date check both client verifiers run after the identity check
/// *(0.11.0)*. The errors are rustls' own, with the dates, as its standard
/// verifier gives them.
pub(crate) fn check_validity(
    cert: &CertificateDer<'_>,
    now: UnixTime,
    expiry: Expiry,
) -> Result<(), Error> {
    if expiry == Expiry::Ignore {
        return Ok(());
    }
    let (not_before, not_after) = crate::material::validity(cert.as_ref())
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    let t = now.as_secs();
    let at = |s: i64| UnixTime::since_unix_epoch(Duration::from_secs(s.max(0) as u64));
    if (t as i64) < not_before {
        return Err(CertificateError::NotValidYetContext {
            time: now,
            not_before: at(not_before),
        }
        .into());
    }
    if (t as i64) > not_after {
        return Err(CertificateError::ExpiredContext {
            time: now,
            not_after: at(not_after),
        }
        .into());
    }
    Ok(())
}

/// Why a handshake was refused, in nettls' terms *(0.11.0)*: a client
/// refusing the server's certificate, or either end finding no TLS version,
/// key-exchange group or cipher suite in common with the peer *(0.12.0)*.
/// Times are Unix seconds. `Display` gives each as one plain sentence
/// *(0.12.0)*.
///
/// `#[non_exhaustive]` *(0.12.0)*: a `match` on it outside the crate needs a
/// `_` arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Rejection {
    /// The certificate is not one we trust: an unknown fingerprint, or one
    /// `Trust` does not accept.
    Untrusted,
    /// The certificate is trusted, but expired.
    Expired {
        /// The time of the handshake.
        now: i64,
        /// The certificate's `notAfter`.
        not_after: i64,
    },
    /// The certificate is trusted, but not valid yet.
    NotYetValid {
        /// The time of the handshake.
        now: i64,
        /// The certificate's `notBefore`.
        not_before: i64,
    },
    /// The peer's handshake signature does not verify against the key in the
    /// certificate it showed, so the peer has not shown that it holds that key
    /// *(0.12.0)*. A peer showing a certificate this end trusts, within its
    /// dates, without holding its key gets this answer. The dates are checked
    /// before the signature: where they are enforced, a certificate outside
    /// them gets [`Rejection::Expired`] or [`Rejection::NotYetValid`] whether or
    /// not the peer holds its key. nettls' own configurations check no
    /// certificate chain; a rustls configuration that does can give the same
    /// error, and so this answer, for a certificate its issuer did not sign.
    BadHandshakeSignature,
    /// This end found that the peer uses no TLS version this end has enabled
    /// *(0.12.0)*.
    NoCommonVersion,
    /// This end found that the peer offers no key-exchange group this end can
    /// use *(0.12.0)*. rustls finds this on the server side; a nettls (rustls)
    /// server queues a `handshake_failure` alert for the client.
    NoCommonGroup,
    /// This end found that the peer offers no cipher suite this end can use
    /// with its certificate *(0.12.0)*: none in common, or none for the kind of
    /// key in the certificate, as when a certificate with an ML-DSA-65 key meets
    /// a peer on TLS 1.2. rustls finds this on the server side; a nettls
    /// (rustls) server queues a `handshake_failure` alert for the client.
    NoCommonCipherSuite,
    /// The peer refused the handshake with a `protocol_version` alert: by its
    /// account the two ends share no TLS version *(0.12.0)*.
    ProtocolVersionAlert,
    /// The peer refused the handshake with a `handshake_failure` alert
    /// *(0.12.0)*. The alert alone does not say why: no common key-exchange
    /// group, no common cipher suite, or another reason.
    HandshakeFailureAlert,
    /// Anything else: a failure nettls does not name.
    Other,
}

impl std::fmt::Display for Rejection {
    /// One plain sentence per answer *(0.12.0)*.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Untrusted => f.write_str("the peer's certificate is not one this end trusts"),
            Self::Expired { now, not_after } => write!(
                f,
                "the peer's certificate is trusted but expired: notAfter {not_after}, now {now} \
                 (Unix seconds)"
            ),
            Self::NotYetValid { now, not_before } => write!(
                f,
                "the peer's certificate is trusted but not valid yet: notBefore {not_before}, \
                 now {now} (Unix seconds)"
            ),
            Self::BadHandshakeSignature => f.write_str(
                "the peer's handshake signature does not verify against the key in the \
                 certificate it showed: the peer has not shown that it holds that key",
            ),
            Self::NoCommonVersion => f.write_str(
                "no TLS version in common: the peer uses none that this end has enabled",
            ),
            Self::NoCommonGroup => f.write_str(
                "no key-exchange group in common: the peer offers none that this end can use",
            ),
            Self::NoCommonCipherSuite => {
                f.write_str(
                    "no cipher suite in common: the peer offers none that this end can use with its certificate",
                )
            }
            Self::ProtocolVersionAlert => f.write_str(
                "the peer refused the handshake with protocol_version: it reports no TLS version \
                 in common with this end",
            ),
            Self::HandshakeFailureAlert => f.write_str(
                "the peer refused the handshake with handshake_failure: it may share no \
                 key-exchange group or no cipher suite with this end, or refuse for another \
                 reason; the peer's own error says which",
            ),
            Self::Other => {
                f.write_str("not a refusal nettls names; the error itself says what failed")
            }
        }
    }
}

/// Tells why a TLS handshake failed, on either end *(0.11.0)*: a refused
/// certificate on a nettls client, a handshake signature that does not verify
/// *(0.12.0)*, or no TLS version, key-exchange group or cipher suite in common
/// with the peer, on a client or a server *(0.12.0)*.
///
/// Give it the error the connection returned: a `rustls::Error`, the
/// `io::Error` tokio-rustls returns, or any error with one of them in its
/// `source()` chain. An `io::Error` does not list the error it wraps in
/// `source()`, so `classify` follows it through `get_ref()`, at every layer: a
/// `rustls::Error` in an `io::Error` in another `io::Error` is found *(0.12.0)*.
/// "Untrusted" and "expired" are different situations — the
/// first may be an attack, the second is a certificate someone forgot to
/// renew — and this is how a consumer tells them apart. A client learns of a
/// missing group or suite only from the peer's alert. A nettls (rustls) server
/// queues `handshake_failure`, which does not say which is missing, so the
/// client's answer, when the alert reaches it, is
/// [`Rejection::HandshakeFailureAlert`]; another TLS stack
/// may send a different alert, which stays [`Rejection::Other`] *(0.12.0)*.
pub fn classify(err: &(dyn std::error::Error + 'static)) -> Rejection {
    let mut cur = Some(err);
    while let Some(e) = cur {
        if let Some(r) = e.downcast_ref::<Error>() {
            return from_rustls(r);
        }
        // `io::Error` does not list the error it wraps in `source()`, so the
        // error it wraps is followed through `get_ref()`, at every layer.
        cur = match e.downcast_ref::<std::io::Error>() {
            Some(io) => io
                .get_ref()
                .map(|inner| inner as &(dyn std::error::Error + 'static)),
            None => e.source(),
        };
    }
    Rejection::Other
}

fn from_rustls(e: &Error) -> Rejection {
    let secs = |t: &UnixTime| t.as_secs() as i64;
    match e {
        Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure) => {
            Rejection::Untrusted
        }
        Error::InvalidCertificate(CertificateError::ExpiredContext { time, not_after }) => {
            Rejection::Expired {
                now: secs(time),
                not_after: secs(not_after),
            }
        }
        Error::InvalidCertificate(CertificateError::NotValidYetContext { time, not_before }) => {
            Rejection::NotYetValid {
                now: secs(time),
                not_before: secs(not_before),
            }
        }
        // What rustls' handshake signature check gives for a signature that does
        // not verify, and for one whose algorithm does not fit the key.
        Error::InvalidCertificate(
            CertificateError::BadSignature
            | CertificateError::UnsupportedSignatureAlgorithmForPublicKeyContext { .. },
        ) => Rejection::BadHandshakeSignature,
        // The first three come from a server, the last two from a client.
        Error::PeerIncompatible(
            PeerIncompatible::Tls12NotOfferedOrEnabled
            | PeerIncompatible::Tls12NotOffered
            | PeerIncompatible::SupportedVersionsExtensionRequired
            | PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
            | PeerIncompatible::ServerDoesNotSupportTls12Or13,
        ) => Rejection::NoCommonVersion,
        Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon) => Rejection::NoCommonGroup,
        Error::PeerIncompatible(PeerIncompatible::NoCipherSuitesInCommon) => {
            Rejection::NoCommonCipherSuite
        }
        Error::AlertReceived(AlertDescription::ProtocolVersion) => Rejection::ProtocolVersionAlert,
        Error::AlertReceived(AlertDescription::HandshakeFailure) => {
            Rejection::HandshakeFailureAlert
        }
        _ => Rejection::Other,
    }
}

/// The verifier behind [`pinned_client_config`].
struct PinnedServerCertVerifier {
    expected: [u8; 32],
    provider: Arc<CryptoProvider>,
    expiry: Expiry,
}

impl std::fmt::Debug for PinnedServerCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("PinnedServerCertVerifier");
        // `Debug` must not fail: a fingerprint that cannot be encoded is shown
        // as fixed text instead (0.12.0).
        match crate::error::to_hex("the pinned fingerprint", &self.expected) {
            Ok(hex) => s.field("expected", &hex),
            Err(_) => s.field("expected", &format_args!("<hex encoding failed>")),
        };
        s.finish()
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Intermediate certificates are ignored: we pin the leaf, there is no
        // chain to build, and a chain we do not trust must not be able to
        // influence anything.
        let actual = sha256(end_entity.as_ref());
        if ct_eq(&actual, &self.expected) {
            // Identity first, dates second: an unknown certificate is
            // "untrusted", whatever its dates (0.11.0).
            check_validity(end_entity, now, self.expiry)?;
            Ok(ServerCertVerified::assertion())
        } else {
            // The error does not contain the fingerprints. The client already
            // knows what it expected, and what it got belongs in a log call at
            // the consumer, not in a TLS alert that goes out on the wire.
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        // This is not a formality: without signature verification, anyone
        // could replay a copied certificate without holding the private key,
        // and the pinning would be worthless.
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pinned verifier's `Debug` shows the expected fingerprint as hex.
    #[test]
    fn debug_shows_the_pinned_fingerprint_as_hex() {
        let verifier = PinnedServerCertVerifier {
            expected: [0xab; 32],
            provider: crate::provider::provider(),
            expiry: Expiry::Enforce,
        };
        assert_eq!(
            format!("{verifier:?}"),
            format!(
                "PinnedServerCertVerifier {{ expected: \"{}\" }}",
                "ab".repeat(32)
            )
        );
    }
}
