// SPDX-License-Identifier: MIT OR Apache-2.0
//! A client stops at an expired or not yet valid certificate, says which, and
//! can be told to accept it anyway (0.11.0) — with real handshakes over
//! loopback, for both the pinned client and `Trust`. `classify` also names a
//! handshake with nothing in common, on either end (0.12.0).

use std::sync::Arc;

use nettls::generations::{Generation, Trust};
use nettls::pin::{Rejection, classify};
use nettls::{
    CertSource, Expiry, TlsMaterial, TransportPolicy, install_crypto_provider,
    pinned_client_config, pinned_client_config_with,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const DAY: i64 = 86_400;

/// A self-signed certificate valid from `not_before` to `not_after` seconds
/// from now. `SelfSignedParams` cannot make one outside its window, so rcgen
/// builds it and the PEM is loaded.
fn material(not_before: i64, not_after: i64) -> TlsMaterial {
    let mut p = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let t = time::OffsetDateTime::now_utc();
    p.not_before = t + time::Duration::seconds(not_before);
    p.not_after = t + time::Duration::seconds(not_after);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = p.self_signed(&key).unwrap();
    TlsMaterial::load(&CertSource::pem(cert.pem(), key.serialize_pem())).unwrap()
}

fn expired() -> TlsMaterial {
    material(-2 * DAY, -3600)
}

fn not_yet_valid() -> TlsMaterial {
    material(DAY, 2 * DAY)
}

/// One-shot server presenting `m`. Returns the port.
async fn serve(m: &TlsMaterial) -> u16 {
    let acceptor = TlsAcceptor::from(m.server_config().unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok(mut tls) = acceptor.accept(tcp).await
        {
            let _ = tls.write_all(b"ok").await;
            let _ = tls.shutdown().await;
        }
    });
    port
}

/// One handshake. The error is the `io::Error` tokio-rustls returns.
async fn connect(
    port: u16,
    config: Arc<nettls::rustls::ClientConfig>,
) -> Result<(), std::io::Error> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let name = nettls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = TlsConnector::from(config).connect(name, tcp).await?;
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await?;
    assert_eq!(buf, b"ok");
    Ok(())
}

#[tokio::test]
async fn pinned_client_refuses_an_expired_certificate_and_says_so() {
    install_crypto_provider();
    let m = expired();
    let port = serve(&m).await;
    let config = pinned_client_config(&m.fingerprint_sha256()).unwrap();
    let err = connect(port, config).await.unwrap_err();
    let Rejection::Expired { now, not_after } = classify(&err) else {
        panic!("not classified as expired: {err}");
    };
    assert_eq!(not_after, m.not_after().unwrap());
    assert!(now > not_after);
}

#[tokio::test]
async fn pinned_client_refuses_a_not_yet_valid_certificate_and_says_so() {
    install_crypto_provider();
    let m = not_yet_valid();
    let port = serve(&m).await;
    let config = pinned_client_config(&m.fingerprint_sha256()).unwrap();
    let err = connect(port, config).await.unwrap_err();
    let Rejection::NotYetValid { now, not_before } = classify(&err) else {
        panic!("not classified as not yet valid: {err}");
    };
    assert_eq!(not_before, m.not_before().unwrap());
    assert!(now < not_before);
}

#[tokio::test]
async fn expiry_ignore_lets_an_expired_certificate_through() {
    install_crypto_provider();
    let m = expired();
    let port = serve(&m).await;
    let config = pinned_client_config_with(
        &m.fingerprint_sha256(),
        &[],
        &TransportPolicy::default(),
        Expiry::Ignore,
    )
    .unwrap();
    connect(port, config).await.unwrap();
}

#[tokio::test]
async fn an_unknown_certificate_is_untrusted_whatever_its_dates() {
    install_crypto_provider();
    let m = expired();
    let port = serve(&m).await;
    let other = material(-3600, DAY);
    let config = pinned_client_config(&other.fingerprint_sha256()).unwrap();
    let err = connect(port, config).await.unwrap_err();
    assert_eq!(classify(&err), Rejection::Untrusted, "{err}");
}

#[tokio::test]
async fn trust_refuses_an_expired_certificate_unless_told_to_ignore_it() {
    install_crypto_provider();
    let m = expired();
    let trust =
        Trust::from_approval(Generation::from_der(m.cert_chain()[0].as_ref().to_vec()).unwrap());

    let port = serve(&m).await;
    let err = connect(port, trust.client_config().unwrap())
        .await
        .unwrap_err();
    assert!(matches!(classify(&err), Rejection::Expired { .. }), "{err}");

    let port = serve(&m).await;
    let config = trust
        .client_config_with(&[], &TransportPolicy::default(), Expiry::Ignore)
        .unwrap();
    connect(port, config).await.unwrap();
}

#[test]
fn classify_reads_a_rustls_error_and_calls_the_rest_other() {
    use nettls::rustls::{CertificateError, Error};
    let e = Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure);
    assert_eq!(classify(&e), Rejection::Untrusted);
    let e = std::io::Error::other("connection reset");
    assert_eq!(classify(&e), Rejection::Other);
}

#[test]
fn classify_names_a_handshake_with_nothing_in_common() {
    use nettls::rustls::{AlertDescription as A, Error, PeerIncompatible as P};
    let cases = [
        (
            Error::PeerIncompatible(P::Tls12NotOfferedOrEnabled),
            Rejection::NoCommonVersion,
        ),
        (
            Error::PeerIncompatible(P::Tls12NotOffered),
            Rejection::NoCommonVersion,
        ),
        (
            Error::PeerIncompatible(P::SupportedVersionsExtensionRequired),
            Rejection::NoCommonVersion,
        ),
        (
            Error::PeerIncompatible(P::ServerTlsVersionIsDisabledByOurConfig),
            Rejection::NoCommonVersion,
        ),
        (
            Error::PeerIncompatible(P::ServerDoesNotSupportTls12Or13),
            Rejection::NoCommonVersion,
        ),
        (
            Error::PeerIncompatible(P::NoKxGroupsInCommon),
            Rejection::NoCommonGroup,
        ),
        (
            Error::PeerIncompatible(P::NoCipherSuitesInCommon),
            Rejection::NoCommonCipherSuite,
        ),
        (
            Error::AlertReceived(A::ProtocolVersion),
            Rejection::ProtocolVersionAlert,
        ),
        (
            Error::AlertReceived(A::HandshakeFailure),
            Rejection::HandshakeFailureAlert,
        ),
        // Not a version, group or suite this end found missing.
        (
            Error::PeerIncompatible(P::NoSignatureSchemesInCommon),
            Rejection::Other,
        ),
        (
            Error::AlertReceived(A::InsufficientSecurity),
            Rejection::Other,
        ),
        (Error::AlertReceived(A::IllegalParameter), Rejection::Other),
    ];
    for (e, expected) in cases {
        assert_eq!(classify(&e), expected, "{e}");
    }
}

#[test]
fn each_answer_reads_as_one_plain_sentence() {
    let texts = [
        (
            Rejection::Untrusted,
            "the peer's certificate is not one this end trusts",
        ),
        (
            Rejection::Expired {
                now: 20,
                not_after: 10,
            },
            "the peer's certificate is trusted but expired: notAfter 10, now 20 (Unix seconds)",
        ),
        (
            Rejection::NotYetValid {
                now: 10,
                not_before: 20,
            },
            "the peer's certificate is trusted but not valid yet: notBefore 20, now 10 \
             (Unix seconds)",
        ),
        (
            Rejection::NoCommonVersion,
            "no TLS version in common: the peer uses none that this end has enabled",
        ),
        (
            Rejection::NoCommonGroup,
            "no key-exchange group in common: the peer offers none that this end can use",
        ),
        (
            Rejection::NoCommonCipherSuite,
            "no cipher suite in common: the peer offers none that this end can use",
        ),
        (
            Rejection::ProtocolVersionAlert,
            "the peer refused the handshake with protocol_version: it reports no TLS version in \
             common with this end",
        ),
        (
            Rejection::HandshakeFailureAlert,
            "the peer refused the handshake with handshake_failure: it may share no key-exchange \
             group or no cipher suite with this end, or refuse for another reason; the peer's \
             own error says which",
        ),
        (
            Rejection::Other,
            "not a refusal nettls names; the error itself says what failed",
        ),
    ];
    for (rejection, text) in texts {
        assert_eq!(rejection.to_string(), text);
    }
}

#[test]
fn classify_names_a_version_mismatch_on_both_ends() {
    use nettls::rustls::{
        ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection,
        sign::SingleCertAndKey, version,
    };
    // nettls's own configs enable both versions, so both ends are built here:
    // the server with TLS 1.3 only, the client with TLS 1.2 only. The
    // handshake fails before any certificate is looked at.
    let m = material(-3600, DAY);
    let server = ServerConfig::builder_with_provider(nettls::provider())
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(m.certified_key().unwrap())));
    let client = ClientConfig::builder_with_provider(nettls::provider())
        .with_protocol_versions(&[&version::TLS12])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let name = nettls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut client = ClientConnection::new(Arc::new(client), name).unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();

    let mut hello = Vec::new();
    client.write_tls(&mut hello).unwrap();
    server.read_tls(&mut hello.as_slice()).unwrap();
    let err = server.process_new_packets().unwrap_err();
    assert_eq!(classify(&err), Rejection::NoCommonVersion, "{err}");

    let mut alert = Vec::new();
    server.write_tls(&mut alert).unwrap();
    client.read_tls(&mut alert.as_slice()).unwrap();
    let err = client.process_new_packets().unwrap_err();
    assert_eq!(classify(&err), Rejection::ProtocolVersionAlert, "{err}");
}
