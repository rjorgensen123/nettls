// SPDX-License-Identifier: MIT OR Apache-2.0
//! A certificate with an ML-DSA-65 key, made by nettls, in real TLS handshakes
//! over loopback *(0.12.0)*:
//!
//! - under the default transport policy it is served, plainly and through a
//!   `RotatingResolver`, and each of the three client verifiers completes the
//!   handshake with it: pinned, unverified, and a `Trust`;
//! - a client under a policy from `TransportPolicy::browsers` completes it too,
//!   since every nettls client offers the provider's signature schemes;
//! - under a policy with TLS 1.2 only, and against a client that does not
//!   offer ML-DSA-65, the handshake fails, with the answers fixed below.

use std::sync::Arc;

use nettls::generations::{Generation, Trust};
use nettls::pin::{Rejection, classify};
use nettls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use nettls::rustls::crypto::CryptoProvider;
use nettls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use nettls::rustls::{
    ClientConfig, DigitallySignedStruct, Error, PeerIncompatible, ProtocolVersion, ServerConfig,
    SignatureScheme,
};
use nettls::{
    BrowserSupport, CertSource, Expiry, KeyKind, RotatingResolver, SelfSignedParams, TlsMaterial,
    TransportCipher, TransportGroup, TransportPolicy, TransportVersion, install_crypto_provider,
    pinned_client_config, pinned_client_config_with, unverified_client_config,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn ml_dsa() -> TlsMaterial {
    TlsMaterial::load(&CertSource::self_signed(
        SelfSignedParams::new("nettls ml-dsa", ["localhost"]).key(KeyKind::MlDsa65),
    ))
    .unwrap()
}

/// The rustls error inside the error a handshake returned.
fn rustls_error(e: &std::io::Error) -> &Error {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<Error>())
        .expect("a handshake error carries rustls' error")
}

/// What one end of a handshake ended on: the TLS version, or its error.
type Outcome = Result<ProtocolVersion, std::io::Error>;

/// One handshake between a server with `server` and a client with `client`.
/// Returns what each end ended on; the client's key kind is that of the
/// certificate the server showed.
async fn handshake(
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
) -> (
    Outcome,
    Result<(ProtocolVersion, Option<KeyKind>), std::io::Error>,
) {
    install_crypto_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = TlsAcceptor::from(server).accept(tcp).await?;
        Ok(tls.get_ref().1.protocol_version().unwrap())
    });
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    // The client's stream stays open until the server has finished.
    let (client, _stream) = match TlsConnector::from(client).connect(name, tcp).await {
        Ok(tls) => {
            let conn = tls.get_ref().1;
            let shown = conn.peer_certificates().unwrap()[0].clone();
            let ended = (
                conn.protocol_version().unwrap(),
                KeyKind::of_certificate(&shown).unwrap(),
            );
            (Ok(ended), Some(tls))
        }
        Err(e) => (Err(e), None),
    };
    (server.await.unwrap(), client)
}

#[tokio::test]
async fn each_verifier_completes_a_handshake_with_an_ml_dsa_65_certificate() {
    let m = ml_dsa();
    let fp = m.fingerprint_sha256();
    // rustls takes the key and the certificate as a pair.
    m.certified_key().unwrap();
    let resolver = RotatingResolver::new(&m).unwrap();
    let trust = Trust::from_approval(Generation::from_der(m.cert_chain()[0].to_vec()).unwrap());
    let ended = (ProtocolVersion::TLSv1_3, Some(KeyKind::MlDsa65));
    for (server, client) in [
        (
            m.server_config().unwrap(),
            pinned_client_config(&fp).unwrap(),
        ),
        (
            resolver.server_config().unwrap(),
            pinned_client_config(&fp).unwrap(),
        ),
        (
            m.server_config().unwrap(),
            unverified_client_config().unwrap(),
        ),
        (m.server_config().unwrap(), trust.client_config().unwrap()),
    ] {
        let (server, client) = handshake(server, client).await;
        assert_eq!(server.unwrap(), ProtocolVersion::TLSv1_3);
        assert_eq!(client.unwrap(), ended);
    }
}

#[tokio::test]
async fn a_client_under_a_browser_policy_completes_it_on_tls_1_3() {
    let m = ml_dsa();
    for mode in [
        BrowserSupport::Strict,
        BrowserSupport::Normal,
        BrowserSupport::Legacy,
    ] {
        let policy = TransportPolicy::browsers(mode);
        let client =
            pinned_client_config_with(&m.fingerprint_sha256(), &[], &policy, Expiry::Enforce)
                .unwrap();
        let (server, client) = handshake(m.server_config().unwrap(), client).await;
        assert_eq!(server.unwrap(), ProtocolVersion::TLSv1_3, "{mode:?}");
        assert_eq!(
            client.unwrap(),
            (ProtocolVersion::TLSv1_3, Some(KeyKind::MlDsa65)),
            "{mode:?}"
        );
    }
}

#[tokio::test]
async fn under_tls_1_2_only_the_handshake_fails() {
    let m = ml_dsa();
    let tls12 = TransportPolicy::exactly(
        &[TransportVersion::Tls12],
        &[TransportGroup::X25519],
        &[TransportCipher::Aes256Gcm],
    )
    .unwrap();
    let server = m.server_config_with(&[], &tls12).unwrap();
    let client =
        pinned_client_config_with(&m.fingerprint_sha256(), &[], &tls12, Expiry::Enforce).unwrap();
    let (server, client) = handshake(server, client).await;
    // A TLS 1.2 suite needs an ECDSA or RSA key, so rustls finds no suite
    // for this key, though both ends offer AES-256-GCM.
    let server = server.expect_err("the server refuses");
    assert_eq!(
        rustls_error(&server),
        &Error::PeerIncompatible(PeerIncompatible::NoCipherSuitesInCommon)
    );
    assert_eq!(
        classify(&server),
        Rejection::NoCommonCipherSuite,
        "{server}"
    );
    let client = client.expect_err("the client is refused");
    assert_eq!(
        classify(&client),
        Rejection::HandshakeFailureAlert,
        "{client}"
    );
}

/// A client that accepts any certificate and offers every signature scheme
/// of nettls' provider but ML-DSA: a TLS stack without ML-DSA, made with
/// rustls itself, since every client nettls makes offers it.
#[derive(Debug)]
struct WithoutMlDsa(Arc<CryptoProvider>);

impl ServerCertVerifier for WithoutMlDsa {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        nettls::rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        nettls::rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0
            .signature_verification_algorithms
            .supported_schemes()
            .into_iter()
            .filter(|s| {
                !matches!(
                    s,
                    SignatureScheme::ML_DSA_44
                        | SignatureScheme::ML_DSA_65
                        | SignatureScheme::ML_DSA_87
                )
            })
            .collect()
    }
}

#[tokio::test]
async fn against_a_client_without_ml_dsa_the_handshake_fails() {
    let m = ml_dsa();
    let provider = nettls::provider();
    let client = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&nettls::rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(WithoutMlDsa(provider)))
        .with_no_client_auth();
    let (server, client) = handshake(m.server_config().unwrap(), Arc::new(client)).await;
    let server = server.expect_err("the server refuses");
    assert_eq!(
        rustls_error(&server),
        &Error::PeerIncompatible(PeerIncompatible::NoSignatureSchemesInCommon)
    );
    assert_eq!(classify(&server), Rejection::Other, "{server}");
    let client = client.expect_err("the client is refused");
    assert_eq!(
        classify(&client),
        Rejection::HandshakeFailureAlert,
        "{client}"
    );
}
