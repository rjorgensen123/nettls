// SPDX-License-Identifier: MIT OR Apache-2.0
//! Smoke test: a **real** TLS server and a **real** TLS client over a real
//! TCP socket on loopback.
//!
//! This is the test that proves the thing actually works. The unit tests prove
//! that we compute the right fingerprint; this one proves that rustls actually
//! lets the pinned server through and actually shuts out another — including
//! that the handshake signature is validated, that the protocol version and
//! the key-exchange group are negotiated, and that
//! there is only one crypto provider in the process.

use std::sync::Arc;

use nettls::pin::{Rejection, classify};
use nettls::{
    CertSource, Expiry, KeyKind, SelfSignedParams, TlsMaterial, TransportCipher, TransportGroup,
    TransportPolicy, TransportVersion, install_crypto_provider, pinned_client_config,
    pinned_client_config_with,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const GREETING: &[u8] = b"hello from nettls";

fn params() -> SelfSignedParams {
    SelfSignedParams::new("nettls smoke", ["localhost", "127.0.0.1"])
}

/// Starts a TLS server on a random loopback port. Returns the port.
/// The server accepts one connection, sends [`GREETING`] and hangs up.
async fn start_server(config: Arc<nettls::rustls::ServerConfig>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(config);

    tokio::spawn(async move {
        // One attempt is enough; a rejected client yields an error we ignore
        // on purpose here — it is the client side the test checks.
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok(mut tls) = acceptor.accept(tcp).await
        {
            let _ = tls.write_all(GREETING).await;
            let _ = tls.shutdown().await;
        }
    });

    port
}

/// Connects with pinning and reads the reply.
async fn connect_to(port: u16, pinned_fingerprint: &str) -> Result<Vec<u8>, String> {
    let config = pinned_client_config(pinned_fingerprint).map_err(|e| e.to_string())?;
    let connector = TlsConnector::from(config);

    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    // The host name is there because rustls requires one — it is NOT checked
    // (pinning, not name validation). We deliberately use a name that is NOT
    // in the SAN list, to prove exactly that.
    let name = nettls::rustls::pki_types::ServerName::try_from("name-not-in-san")
        .map_err(|e| e.to_string())?;

    let mut tls = connector
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
    Ok(buf)
}

#[tokio::test]
async fn right_fingerprint_gets_through_wrong_fingerprint_rejected() {
    install_crypto_provider();

    // ── Server A: the one we pin ───────────────────────────────────────────
    let server_a = TlsMaterial::load(&CertSource::self_signed(params())).unwrap();
    let fp_a = server_a.fingerprint_sha256();

    // ── Server B: a different server, i.e. "the MITM" ─────────────────────
    let server_b = TlsMaterial::load(&CertSource::self_signed(params())).unwrap();
    let fp_b = server_b.fingerprint_sha256();
    assert_ne!(fp_a, fp_b);

    // 1) Pinned on A, connecting to A → must get through.
    let port_a = start_server(server_a.server_config().unwrap()).await;
    let reply = connect_to(port_a, &fp_a)
        .await
        .expect("pinning on the right fingerprint must get through");
    assert_eq!(reply, GREETING, "got wrong data over the pinned connection");

    // The same pin the way an operator pastes it: prefix, uppercase, colons
    // and spaces around. It is the same identity, so it gets through too.
    let pasted = format!(
        "  SHA256:{}  ",
        fp_a.to_uppercase()
            .as_bytes()
            .chunks(2)
            .map(|pair| String::from_utf8_lossy(pair).into_owned())
            .collect::<Vec<_>>()
            .join(":")
    );
    let port_a = start_server(server_a.server_config().unwrap()).await;
    connect_to(port_a, &pasted)
        .await
        .expect("the pin in the operator's form must get through");

    // 2) Pinned on A, but the server is B → must be rejected.
    let port_b = start_server(server_b.server_config().unwrap()).await;
    let err = connect_to(port_b, &fp_a).await.expect_err(
        "pinning on the WRONG fingerprint must be rejected — otherwise pinning is worthless",
    );
    assert!(
        err.to_lowercase().contains("certificate")
            || err.to_lowercase().contains("cert")
            || err.contains("invalid"),
        "expected a certificate error, got: {err}"
    );
    eprintln!("pin rejection gave (as expected): {err}");

    // 3) And to rule out that B was simply broken: B gets through when we pin
    //    B. (A new server, since the previous one accepted one connection.)
    let port_b2 = start_server(server_b.server_config().unwrap()).await;
    let reply = connect_to(port_b2, &fp_b)
        .await
        .expect("B must work when B is pinned");
    assert_eq!(reply, GREETING);
}

#[tokio::test]
async fn handshake_uses_tls13_and_alpn_negotiates() {
    install_crypto_provider();

    let material = TlsMaterial::load(&CertSource::self_signed(params())).unwrap();
    let fp = material.fingerprint_sha256();
    let server_cfg = material.server_config().unwrap(); // ALPN: h2, http/1.1

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(server_cfg);
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let (_, conn) = tls.get_ref();
        let version = conn.protocol_version();
        let suite = conn.negotiated_cipher_suite().map(|s| s.suite());
        let alpn = conn.alpn_protocol().map(|p| p.to_vec());
        let group = conn.negotiated_key_exchange_group().map(|g| g.name());
        let _ = tls.write_all(GREETING).await;
        let _ = tls.shutdown().await;
        (version, suite, alpn, group)
    });

    let config =
        nettls::pinned_client_config_with_alpn(&fp, &[b"h2".to_vec(), b"http/1.1".to_vec()])
            .unwrap();
    let connector = TlsConnector::from(config);
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = nettls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    let (_, conn) = tls.get_ref();
    let client_version = conn.protocol_version();
    let client_group = conn.negotiated_key_exchange_group().map(|g| g.name());
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, GREETING);

    let (version, suite, alpn, group) = server.await.unwrap();
    eprintln!("negotiated: {version:?} / {suite:?} / ALPN {alpn:?}");
    assert_eq!(
        version,
        Some(nettls::rustls::ProtocolVersion::TLSv1_3),
        "two modern parties must land on TLS 1.3"
    );
    assert_eq!(
        alpn.as_deref(),
        Some(&b"h2"[..]),
        "ALPN must negotiate to h2"
    );

    // Both ends offer the X25519MLKEM768 hybrid alone, so they agree on it.
    let hybrid = Some(nettls::rustls::NamedGroup::X25519MLKEM768);
    assert_eq!(group, hybrid, "server side");
    assert_eq!(
        client_version,
        Some(nettls::rustls::ProtocolVersion::TLSv1_3),
        "client side"
    );
    assert_eq!(client_group, hybrid, "client side");
}

/// A server showing `shown`'s certificate while signing the handshake with
/// `signing`'s key: someone who copied a certificate without its key.
fn copied_certificate(
    shown: &TlsMaterial,
    signing: &TlsMaterial,
) -> Arc<nettls::rustls::ServerConfig> {
    use nettls::rustls;
    #[derive(Debug)]
    struct Fixed(Arc<rustls::sign::CertifiedKey>);
    impl rustls::server::ResolvesServerCert for Fixed {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }
    let provider = nettls::provider();
    let key_der = signing
        .anchor_pkcs8()
        .unwrap()
        .expose(|k| rustls::pki_types::PrivateKeyDer::Pkcs8(k.to_vec().into()));
    let signer = provider.key_provider.load_private_key(key_der).unwrap();
    // `CertifiedKey::new` does not check that key and certificate match.
    let ck = rustls::sign::CertifiedKey::new(vec![shown.cert_chain()[0].clone()], signer);
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(Arc::new(ck)))),
    )
}

#[tokio::test]
async fn the_pinned_certificate_without_its_key_does_not_get_through() {
    install_crypto_provider();
    // The fingerprint matches, so only the handshake signature can stop it.
    let pinned = TlsMaterial::load(&CertSource::self_signed(params())).unwrap();
    let other = TlsMaterial::load(&CertSource::self_signed(params())).unwrap();
    let port = start_server(copied_certificate(&pinned, &other)).await;
    // The handshake by hand, since `connect_to` keeps only the error's text.
    let config = pinned_client_config(&pinned.fingerprint_sha256()).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = nettls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let err = TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .expect_err("a server without the pinned key must be rejected");
    assert!(err.to_string().contains("BadSignature"), "{err}");
    assert_eq!(classify(&err), Rejection::BadHandshakeSignature, "{err}");
}

#[tokio::test]
async fn the_pinned_certificate_without_its_key_does_not_get_through_over_tls12() {
    install_crypto_provider();
    // TLS 1.2 takes an ECDSA P-256 certificate (0.12.0).
    let p256 = || params().key(KeyKind::EcdsaP256);
    let pinned = TlsMaterial::load(&CertSource::self_signed(p256())).unwrap();
    let other = TlsMaterial::load(&CertSource::self_signed(p256())).unwrap();
    let port = start_server(copied_certificate(&pinned, &other)).await;
    // A client with TLS 1.2 alone: the signature it checks is the server's
    // signature over the key exchange.
    let tls12 = TransportPolicy::exactly(
        &[TransportVersion::Tls12],
        &[TransportGroup::X25519],
        &[TransportCipher::Aes256Gcm],
    )
    .unwrap();
    let config =
        pinned_client_config_with(&pinned.fingerprint_sha256(), &[], &tls12, Expiry::Enforce)
            .unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = nettls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let err = TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .expect_err("a server without the pinned key must be rejected over TLS 1.2 too");
    assert_eq!(classify(&err), Rejection::BadHandshakeSignature, "{err}");
}
