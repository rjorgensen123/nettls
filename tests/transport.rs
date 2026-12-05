// SPDX-License-Identifier: MIT OR Apache-2.0
//! The TLS channel's versions, key-exchange groups and cipher are the
//! consumer's choice (SPEC-nettls §6.0b) — proven with real handshakes over
//! loopback. Two tests read lists instead:
//! `the_server_config_carries_only_the_policy_suites` the cipher lists of
//! server configs and of `nettls::provider()`, and
//! `every_config_carries_the_policys_groups_in_its_order` the key-exchange
//! groups of every config the crate builds.
//!
//! - the default is TLS 1.3, X25519MLKEM768 and AES-256-GCM, each alone, on
//!   both sides;
//! - a peer outside the policy is refused — hard, no fallback;
//! - a wider policy accepts the peers it names;
//! - the consumer's order decides when both sides offer several.

use std::sync::Arc;

use nettls::generations::{Generation, Trust};
use nettls::pin::{Rejection, classify};
use nettls::rustls::crypto::CryptoProvider;
use nettls::rustls::{CommonState, NamedGroup, ProtocolVersion};
use nettls::{
    CertSource, Expiry, RotatingResolver, SelfSignedParams, TlsMaterial, TransportCipher,
    TransportGroup, TransportPolicy, TransportVersion, install_crypto_provider,
    pinned_client_config, pinned_client_config_with, pinned_client_config_with_alpn,
    unverified_client_config, unverified_client_config_with,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const GREETING: &[u8] = b"cipher agreed";

fn material() -> TlsMaterial {
    TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::new(
        "nettls transport",
        ["localhost"],
    )))
    .unwrap()
}

/// One-shot server with the given policy. Returns the port.
async fn start_server(m: &TlsMaterial, policy: &TransportPolicy) -> u16 {
    let config = m.server_config_with(&[], policy).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(config);
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok(mut tls) = acceptor.accept(tcp).await
        {
            let _ = tls.write_all(GREETING).await;
            let _ = tls.shutdown().await;
        }
    });
    port
}

/// Connects pinned, with the given policy. Returns the negotiated suite's name.
async fn connect(port: u16, fp: &str, policy: &TransportPolicy) -> Result<String, String> {
    let config =
        pinned_client_config_with(fp, &[], policy, Expiry::Enforce).map_err(|e| e.to_string())?;
    let connector = TlsConnector::from(config);
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let name = nettls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    let suite = format!(
        "{:?}",
        tls.get_ref()
            .1
            .negotiated_cipher_suite()
            .expect("a completed handshake has a suite")
            .suite()
    );
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
    assert_eq!(buf, GREETING);
    Ok(suite)
}

fn chacha() -> TransportPolicy {
    TransportPolicy::only(TransportCipher::ChaCha20Poly1305)
}

#[tokio::test]
async fn a_peer_outside_the_policy_is_refused_hard() {
    install_crypto_provider();
    let m = material();
    let fp = m.fingerprint_sha256();

    // Server: the default (AES-256-GCM). Client: ChaCha20 only. No common
    // suite → the handshake fails. Nothing falls back to anything. The server
    // finds it; the client hears the server's alert.
    let config = m
        .server_config_with(&[], &TransportPolicy::default())
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        TlsAcceptor::from(config).accept(tcp).await.map(|_| ())
    });

    let client = pinned_client_config_with(&fp, &[], &chacha(), Expiry::Enforce).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = nettls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let err = TlsConnector::from(client)
        .connect(name, tcp)
        .await
        .map(|_| ())
        .expect_err("no common cipher must be a hard failure");
    assert_eq!(classify(&err), Rejection::HandshakeFailureAlert, "{err}");

    let err = server.await.unwrap().expect_err("the server refuses too");
    assert_eq!(classify(&err), Rejection::NoCommonCipherSuite, "{err}");
}

#[tokio::test]
async fn the_consumers_order_decides() {
    install_crypto_provider();
    let m = material();
    let fp = m.fingerprint_sha256();

    // Both sides offer both; the SERVER's order is what rustls honours, and
    // the server's order is the consumer's list, verbatim.
    let both_chacha_first = TransportPolicy::new(&[
        TransportCipher::ChaCha20Poly1305,
        TransportCipher::Aes256Gcm,
    ])
    .unwrap();
    let both_aes_first = TransportPolicy::new(&[
        TransportCipher::Aes256Gcm,
        TransportCipher::ChaCha20Poly1305,
    ])
    .unwrap();

    let port = start_server(&m, &both_chacha_first).await;
    let suite = connect(port, &fp, &both_aes_first).await.unwrap();
    assert_eq!(suite, "TLS13_CHACHA20_POLY1305_SHA256", "{suite}");

    let port = start_server(&m, &both_aes_first).await;
    let suite = connect(port, &fp, &both_chacha_first).await.unwrap();
    assert_eq!(suite, "TLS13_AES_256_GCM_SHA384", "{suite}");
}

#[tokio::test]
async fn a_widened_server_still_meets_a_default_client() {
    install_crypto_provider();
    let m = material();
    let fp = m.fingerprint_sha256();
    // A consumer that widens its server policy keeps working against every
    // peer that stayed on the default — AES-256-GCM is always in the list.
    let wide = TransportPolicy::new(&[
        TransportCipher::ChaCha20Poly1305,
        TransportCipher::Aes256Gcm,
    ])
    .unwrap();
    let port = start_server(&m, &wide).await;
    let suite = connect(port, &fp, &TransportPolicy::default())
        .await
        .unwrap();
    assert_eq!(suite, "TLS13_AES_256_GCM_SHA384", "{suite}");
}

/// A server that also answers browsers: TLS 1.3 and 1.2, the hybrid first and
/// the classical groups after it.
fn wider() -> TransportPolicy {
    use TransportGroup::{Secp256r1, Secp384r1, X25519, X25519Mlkem768};
    TransportPolicy::exactly(
        &[TransportVersion::Tls13, TransportVersion::Tls12],
        &[X25519Mlkem768, X25519, Secp256r1, Secp384r1],
        &[TransportCipher::Aes256Gcm],
    )
    .unwrap()
}

/// A peer with TLS 1.3 and a classical group only.
fn classical_only() -> TransportPolicy {
    TransportPolicy::exactly(
        &[TransportVersion::Tls13],
        &[TransportGroup::X25519],
        &[TransportCipher::Aes256Gcm],
    )
    .unwrap()
}

/// A peer with TLS 1.2 only.
fn tls12_only() -> TransportPolicy {
    TransportPolicy::exactly(
        &[TransportVersion::Tls12],
        &[TransportGroup::X25519],
        &[TransportCipher::Aes256Gcm],
    )
    .unwrap()
}

/// What one end of a handshake ended on: the TLS version and key-exchange
/// group, or its error.
type Outcome = Result<(ProtocolVersion, NamedGroup), std::io::Error>;

fn ended_on(conn: &CommonState) -> (ProtocolVersion, NamedGroup) {
    (
        conn.protocol_version()
            .expect("a finished handshake has a version"),
        conn.negotiated_key_exchange_group()
            .expect("a finished handshake has a group")
            .name(),
    )
}

/// One handshake between a server and a pinned client with these policies.
/// Returns what the server and the client each ended on.
async fn handshake(server: &TransportPolicy, client: &TransportPolicy) -> (Outcome, Outcome) {
    install_crypto_provider();
    let m = material();
    let config = m.server_config_with(&[], server).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = TlsAcceptor::from(config).accept(tcp).await?;
        Ok(ended_on(tls.get_ref().1))
    });

    let config =
        pinned_client_config_with(&m.fingerprint_sha256(), &[], client, Expiry::Enforce).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = nettls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    // The client's stream stays open until the server has finished.
    let (client, _stream) = match TlsConnector::from(config).connect(name, tcp).await {
        Ok(tls) => (Ok(ended_on(tls.get_ref().1)), Some(tls)),
        Err(e) => (Err(e), None),
    };
    (server.await.unwrap(), client)
}

#[tokio::test]
async fn a_strict_client_meets_a_wider_server_on_the_hybrid() {
    let (server, client) = handshake(&wider(), &TransportPolicy::default()).await;
    let hybrid = (ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768);
    assert_eq!(server.unwrap(), hybrid);
    assert_eq!(client.unwrap(), hybrid);
}

#[tokio::test]
async fn a_wider_server_accepts_a_peer_with_only_classical_groups() {
    let (server, client) = handshake(&wider(), &classical_only()).await;
    let classical = (ProtocolVersion::TLSv1_3, NamedGroup::X25519);
    assert_eq!(server.unwrap(), classical);
    assert_eq!(client.unwrap(), classical);
}

#[tokio::test]
async fn a_wider_server_accepts_a_peer_with_only_tls12() {
    let (server, client) = handshake(&wider(), &tls12_only()).await;
    let tls12 = (ProtocolVersion::TLSv1_2, NamedGroup::X25519);
    assert_eq!(server.unwrap(), tls12);
    assert_eq!(client.unwrap(), tls12);
}

#[tokio::test]
async fn a_strict_end_refuses_a_peer_with_only_classical_groups() {
    // The server finds it, as a strict server or against a strict client;
    // the client hears the server's alert.
    for (server, client) in [
        (TransportPolicy::default(), classical_only()),
        (classical_only(), TransportPolicy::default()),
    ] {
        let (server, client) = handshake(&server, &client).await;
        let server = server.expect_err("the server refuses");
        assert_eq!(classify(&server), Rejection::NoCommonGroup, "{server}");
        let client = client.expect_err("the client is refused");
        assert_eq!(
            classify(&client),
            Rejection::HandshakeFailureAlert,
            "{client}"
        );
    }
}

#[tokio::test]
async fn a_strict_end_refuses_a_peer_with_only_tls12() {
    for (server, client) in [
        (TransportPolicy::default(), tls12_only()),
        (tls12_only(), TransportPolicy::default()),
    ] {
        let (server, client) = handshake(&server, &client).await;
        let server = server.expect_err("the server refuses");
        assert_eq!(classify(&server), Rejection::NoCommonVersion, "{server}");
        let client = client.expect_err("the client is refused");
        assert_eq!(
            classify(&client),
            Rejection::ProtocolVersionAlert,
            "{client}"
        );
    }
}

#[test]
fn the_server_config_carries_only_the_policy_suites() {
    install_crypto_provider();
    let m = material();
    let suites = |policy: &TransportPolicy| -> Vec<String> {
        m.server_config_with(&[], policy)
            .unwrap()
            .crypto_provider()
            .cipher_suites
            .iter()
            .map(|s| format!("{:?}", s.suite()))
            .collect()
    };
    // The suites of the policy's ciphers for the policy's versions.
    assert_eq!(
        suites(&TransportPolicy::default()),
        ["TLS13_AES_256_GCM_SHA384"]
    );
    assert_eq!(
        suites(&wider()),
        [
            "TLS13_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        ]
    );
    // And the process-global provider (for OTHER libraries) is untouched.
    let _ = Arc::clone(&nettls::provider());
    assert!(nettls::provider().cipher_suites.len() > 3);
}

#[test]
fn every_config_carries_the_policys_groups_in_its_order() {
    install_crypto_provider();
    let m = material();
    let fp = m.fingerprint_sha256();
    let resolver = RotatingResolver::new(&m).unwrap();
    let trust = Trust::from_approval(Generation::from_der(m.cert_chain()[0].as_ref()).unwrap());
    let groups = |provider: &CryptoProvider| -> Vec<String> {
        provider
            .kx_groups
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect()
    };

    // The nine builders without a policy: X25519MLKEM768 alone, and TLS 1.3
    // suites alone. rustls enables a version only with a suite for it, so
    // TLS 1.2 is off.
    let servers = [
        m.server_config(),
        m.server_config_with_alpn(&[]),
        resolver.server_config(),
        resolver.server_config_with_alpn(&[]),
    ]
    .map(Result::unwrap);
    let clients = [
        trust.client_config(),
        trust.client_config_with_alpn(&[]),
        pinned_client_config(&fp),
        pinned_client_config_with_alpn(&fp, &[]),
        unverified_client_config(),
    ]
    .map(Result::unwrap);
    let providers: Vec<&CryptoProvider> = (servers.iter().map(|c| &**c.crypto_provider()))
        .chain(clients.iter().map(|c| &**c.crypto_provider()))
        .collect();
    for (i, provider) in providers.into_iter().enumerate() {
        assert_eq!(groups(provider), ["X25519MLKEM768"], "config {i}");
        assert!(
            provider
                .cipher_suites
                .iter()
                .all(|s| s.version().version == ProtocolVersion::TLSv1_3),
            "config {i}"
        );
    }

    // A policy's groups reach every builder that takes one, in its order.
    let policy = TransportPolicy::exactly(
        &[TransportVersion::Tls13],
        &[TransportGroup::X25519, TransportGroup::X25519Mlkem768],
        &[TransportCipher::Aes256Gcm],
    )
    .unwrap();
    let servers = [
        m.server_config_with(&[], &policy),
        resolver.server_config_with(&[], &policy),
    ]
    .map(Result::unwrap);
    let clients = [
        trust.client_config_with(&[], &policy, Expiry::Enforce),
        pinned_client_config_with(&fp, &[], &policy, Expiry::Enforce),
        unverified_client_config_with(&[], &policy),
    ]
    .map(Result::unwrap);
    let providers: Vec<&CryptoProvider> = (servers.iter().map(|c| &**c.crypto_provider()))
        .chain(clients.iter().map(|c| &**c.crypto_provider()))
        .collect();
    for (i, provider) in providers.into_iter().enumerate() {
        assert_eq!(groups(provider), ["X25519", "X25519MLKEM768"], "config {i}");
    }
}
