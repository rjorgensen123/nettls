// SPDX-License-Identifier: MIT OR Apache-2.0
//! **M-6** — the §6 model against a live server that swaps certificates while
//! running.
//!
//! This is the test that was missing when phase 3.1 was wrongly ticked off as
//! done. The unit tests showed the state machine was correct; they could not
//! show it was *connected to anything*. Here the traffic runs over a real TCP
//! socket, with a real rustls handshake, and the server swaps certificates
//! between two connections.
//!
//! What the test actually has to prove:
//!
//! 1. An announced successor is accepted **without** the client being told
//!    when the swap happens (§6.7 — asynchronous rotation).
//! 2. `previous` is **not** accepted in a handshake after promotion, even
//!    though it is still used to verify announcements (§6.3, the two roles).
//! 3. A certificate that is neither `current` nor `next` is rejected
//!    (§6.8b).

use std::sync::Arc;

use nettls::announcement::{Announcement, Handled, Receipt};
use nettls::generations::{Generation, Trust};
use nettls::pin::{Rejection, classify};
use nettls::{CertSource, KeyKind, SelfSignedParams, TlsMaterial};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// One generation: material, PEM, fingerprint and signing key.
struct Gen {
    material: TlsMaterial,
    pem: String,
    fp: String,
    pkcs8: krypto::SecretBuf,
}

impl Gen {
    /// A second locked copy of the key — `SecretBuf` is not `Clone` by design.
    fn key(&self) -> krypto::SecretBuf {
        self.pkcs8
            .expose(|b| krypto::SecretBuf::from_vec(b.to_vec()))
            .expect("mlock")
    }
}

fn generation() -> Gen {
    generation_from(SelfSignedParams::new("localhost", ["localhost"]))
}

/// One generation whose certificate has a key of `kind` (0.12.0).
fn generation_of(kind: KeyKind) -> Gen {
    generation_from(SelfSignedParams::new("localhost", ["localhost"]).key(kind))
}

fn generation_from(params: SelfSignedParams) -> Gen {
    let material = TlsMaterial::load(&CertSource::self_signed(params)).expect("self-signed");
    let der = material.cert_chain()[0].as_ref().to_vec();
    let pem = pem_of(&der);
    let fp = material.fingerprint_sha256();
    let pkcs8 = pkcs8_of(&material);
    Gen {
        material,
        pem,
        fp,
        pkcs8,
    }
}

fn pem_of(der: &[u8]) -> String {
    use std::fmt::Write;
    let b64 = base64_std(der);
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        let _ = writeln!(s, "{}", std::str::from_utf8(line).unwrap());
    }
    s.push_str("-----END CERTIFICATE-----\n");
    s
}

fn base64_std(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for b in data.chunks(3) {
        let n = ((b[0] as u32) << 16)
            | ((*b.get(1).unwrap_or(&0) as u32) << 8)
            | (*b.get(2).unwrap_or(&0) as u32);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if b.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if b.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Extracts PKCS#8 from the material via `save_pem` + `load`, since the
/// internal conversion is not public.
fn pkcs8_of(m: &TlsMaterial) -> krypto::SecretBuf {
    let dir = std::env::temp_dir().join(format!(
        "nettls-m6-{}-{}",
        std::process::id(),
        m.fingerprint_sha256()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    m.save_pem(&dir).unwrap();
    let key_pem = std::fs::read_to_string(dir.join(nettls::KEY_FILE)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    use rustls_pki_types::pem::PemObject;
    let n = rustls_pki_types::PrivatePkcs8KeyDer::from_pem_slice(key_pem.as_bytes())
        .expect("pkcs8 key");
    krypto::SecretBuf::from_vec(n.secret_pkcs8_der().to_vec()).expect("mlock")
}

/// A server that presents exactly one certificate, and can be restarted with
/// a different one on the same port.
async fn server(port: u16, cfg: Arc<rustls::ServerConfig>) -> tokio::task::JoinHandle<()> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await.expect("bind");
    tokio::spawn(async move {
        let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut s) = acceptor.accept(tcp).await {
                    let _ = s.write_all(b"hey").await;
                    let _ = s.shutdown().await;
                }
            });
        }
    })
}

/// One handshake. `Ok(())` means the client accepted the server's certificate.
async fn connect_to(
    trust: &Trust,
    port: u16,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let cfg = trust.client_config()?;
    let connector = tokio_rustls::TlsConnector::from(cfg);
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut s = connector.connect(name, tcp).await?;
    let mut buf = [0u8; 3];
    s.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"hey");
    Ok(())
}

/// The lowest port an unprivileged test server may listen on.
const FIRST_PORT: u32 = 1024;

/// A port for a test server: below the range the system hands out for
/// outgoing connections, never the same twice in this process, and checked by
/// binding it once.
///
/// A port from binding port 0 comes from that range. These tests run in
/// parallel threads, and between dropping such a listener and the server
/// binding the port, the system can hand the port out again, as the local end
/// of another test's connection or to another call. Where the range cannot be
/// read (the Linux file below), or leaves no room under it, the port comes
/// from binding port 0.
fn free_port() -> u16 {
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    let low = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|text| text.split_whitespace().next()?.parse::<u32>().ok())
        .unwrap_or(FIRST_PORT);
    let span = low.saturating_sub(FIRST_PORT);
    let start = if span > 0 {
        std::process::id() % span
    } else {
        0
    };
    let mut given = GIVEN.lock().unwrap();
    for i in 0..span {
        let port = u16::try_from(FIRST_PORT + (start + i) % span).expect("a port below the range");
        if given.contains(&port) {
            continue;
        }
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            given.push(port);
            return port;
        }
    }
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test(flavor = "multi_thread")]
async fn announced_successor_accepted_without_client_knowing_when() {
    nettls::install_crypto_provider();

    let c0 = generation();
    let c1 = generation();
    let port = free_port();

    // The operator has approved c0.
    let trust = Trust::from_approval(
        Generation::from_der(c0.material.cert_chain()[0].as_ref().to_vec()).unwrap(),
    );

    // Server on c0. Sanity: the pin works NOW — without this the rest could
    // have "passed" against a dead server.
    let s0 = server(port, c0.cfg()).await;
    connect_to(&trust, port)
        .await
        .expect("cannot be assessed: c0 does not get through to begin with");

    // The announcement: c0 appoints c1. First rotation → single-signed (§6.3).
    let k = Announcement::new("gateway", None, (&c0.fp_bar(), &c0.pkcs8), &c1.pem, 1).unwrap();
    assert!(k.is_bootstrap(), "a first announcement has no previous");
    trust
        .receive(&k, "gateway")
        .expect("the announcement must be accepted");

    // The server swaps. The client has NOT been told when.
    s0.abort();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let s1 = server(port, c1.cfg()).await;

    connect_to(&trust, port)
        .await
        .expect("M-6 BROKEN: the announced successor was not accepted");

    // And the observation must have promoted the state (§6.7).
    let g = trust.state().unwrap();
    assert_eq!(
        g.current().fingerprint(),
        c1.fp_bar(),
        "promotion did not happen on observation"
    );
    assert_eq!(g.previous().unwrap().fingerprint(), c0.fp_bar());
    assert!(g.next().is_none());

    s1.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn previous_generation_does_not_get_in_after_promotion() {
    // The two roles (§6.3): `previous` verifies announcements, but must not
    // be usable for connecting. Mix them, and the window would become wider
    // than necessary — and the window's width is the whole reason a leaked
    // old key stops having value.
    nettls::install_crypto_provider();

    let c0 = generation();
    let c1 = generation();
    let port = free_port();

    let trust = Trust::from_approval(
        Generation::from_der(c0.material.cert_chain()[0].as_ref().to_vec()).unwrap(),
    );
    let k = Announcement::new("gateway", None, (&c0.fp_bar(), &c0.pkcs8), &c1.pem, 1).unwrap();
    trust.receive(&k, "gateway").unwrap();

    // Promote by actually seeing c1.
    let s1 = server(port, c1.cfg()).await;
    connect_to(&trust, port).await.expect("c1 must pass");
    s1.abort();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // We now stand at (previous=c0, current=c1). c0 must NO LONGER get in.
    let s0 = server(port, c0.cfg()).await;
    let r = connect_to(&trust, port).await;
    assert!(
        r.is_err(),
        "the previous generation got into a handshake — the two roles are mixed"
    );
    s0.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_certificate_is_rejected() {
    nettls::install_crypto_provider();

    let c0 = generation();
    let foreign = generation();
    let port = free_port();

    let trust = Trust::from_approval(
        Generation::from_der(c0.material.cert_chain()[0].as_ref().to_vec()).unwrap(),
    );

    let s = server(port, foreign.cfg()).await;
    let r = connect_to(&trust, port).await;
    assert!(r.is_err(), "an unknown certificate was accepted (§6.8b)");
    s.abort();
}

impl Gen {
    /// Server configuration for this generation.
    fn cfg(&self) -> Arc<rustls::ServerConfig> {
        self.material.server_config().expect("server config")
    }

    /// The fingerprint as §6 uses it: the bare hex `fingerprint_sha256()` gives.
    fn fp_bar(&self) -> String {
        self.fp.clone()
    }
}

// --------------------------------------------------------------------------- //
// 3.6 — the announcer actually drives a rotation, end to end
// --------------------------------------------------------------------------- //

/// The whole cycle over real TCP: announce → the client stores → receipt →
/// swap → the client connects to the new one **without having been told
/// when**.
///
/// And the actual gate: **the server does not swap before the receipt is in.**
/// Roll before the peer has stored the new one, and the peer's handshake
/// fails that very moment — exactly the break §6 exists to avoid.
#[tokio::test(flavor = "multi_thread")]
async fn announcer_rolls_only_when_receipt_is_in() {
    use nettls::RotatingResolver;
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};

    nettls::install_crypto_provider();

    let c0 = generation();
    let port = free_port();
    let dir = std::env::temp_dir().join(format!("nettls-36-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    c0.material.save_pem(&dir).unwrap();

    let resolver = Arc::new(RotatingResolver::new(&c0.material).unwrap());
    let announcer = Announcer::new(
        "gateway",
        &dir,
        SelfSignedParams::new("localhost", ["localhost"]),
        resolver.clone(),
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        None,
    )
    .unwrap();

    // A server that reads the resolver live — it swaps when the resolver does.
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let r = resolver.clone();
    let srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let cfg = r.server_config().unwrap();
            tokio::spawn(async move {
                let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
                if let Ok(mut s) = acceptor.accept(tcp).await {
                    let _ = s.write_all(b"hey").await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let trust = Trust::from_approval(
        Generation::from_der(c0.material.cert_chain()[0].as_ref().to_vec()).unwrap(),
    );
    connect_to(&trust, port).await.expect("c0 must pass");

    // Announce.
    assert!(announcer.should_announce(100).unwrap());
    let k = announcer.prepare(100).expect("announcement");
    let new_fp = k.new_fingerprint().to_string();

    // Without a receipt NOTHING may happen — the gate in §6.8a.
    assert!(
        announcer.roll_if_ready(200).unwrap().is_none(),
        "rolled without a receipt — the gate in §6.8a does not hold"
    );
    connect_to(&trust, port).await.expect("must still be c0");

    // The client stores and acknowledges.
    trust
        .receive(&k, "gateway")
        .expect("the client stores the new one");
    let (receipt, key) = receipt_for(&announcer, "service");
    announcer.acked("service", &receipt, &key).unwrap();

    // Now we roll.
    let old = announcer
        .roll_if_ready(200)
        .unwrap()
        .expect("should have rolled now");
    assert!(old.contains(&c0.fp_bar()), "old fp: {old}");

    // The client connects to the new one without being told when the swap happened.
    connect_to(&trust, port)
        .await
        .expect("the announced successor was not accepted after the swap");
    assert_eq!(trust.state().unwrap().current().fingerprint(), new_fp);

    // And the rate limit blocks an immediate new round (M-22).
    assert!(!announcer.should_announce(201).unwrap());

    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// **M-26** — an announced-and-acked promise survives a restart.
///
/// Not "the fields are preserved", but what actually matters: a **new**
/// `Announcer` built from disk keeps the promise the previous one gave. The
/// peer has acked and awaits the new certificate; forget it, and the peer is
/// left holding a promise nobody keeps.
#[tokio::test(flavor = "multi_thread")]
async fn the_promise_survives_a_restart() {
    use nettls::RotatingResolver;
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};

    nettls::install_crypto_provider();

    let c0 = generation();
    let port = free_port();
    let dir = std::env::temp_dir().join(format!("nettls-m26-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    c0.material.save_pem(&dir).unwrap();

    let resolver = Arc::new(RotatingResolver::new(&c0.material).unwrap());
    let params = SelfSignedParams::new("localhost", ["localhost"]);

    // --- "before restart" ------------------------------------------------- //
    let k = {
        let announcer = Announcer::new(
            "gateway",
            &dir,
            params.clone(),
            resolver.clone(),
            OwnMaterial {
                previous: None,
                current: (c0.fp_bar(), c0.key()),
            },
            Schedule::new(vec!["service".to_string()], 0).unwrap(),
            None,
        )
        .unwrap();
        let k = announcer.prepare(100).unwrap();
        let (receipt, key) = receipt_for(&announcer, "service");
        announcer.acked("service", &receipt, &key).unwrap();
        announcer.save_pending().unwrap();
        k
    }; // announcer is dropped — the process "dies"

    // --- "after restart": everything is rebuilt from disk ------------------ //
    let restarted = Announcer::new(
        "gateway",
        &dir,
        params,
        resolver.clone(),
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        None,
    )
    .unwrap();
    // `new` restores the promise itself (§6.17.3): the pending next must be
    // visible in the trio without any extra call.
    assert!(
        restarted.own_trio().unwrap().next_fingerprint.is_some(),
        "M-26 BROKEN: the promise was not read back"
    );
    assert_eq!(
        restarted.pending().unwrap().unwrap().new_fingerprint(),
        k.new_fingerprint(),
        "the restored promise covers a different certificate"
    );

    // The receipt from before the restart must still count — the peer must
    // not have to ack again for no reason.
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let r = resolver.clone();
    let srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let cfg = r.server_config().unwrap();
            tokio::spawn(async move {
                let a = tokio_rustls::TlsAcceptor::from(cfg);
                if let Ok(mut s) = a.accept(tcp).await {
                    let _ = s.write_all(b"hey").await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let old = restarted
        .roll_if_ready(200)
        .unwrap()
        .expect("M-26 BROKEN: the receipt from before the restart did not count");
    assert!(old.contains(&c0.fp_bar()));

    // And the client that stored the announcement before the restart gets through afterwards.
    let trust = Trust::from_approval(
        Generation::from_der(c0.material.cert_chain()[0].as_ref().to_vec()).unwrap(),
    );
    trust.receive(&k, "gateway").unwrap();
    connect_to(&trust, port)
        .await
        .expect("the client does not reach the certificate promised before the restart");

    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// **M-28/M-29** — the keys are locked at rest when a password is set.
///
/// This was the cross-check finding: `lockbox` existed as a primitive, the
/// requirement was noted as covered, and the `Announcer` still wrote `key.pem`
/// in cleartext. A primitive without a coupling is not a requirement
/// fulfilled.
#[tokio::test(flavor = "multi_thread")]
async fn keys_are_locked_when_password_is_set() {
    use nettls::RotatingResolver;
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};

    nettls::install_crypto_provider();

    let c0 = generation();
    let dir = std::env::temp_dir().join(format!("nettls-m28-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let pw = krypto::SecretString::from_string("secret".into()).unwrap();
    let announcer = Announcer::new(
        "gateway",
        &dir,
        SelfSignedParams::new("localhost", ["localhost"]),
        Arc::new(RotatingResolver::new(&c0.material).unwrap()),
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        Some(pw),
    )
    .unwrap();

    announcer.prepare(100).unwrap();

    // No cleartext key anywhere under the directory.
    let mut found_locked = false;
    for e in walk(&dir) {
        let name = e.file_name().unwrap().to_string_lossy().to_string();
        assert_ne!(
            name,
            nettls::KEY_FILE,
            "M-28 BROKEN: cleartext key on disk: {}",
            e.display()
        );
        if name == "material.locked" {
            found_locked = true;
            let b = std::fs::read(&e).unwrap();
            assert_eq!(&b[..8], b"NETTLS\x01\x00", "wrong file format");
            assert!(
                !String::from_utf8_lossy(&b).contains("PRIVATE KEY"),
                "M-28 BROKEN: the key is readable in the 'locked' file"
            );
            // Written through the crate's atomic writer, which sets the mode.
            // `fs::write` would have taken whatever the umask says — typically
            // 0644, so world-readable key material at rest.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&e).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode, 0o600,
                    "the locked material must not be readable by others"
                );
            }
        }
    }
    assert!(found_locked, "found no locked material file");

    // And the material can be read back — locking that cannot be unlocked is
    // not locking, it is loss.
    let (receipt, key) = receipt_for(&announcer, "service");
    announcer.acked("service", &receipt, &key).unwrap();
    assert!(
        announcer.roll_if_ready(200).unwrap().is_some(),
        "could not roll"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// **§6.17.1** — the `previous` key survives a restart after **two** rotations.
///
/// Reported by the reference implementation: a node that had rotated more than
/// once could, after a restart, neither sign nor verify the next announcement.
/// It was left with `current` but `previous = None`, because the previous key
/// lived only in memory.
///
/// The test does not check that a field is preserved, but what actually
/// matters: that a **new** `Announcer` built from disk can still produce a
/// **double-signed** announcement. If `previous` is gone, it becomes
/// single-signed — and then we are back to one key, which is the whole reason
/// §6 exists.
#[tokio::test(flavor = "multi_thread")]
async fn previous_key_survives_restart_after_two_rotations() {
    use nettls::RotatingResolver;
    use nettls::announcer::{Announcer, DAY_S, OwnMaterial, Schedule};

    nettls::install_crypto_provider();

    let c0 = generation();
    let dir = std::env::temp_dir().join(format!("nettls-617-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    c0.material.save_pem(&dir).unwrap();

    let resolver = Arc::new(RotatingResolver::new(&c0.material).unwrap());
    let params = SelfSignedParams::new("localhost", ["localhost"]);
    let t1 = 100;
    let t2 = t1 + DAY_S + 1;
    let t3 = t2 + DAY_S + 1;

    let build = |material| {
        Announcer::new(
            "gateway",
            &dir,
            params.clone(),
            resolver.clone(),
            material,
            Schedule::new(vec!["service".to_string()], 0).unwrap(),
            None,
        )
    };
    let gen0 = || OwnMaterial {
        previous: None,
        current: (c0.fp_bar(), c0.key()),
    };

    // --- "before restart": rotate twice ------------------------------------ //
    {
        let announcer = build(gen0()).unwrap();
        for t in [t1, t2] {
            announcer.prepare(t).unwrap();
            let (receipt, key) = receipt_for(&announcer, "service");
            announcer.acked("service", &receipt, &key).unwrap();
            announcer
                .roll_if_ready(t)
                .unwrap()
                .unwrap_or_else(|| panic!("the rotation at {t} did not happen"));
        }
    } // announcer is dropped — the process "dies"

    // --- "after restart" --------------------------------------------------- //
    // The consumer can only supply generation 0: the keys from gen 1 onwards
    // are made and owned by the crate, and never leave it. `new` restores the
    // chain itself (§6.17.3) — the trio must show a previous straight away.
    let restarted = build(gen0()).unwrap();
    assert!(
        restarted.own_trio().unwrap().previous_fingerprint.is_some(),
        "§6.17.1 BROKEN: the chain was not read back from disk"
    );

    let k = restarted.prepare(t3).unwrap();
    assert!(
        !k.is_bootstrap(),
        "§6.17.1 BROKEN: the announcement is single-signed — the previous key \
         did not survive the restart, and we are back to one key"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The A4/A5 switch point (SPEC-nettls §6.7e): the consumer's gate has the last
/// word, and a `false` postpones with **no side effects**.
#[tokio::test(flavor = "multi_thread")]
async fn the_gate_postpones_the_switch_without_side_effects() {
    use nettls::RotatingResolver;
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};

    nettls::install_crypto_provider();
    let c0 = generation();
    let dir = std::env::temp_dir().join(format!("nettls-gate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    c0.material.save_pem(&dir).unwrap();

    let resolver = std::sync::Arc::new(RotatingResolver::new(&c0.material).unwrap());
    let announcer = Announcer::new(
        "gateway",
        &dir,
        SelfSignedParams::new("localhost", ["localhost"]),
        resolver.clone(),
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        None,
    )
    .unwrap();

    announcer.prepare(100).unwrap();
    let (receipt, key) = receipt_for(&announcer, "service");
    announcer.acked("service", &receipt, &key).unwrap();

    // Everything is ready — but the consumer says "not now".
    let before = resolver.fingerprint_sha256().unwrap();
    assert!(
        announcer
            .roll_if_ready_gated(100, || false)
            .unwrap()
            .is_none(),
        "a false gate must postpone the switch"
    );
    assert_eq!(
        resolver.fingerprint_sha256().unwrap(),
        before,
        "the resolver must be untouched after a postponed switch"
    );
    assert!(
        announcer.own_trio().unwrap().next_fingerprint.is_some(),
        "the pending promise must survive a postponed switch"
    );

    // Same call, gate open: the chain and the serving switch together.
    let old = announcer
        .roll_if_ready_gated(100, || true)
        .unwrap()
        .expect("with an open gate the switch must happen");
    assert_eq!(old, before, "swap must return the fingerprint we served");
    assert_ne!(resolver.fingerprint_sha256().unwrap(), before);
    assert!(announcer.own_trio().unwrap().previous_fingerprint.is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

/// A server with `cert`'s certificate and `key`'s private key.
fn cfg_with_foreign_key(cert: &Gen, key: &Gen) -> Arc<rustls::ServerConfig> {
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
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let key_der = key
        .pkcs8
        .expose(|k| rustls::pki_types::PrivateKeyDer::Pkcs8(k.to_vec().into()));
    let signer = provider
        .key_provider
        .load_private_key(key_der)
        .expect("signing key");
    // `CertifiedKey::new` does not check that key and certificate match.
    let ck = rustls::sign::CertifiedKey::new(vec![cert.material.cert_chain()[0].clone()], signer);
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(Arc::new(ck)))),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn next_without_its_key_does_not_promote() {
    // `next` is public; presenting it without its key must change nothing.
    nettls::install_crypto_provider();

    let c0 = generation();
    let c1 = generation();
    let stranger = generation();
    let port = free_port();

    let trust = Trust::from_approval(
        Generation::from_der(c0.material.cert_chain()[0].as_ref().to_vec()).unwrap(),
    );
    let k = Announcement::new("gateway", None, (&c0.fp_bar(), &c0.pkcs8), &c1.pem, 1).unwrap();
    trust
        .receive(&k, "gateway")
        .expect("the announcement must be accepted");

    let s = server(port, cfg_with_foreign_key(&c1, &stranger)).await;
    let err = connect_to(&trust, port)
        .await
        .expect_err("a handshake without the key must fail");
    assert_eq!(classify(&*err), Rejection::BadHandshakeSignature, "{err}");
    s.abort();

    let g = trust.state().unwrap();
    assert_eq!(
        g.current().fingerprint(),
        c0.fp_bar(),
        "the state moved without proof of the key"
    );
    assert_eq!(g.next().unwrap().fingerprint(), c1.fp_bar());
    assert!(g.previous().is_none());

    // The real successor still gets through, and promotes.
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let s1 = server(port, c1.cfg()).await;
    connect_to(&trust, port)
        .await
        .expect("the real successor must get through");
    assert_eq!(trust.state().unwrap().current().fingerprint(), c1.fp_bar());
    s1.abort();
}

/// A fresh directory holding `c0` as the material.
fn dir_with(name: &str, c0: &Gen) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nettls-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    c0.material.save_pem(&dir).unwrap();
    dir
}

/// The announcer a process builds at start, with `c0` as the anchor.
fn announcer_in(
    dir: &std::path::Path,
    c0: &Gen,
    resolver: &Arc<nettls::RotatingResolver>,
) -> nettls::announcer::Announcer {
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};
    Announcer::new(
        "gateway",
        dir,
        SelfSignedParams::new("localhost", ["localhost"]),
        resolver.clone(),
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        None,
    )
    .unwrap()
}

/// The hybrid private key the peers in these tests sign with.
const PEER_SIGNING_KEY: [u8; 64] = [7; 64];

/// A receipt from `peer` for `a`'s pending announcement, and the key pinned for
/// `peer` that it verifies against.
fn receipt_for(a: &nettls::announcer::Announcer, peer: &str) -> (Receipt, Vec<u8>) {
    let k = a.pending().unwrap().expect("an announcement is pending");
    let signing_key = krypto::SecretBuf::from_vec(PEER_SIGNING_KEY.to_vec()).expect("mlock");
    let key = krypto::sign::mldsa65_ed25519_public(&signing_key).unwrap();
    let receipt =
        Receipt::new(peer, k.announcer(), k.new_fingerprint(), 100, &signing_key).unwrap();
    (receipt, key)
}

#[test]
fn an_acknowledgement_is_verified_before_the_name_is_struck() {
    // 0.12.0: `acked` and `acked_handled` take the message and verify it. A
    // refusal changes neither the waiting list nor the saved promise.
    nettls::install_crypto_provider();
    let c0 = generation();
    let dir = dir_with("acked-verifies", &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    let a = announcer_in(&dir, &c0, &resolver);
    let k = a.prepare(100).unwrap();
    let fp = k.new_fingerprint();
    let (valid, key) = receipt_for(&a, "service");
    let signing_key = krypto::SecretBuf::from_vec(PEER_SIGNING_KEY.to_vec()).unwrap();
    let other_key =
        krypto::sign::mldsa65_ed25519_public(&krypto::SecretBuf::from_vec(vec![9; 64]).unwrap())
            .unwrap();
    let other_fp = "bb".repeat(32);
    let promise = dir.join(nettls::announcer::PENDING_FILE);
    let waiting = || a.status(0, 0).unwrap().waiting_for;
    let saved = std::fs::read(&promise).unwrap();

    let refused = [
        (
            "service",
            valid.clone(),
            other_key.as_slice(),
            "does not hold",
        ),
        (
            "service",
            Receipt::new("service", "gateway", &other_fp, 100, &signing_key).unwrap(),
            key.as_slice(),
            "a different rotation",
        ),
        (
            "service",
            Receipt::new("service", "portal", fp, 100, &signing_key).unwrap(),
            key.as_slice(),
            "for another announcer",
        ),
        (
            "stranger",
            Receipt::new("stranger", "gateway", fp, 100, &signing_key).unwrap(),
            key.as_slice(),
            "not one of the peers",
        ),
    ];
    for (peer, receipt, pinned, why) in refused {
        let err = a.acked(peer, &receipt, pinned).unwrap_err();
        assert!(matches!(err, nettls::TlsError::ProofInvalid(_)), "{err:?}");
        assert!(err.to_string().contains(why), "{err}");
        assert_eq!(waiting(), ["service"]);
        assert_eq!(std::fs::read(&promise).unwrap(), saved);
    }

    // A handled message is verified the same way.
    let handled = Handled::new("service", "gateway", fp, 100, &signing_key).unwrap();
    let err = a
        .acked_handled("service", &handled, &other_key)
        .unwrap_err();
    assert!(err.to_string().contains("does not hold"), "{err}");
    assert_eq!(waiting(), ["service"]);
    assert_eq!(std::fs::read(&promise).unwrap(), saved);

    a.acked("service", &valid, &key).unwrap();
    assert!(waiting().is_empty());
    // Having acknowledged does not let an invalid message through.
    assert!(a.acked("service", &valid, &other_key).is_err());

    // The receipt again, and then a handled message: both `Ok`, and nothing changes.
    let saved = std::fs::read(&promise).unwrap();
    a.acked("service", &valid, &key).unwrap();
    a.acked_handled("service", &handled, &key).unwrap();
    assert!(waiting().is_empty());
    assert_eq!(std::fs::read(&promise).unwrap(), saved);

    // After the switch nothing is announced, and the same receipt came late.
    assert!(a.roll_if_ready(200).unwrap().is_some());
    let err = a.acked("service", &valid, &key).unwrap_err();
    assert!(err.to_string().contains("came late"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_handled_message_alone_lets_the_switch_happen() {
    // 0.12.0: the receipt is lost on the way; the handled message that
    // follows it counts as the acknowledgement.
    nettls::install_crypto_provider();
    let c0 = generation();
    let dir = dir_with("handled-alone", &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    let a = announcer_in(&dir, &c0, &resolver);
    let k = a.prepare(100).unwrap();
    let (_lost, key) = receipt_for(&a, "service");
    let signing_key = krypto::SecretBuf::from_vec(PEER_SIGNING_KEY.to_vec()).unwrap();
    let handled =
        Handled::new("service", "gateway", k.new_fingerprint(), 100, &signing_key).unwrap();

    a.acked_handled("service", &handled, &key).unwrap();
    assert!(a.roll_if_ready(200).unwrap().is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_promise_and_the_switch_survive_restarts_without_save_pending() {
    nettls::install_crypto_provider();
    let c0 = generation();
    let dir = dir_with("promise", &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());

    let a = announcer_in(&dir, &c0, &resolver);
    let k = a.prepare(100).unwrap();
    let (receipt, key) = receipt_for(&a, "service");
    a.acked("service", &receipt, &key).unwrap();
    drop(a);

    let b = announcer_in(&dir, &c0, &resolver);
    assert_eq!(
        b.pending().unwrap().unwrap().new_fingerprint(),
        k.new_fingerprint()
    );
    assert!(
        b.roll_if_ready(200).unwrap().is_some(),
        "the receipt was lost"
    );
    assert!(!dir.join(nettls::announcer::PENDING_FILE).exists());
    assert!(!dir.join("new").exists());
    drop(b);

    let c = announcer_in(&dir, &c0, &resolver);
    let trio = c.own_trio().unwrap();
    assert_eq!(trio.current_fingerprint, k.new_fingerprint());
    assert_eq!(trio.previous_fingerprint.unwrap(), c0.fp_bar());
    assert!(trio.next_fingerprint.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failed_write_changes_nothing_and_the_next_call_switches() {
    nettls::install_crypto_provider();
    let c0 = generation();
    let dir = dir_with("failed-write", &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    let a = announcer_in(&dir, &c0, &resolver);
    let k = a.prepare(100).unwrap();
    let (receipt, key) = receipt_for(&a, "service");
    a.acked("service", &receipt, &key).unwrap();

    // A directory where the previous key is to be written makes that write fail.
    let blocker = dir.join("previous-key.json");
    std::fs::create_dir(&blocker).unwrap();
    assert!(a.roll_if_ready(200).is_err());
    let trio = a.own_trio().unwrap();
    assert_eq!(trio.current_fingerprint, c0.fp_bar());
    assert_eq!(trio.next_fingerprint.as_deref(), Some(k.new_fingerprint()));
    let on_disk = TlsMaterial::load(&CertSource::files(
        dir.join(nettls::CERT_FILE),
        dir.join(nettls::KEY_FILE),
    ))
    .unwrap();
    assert_eq!(on_disk.fingerprint_sha256(), c0.fp);

    std::fs::remove_dir(&blocker).unwrap();
    assert!(a.roll_if_ready(201).unwrap().is_some());
    assert_eq!(
        a.own_trio().unwrap().current_fingerprint,
        k.new_fingerprint()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_switch_refuses_material_that_is_not_what_was_announced() {
    nettls::install_crypto_provider();
    let c0 = generation();
    let dir = dir_with("not-announced", &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    let a = announcer_in(&dir, &c0, &resolver);
    let k = a.prepare(100).unwrap();
    let (receipt, key) = receipt_for(&a, "service");
    a.acked("service", &receipt, &key).unwrap();

    // Something else now lies where the announced certificate was put.
    let other = generation();
    other.material.save_pem(&dir.join("new")).unwrap();

    let err = a.roll_if_ready(200).unwrap_err();
    match &err {
        nettls::TlsError::Io { path, .. } => {
            assert_eq!(path.as_deref(), Some(dir.join("new").as_path()))
        }
        other => panic!("expected Io, got {other:?}"),
    }
    assert!(format!("{err}").contains("was announced"), "{err}");
    // There is no way out but an operator (0.12.0).
    assert!(
        format!("{err}").ends_with("this must be cleaned up by an operator"),
        "{err}"
    );
    assert_eq!(resolver.fingerprint_sha256().unwrap(), c0.fp_bar());
    let trio = a.own_trio().unwrap();
    assert_eq!(trio.current_fingerprint, c0.fp_bar());
    assert_eq!(trio.next_fingerprint.as_deref(), Some(k.new_fingerprint()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_switch_signs_with_the_key_of_the_pair_it_read_from_new() {
    // Another pair lay in `new/` at a start, and the announced one is back by the
    // switch: from then on the announcer signs with the key of the pair it installed.
    nettls::install_crypto_provider();
    let c0 = generation();
    let dir = dir_with("switch-key", &c0);
    let new_dir = dir.join("new");
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    let a = announcer_in(&dir, &c0, &resolver);
    a.prepare(100).unwrap();
    let announced = TlsMaterial::load(&CertSource::files(
        new_dir.join(nettls::CERT_FILE),
        new_dir.join(nettls::KEY_FILE),
    ))
    .unwrap();
    generation().material.save_pem(&new_dir).unwrap();
    drop(a);

    let b = announcer_in(&dir, &c0, &resolver);
    announced.save_pem(&new_dir).unwrap();
    let (receipt, key) = receipt_for(&b, "service");
    b.acked("service", &receipt, &key).unwrap();
    assert!(b.roll_if_ready(200).unwrap().is_some());

    let next = b.prepare(300).unwrap();
    next.verify(
        "gateway",
        Some(c0.material.cert_chain()[0].as_ref()),
        announced.cert_chain()[0].as_ref(),
    )
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn after_a_restart_the_resolver_serves_the_restored_certificate() {
    nettls::install_crypto_provider();
    let c0 = generation();
    let dir = dir_with("restart-serves", &c0);
    // As a service does at every start: the resolver is built from the anchor.
    let start = || {
        let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
        let announcer = announcer_in(&dir, &c0, &resolver);
        (resolver, announcer)
    };

    let (_, first) = start();
    first.prepare(100).unwrap();
    let (receipt, key) = receipt_for(&first, "service");
    first.acked("service", &receipt, &key).unwrap();
    assert!(first.roll_if_ready(200).unwrap().is_some());
    let rolled = first.own_trio().unwrap().current_fingerprint;
    assert_ne!(rolled, c0.fp_bar());
    drop(first);

    let (resolver, second) = start();
    assert_eq!(second.own_trio().unwrap().current_fingerprint, rolled);
    assert_eq!(
        resolver.fingerprint_sha256().unwrap(),
        rolled,
        "the server must present what the chain says is current"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The announcer a process builds at start over `dir`, anchored in `c0`, with
/// `password` or without, and the resolver it was given, built from the anchor.
fn start_in(
    dir: &std::path::Path,
    c0: &Gen,
    password: Option<&str>,
) -> (Arc<nettls::RotatingResolver>, nettls::announcer::Announcer) {
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    let announcer = Announcer::new(
        "gateway",
        dir,
        SelfSignedParams::new("localhost", ["localhost"]),
        resolver.clone(),
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        password.map(|p| krypto::SecretString::from_string(p.into()).unwrap()),
    )
    .unwrap();
    (resolver, announcer)
}

/// The previous-key file in `dir`, by whether the announcer has a password.
fn previous_key_file(dir: &std::path::Path, password: Option<&str>) -> std::path::PathBuf {
    dir.join(match password {
        Some(_) => "previous-key.locked",
        None => "previous-key.json",
    })
}

#[test]
fn a_start_without_the_previous_key_file_serves_the_certificate_in_dir_and_says_so() {
    nettls::install_crypto_provider();
    for password in [None, Some("secret")] {
        let c0 = generation();
        let dir = empty_dir("lost-previous");
        let (_, first) = start_in(&dir, &c0, password);
        first.prepare(100).unwrap();
        let (receipt, key) = receipt_for(&first, "service");
        first.acked("service", &receipt, &key).unwrap();
        assert!(first.roll_if_ready(200).unwrap().is_some());
        let rolled = first.own_trio().unwrap().current_fingerprint;
        drop(first);
        let lost = previous_key_file(&dir, password);
        std::fs::remove_file(&lost).unwrap();

        // The program gives the original anchor, as at every start.
        let (resolver, b) = start_in(&dir, &c0, password);
        let trio = b.own_trio().unwrap();
        assert_eq!(trio.current_fingerprint, rolled);
        assert_eq!(trio.previous_fingerprint, None);
        assert_eq!(resolver.fingerprint_sha256().unwrap(), rolled);
        let status = b.status(0, 30 * 86_400).unwrap();
        assert!(status.previous_key_missing);
        let m = status.message("gateway").unwrap();
        assert!(
            m.starts_with("ERROR: the previous key of gateway is missing."),
            "{m}"
        );
        let err = b.prepare(300).unwrap_err();
        match &err {
            nettls::TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(lost.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(
            err.to_string().contains("the previous-key file is missing"),
            "{err}"
        );
        assert!(!dir.join("new").exists(), "prepare made a new certificate");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_rotation_pending_at_a_start_without_the_previous_key_file_still_switches() {
    nettls::install_crypto_provider();
    for password in [None, Some("secret")] {
        let c0 = generation();
        let dir = empty_dir("lost-previous-pending");
        let (_, first) = start_in(&dir, &c0, password);
        first.prepare(100).unwrap();
        let (receipt, key) = receipt_for(&first, "service");
        first.acked("service", &receipt, &key).unwrap();
        assert!(first.roll_if_ready(200).unwrap().is_some());
        let rolled = first.own_trio().unwrap().current_fingerprint;
        let next = first.prepare(300).unwrap();
        let (receipt, key) = receipt_for(&first, "service");
        first.acked("service", &receipt, &key).unwrap();
        drop(first);
        std::fs::remove_file(previous_key_file(&dir, password)).unwrap();

        let (_, b) = start_in(&dir, &c0, password);
        assert!(
            !b.status(0, 0).unwrap().previous_key_missing,
            "the pending rotation can still switch"
        );
        assert_eq!(b.prepare(400).unwrap(), next);
        let later = 200 + nettls::announcer::MIN_BETWEEN_ROLLS_S;
        assert!(b.roll_if_ready(later).unwrap().is_some());
        assert!(!b.status(0, 0).unwrap().previous_key_missing);
        assert_eq!(b.own_trio().unwrap().previous_fingerprint, Some(rolled));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn the_daily_cap_holds_across_a_restart() {
    nettls::install_crypto_provider();
    let c0 = generation();
    let dir = dir_with("cap", &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    let a = announcer_in(&dir, &c0, &resolver);
    a.prepare(100).unwrap();
    let (receipt, key) = receipt_for(&a, "service");
    a.acked("service", &receipt, &key).unwrap();
    assert!(a.roll_if_ready(200).unwrap().is_some());
    drop(a);

    let b = announcer_in(&dir, &c0, &resolver);
    b.prepare(300).unwrap();
    let (receipt, key) = receipt_for(&b, "service");
    b.acked("service", &receipt, &key).unwrap();
    assert!(
        b.roll_if_ready(400).unwrap().is_none(),
        "a restart must not reset the 24-hour cap"
    );
    let day = nettls::announcer::MIN_BETWEEN_ROLLS_S;
    assert!(b.roll_if_ready(200 + day).unwrap().is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

/// An `Announcer` with a password, in a fresh directory.
fn announcer_with_password(dir: &std::path::Path) -> nettls::announcer::Announcer {
    announcer_for(dir, &generation(), &["service"])
}

/// An `Announcer` with a password over `dir`, anchored in `c0`, waiting for
/// `peers` — as a service builds one at every start.
fn announcer_for(dir: &std::path::Path, c0: &Gen, peers: &[&str]) -> nettls::announcer::Announcer {
    use nettls::RotatingResolver;
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};

    Announcer::new(
        "gateway",
        dir,
        SelfSignedParams::new("localhost", ["localhost"]),
        Arc::new(RotatingResolver::new(&c0.material).unwrap()),
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
        Schedule::new(peers.iter().map(|p| p.to_string()).collect::<Vec<_>>(), 0).unwrap(),
        Some(krypto::SecretString::from_string("secret".into()).unwrap()),
    )
    .unwrap()
}

#[test]
fn the_announcer_says_whether_its_keys_are_locked() {
    // 0.12.0: the fact comes from a call.
    let c0 = generation();
    let locked = std::env::temp_dir().join(format!("nettls-keys-locked-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&locked);
    assert!(announcer_for(&locked, &c0, &["service"]).keys_locked());

    let open = dir_with("keys-open", &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    assert!(!announcer_in(&open, &c0, &resolver).keys_locked());

    let _ = std::fs::remove_dir_all(&locked);
    let _ = std::fs::remove_dir_all(&open);
}

#[test]
fn a_password_over_krypto_limit_is_refused_at_construction() {
    // 0.12.0: refused before anything on disk is read or written, with the
    // answer the lockbox gives for it.
    use nettls::RotatingResolver;
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};

    nettls::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!("nettls-fs0162-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let c0 = generation();
    let max = krypto::password::MAX_PASSWORD_BYTES;
    let err = Announcer::new(
        "gateway",
        &dir,
        SelfSignedParams::new("localhost", ["localhost"]),
        Arc::new(RotatingResolver::new(&c0.material).unwrap()),
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        Some(krypto::SecretString::from_string("p".repeat(max + 1)).unwrap()),
    )
    .err()
    .expect("a password over the limit is refused");
    assert!(matches!(err, nettls::TlsError::Params(_)), "{err:?}");
    assert!(
        err.to_string()
            .contains(&format!("password is {} bytes — max {max}", max + 1)),
        "{err}"
    );
    assert!(
        std::fs::read_dir(&dir).unwrap().next().is_none(),
        "the refused announcer created something in {}",
        dir.display()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Requires `r` to be a `Params` refusal (`what` names the call) whose text
/// holds `text` and not the word "marker".
fn refused_unshown(what: &str, r: Result<(), nettls::TlsError>, text: &str) {
    let err = r.expect_err(what);
    assert!(
        matches!(err, nettls::TlsError::Params(_)),
        "{what}: {err:?}"
    );
    assert!(err.to_string().contains(text), "{what}: {err}");
    assert!(!err.to_string().contains("marker"), "{what}: {err}");
}

/// An empty directory under the temp dir, named after `name`.
fn empty_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nettls-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn a_name_outside_the_component_rule_is_refused_before_it_is_compared_or_shown() {
    // 0.12.0: the names the program gives are checked first; `Announcer::new`
    // checks its own before anything on disk is read or written.
    use nettls::RotatingResolver;
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};
    use nettls::approval::{Approval, Context, Recognition};

    nettls::install_crypto_provider();
    let bad = format!("{}marker", "x".repeat(27));
    let text = "too long (max 32 characters for a component name)";
    let c0 = generation();
    let c1 = generation();
    let resolver = Arc::new(RotatingResolver::new(&c0.material).unwrap());

    let empty = empty_dir("name-rule-new");
    let made = Announcer::new(
        bad.as_str(),
        &empty,
        SelfSignedParams::new("localhost", ["localhost"]),
        resolver.clone(),
        OwnMaterial {
            previous: None,
            current: (c0.fp.clone(), c0.key()),
        },
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        None,
    );
    refused_unshown("Announcer::new", made.map(|_| ()), text);
    assert!(
        std::fs::read_dir(&empty).unwrap().next().is_none(),
        "the refused announcer created something in {}",
        empty.display()
    );
    let _ = std::fs::remove_dir_all(&empty);

    let signing_key = krypto::SecretBuf::from_vec(PEER_SIGNING_KEY.to_vec()).unwrap();
    let key = krypto::sign::mldsa65_ed25519_public(&signing_key).unwrap();
    let der0 = c0.material.cert_chain()[0].as_ref().to_vec();
    let k = Announcement::new("gateway", None, (&c0.fp, &c0.pkcs8), &c1.pem, 100).unwrap();
    let receipt = Receipt::new("service", "gateway", &c1.fp, 100, &signing_key).unwrap();
    let handled = Handled::new("service", "gateway", &c1.fp, 100, &signing_key).unwrap();
    let approval =
        Approval::new("gateway", &c0.fp, "operator", 100, "portal", &signing_key).unwrap();
    let keys = |id: &str| (id == "portal").then(|| key.clone());
    let verified = [
        ("Announcement::verify", k.verify(&bad, None, &der0)),
        ("Receipt::verify", receipt.verify(&bad, &key, &c1.fp)),
        ("Handled::verify", handled.verify(&bad, &key, &c1.fp)),
        ("Approval::verify", approval.verify(&bad, &keys)),
    ];
    for (what, r) in verified {
        refused_unshown(what, r, text);
    }
    let context = Context {
        peer: &bad,
        keys: &keys,
        previous_der: None,
        current_der: Some(&der0),
    };
    for r in [
        Recognition::Operator(approval.clone()),
        Recognition::Schedule(Box::new(k.clone())),
    ] {
        refused_unshown("Recognition::verify", r.verify(&context), text);
    }

    let mut schedule = Schedule::new(vec!["service".to_string()], 0).unwrap();
    schedule.announced(100);
    let acked = schedule.acked(&bad, &receipt, &key, &c1.fp);
    refused_unshown("Schedule::acked", acked, text);
    let acked = schedule.acked_handled(&bad, &handled, &key, &c1.fp);
    refused_unshown("Schedule::acked_handled", acked, text);

    let dir = dir_with("name-rule-acked", &c0);
    let a = announcer_in(&dir, &c0, &resolver);
    a.prepare(100).unwrap();
    refused_unshown("Announcer::acked", a.acked(&bad, &receipt, &key), text);
    let acked = a.acked_handled(&bad, &handled, &key);
    refused_unshown("Announcer::acked_handled", acked, text);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_fingerprint_outside_the_rule_is_refused_before_it_is_compared_or_shown() {
    // 0.12.0: 64 lowercase hex characters, by `require_fingerprint`;
    // `Announcer::new` checks its anchor before anything on disk.
    use nettls::RotatingResolver;
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};

    nettls::install_crypto_provider();
    let c0 = generation();
    let c1 = generation();
    let bad = format!("{}marker", &c1.fp[..60]);
    let text = "expected 64 hex characters without a «sha256:» prefix, got 66 bytes";
    let resolver = Arc::new(RotatingResolver::new(&c0.material).unwrap());

    let empty = empty_dir("fingerprint-rule-new");
    for (previous, current) in [(None, bad.clone()), (Some(bad.clone()), c0.fp.clone())] {
        let made = Announcer::new(
            "gateway",
            &empty,
            SelfSignedParams::new("localhost", ["localhost"]),
            resolver.clone(),
            OwnMaterial {
                previous: previous.map(|fp| (fp, c0.key())),
                current: (current, c0.key()),
            },
            Schedule::new(vec!["service".to_string()], 0).unwrap(),
            None,
        );
        refused_unshown("Announcer::new", made.map(|_| ()), text);
        assert!(
            std::fs::read_dir(&empty).unwrap().next().is_none(),
            "the refused announcer created something in {}",
            empty.display()
        );
    }
    let _ = std::fs::remove_dir_all(&empty);

    let signing_key = krypto::SecretBuf::from_vec(PEER_SIGNING_KEY.to_vec()).unwrap();
    let key = krypto::sign::mldsa65_ed25519_public(&signing_key).unwrap();
    let receipt = Receipt::new("service", "gateway", &c1.fp, 100, &signing_key).unwrap();
    let handled = Handled::new("service", "gateway", &c1.fp, 100, &signing_key).unwrap();
    refused_unshown(
        "Receipt::verify",
        receipt.verify("service", &key, &bad),
        text,
    );
    refused_unshown(
        "Handled::verify",
        handled.verify("service", &key, &bad),
        text,
    );
    let mut schedule = Schedule::new(vec!["service".to_string()], 0).unwrap();
    schedule.announced(100);
    let acked = schedule.acked("service", &receipt, &key, &bad);
    refused_unshown("Schedule::acked", acked, text);
    let acked = schedule.acked_handled("service", &handled, &key, &bad);
    refused_unshown("Schedule::acked_handled", acked, text);
    assert_eq!(schedule.waiting_for(), ["service"]);
    schedule.acked("service", &receipt, &key, &c1.fp).unwrap();
    assert!(schedule.waiting_for().is_empty());
}

#[test]
fn saving_with_a_password_writes_nothing_in_cleartext_first() {
    // Up to 0.10 `save` wrote the key in cleartext to `.tmp-material/`, then
    // read it back, locked it and deleted the directory. Now it is built and
    // locked in memory: a staging directory planted where it used to be is
    // neither written to nor removed (0.11.0).
    nettls::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!("nettls-fs0073-a-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let announcer = announcer_with_password(&dir);

    let staging = dir.join("new").join(".tmp-material");
    std::fs::create_dir_all(&staging).unwrap();
    announcer.prepare(100).unwrap();

    assert!(staging.is_dir(), "save went through the staging directory");
    assert!(
        std::fs::read_dir(&staging).unwrap().next().is_none(),
        "save wrote to the staging directory"
    );
    assert!(dir.join("new").join("material.locked").is_file());

    // And what was locked in memory reads back.
    let (receipt, key) = receipt_for(&announcer, "service");
    announcer.acked("service", &receipt, &key).unwrap();
    assert!(
        announcer.roll_if_ready(200).unwrap().is_some(),
        "could not roll"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_cleartext_key_left_by_an_old_crash_is_removed_at_start() {
    // A crash under 0.10 between writing and deleting `.tmp-material/` left
    // the key there in cleartext. The next start removes it (0.11.0).
    nettls::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!("nettls-fs0073-b-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let left = [
        dir.join(".tmp-material"),
        dir.join("new").join(".tmp-material"),
    ];
    for d in &left {
        std::fs::create_dir_all(d).unwrap();
        std::fs::write(d.join(nettls::KEY_FILE), b"-----BEGIN PRIVATE KEY-----\n").unwrap();
    }

    let announcer = announcer_with_password(&dir);

    for d in &left {
        assert!(
            !d.exists(),
            "a cleartext key is still on disk: {}",
            d.display()
        );
        // And the caller can ask what was done (0.12.0).
        let said = format!("removed {}", d.display());
        assert!(
            announcer.repaired().iter().any(|r| r.starts_with(&said)),
            "{:?}",
            announcer.repaired()
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_pending_file_that_cannot_be_removed_is_an_error_that_says_why() {
    // With nothing pending, `save_pending` removes an old promise. A failure
    // used to be ignored; it is now an error naming the file and what a
    // leftover would do (0.11.0).
    nettls::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!("nettls-fs0075-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let announcer = announcer_with_password(&dir);

    // A directory where the file should be: removing it as a file fails.
    let promise = dir.join(nettls::announcer::PENDING_FILE);
    std::fs::create_dir_all(&promise).unwrap();
    let err = announcer.save_pending().unwrap_err().to_string();
    assert!(err.contains(nettls::announcer::PENDING_FILE), "{err}");
    assert!(err.contains("nothing is pending"), "{err}");
    assert!(err.contains("promised rotation"), "{err}");

    // Nothing there is fine.
    std::fs::remove_dir(&promise).unwrap();
    announcer.save_pending().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_peer_removed_while_waiting_no_longer_blocks_the_rotation() {
    // Without `Announcer::remove_peer` a decommissioned module blocked every
    // rotation for good (0.11.0).
    nettls::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!("nettls-fs0076-a-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let announcer = announcer_for(&dir, &generation(), &["service", "portal"]);

    announcer.prepare(100).unwrap();
    let (receipt, key) = receipt_for(&announcer, "service");
    announcer.acked("service", &receipt, &key).unwrap();
    assert!(
        announcer.roll_if_ready(200).unwrap().is_none(),
        "rolled without portal"
    );
    announcer.remove_peer("portal").unwrap();
    assert!(
        announcer.roll_if_ready(200).unwrap().is_some(),
        "portal still blocks"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_peer_added_while_waiting_must_ack_too() {
    nettls::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!("nettls-fs0076-b-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let announcer = announcer_for(&dir, &generation(), &["service"]);

    announcer.prepare(100).unwrap();
    announcer.add_peer("portal").unwrap();
    let (receipt, key) = receipt_for(&announcer, "service");
    announcer.acked("service", &receipt, &key).unwrap();
    assert!(
        announcer.roll_if_ready(200).unwrap().is_none(),
        "rolled without portal"
    );
    let (receipt, key) = receipt_for(&announcer, "portal");
    announcer.acked("portal", &receipt, &key).unwrap();
    assert!(
        announcer.roll_if_ready(200).unwrap().is_some(),
        "could not roll"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn after_a_restart_a_peer_taken_out_of_the_list_is_not_waited_for() {
    // The waiting list on disk names `portal`; the consumer's list at the
    // next start does not. Before 0.11.0 the restart kept waiting for it.
    nettls::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!("nettls-fs0076-c-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let c0 = generation();
    {
        let announcer = announcer_for(&dir, &c0, &["service", "portal"]);
        announcer.prepare(100).unwrap();
        let (receipt, key) = receipt_for(&announcer, "service");
        announcer.acked("service", &receipt, &key).unwrap();
    } // the process "dies"

    let announcer = announcer_for(&dir, &c0, &["service"]);
    assert!(
        announcer.roll_if_ready(200).unwrap().is_some(),
        "the restart still waits for a peer that is no longer in the list"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn after_a_restart_a_peer_added_to_the_list_is_waited_for() {
    // `portal` comes into the consumer's list after the announcement, at the
    // next start: it is waited for, and is given the same announcement
    // (0.12.0).
    nettls::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!("nettls-peer-added-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let c0 = generation();
    let announced = {
        let announcer = announcer_for(&dir, &c0, &["service"]);
        let k = announcer.prepare(100).unwrap();
        let (receipt, key) = receipt_for(&announcer, "service");
        announcer.acked("service", &receipt, &key).unwrap();
        k
    }; // the process "dies"

    let announcer = announcer_for(&dir, &c0, &["service", "portal"]);
    assert_eq!(announcer.status(0, 0).unwrap().waiting_for, ["portal"]);
    assert!(
        announcer.roll_if_ready(200).unwrap().is_none(),
        "rolled without portal"
    );
    assert_eq!(announcer.pending().unwrap(), Some(announced));
    let (receipt, key) = receipt_for(&announcer, "portal");
    announcer.acked("portal", &receipt, &key).unwrap();
    assert!(
        announcer.roll_if_ready(200).unwrap().is_some(),
        "could not roll"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_promise_that_does_not_name_who_has_answered_is_read_by_its_waiting_list() {
    // The promise file without `answered`: the start waits for the peers in
    // its waiting list that are in the consumer's list, and for no other
    // (0.12.0).
    nettls::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!("nettls-no-answered-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let c0 = generation();
    {
        let announcer = announcer_for(&dir, &c0, &["service"]);
        announcer.prepare(100).unwrap();
        let (receipt, key) = receipt_for(&announcer, "service");
        announcer.acked("service", &receipt, &key).unwrap();
    } // the process "dies"
    let file = dir.join(nettls::announcer::PENDING_FILE);
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert!(json.as_object_mut().unwrap().remove("answered").is_some());
    std::fs::write(&file, serde_json::to_vec(&json).unwrap()).unwrap();

    let announcer = announcer_for(&dir, &c0, &["service", "portal"]);
    assert!(announcer.status(0, 0).unwrap().waiting_for.is_empty());
    assert!(announcer.roll_if_ready(200).unwrap().is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Rotates once without a password in a fresh directory named after `name`,
/// lets `edit` change `previous-key.json`, and builds the announcer again over
/// the same directory, as the next start would.
fn restart_after_editing_previous_key(
    name: &str,
    edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
) -> Result<nettls::announcer::Announcer, nettls::TlsError> {
    restart_after_editing_previous_key_of(name, generation(), edit)
}

/// [`restart_after_editing_previous_key`] with `c0` as the anchor, whose key
/// becomes the previous key (0.12.0).
fn restart_after_editing_previous_key_of(
    name: &str,
    c0: Gen,
    edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
) -> Result<nettls::announcer::Announcer, nettls::TlsError> {
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};

    nettls::install_crypto_provider();
    let dir = dir_with(name, &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    let a = announcer_in(&dir, &c0, &resolver);
    a.prepare(100).unwrap();
    let (receipt, key) = receipt_for(&a, "service");
    a.acked("service", &receipt, &key).unwrap();
    assert!(a.roll_if_ready(200).unwrap().is_some(), "could not roll");
    drop(a);

    let file = dir.join("previous-key.json");
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    edit(
        json.as_object_mut()
            .expect("the previous key is a JSON object"),
    );
    std::fs::write(&file, serde_json::to_vec(&json).unwrap()).unwrap();

    let restarted = Announcer::new(
        "gateway",
        &dir,
        SelfSignedParams::new("localhost", ["localhost"]),
        resolver,
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        None,
    );
    let _ = std::fs::remove_dir_all(&dir);
    restarted
}

#[test]
fn a_previous_key_without_current_is_refused_at_start() {
    let err = restart_after_editing_previous_key("prev-no-current", |m| {
        m.remove("current");
    })
    .err()
    .expect("a previous key without `current` is refused");
    assert!(matches!(err, nettls::TlsError::Proof(_)), "{err:?}");
    assert!(
        err.to_string().contains("which certificate it belongs to"),
        "{err}"
    );
    assert!(err.to_string().contains("0.10.0"), "{err}");
}

#[test]
fn a_previous_key_without_rolled_at_is_refused_at_start() {
    let err = restart_after_editing_previous_key("prev-no-rolled-at", |m| {
        m.remove("rolled_at");
    })
    .err()
    .expect("a previous key without `rolled_at` is refused");
    assert!(matches!(err, nettls::TlsError::Proof(_)), "{err:?}");
    assert!(
        err.to_string()
            .contains("does not say when the pair came about"),
        "{err}"
    );
    assert!(err.to_string().contains("0.10.0"), "{err}");
}

#[test]
fn a_previous_key_for_another_certificate_is_refused_at_start() {
    let name = "prev-other-current";
    let err = restart_after_editing_previous_key(name, |m| {
        m.insert("current".into(), serde_json::Value::String("ab".repeat(32)));
    })
    .err()
    .expect("a previous key that belongs to another certificate is refused");
    // The file's `current`, a well-formed fingerprint, is shown.
    assert!(err.to_string().contains(&"ab".repeat(32)), "{err}");
    refused_for_previous_key_file(name, err, "but the material in");
}

#[test]
fn a_previous_key_file_with_an_unknown_key_is_refused_at_start() {
    let err = restart_after_editing_previous_key("prev-unknown-key", |m| {
        m.insert("extra".into(), 1.into());
    })
    .err()
    .expect("a previous key file with an unknown key is refused");
    assert!(matches!(err, nettls::TlsError::Proof(_)), "{err:?}");
    assert!(
        err.to_string()
            .contains("a value of the wrong type, or an unknown or missing field, at line 1"),
        "{err}"
    );
    assert!(
        err.to_string().contains(
            "It cannot be used. An operator must put a good copy of the file back, or start the \
             announcer over with an empty directory and a new anchor"
        ),
        "{err}"
    );
}

#[test]
fn a_previous_key_file_that_cannot_be_parsed_is_refused_without_its_content() {
    // 0.12.0
    let err = restart_after_editing_previous_key("prev-pkcs8-text", |m| {
        m.insert("pkcs8".into(), "EXAMPLE-KEY-AS-TEXT".into());
    })
    .err()
    .expect("a previous key file whose pkcs8 is a string is refused");
    assert!(matches!(err, nettls::TlsError::Proof(_)), "{err:?}");
    assert!(!err.to_string().contains("EXAMPLE-KEY-AS-TEXT"), "{err}");
    assert!(err.to_string().contains("at line 1 column "), "{err}");
}

/// Requires `err` to be `Io` for the previous-key file that
/// `restart_after_editing_previous_key` edited for `name`, with a text that
/// holds `text`.
fn refused_for_previous_key_file(name: &str, err: nettls::TlsError, text: &str) {
    let file = std::env::temp_dir()
        .join(format!("nettls-{name}-{}", std::process::id()))
        .join("previous-key.json");
    match &err {
        nettls::TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(file.as_path())),
        other => panic!("expected Io, got {other:?}"),
    }
    assert!(err.to_string().contains(text), "{err}");
}

/// Requires `err` to be `Proof` with a text that names the previous-key file
/// that `restart_after_editing_previous_key` edited for `name`, and holds
/// `text`.
fn proof_for_previous_key_file(name: &str, err: nettls::TlsError, text: &str) {
    let file = std::env::temp_dir()
        .join(format!("nettls-{name}-{}", std::process::id()))
        .join("previous-key.json");
    assert!(matches!(err, nettls::TlsError::Proof(_)), "{err:?}");
    let shown = err.to_string();
    let named = format!("the previous-key file {} cannot be used", file.display());
    assert!(shown.contains(&named), "{err}");
    assert!(shown.contains(text), "{err}");
}

#[test]
fn a_previous_key_whose_fingerprint_is_not_lowercase_hex_is_refused_at_start() {
    // 0.12.0
    let name = "prev-upper-fingerprint";
    let err = restart_after_editing_previous_key(name, |m| {
        let upper = m["fingerprint"].as_str().unwrap().to_uppercase();
        m.insert("fingerprint".into(), upper.into());
    })
    .err()
    .expect("a fingerprint in upper case is refused");
    proof_for_previous_key_file(
        name,
        err,
        "`fingerprint`: fingerprints are written in lowercase",
    );
}

#[test]
fn a_previous_key_whose_current_is_not_a_fingerprint_is_refused_at_start() {
    // 0.12.0
    let name = "prev-current-not-fingerprint";
    let err = restart_after_editing_previous_key(name, |m| {
        m.insert("current".into(), "EXAMPLE-NOT-A-FINGERPRINT".into());
    })
    .err()
    .expect("a `current` that is not a fingerprint is refused");
    assert!(
        !err.to_string().contains("EXAMPLE-NOT-A-FINGERPRINT"),
        "{err}"
    );
    proof_for_previous_key_file(name, err, "`current`: expected 64 hex characters");
}

#[test]
fn a_previous_key_of_neither_kind_is_refused_at_start() {
    // 0.12.0: the first byte of the PKCS#8 changed, so krypto reads the key
    // as neither an ECDSA P-256 key nor an ML-DSA-65 key.
    let name = "prev-changed-key";
    let err = restart_after_editing_previous_key(name, |m| {
        let byte = &mut m["pkcs8"][0];
        *byte = (byte.as_u64().unwrap() ^ 1).into();
    })
    .err()
    .expect("a changed key is refused");
    proof_for_previous_key_file(
        name,
        err,
        "`pkcs8`: neither a usable ECDSA P-256 private key",
    );
}

/// The previous-key file carries the certificate of the previous generation,
/// and a start checks the key against it, the same way for every kind: the key
/// of another certificate of the same kind is refused (0.12.0).
#[test]
fn a_previous_key_that_is_not_the_key_of_its_certificate_is_refused_at_start() {
    for kind in [KeyKind::EcdsaP256, KeyKind::MlDsa65] {
        let name = format!("prev-other-key-{kind:?}");
        let other = generation_of(kind);
        let err = restart_after_editing_previous_key_of(&name, generation_of(kind), |m| {
            m.insert("pkcs8".into(), other.pkcs8.expose(|k| k.to_vec()).into());
        })
        .err()
        .expect("a key that is not the certificate's is refused");
        proof_for_previous_key_file(
            &name,
            err,
            "`pkcs8` is not the key of the certificate in `cert_pem`",
        );
    }
}

/// A certificate in the previous-key file that is not the one `fingerprint`
/// names is refused at start, for every kind (0.12.0).
#[test]
fn a_certificate_in_the_previous_key_file_of_another_fingerprint_is_refused_at_start() {
    for kind in [KeyKind::EcdsaP256, KeyKind::MlDsa65] {
        let name = format!("prev-other-cert-{kind:?}");
        let other = generation_of(kind);
        let err = restart_after_editing_previous_key_of(&name, generation_of(kind), |m| {
            m.insert("cert_pem".into(), other.pem.clone().into());
        })
        .err()
        .expect("a certificate of another fingerprint is refused");
        proof_for_previous_key_file(
            &name,
            err,
            "the SHA-256 fingerprint of the certificate in `cert_pem` is not `fingerprint`",
        );
    }
}

/// A previous-key file without `cert_pem`, as an earlier nettls writes it, is
/// read without the check of the certificate, and the next switch writes the
/// file with the certificate (0.12.0).
#[test]
fn a_previous_key_file_without_its_certificate_loads_and_the_next_switch_writes_it() {
    use nettls::announcer::DAY_S;

    nettls::install_crypto_provider();
    for kind in [KeyKind::EcdsaP256, KeyKind::MlDsa65] {
        let c0 = generation_of(kind);
        let dir = dir_with("prev-without-cert", &c0);
        let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
        let a = announcer_in(&dir, &c0, &resolver);
        a.prepare(100).unwrap();
        acknowledge_and_switch(&a, 100);
        let rolled = a.own_trio().unwrap().current_fingerprint;
        drop(a);

        let file = dir.join("previous-key.json");
        let read = || -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap()
        };
        let mut json = read();
        assert!(json.as_object_mut().unwrap().remove("cert_pem").is_some());
        std::fs::write(&file, serde_json::to_vec(&json).unwrap()).unwrap();

        // A restart builds the resolver from the anchor again.
        let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
        let b = announcer_in(&dir, &c0, &resolver);
        assert_eq!(
            b.own_trio().unwrap().previous_fingerprint,
            Some(c0.fp_bar())
        );
        let later = 100 + DAY_S + 1;
        b.prepare(later).unwrap();
        acknowledge_and_switch(&b, later);
        let json = read();
        assert_eq!(json["fingerprint"].as_str(), Some(rolled.as_str()));
        let cert_pem = json["cert_pem"]
            .as_str()
            .expect("the next switch writes the certificate");
        assert_eq!(
            nettls::announcement::fingerprint_from_pem(cert_pem).unwrap(),
            rolled
        );
        drop(b);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The previous-key file a switch writes carries the certificate of the
/// previous generation, and a restart reads it and signs with its key, without
/// a password and with one, for every kind (0.12.0).
#[test]
fn the_previous_key_file_with_its_certificate_survives_a_switch_and_a_restart() {
    use nettls::announcer::DAY_S;

    nettls::install_crypto_provider();
    for kind in [KeyKind::EcdsaP256, KeyKind::MlDsa65] {
        for password in [None, Some("secret")] {
            let c0 = generation_of(kind);
            let dir = empty_dir("prev-cert-restart");
            let (_, a) = start_in(&dir, &c0, password);
            a.prepare(100).unwrap();
            acknowledge_and_switch(&a, 100);
            drop(a);

            let bytes = std::fs::read(previous_key_file(&dir, password)).unwrap();
            let json: serde_json::Value = match password {
                None => serde_json::from_slice(&bytes).unwrap(),
                Some(p) => {
                    let p = krypto::SecretString::from_string(p.into()).unwrap();
                    nettls::lockbox::unlock(&p, &bytes)
                        .unwrap()
                        .expose(|b| serde_json::from_slice(b).unwrap())
                }
            };
            let cert_pem = json["cert_pem"].as_str().expect("the certificate");
            assert_eq!(
                nettls::announcement::fingerprint_from_pem(cert_pem).unwrap(),
                c0.fp_bar()
            );

            let (_, b) = start_in(&dir, &c0, password);
            assert_eq!(
                b.own_trio().unwrap().previous_fingerprint,
                Some(c0.fp_bar())
            );
            assert!(!b.prepare(100 + DAY_S + 1).unwrap().is_bootstrap());
            drop(b);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

/// The `fingerprint` of `previous-key.json` in `dir`, and the fingerprint of
/// the certificate it carries as `cert_pem`, `None` when it carries none.
fn previous_key_file_certificate(dir: &std::path::Path) -> (String, Option<String>) {
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("previous-key.json")).unwrap()).unwrap();
    let cert = json
        .get("cert_pem")
        .map(|pem| nettls::announcement::fingerprint_from_pem(pem.as_str().unwrap()).unwrap());
    (json["fingerprint"].as_str().unwrap().to_string(), cert)
}

/// The previous-key file carries the certificate the announcer holds beside
/// the key, so a program that swaps the resolver itself between two switches
/// still gets it written at the next switch, for every kind (0.12.0).
#[test]
fn a_resolver_the_program_swaps_does_not_keep_the_certificate_out_of_the_previous_key_file() {
    use nettls::announcer::{DAY_S, OwnMaterial};

    nettls::install_crypto_provider();
    for kind in [KeyKind::EcdsaP256, KeyKind::MlDsa65] {
        let c0 = generation_of(kind);
        let dir = empty_dir("prev-cert-swapped-resolver");
        let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
        let a = announcer_with(
            &dir,
            SelfSignedParams::new("localhost", ["localhost"]).key(kind),
            &resolver,
            OwnMaterial {
                previous: None,
                current: (c0.fp_bar(), c0.key()),
            },
        );
        a.prepare(100).unwrap();
        acknowledge_and_switch(&a, 100);
        let rolled = a.own_trio().unwrap().current_fingerprint;
        resolver.swap(&generation_of(kind).material).unwrap();

        let later = 100 + DAY_S + 1;
        a.prepare(later).unwrap();
        acknowledge_and_switch(&a, later);
        assert_eq!(
            previous_key_file_certificate(&dir),
            (rolled.clone(), Some(rolled))
        );
        drop(a);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The first switch away from an anchor whose certificate the resolver does not
/// serve writes the previous-key file without `cert_pem`, and the switch after
/// it writes the certificate, for every kind (0.12.0).
#[test]
fn the_first_switch_from_an_anchor_the_resolver_does_not_serve_writes_no_certificate() {
    use nettls::announcer::{DAY_S, OwnMaterial};

    nettls::install_crypto_provider();
    for kind in [KeyKind::EcdsaP256, KeyKind::MlDsa65] {
        let c0 = generation_of(kind);
        let dir = empty_dir("prev-cert-anchor-not-served");
        let other = generation_of(kind);
        let resolver = Arc::new(nettls::RotatingResolver::new(&other.material).unwrap());
        let a = announcer_with(
            &dir,
            SelfSignedParams::new("localhost", ["localhost"]).key(kind),
            &resolver,
            OwnMaterial {
                previous: None,
                current: (c0.fp_bar(), c0.key()),
            },
        );
        a.prepare(100).unwrap();
        acknowledge_and_switch(&a, 100);
        assert_eq!(previous_key_file_certificate(&dir), (c0.fp_bar(), None));
        let rolled = a.own_trio().unwrap().current_fingerprint;

        let later = 100 + DAY_S + 1;
        a.prepare(later).unwrap();
        acknowledge_and_switch(&a, later);
        assert_eq!(
            previous_key_file_certificate(&dir),
            (rolled.clone(), Some(rolled))
        );
        drop(a);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn an_anchor_whose_key_cannot_sign_starts_and_prepare_refuses_before_anything_is_written() {
    // 0.12.0
    use nettls::RotatingResolver;
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};

    nettls::install_crypto_provider();
    let c0 = generation();
    let not_a_key = || krypto::SecretBuf::from_vec(vec![1; 32]).unwrap();
    for (anchor, key) in [
        (
            OwnMaterial {
                previous: None,
                current: (c0.fp.clone(), not_a_key()),
            },
            "the current signing key",
        ),
        (
            OwnMaterial {
                previous: Some(("ab".repeat(32), not_a_key())),
                current: (c0.fp.clone(), c0.key()),
            },
            "the previous signing key",
        ),
    ] {
        let dir = empty_dir("anchor-key-cannot-sign");
        let resolver = Arc::new(RotatingResolver::new(&c0.material).unwrap());
        let a = Announcer::new(
            "gateway",
            &dir,
            SelfSignedParams::new("localhost", ["localhost"]),
            resolver.clone(),
            anchor,
            Schedule::new(vec!["service".to_string()], 0).unwrap(),
            None,
        )
        .expect("an anchor whose key cannot sign starts");
        assert_eq!(
            resolver.fingerprint_sha256().unwrap(),
            c0.material.fingerprint_sha256(),
            "the node serves its certificate"
        );
        let err = a.prepare(100).unwrap_err();
        assert!(matches!(err, nettls::TlsError::Sign(_)), "{err:?}");
        let text = format!("{key}: neither a usable ECDSA P-256 private key");
        assert!(err.to_string().contains(&text), "{err}");
        assert!(!dir.join("new").exists(), "prepare made a new certificate");
        assert!(
            !dir.join(nettls::announcer::PENDING_FILE).exists(),
            "prepare wrote a promise"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_pending_file_with_an_unknown_key_is_refused_at_start() {
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};

    nettls::install_crypto_provider();
    let c0 = generation();
    let dir = dir_with("pending-unknown-key", &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    announcer_in(&dir, &c0, &resolver).prepare(100).unwrap();

    let file = dir.join(nettls::announcer::PENDING_FILE);
    let mut json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    json["extra"] = 1.into();
    std::fs::write(&file, serde_json::to_vec(&json).unwrap()).unwrap();

    let err = Announcer::new(
        "gateway",
        &dir,
        SelfSignedParams::new("localhost", ["localhost"]),
        resolver,
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        None,
    )
    .err()
    .expect("a pending file with an unknown key is refused");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(matches!(err, nettls::TlsError::Proof(_)), "{err:?}");
    // In fixed words, with the path (0.12.0).
    assert!(
        err.to_string().contains(&format!(
            "the pending file {} could not be parsed: a value of the wrong type, or an unknown \
             or missing field",
            file.display()
        )),
        "{err}"
    );
}

#[test]
fn a_pending_rotation_whose_key_in_new_is_missing_is_io_for_that_key_at_start() {
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};

    nettls::install_crypto_provider();
    let c0 = generation();
    let dir = dir_with("pending-new-missing", &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    announcer_in(&dir, &c0, &resolver).prepare(100).unwrap();
    let new_dir = dir.join("new");
    std::fs::remove_file(new_dir.join(nettls::KEY_FILE)).unwrap();

    let err = Announcer::new(
        "gateway",
        &dir,
        SelfSignedParams::new("localhost", ["localhost"]),
        resolver,
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        None,
    )
    .err()
    .expect("a pending rotation whose pair in `new/` is missing is refused");
    let _ = std::fs::remove_dir_all(&dir);
    // The missing file is named, and only then is the advice to clean up
    // given (0.12.0).
    let key = new_dir.join(nettls::KEY_FILE);
    match &err {
        nettls::TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(key.as_path())),
        other => panic!("expected Io, got {other:?}"),
    }
    assert!(
        err.to_string().contains(&format!(
            "; this was met while loading the pair in {} that the pending rotation announced, so \
             the promise cannot be kept — this must be cleaned up by an operator",
            new_dir.display()
        )),
        "{err}"
    );
}

// --------------------------------------------------------------------------- //
// The kind of each signature follows the certificate whose key made it (0.12.0)
// --------------------------------------------------------------------------- //

/// The kinds of an announcement's signatures, `sig_prev` and `sig_curr`, by
/// their length as sent: an ML-DSA-65 signature is 3309 bytes, an ECDSA P-256
/// signature at most 72.
fn signature_kinds(k: &Announcement) -> (Option<KeyKind>, KeyKind) {
    let kind = |hex: &str| match hex.len() / 2 {
        krypto::sign::MLDSA65_SIG_LEN => KeyKind::MlDsa65,
        n if n <= 72 => KeyKind::EcdsaP256,
        n => panic!("a signature of {n} bytes is of neither kind"),
    };
    let j = k.to_json().unwrap();
    (j.sig_prev.as_deref().map(kind), kind(&j.sig_curr))
}

/// The kind of the key in the new certificate `k` carries.
fn new_certificate_kind(k: &Announcement) -> Option<KeyKind> {
    let new = Generation::from_pem(k.new_cert_pem()).unwrap();
    KeyKind::of_certificate(new.der()).unwrap()
}

/// `g`'s certificate as a generation a receiver holds.
fn held(g: &Gen) -> Generation {
    Generation::from_der(g.material.cert_chain()[0].as_ref().to_vec()).unwrap()
}

/// An announcer named "gateway" over `dir`, with `own` as its anchor, making
/// its certificates by `params`, and waiting for "service".
fn announcer_with(
    dir: &std::path::Path,
    params: SelfSignedParams,
    resolver: &Arc<nettls::RotatingResolver>,
    own: nettls::announcer::OwnMaterial,
) -> nettls::announcer::Announcer {
    use nettls::announcer::{Announcer, Schedule};
    Announcer::new(
        "gateway",
        dir,
        params,
        resolver.clone(),
        own,
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        None,
    )
    .unwrap()
}

/// "service" acknowledges `a`'s pending announcement, and `a` switches at `now`.
fn acknowledge_and_switch(a: &nettls::announcer::Announcer, now: i64) {
    let (receipt, key) = receipt_for(a, "service");
    a.acked("service", &receipt, &key).unwrap();
    a.roll_if_ready(now)
        .unwrap()
        .unwrap_or_else(|| panic!("the switch at {now} did not happen"));
}

/// A chain on ECDSA P-256 whose program leaves the kind at its default reaches
/// pure ML-DSA-65 in three rotations: the ECDSA P-256 keys sign for the first
/// ML-DSA-65 certificate, then the ML-DSA-65 key signs as current and the
/// ECDSA P-256 key as previous, then both are ML-DSA-65. The receiver holds a
/// previous certificate from the start, so both signatures are verified at
/// each step, and it meets each new certificate in a TLS handshake.
#[tokio::test(flavor = "multi_thread")]
async fn a_chain_on_ecdsa_p256_reaches_ml_dsa_65_in_three_rotations() {
    use KeyKind::{EcdsaP256, MlDsa65};
    use nettls::announcer::{DAY_S, OwnMaterial};
    use nettls::generations::{Generations, Received};

    nettls::install_crypto_provider();
    let before = generation_of(EcdsaP256);
    let c0 = generation_of(EcdsaP256);
    let dir = dir_with("p256-to-ml-dsa", &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    let a = announcer_with(
        &dir,
        SelfSignedParams::new("localhost", ["localhost"]),
        &resolver,
        OwnMaterial {
            previous: Some((before.fp_bar(), before.key())),
            current: (c0.fp_bar(), c0.key()),
        },
    );
    let trust =
        Trust::from_state(Generations::restore(Some(held(&before)), held(&c0), None).unwrap());

    // A server that reads the resolver live: it swaps when the resolver does.
    let port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let r = resolver.clone();
    let srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let cfg = r.server_config().unwrap();
            tokio::spawn(async move {
                if let Ok(mut s) = tokio_rustls::TlsAcceptor::from(cfg).accept(tcp).await {
                    let _ = s.write_all(b"hey").await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });
    connect_to(&trust, port).await.expect("c0 gets through");

    let steps = [
        (EcdsaP256, EcdsaP256),
        (EcdsaP256, MlDsa65),
        (MlDsa65, MlDsa65),
    ];
    for (step, (prev, curr)) in (0i64..).zip(steps) {
        let now = 100 + step * (DAY_S + 1);
        let k = a.prepare(now).unwrap();
        assert_eq!(signature_kinds(&k), (Some(prev), curr), "rotation {step}");
        assert_eq!(new_certificate_kind(&k), Some(MlDsa65), "rotation {step}");
        assert_eq!(trust.receive(&k, "gateway").unwrap(), Received::Stored);
        acknowledge_and_switch(&a, now);
        connect_to(&trust, port)
            .await
            .expect("the announced certificate gets through");
        assert_eq!(
            trust.state().unwrap().current().fingerprint(),
            k.new_fingerprint()
        );
    }

    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

/// A chain that starts on ML-DSA-65, generation 0 included: the first
/// announcement carries one ML-DSA-65 signature; a start reads the ML-DSA-65
/// key back from the previous-key file, which has no field for the kind, and
/// that key signs the next announcement as previous; a start with that
/// rotation pending gives the same announcement back, and it switches.
#[test]
fn a_chain_on_ml_dsa_65_rotates_across_restarts() {
    use KeyKind::MlDsa65;
    use nettls::announcer::{DAY_S, OwnMaterial};
    use nettls::generations::{Generations, Received};

    nettls::install_crypto_provider();
    let c0 = generation_of(MlDsa65);
    let dir = dir_with("ml-dsa-chain", &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    let start = || {
        announcer_with(
            &dir,
            SelfSignedParams::new("localhost", ["localhost"]).key(MlDsa65),
            &resolver,
            OwnMaterial {
                previous: None,
                current: (c0.fp_bar(), c0.key()),
            },
        )
    };
    let mut receiver = Generations::from_approval(held(&c0));

    let a = start();
    let first = a.prepare(100).unwrap();
    assert_eq!(signature_kinds(&first), (None, MlDsa65));
    assert_eq!(new_certificate_kind(&first), Some(MlDsa65));
    assert_eq!(
        receiver.receive(&first, "gateway").unwrap(),
        Received::Stored
    );
    acknowledge_and_switch(&a, 100);
    assert!(receiver.observed(first.new_fingerprint()));
    drop(a);

    let file: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("previous-key.json")).unwrap()).unwrap();
    assert_eq!(
        file["pkcs8"].as_array().unwrap().len(),
        krypto::sign::MLDSA65_PKCS8_LEN
    );

    let later = 100 + DAY_S + 1;
    let a = start();
    let second = a.prepare(later).unwrap();
    drop(a);

    let a = start();
    assert_eq!(a.pending().unwrap().as_ref(), Some(&second));
    assert_eq!(signature_kinds(&second), (Some(MlDsa65), MlDsa65));
    assert_eq!(
        receiver.receive(&second, "gateway").unwrap(),
        Received::Stored
    );
    acknowledge_and_switch(&a, later);
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A program that names ECDSA P-256 in its parameters stays on it: the new
/// certificate is ECDSA P-256, and so is every signature, before and after the
/// switch.
#[test]
fn a_program_that_names_ecdsa_p256_stays_on_it_through_a_rotation() {
    use KeyKind::EcdsaP256;
    use nettls::announcer::{DAY_S, OwnMaterial};
    use nettls::generations::{Generations, Received};

    nettls::install_crypto_provider();
    let c0 = generation_of(EcdsaP256);
    let dir = dir_with("p256-stays", &c0);
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    let a = announcer_with(
        &dir,
        SelfSignedParams::new("localhost", ["localhost"]).key(EcdsaP256),
        &resolver,
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
    );
    let mut receiver = Generations::from_approval(held(&c0));

    let k = a.prepare(100).unwrap();
    assert_eq!(signature_kinds(&k), (None, EcdsaP256));
    assert_eq!(new_certificate_kind(&k), Some(EcdsaP256));
    assert_eq!(receiver.receive(&k, "gateway").unwrap(), Received::Stored);
    acknowledge_and_switch(&a, 100);

    let next = a.prepare(100 + DAY_S + 1).unwrap();
    assert_eq!(signature_kinds(&next), (Some(EcdsaP256), EcdsaP256));
    assert_eq!(new_certificate_kind(&next), Some(EcdsaP256));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A chain only moves forward: an announcer on ML-DSA-65 whose parameters name
/// ECDSA P-256 is refused at `prepare`, before anything is made or written
/// (0.12.0).
#[test]
fn an_announcer_on_ml_dsa_65_whose_parameters_name_ecdsa_p256_is_refused_at_prepare() {
    use KeyKind::{EcdsaP256, MlDsa65};
    use nettls::announcer::OwnMaterial;

    nettls::install_crypto_provider();
    let c0 = generation_of(MlDsa65);
    let dir = empty_dir("ml-dsa-back-to-p256");
    let resolver = Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap());
    let a = announcer_with(
        &dir,
        SelfSignedParams::new("localhost", ["localhost"]).key(EcdsaP256),
        &resolver,
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
    );
    let err = a.prepare(100).unwrap_err();
    assert!(matches!(err, nettls::TlsError::Params(_)), "{err:?}");
    assert!(
        err.to_string().contains(
            "the parameters name an older kind of key than the chain is on: ECDSA P-256, the \
             kind of the new key, is older than ML-DSA-65, the kind of the current one, and a \
             rotation does not go back to an older kind; nothing was made or written"
        ),
        "{err}"
    );
    assert!(a.pending().unwrap().is_none());
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        0,
        "prepare wrote something"
    );
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

// --------------------------------------------------------------------------- //
// The temporary call by which an end follows a peer to a newer kind (0.12.0)
// --------------------------------------------------------------------------- //

/// The time the tests of `follow_newer_kind` call it at.
const FOLLOW_NOW: i64 = 1_000;

/// Parameters that name `kind`.
fn params_of(kind: KeyKind) -> SelfSignedParams {
    SelfSignedParams::new("localhost", ["localhost"]).key(kind)
}

/// An announcer named `name` over `dir`, anchored in `c0` with no previous,
/// making its certificates by `params`, waiting for `peer`, with its next
/// attempt at `attempt_at`.
fn end_in(
    name: &str,
    peer: &str,
    dir: &std::path::Path,
    params: SelfSignedParams,
    c0: &Gen,
    attempt_at: i64,
) -> nettls::announcer::Announcer {
    use nettls::announcer::{Announcer, OwnMaterial, Schedule};
    Announcer::new(
        name,
        dir,
        params,
        Arc::new(nettls::RotatingResolver::new(&c0.material).unwrap()),
        OwnMaterial {
            previous: None,
            current: (c0.fp_bar(), c0.key()),
        },
        Schedule::new(vec![peer.to_string()], attempt_at).unwrap(),
        None,
    )
    .unwrap()
}

/// An announcer on a certificate of the kind `own`, whose parameters name
/// `params`, with its next attempt ten days away, over a fresh `dir`.
fn follower(dir: &std::path::Path, own: KeyKind, params: KeyKind) -> nettls::announcer::Announcer {
    nettls::install_crypto_provider();
    let c0 = generation_of(own);
    end_in(
        "gateway",
        "service",
        dir,
        params_of(params),
        &c0,
        10 * nettls::announcer::DAY_S,
    )
}

#[test]
fn follow_newer_kind_brings_the_next_attempt_within_five_minutes_for_a_peer_on_a_newer_kind() {
    use KeyKind::{EcdsaP256, MlDsa65};
    let dir = empty_dir("follow-acts");
    let a = follower(&dir, EcdsaP256, MlDsa65);
    let peer = held(&generation_of(MlDsa65));
    assert!(!a.should_announce(FOLLOW_NOW).unwrap());
    let t = a
        .follow_newer_kind(&peer, FOLLOW_NOW)
        .unwrap()
        .expect("it acts");
    assert!((FOLLOW_NOW..=FOLLOW_NOW + 300).contains(&t), "{t}");
    assert!(a.should_announce(t).unwrap());
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_second_call_to_follow_newer_kind_does_not_move_the_next_attempt() {
    use KeyKind::{EcdsaP256, MlDsa65};
    let dir = empty_dir("follow-again");
    let a = follower(&dir, EcdsaP256, MlDsa65);
    let peer = held(&generation_of(MlDsa65));
    let t = a.follow_newer_kind(&peer, FOLLOW_NOW).unwrap();
    assert!(t.is_some());
    assert_eq!(a.follow_newer_kind(&peer, FOLLOW_NOW).unwrap(), t);
    assert_eq!(a.follow_newer_kind(&peer, FOLLOW_NOW + 200).unwrap(), t);
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn follow_newer_kind_does_nothing_for_an_end_already_on_the_newer_kind() {
    use KeyKind::{EcdsaP256, MlDsa65};
    let dir = empty_dir("follow-on-newer");
    let a = follower(&dir, MlDsa65, MlDsa65);
    for kind in [MlDsa65, EcdsaP256] {
        let peer = held(&generation_of(kind));
        assert_eq!(a.follow_newer_kind(&peer, FOLLOW_NOW).unwrap(), None);
    }
    assert!(!a.should_announce(FOLLOW_NOW + 300).unwrap());
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn follow_newer_kind_does_nothing_when_the_parameters_name_the_older_kind() {
    use KeyKind::{EcdsaP256, MlDsa65};
    let dir = empty_dir("follow-stays");
    let a = follower(&dir, EcdsaP256, EcdsaP256);
    let peer = held(&generation_of(MlDsa65));
    assert_eq!(a.follow_newer_kind(&peer, FOLLOW_NOW).unwrap(), None);
    assert!(!a.should_announce(FOLLOW_NOW + 300).unwrap());
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn follow_newer_kind_does_nothing_for_a_peer_of_the_same_kind_or_a_kind_nettls_does_not_make() {
    use KeyKind::{EcdsaP256, MlDsa65};
    let dir = empty_dir("follow-same-or-unknown");
    let a = follower(&dir, EcdsaP256, MlDsa65);
    let ed25519 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let der = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&ed25519)
        .unwrap()
        .der()
        .to_vec();
    let unknown = Generation::from_der(der).unwrap();
    assert_eq!(KeyKind::of_certificate(unknown.der()).unwrap(), None);
    for peer in [held(&generation_of(EcdsaP256)), unknown] {
        assert_eq!(a.follow_newer_kind(&peer, FOLLOW_NOW).unwrap(), None);
    }
    assert!(!a.should_announce(FOLLOW_NOW + 300).unwrap());
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A rotation announced on ECDSA P-256 is pending when the program starts
/// with parameters that name ML-DSA-65: the call waits for that rotation, and
/// acts on the call after its switch.
#[test]
fn follow_newer_kind_waits_for_a_pending_rotation_and_acts_after_its_switch() {
    use KeyKind::{EcdsaP256, MlDsa65};
    nettls::install_crypto_provider();
    let c0 = generation_of(EcdsaP256);
    let dir = empty_dir("follow-pending");
    let peer = held(&generation_of(MlDsa65));
    let a = end_in("gateway", "service", &dir, params_of(EcdsaP256), &c0, 0);
    a.prepare(FOLLOW_NOW).unwrap();
    drop(a);

    let a = end_in(
        "gateway",
        "service",
        &dir,
        params_of(MlDsa65),
        &c0,
        10 * nettls::announcer::DAY_S,
    );
    assert!(a.pending().unwrap().is_some());
    assert_eq!(a.follow_newer_kind(&peer, FOLLOW_NOW).unwrap(), None);
    acknowledge_and_switch(&a, FOLLOW_NOW);
    let later = FOLLOW_NOW + 1;
    let t = a
        .follow_newer_kind(&peer, later)
        .unwrap()
        .expect("it acts after the switch");
    assert!((later..=later + 300).contains(&t), "{t}");
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn follow_newer_kind_is_params_where_five_minutes_after_now_do_not_fit_in_an_i64() {
    use KeyKind::{EcdsaP256, MlDsa65};
    nettls::install_crypto_provider();
    let c0 = generation_of(EcdsaP256);
    let dir = empty_dir("follow-edge");
    let a = end_in(
        "gateway",
        "service",
        &dir,
        params_of(MlDsa65),
        &c0,
        i64::MAX,
    );
    let peer = held(&generation_of(MlDsa65));
    let fits = i64::MAX - 300;
    assert_eq!(a.follow_newer_kind(&peer, fits).unwrap(), Some(i64::MAX));
    let beyond = fits + 1;
    let err = a.follow_newer_kind(&peer, beyond).unwrap_err();
    assert!(matches!(err, nettls::TlsError::Params(_)), "{err:?}");
    assert!(
        err.to_string().contains(&format!(
            "the time {beyond} cannot be used to schedule the next rotation"
        )),
        "{err}"
    );
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two ends on ECDSA P-256 whose parameters name ML-DSA-65: the gateway
/// rotates to ML-DSA-65, the service calls `follow_newer_kind` with what its
/// receiving side holds, and its ordinary loop then takes it to ML-DSA-65.
#[test]
fn an_end_that_sees_its_peer_on_ml_dsa_65_follows_it_through_its_ordinary_loop() {
    use KeyKind::{EcdsaP256, MlDsa65};
    use nettls::generations::Received;

    nettls::install_crypto_provider();
    let (g0, s0) = (generation_of(EcdsaP256), generation_of(EcdsaP256));
    let gateway_dir = empty_dir("follow-course-gateway");
    let service_dir = empty_dir("follow-course-service");
    let gateway = end_in(
        "gateway",
        "service",
        &gateway_dir,
        params_of(MlDsa65),
        &g0,
        0,
    );
    let service = end_in(
        "service",
        "gateway",
        &service_dir,
        params_of(MlDsa65),
        &s0,
        10 * nettls::announcer::DAY_S,
    );
    // What each end's receiving side holds for the other.
    let service_trusts_gateway = Trust::from_approval(held(&g0));
    let gateway_trusts_service = Trust::from_approval(held(&s0));

    let k = gateway.prepare(FOLLOW_NOW).unwrap();
    assert_eq!(new_certificate_kind(&k), Some(MlDsa65));
    assert_eq!(
        service_trusts_gateway.receive(&k, "gateway").unwrap(),
        Received::Stored
    );
    acknowledge_and_switch(&gateway, FOLLOW_NOW);

    assert!(!service.should_announce(FOLLOW_NOW).unwrap());
    let held_for_gateway = service_trusts_gateway.state().unwrap();
    let peer = held_for_gateway
        .next()
        .unwrap_or(held_for_gateway.current());
    let t = service
        .follow_newer_kind(peer, FOLLOW_NOW)
        .unwrap()
        .expect("the service follows");

    // The service's ordinary loop.
    assert!(service.should_announce(t).unwrap());
    let k = service.prepare(t).unwrap();
    assert_eq!(new_certificate_kind(&k), Some(MlDsa65));
    assert_eq!(
        gateway_trusts_service.receive(&k, "service").unwrap(),
        Received::Stored
    );
    let (receipt, key) = receipt_for(&service, "gateway");
    service.acked("gateway", &receipt, &key).unwrap();
    assert_eq!(service.roll_if_ready(t).unwrap(), Some(s0.fp_bar()));
    assert_eq!(
        service.own_trio().unwrap().current_fingerprint,
        k.new_fingerprint()
    );
    assert_eq!(service.follow_newer_kind(peer, t).unwrap(), None);

    drop((gateway, service));
    let _ = std::fs::remove_dir_all(&gateway_dir);
    let _ = std::fs::remove_dir_all(&service_dir);
}

/// After a swap, the resolver gives the certificate it now serves, not the one
/// it was started with: as DER, as PEM, and its `notAfter` (0.12.0).
#[test]
fn the_resolver_gives_the_certificate_it_serves_after_a_swap() {
    nettls::install_crypto_provider();
    let old = generation_of(KeyKind::EcdsaP256);
    // Another kind and another lifetime, so each getter tells the two apart.
    let new = generation_from(
        SelfSignedParams::new("localhost", ["localhost"])
            .key(KeyKind::MlDsa65)
            .valid_days(30),
    );
    let resolver = nettls::RotatingResolver::new(&old.material).unwrap();
    resolver.swap(&new.material).unwrap();

    let der = resolver.certificate_der().unwrap();
    assert_eq!(der, new.material.cert_chain()[0].as_ref());
    assert_eq!(
        KeyKind::of_certificate(&der).unwrap(),
        new.material.key_kind().unwrap()
    );
    let pem = resolver.certificate_pem().unwrap();
    assert_eq!(nettls::announcement::der_from_pem(&pem).unwrap(), der);
    assert_eq!(
        Some(resolver.not_after().unwrap()),
        new.material.not_after()
    );
}
