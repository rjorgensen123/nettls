// SPDX-License-Identifier: MIT OR Apache-2.0
//! The generation pair — the state §6 rests on.
//!
//! For each peer we keep:
//!
//! ```text
//! (previous, current)  [+ next, once it is announced and stored]
//! ```
//!
//! ## Two roles, and they do not overlap
//!
//! It is easy to assume that "the certificates we trust" is a single list. It
//! is not — the certificates have **two different jobs**, and which ones apply
//! is not the same:
//!
//! | Role | Which | Why |
//! |---|---|---|
//! | **Accepted in handshake** | `current` + `next` | The peer may switch at any moment (§6.7). We must accept both from the moment `next` is stored, or the connection breaks at the instant of the switch |
//! | **Verifies announcements** | `previous` + `current` | The two signatures on an announcement are made with exactly these (§6.5) |
//!
//! So `previous` is **not** accepted in a handshake once we have seen the
//! switch. It is kept to verify the next announcement, not to let anyone in.
//! Mixing the two would give a wider window than necessary — and the width of
//! the window is the whole reason a leaked old key stops having value.
//!
//! ## Promotion happens on observation
//!
//! `(previous, current)` becomes `(current, next)` when we **actually see**
//! the peer present the new certificate — not at a point in time, and not on
//! a message. The observation is the trigger, and it requires no coordination
//! between the parties at all. That is what makes the rotation asynchronous.
//!
//! `next` is public, so seeing it is not enough: [`Trust`] promotes only after
//! the handshake signature holds *(0.10.0)*.

use crate::announcement::Announcement;
use crate::error::{TlsError, to_hex};
use crate::fingerprint::same_fingerprint;
use krypto::sha256;

/// One certificate with its fingerprint.
#[derive(Clone, PartialEq, Eq)]
pub struct Generation {
    der: Vec<u8>,
    fp: String,
}

impl std::fmt::Debug for Generation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Everything here is public. The fingerprint is shortened because 64
        // hex chars in a log line is noise, not because it is sensitive.
        write!(f, "Generation({}…)", &self.fp[..16.min(self.fp.len())])
    }
}

impl Generation {
    /// From a DER-encoded certificate. The bytes must be exactly one X.509
    /// certificate, of any key type; anything else, bytes left over after the
    /// certificate included, is a [`TlsError::Certificate`] *(0.12.0)*. Fails
    /// with [`TlsError::Encode`] when the fingerprint cannot be encoded as hex
    /// *(0.12.0)*. More than 1 MiB of DER is [`TlsError::Params`], refused
    /// before it is parsed *(0.12.0)*.
    pub fn from_der(der: impl Into<Vec<u8>>) -> Result<Self, TlsError> {
        let der = der.into();
        crate::material::read_certificate(&der)?;
        let fp = to_hex("the certificate fingerprint", &sha256(&der))?;
        Ok(Self { der, fp })
    }

    /// From PEM: the one CERTIFICATE block, read as [`Generation::from_der`]
    /// reads it *(0.12.0)*. A PEM over
    /// [`MAX_CERT_PEM_LEN`](crate::announcement::MAX_CERT_PEM_LEN) bytes is
    /// [`TlsError::Params`], as [`der_from_pem`](crate::announcement::der_from_pem)
    /// refuses it *(0.12.0)*.
    pub fn from_pem(pem: &str) -> Result<Self, TlsError> {
        Self::from_der(crate::announcement::der_from_pem(pem)?)
    }

    /// The certificate, DER-encoded.
    pub fn der(&self) -> &[u8] {
        &self.der
    }
    /// The fingerprint, 64 hex chars without prefix.
    pub fn fingerprint(&self) -> &str {
        &self.fp
    }
}

/// What happened when an announcement was received.
///
/// Both answers are given only to an announcement that verifies, and both are
/// acknowledged *(0.12.0)*.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received {
    /// New announcement stored. The peer's next identity is now known. Send
    /// the [`Receipt`](crate::announcement::Receipt).
    Stored,
    /// We already had it. Idempotent — the peer republishes the same one until
    /// it gets an acknowledgement (§6.8a), and that must not be an error. Send
    /// the [`Receipt`](crate::announcement::Receipt) first, unchanged, and then
    /// a [`Handled`](crate::announcement::Handled): an earlier receipt may have
    /// been lost *(0.12.0)*.
    Known,
}

/// The generation state for **one** peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generations {
    previous: Option<Generation>,
    current: Generation,
    next: Option<Generation>,
}

impl Generations {
    /// The state right after the operator's approval (generation 0).
    ///
    /// No `previous`: that is exactly why the first announcement is
    /// single-signed (§6.3).
    pub fn from_approval(current: Generation) -> Self {
        Self {
            previous: None,
            current,
            next: None,
        }
    }

    /// Restore the state **the consumer itself has remembered** (§6.8).
    ///
    /// # Why this exists
    ///
    /// The API was asymmetric: the state could be read out — [`Self::current`],
    /// [`Self::previous`], [`Self::next`], [`Generation::der`] — but could
    /// only be rebuilt from a single anchor, via [`Self::from_approval`]. A
    /// service that had written everything down could not put it back.
    ///
    /// The consequence was that **every** restart looked like memory loss. The
    /// receiver then has only an anchor, and an announcement from a peer that
    /// has already rolled names a `previous` we do not know — which §6.3
    /// rightly rejects. The pair could thus not rotate again without the
    /// operator stepping in, even though only one process had restarted.
    ///
    /// # Who owns the storage
    ///
    /// **Not this crate.** `nettls` is a library and has no opinion on where
    /// the service stores anything, or how it protects it. The service
    /// remembers; the crate offers the way back.
    ///
    /// # What the caller vouches for
    ///
    /// A [`Generation`] has been read as an X.509 certificate *(0.12.0)*, but
    /// whether it is one we should trust, this function **cannot verify** —
    /// there is nothing to verify it against.
    /// Whoever calls it thereby asserts that the contents come from the
    /// service's own, unmodified storage. Whoever can modify that storage
    /// chooses whom we trust, and that is why the integrity of the store is a
    /// security requirement on the consumer (SPEC-nettls §6.11b).
    ///
    /// The one thing enforced is the shape: `previous` and `next` cannot be
    /// the same certificate as `current`. Such a state cannot arise from a
    /// legal rotation, and it would have made [`Self::observed`] promote
    /// something that was already promoted.
    pub fn restore(
        previous: Option<Generation>,
        current: Generation,
        next: Option<Generation>,
    ) -> Result<Self, TlsError> {
        for (name, g) in [("previous", &previous), ("next", &next)] {
            if let Some(g) = g
                && same_fingerprint(g.fingerprint(), current.fingerprint())
            {
                return Err(TlsError::Params(format!(
                    "restored state has \"{name}\" equal to \"current\" ({}) — \
                     that cannot arise from a legal rotation",
                    current.fingerprint()
                )));
            }
        }
        if let (Some(f), Some(n)) = (&previous, &next)
            && same_fingerprint(f.fingerprint(), n.fingerprint())
        {
            return Err(TlsError::Params(format!(
                "restored state has \"previous\" equal to \"next\" ({}) — \
                 the peer cannot rotate back to a certificate it \
                 just left",
                f.fingerprint()
            )));
        }
        Ok(Self {
            previous,
            current,
            next,
        })
    }

    /// Receive an announcement: verify it against **our own** state, and store
    /// the new certificate.
    ///
    /// Verification uses `previous` and `current` — and that it is *our*
    /// `previous` that decides whether a single signature is accepted is the
    /// whole point (`Announcement::verify`).
    ///
    /// `expected_announcer` is the peer this state belongs to, and goes on to
    /// `Announcement::verify`: an announcement from another peer is refused,
    /// and nothing is stored *(0.12.0)*.
    ///
    /// The announcement is verified first, also when it names the certificate
    /// already stored as `next`: [`Received::Known`] is given only to one that
    /// verifies *(0.12.0)*. The one who receives acknowledges every time: on
    /// [`Received::Stored`] it sends the
    /// [`Receipt`](crate::announcement::Receipt); on [`Received::Known`] it
    /// sends the receipt first, unchanged, and then a
    /// [`Handled`](crate::announcement::Handled) *(0.12.0)*.
    pub fn receive(
        &mut self,
        k: &Announcement,
        expected_announcer: &str,
    ) -> Result<Received, TlsError> {
        k.verify(
            expected_announcer,
            self.previous.as_ref().map(|g| g.der()),
            self.current.der(),
        )?;
        if let Some(n) = &self.next
            && same_fingerprint(n.fingerprint(), k.new_fingerprint())
        {
            return Ok(Received::Known);
        }
        self.next = Some(Generation::from_pem(k.new_cert_pem())?);
        Ok(Received::Stored)
    }

    /// We have observed the peer present `fp` in a handshake.
    ///
    /// If it is `next`, the state is promoted. If it is `current`, nothing
    /// happens. If it is anything else, rejecting it is **not** this
    /// function's job — the handshake has already done that
    /// (`accepted_in_handshake`).
    ///
    /// Call it only after the handshake signature has held, as [`Trust`]
    /// does: it promotes on the fingerprint alone, and `next` is public, so a
    /// certificate seen before its signature holds proves nothing *(0.12.0)*.
    pub fn observed(&mut self, fp: &str) -> bool {
        let Some(n) = &self.next else { return false };
        if !same_fingerprint(n.fingerprint(), fp) {
            return false;
        }
        let fresh = self.next.take().expect("checked above");
        self.previous = Some(std::mem::replace(&mut self.current, fresh));
        true
    }

    /// The certificates accepted in a **handshake**: `current` + `next`.
    ///
    /// Note that `previous` is not included. It is kept to verify the next
    /// announcement, not to let anyone in.
    pub fn accepted_in_handshake(&self) -> Vec<&Generation> {
        let mut out = vec![&self.current];
        if let Some(n) = &self.next {
            out.push(n);
        }
        out
    }

    /// The certificates that verify an **announcement**: `(previous, current)`.
    pub fn for_signing(&self) -> (Option<&Generation>, &Generation) {
        (self.previous.as_ref(), &self.current)
    }

    /// The running generation.
    pub fn current(&self) -> &Generation {
        &self.current
    }
    /// The previous generation, when it exists.
    pub fn previous(&self) -> Option<&Generation> {
        self.previous.as_ref()
    }
    /// Announced, not yet taken into use.
    pub fn next(&self) -> Option<&Generation> {
        self.next.as_ref()
    }

    /// Are we in bootstrap — that is, still without a previous generation?
    pub fn is_bootstrap(&self) -> bool {
        self.previous.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::material::TlsMaterial;
    use crate::{CertSource, SelfSignedParams};

    pub(super) struct Gen {
        pub(super) pem: String,
        pub(super) g: Generation,
        pub(super) pkcs8: krypto::SecretBuf,
    }

    pub(super) fn new_gen(name: &str) -> Gen {
        let m = TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::new(
            name,
            [name],
        )))
        .expect("self-signed");
        let der = m.cert_chain()[0].as_ref().to_vec();
        let pkcs8 = crate::pkcs8::pkcs8_p256(m.key_der(), &der).expect("pkcs8");
        let pem = String::from_utf8(crate::pem::encode("CERTIFICATE", &der).unwrap()).unwrap();
        Gen {
            pem,
            g: Generation::from_der(der).unwrap(),
            pkcs8,
        }
    }

    pub(super) fn announce(
        a: &str,
        prev: Option<&Gen>,
        curr: &Gen,
        fresh: &Gen,
        t: i64,
    ) -> Announcement {
        Announcement::new(
            a,
            prev.map(|p| (p.g.fingerprint(), &p.pkcs8)),
            (curr.g.fingerprint(), &curr.pkcs8),
            &fresh.pem,
            t,
        )
        .unwrap()
    }

    #[test]
    fn a_generation_is_always_a_certificate() {
        // 0.12.0: exactly one X.509 certificate, nothing else and nothing after it.
        let c0 = new_gen("c0");
        let mut trailing = c0.g.der().to_vec();
        trailing.push(0);
        for der in [b"not a certificate".to_vec(), trailing] {
            let err = Generation::from_der(der).unwrap_err();
            assert!(matches!(err, TlsError::Certificate(_)), "{err:?}");
        }
        let pem =
            String::from_utf8(crate::pem::encode("CERTIFICATE", b"not a certificate").unwrap())
                .unwrap();
        let err = Generation::from_pem(&pem).unwrap_err();
        assert!(matches!(err, TlsError::Certificate(_)), "{err:?}");
    }

    #[test]
    fn from_pem_refuses_a_certificate_pem_with_another_block() {
        // 0.12.0
        let c0 = new_gen("c0");
        let key = crate::pem::encode("PRIVATE KEY", b"key").unwrap();
        let cert = crate::pem::encode("CERTIFICATE", c0.g.der()).unwrap();
        let pem = String::from_utf8([key, cert].concat()).unwrap();
        let err = Generation::from_pem(&pem).unwrap_err();
        assert!(matches!(err, TlsError::Pem(_)), "{err:?}");
    }

    #[test]
    fn a_certificate_der_over_1_mib_is_refused_before_it_is_parsed() {
        // 0.12.0: without the bound these bytes would be refused as a
        // certificate that cannot be parsed.
        let c0 = new_gen("c0");
        assert_eq!(Generation::from_der(c0.g.der().to_vec()).unwrap(), c0.g);
        let err = Generation::from_der(vec![0u8; 1024 * 1024 + 1]).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string().contains(
                "the certificate DER is 1048577 bytes, over the bound of 1048576 bytes; it was \
                 not parsed"
            ),
            "{err}"
        );
    }

    #[test]
    fn the_two_roles_are_not_the_same() {
        // The core of the module: previous verifies announcements, but lets
        // no one into a handshake.
        let c0 = new_gen("c0");
        let c1 = new_gen("c1");
        let c2 = new_gen("c2");

        let mut g = Generations::from_approval(c0.g.clone());
        g.receive(&announce("gateway", None, &c0, &c1, 1), "gateway")
            .unwrap();
        assert!(g.observed(c1.g.fingerprint()));
        // Now: previous=c0, current=c1, next=None
        g.receive(&announce("gateway", Some(&c0), &c1, &c2, 2), "gateway")
            .unwrap();

        let hs: Vec<_> = g
            .accepted_in_handshake()
            .iter()
            .map(|x| x.fingerprint().to_string())
            .collect();
        assert!(hs.contains(&c1.g.fingerprint().to_string()), "current");
        assert!(hs.contains(&c2.g.fingerprint().to_string()), "next");
        assert!(
            !hs.contains(&c0.g.fingerprint().to_string()),
            "previous must NOT be accepted in a handshake — it is only for signatures"
        );

        let (previous, current) = g.for_signing();
        assert_eq!(previous.unwrap().fingerprint(), c0.g.fingerprint());
        assert_eq!(current.fingerprint(), c1.g.fingerprint());
    }

    #[test]
    fn observing_something_else_does_not_promote() {
        let c0 = new_gen("c0");
        let c1 = new_gen("c1");
        let foreign = new_gen("foreign");
        let mut g = Generations::from_approval(c0.g.clone());
        g.receive(&announce("gateway", None, &c0, &c1, 1), "gateway")
            .unwrap();

        assert!(!g.observed(foreign.g.fingerprint()));
        assert!(!g.observed(c0.g.fingerprint()));
        assert_eq!(g.current().fingerprint(), c0.g.fingerprint());
        assert!(g.next().is_some(), "the announcement must still stand");
    }

    #[test]
    fn an_announcement_naming_the_pending_certificate_is_verified_before_known() {
        // 0.12.0: `Known` is an answer the receiver acknowledges, so it is
        // given only to an announcement that verifies.
        let c0 = new_gen("c0");
        let c1 = new_gen("c1");
        let foreign = new_gen("foreign");
        let mut g = Generations::from_approval(c0.g.clone());
        g.receive(&announce("gateway", None, &c0, &c1, 1), "gateway")
            .unwrap();

        // Names c1, which is pending, but is signed with a foreign key.
        let forged = Announcement::new(
            "gateway",
            None,
            (c0.g.fingerprint(), &foreign.pkcs8),
            &c1.pem,
            2,
        )
        .unwrap();
        assert!(g.receive(&forged, "gateway").is_err());
    }

    #[test]
    fn a_valid_announcement_received_again_is_known_and_changes_nothing() {
        let c0 = new_gen("c0");
        let c1 = new_gen("c1");
        let mut g = Generations::from_approval(c0.g.clone());
        let k = announce("gateway", None, &c0, &c1, 1);
        assert_eq!(g.receive(&k, "gateway").unwrap(), Received::Stored);
        let before = g.clone();
        assert_eq!(g.receive(&k, "gateway").unwrap(), Received::Known);
        assert_eq!(g, before);
    }

    #[test]
    fn an_announcement_from_another_announcer_is_refused_and_changes_nothing() {
        // 0.12.0: the state belongs to one peer; another's announcement stores nothing.
        let c0 = new_gen("c0");
        let c1 = new_gen("c1");
        let mut g = Generations::from_approval(c0.g.clone());
        let k = announce("gateway", None, &c0, &c1, 1);
        let before = g.clone();
        let err = g.receive(&k, "service").unwrap_err();
        assert!(format!("{err}").contains("was expected"), "{err}");
        assert_eq!(g, before);
    }

    #[test]
    fn single_signature_rejected_after_first_rotation() {
        let c0 = new_gen("c0");
        let c1 = new_gen("c1");
        let c2 = new_gen("c2");
        let mut g = Generations::from_approval(c0.g.clone());
        g.receive(&announce("gateway", None, &c0, &c1, 1), "gateway")
            .unwrap();
        g.observed(c1.g.fingerprint());

        // A single-signed announcement now that we HAVE a previous → rejected.
        let k = announce("gateway", None, &c1, &c2, 2);
        assert!(g.receive(&k, "gateway").is_err());
        assert!(g.next().is_none(), "nothing must be stored");
    }

    #[test]
    fn three_rotations_carry_without_the_anchor() {
        // M-36: only at rotation 3 is the anchor out of every signature, and
        // the receiver's pair consists solely of certificates no one has
        // approved manually.
        let c: Vec<Gen> = (0..4).map(|i| new_gen(&format!("c{i}"))).collect();
        let mut g = Generations::from_approval(c[0].g.clone());

        g.receive(&announce("gateway", None, &c[0], &c[1], 1), "gateway")
            .unwrap();
        g.observed(c[1].g.fingerprint());

        g.receive(
            &announce("gateway", Some(&c[0]), &c[1], &c[2], 2),
            "gateway",
        )
        .unwrap();
        g.observed(c[2].g.fingerprint());

        g.receive(
            &announce("gateway", Some(&c[1]), &c[2], &c[3], 3),
            "gateway",
        )
        .unwrap();
        g.observed(c[3].g.fingerprint());

        assert_eq!(g.current().fingerprint(), c[3].g.fingerprint());
        assert_eq!(g.previous().unwrap().fingerprint(), c[2].g.fingerprint());
        // The anchor is out of the picture.
        for x in g.accepted_in_handshake() {
            assert_ne!(x.fingerprint(), c[0].g.fingerprint());
        }
    }
}

// --------------------------------------------------------------------------- //
// Wiring to actual TLS (§6.3, §6.7)
// --------------------------------------------------------------------------- //

use std::sync::{Arc, RwLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, OtherError, SignatureScheme,
};

/// The client's trust in **one** peer, wired to actual TLS.
///
/// A **handle**: [`Clone`] shares the state, and a `ClientConfig` built here
/// reads the *live* state at every handshake. If you receive an announcement
/// after the config was built, the new certificate applies immediately —
/// without rebuilding the config and without restarting anything.
///
/// That is the precondition for the rotation being imperceptible: the peer
/// switches whenever it wants (§6.7), and we must accept it at that very
/// moment without having been told *when*.
#[derive(Clone)]
pub struct Trust {
    state: Arc<RwLock<Generations>>,
}

impl std::fmt::Debug for Trust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.state.read() {
            Ok(g) => write!(f, "Trust({:?})", g.current()),
            Err(_) => f.write_str("Trust(<poisoned lock>)"),
        }
    }
}

impl Trust {
    /// From the operator's approval (generation 0).
    pub fn from_approval(current: Generation) -> Self {
        Self {
            state: Arc::new(RwLock::new(Generations::from_approval(current))),
        }
    }

    /// From an existing state (read from the locked file at startup).
    pub fn from_state(g: Generations) -> Self {
        Self {
            state: Arc::new(RwLock::new(g)),
        }
    }

    /// Receive an announcement. Takes effect on a live config.
    ///
    /// As [`Generations::receive`]: refused when it is from another peer than
    /// `expected_announcer` *(0.12.0)*, verified first, also when it names the
    /// pending certificate, and acknowledged every time — the
    /// [`Receipt`](crate::announcement::Receipt) on [`Received::Stored`], the
    /// receipt and then a [`Handled`](crate::announcement::Handled) on
    /// [`Received::Known`] *(0.12.0)*.
    pub fn receive(
        &self,
        k: &Announcement,
        expected_announcer: &str,
    ) -> Result<Received, TlsError> {
        let mut g = self
            .state
            .write()
            .map_err(|_| TlsError::poisoned("the trust lock"))?;
        g.receive(k, expected_announcer)
    }

    /// A snapshot of the state — for storage and status.
    pub fn state(&self) -> Result<Generations, TlsError> {
        self.state
            .read()
            .map(|g| g.clone())
            .map_err(|_| TlsError::poisoned("the trust lock"))
    }

    /// `ClientConfig` that accepts `current` + `next`.
    pub fn client_config(&self) -> Result<Arc<ClientConfig>, TlsError> {
        self.client_config_with_alpn(&[])
    }

    /// Like [`Trust::client_config`], but with ALPN, checked as
    /// [`Trust::client_config_with`] checks it.
    pub fn client_config_with_alpn(&self, alpn: &[Vec<u8>]) -> Result<Arc<ClientConfig>, TlsError> {
        self.client_config_with(
            alpn,
            &crate::transport::TransportPolicy::default(),
            crate::pin::Expiry::Enforce,
        )
    }

    /// Like [`Trust::client_config_with_alpn`], with an explicit
    /// [`TransportPolicy`](crate::transport::TransportPolicy) (0.8.3) and an
    /// explicit [`Expiry`](crate::pin::Expiry) (0.11.0). Without a policy, the
    /// client offers the default: **TLS 1.3, X25519MLKEM768 and AES-256-GCM,
    /// each alone** *(0.12.0)*; the short forms use `Expiry::Enforce`, so an
    /// expired or not yet valid certificate is refused.
    ///
    /// The ALPN list holds at most 16 entries of 1 to 255 bytes each; any
    /// other list is [`TlsError::Params`] *(0.12.0)*.
    pub fn client_config_with(
        &self,
        alpn: &[Vec<u8>],
        transport: &crate::transport::TransportPolicy,
        expiry: crate::pin::Expiry,
    ) -> Result<Arc<ClientConfig>, TlsError> {
        crate::transport::check_alpn(alpn)?;
        let provider = transport.provider()?;
        let verifier = GenerationVerifier {
            state: self.state.clone(),
            provider: provider.clone(),
            expiry,
        };
        let mut cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&transport.protocol_versions())
            .map_err(|e| TlsError::Rustls(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        cfg.alpn_protocols = alpn.to_vec();
        // No session resumption: a resumed session skips certificate
        // verification, and a client could then have carried on under an
        // identity we just stopped accepting.
        cfg.resumption = crate::pin::no_resumption();
        Ok(Arc::new(cfg))
    }
}

#[derive(Debug)]
struct GenerationVerifier {
    state: Arc<RwLock<Generations>>,
    provider: Arc<CryptoProvider>,
    expiry: crate::pin::Expiry,
}

/// The handshake error for a poisoned trust lock: [`TlsError::LockPoisoned`]
/// in rustls' `Error::Other`, so the handshake is refused and `classify` does
/// not take the bug for an untrusted peer *(0.12.0)*.
fn poisoned_trust_lock() -> Error {
    Error::Other(OtherError(Arc::new(TlsError::poisoned("the trust lock"))))
}

impl GenerationVerifier {
    /// Promotes `next` once the handshake signature holds (§6.7, 0.10.0).
    fn observed_after_proof(&self, cert: &CertificateDer<'_>) -> Result<(), Error> {
        let fp = to_hex("the certificate fingerprint", &sha256(cert.as_ref()))
            .map_err(|e| Error::General(e.to_string()))?;
        // A poisoned lock fails closed.
        let mut g = self.state.write().map_err(|_| poisoned_trust_lock())?;
        g.observed(&fp);
        Ok(())
    }
}

impl ServerCertVerifier for GenerationVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let fp = to_hex("the certificate fingerprint", &sha256(end_entity.as_ref()))
            .map_err(|e| Error::General(e.to_string()))?;

        // Read only: rustls calls this before the signature, so nothing is
        // promoted here.
        // A poisoned lock is a bug — but it must never turn into "accept
        // everything". Fail closed here too.
        let g = self.state.read().map_err(|_| poisoned_trust_lock())?;

        let accepted = g
            .accepted_in_handshake()
            .iter()
            .any(|x| same_fingerprint(x.fingerprint(), &fp));
        if !accepted {
            // The fingerprints are deliberately left out of the error: the
            // client knows what it expected, and what it saw belongs in a log
            // call at the consumer — not in a TLS alert that goes out on the
            // wire.
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }

        // Identity first, dates second, as in the pinned verifier (0.11.0).
        crate::pin::check_validity(end_entity, now, self.expiry)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let valid = rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )?;
        self.observed_after_proof(cert)?;
        Ok(valid)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let valid = rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )?;
        self.observed_after_proof(cert)?;
        Ok(valid)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod restore_tests {
    use super::tests::{announce, new_gen};
    use super::*;

    /// The core of §6.8: a restart WITH state must not look like memory
    /// loss — and (A8, decided 2026-08-14) a restart WITHOUT state is a
    /// fresh generation 0, not a dead end.
    ///
    /// The peer has rolled at least once, so it signs with `prev` + `curr`.
    /// A receiver holding only an anchor verifies what it CAN — `sig_curr`
    /// against the anchor — and accepts: the generation numbering is local to
    /// the receiver, and the operator just vouched for `curr`. A receiver
    /// that has remembered its `previous` verifies both signatures.
    #[test]
    fn restored_state_accepts_double_signed_announcement() {
        let (c0, c1, c2) = (new_gen("c0"), new_gen("c1"), new_gen("c2"));
        let k = announce("gateway", Some(&c0), &c1, &c2, 1_700_000_000);

        // Without memory: only the anchor. A8: accepted — this is the late
        // joiner / re-anchored receiver, and `sig_curr` holds against the
        // anchor the operator approved.
        let mut forgotten = Generations::from_approval(c1.g.clone());
        assert!(
            forgotten.receive(&k, "gateway").is_ok(),
            "a receiver with only an anchor must accept a double-signed \
             announcement whose curr matches the anchor (A8: numbering is \
             local to the receiver)"
        );

        // With memory: previous is back, and the same announcement goes in.
        let mut remembered =
            Generations::restore(Some(c0.g.clone()), c1.g.clone(), None).expect("legal state");
        assert!(
            remembered.receive(&k, "gateway").is_ok(),
            "a receiver that HAS remembered its previous must accept exactly \
             the same announcement — otherwise every restart requires an operator"
        );
    }

    /// A pending `next` must survive too, not just `previous`.
    ///
    /// Without it, a restart between announcement and switch would forget that
    /// the peer had promised a new certificate — and the handshake would have
    /// rejected it at the very moment the peer actually switched.
    #[test]
    fn restored_next_accepted_in_handshake_and_promoted() {
        let (c0, c1, c2) = (new_gen("c0"), new_gen("c1"), new_gen("c2"));
        let mut g = Generations::restore(Some(c0.g.clone()), c1.g.clone(), Some(c2.g.clone()))
            .expect("legal state");

        let accepted: Vec<&str> = g
            .accepted_in_handshake()
            .iter()
            .map(|x| x.fingerprint())
            .collect();
        assert!(
            accepted.contains(&c1.g.fingerprint()),
            "current must be accepted"
        );
        assert!(
            accepted.contains(&c2.g.fingerprint()),
            "a restored \"next\" must be accepted in handshake — otherwise the \
             connection fails exactly when the peer switches"
        );

        assert!(
            g.observed(c2.g.fingerprint()),
            "must promote on observation"
        );
        assert_eq!(g.current().fingerprint(), c2.g.fingerprint());
        assert_eq!(
            g.previous().map(|x| x.fingerprint()),
            Some(c1.g.fingerprint())
        );
    }

    /// The shape is enforced, even though the contents cannot be verified.
    #[test]
    fn impossible_states_are_rejected() {
        let (c0, c1) = (new_gen("c0"), new_gen("c1"));

        assert!(
            Generations::restore(Some(c1.g.clone()), c1.g.clone(), None).is_err(),
            "previous == current cannot arise from a legal rotation"
        );
        assert!(
            Generations::restore(None, c1.g.clone(), Some(c1.g.clone())).is_err(),
            "next == current would make observed() promote something that is \
             already promoted"
        );
        assert!(
            Generations::restore(Some(c0.g.clone()), c1.g.clone(), Some(c0.g.clone())).is_err(),
            "the peer cannot rotate back to the certificate it just left"
        );
        assert!(
            Generations::restore(Some(c0.g.clone()), c1.g.clone(), None).is_ok(),
            "the legal shape must still pass"
        );
    }
}

#[cfg(test)]
mod poisoned_tests {
    use super::tests::new_gen;
    use super::*;

    /// A thread that panics while holding the trust lock leaves it poisoned.
    /// That is a bug, and it is reported as one — not as a broken chain,
    /// which would send the operator to re-approve the peer (0.11.0).
    #[test]
    fn a_poisoned_trust_lock_is_reported_as_lock_poisoned() {
        let trust = Trust::from_approval(new_gen("c0").g.clone());
        let state = Arc::clone(&trust.state);
        let _ = std::thread::spawn(move || {
            let _held = state.write().unwrap();
            panic!("poison the lock");
        })
        .join();
        let err = trust.state().unwrap_err();
        assert!(matches!(err, TlsError::LockPoisoned(_)), "{err:?}");
        assert!(
            format!("{err}").contains("the trust lock is poisoned"),
            "{err}"
        );
    }

    /// In a handshake, a poisoned trust lock refuses the certificate as the
    /// bug it is, which `classify` does not call `Untrusted` (0.12.0).
    #[test]
    fn a_poisoned_trust_lock_in_a_handshake_is_not_untrusted() {
        let c0 = new_gen("c0");
        let trust = Trust::from_approval(c0.g.clone());
        let verifier = GenerationVerifier {
            state: Arc::clone(&trust.state),
            provider: crate::provider::provider(),
            expiry: crate::pin::Expiry::Enforce,
        };
        let state = Arc::clone(&trust.state);
        let _ = std::thread::spawn(move || {
            let _held = state.write().unwrap();
            panic!("poison the lock");
        })
        .join();
        let cert = CertificateDer::from(c0.g.der().to_vec());
        let name = ServerName::try_from("c0").unwrap();
        let errors = [
            verifier
                .verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
                .unwrap_err(),
            verifier.observed_after_proof(&cert).unwrap_err(),
        ];
        for err in errors {
            assert_ne!(crate::pin::classify(&err), crate::pin::Rejection::Untrusted);
            assert!(
                err.to_string().contains("the trust lock is poisoned"),
                "{err}"
            );
        }
    }
}
