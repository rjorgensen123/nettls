// SPDX-License-Identifier: MIT OR Apache-2.0
//! The TLS channel's versions, key-exchange groups and cipher — the
//! consumer's choice, never negotiated away.
//!
//! SPEC-nettls §6.0b: the algorithm choice applies "to everything, the traffic
//! too". This module is where it reaches the transport. Three things are fixed
//! by the spec's rules and enforced here:
//!
//! 1. **A default that needs no thought.** A consumer that says nothing gets
//!    [`TransportPolicy::default`]: **TLS 1.3, the X25519MLKEM768 hybrid and
//!    AES-256-GCM, each alone** *(0.12.0)*. Two nettls ends on the default
//!    have nothing to negotiate. AES-256-GCM is the one AEAD every
//!    party speaks (rustls, OpenSSL, every browser).
//!    Decided 2026-09-04: AEGIS-256 is *available* in the transport as a
//!    consumer choice, but not the default — see `aegis.rs` for why.
//! 2. **The consumer's list, in the consumer's order.** rustls picks the first
//!    suite in *our* list the peer also offers. Nothing outside the list is
//!    ever used; a peer that shares no suite gets a hard handshake failure
//!    (`NoCipherSuitesInCommon` on the server side, an alert on the client;
//!    [`crate::pin::classify`] names both *(0.12.0)*).
//!    There is no silent fallback and no renegotiation on the peer's word.
//! 3. **Minimal.** The policy is a filter over the aws-lc-rs provider's
//!    suites and key-exchange groups: a few dozen lines, and the default path
//!    costs a few `Vec`s per config.
//!
//! TLS 1.2 and the classical groups (X25519, secp256r1, secp384r1) are used
//! only where the consumer's policy names them, typically a server that also
//! answers browsers, and a policy that cannot work is refused when it is made
//! ([`TransportPolicy::exactly`]) *(0.12.0)*. For a server that browsers
//! reach, [`TransportPolicy::browsers`] gives three ready-made policies, one
//! per [`BrowserSupport`] mode *(0.12.0)*. One choice per cipher covers
//! both protocol versions: TLS 1.3's suite and the TLS 1.2 ECDHE suites with
//! the same AEAD, so allowing TLS 1.2 for older browsers does not reopen the
//! door to a weaker AEAD.

use std::sync::Arc;

use rustls::crypto::aws_lc_rs::cipher_suite as provider_suites;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::server::NoServerSessionStorage;
use rustls::{NamedGroup, ServerConfig, SupportedCipherSuite, SupportedProtocolVersion};

use crate::error::TlsError;

/// An AEAD for the TLS channel.
///
/// Names follow the wire, not krypto's at-rest menu: TLS has ChaCha20-Poly1305
/// (12-byte nonce), not XChaCha20 — the token is honest about which one runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportCipher {
    /// AES-256-GCM — `TLS13_AES_256_GCM_SHA384` and the TLS 1.2 ECDHE
    /// equivalents. **The default.** Spoken by every party.
    Aes256Gcm,
    /// ChaCha20-Poly1305 — `TLS13_CHACHA20_POLY1305_SHA256` and the TLS 1.2
    /// ECDHE equivalents. For peers without AES hardware.
    ChaCha20Poly1305,
    /// AEGIS-256 — **our own TLS 1.3 suite, a deliberate deviation** from the
    /// standard `TLS_AEGIS_256_SHA512` (private code point, zero-padded nonce,
    /// SHA-384 pairing). Only two nettls ends can speak it; a foreign peer
    /// skips it as unknown. TLS 1.3 only. Everything about why, and about the
    /// exit, is in [`crate::aegis`]. Not the default (decided 2026-09-04).
    Aegis256,
}

impl TransportCipher {
    /// The token for logs and status — stable, lowercase.
    pub fn token(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes256gcm",
            Self::ChaCha20Poly1305 => "chacha20poly1305",
            Self::Aegis256 => "aegis256",
        }
    }

    /// The rustls suites this choice enables: TLS 1.3 first, then the TLS 1.2
    /// ECDHE pair (ECDSA before RSA — our own certificates are ECDSA, or
    /// ML-DSA-65, which has no TLS 1.2 suite *(0.12.0)*). AEGIS
    /// has no TLS 1.2 form.
    fn suites(self) -> Vec<SupportedCipherSuite> {
        match self {
            Self::Aes256Gcm => vec![
                provider_suites::TLS13_AES_256_GCM_SHA384,
                provider_suites::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                provider_suites::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ],
            Self::ChaCha20Poly1305 => vec![
                provider_suites::TLS13_CHACHA20_POLY1305_SHA256,
                provider_suites::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                provider_suites::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
            ],
            Self::Aegis256 => vec![crate::aegis::suite()],
        }
    }

    /// Whether this choice has a suite for `version` *(0.12.0)*.
    fn works_on(self, version: TransportVersion) -> bool {
        self.suites()
            .iter()
            .any(|s| s.version() == version.rustls())
    }
}

/// A TLS protocol version a config may use *(0.12.0)*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportVersion {
    /// TLS 1.3. **The default**, and the only version two nettls ends on the
    /// default use.
    Tls13,
    /// TLS 1.2, for peers without TLS 1.3, such as older browsers. It needs a
    /// classical key-exchange group and a cipher with a TLS 1.2 form in the
    /// same policy.
    Tls12,
}

impl TransportVersion {
    /// The token for logs and status — stable, lowercase.
    pub fn token(self) -> &'static str {
        match self {
            Self::Tls13 => "tls13",
            Self::Tls12 => "tls12",
        }
    }

    fn rustls(self) -> &'static SupportedProtocolVersion {
        match self {
            Self::Tls13 => &rustls::version::TLS13,
            Self::Tls12 => &rustls::version::TLS12,
        }
    }
}

/// A key-exchange group a config may use *(0.12.0)*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportGroup {
    /// X25519MLKEM768 — classical X25519 and ML-KEM-768 combined, secure as
    /// long as either part holds. **The default.** TLS 1.3 only.
    X25519Mlkem768,
    /// X25519 — classical; TLS 1.3 and TLS 1.2.
    X25519,
    /// secp256r1 (P-256) — classical; TLS 1.3 and TLS 1.2.
    Secp256r1,
    /// secp384r1 (P-384) — classical; TLS 1.3 and TLS 1.2.
    Secp384r1,
}

impl TransportGroup {
    /// The token for logs and status — stable, lowercase.
    pub fn token(self) -> &'static str {
        match self {
            Self::X25519Mlkem768 => "x25519mlkem768",
            Self::X25519 => "x25519",
            Self::Secp256r1 => "secp256r1",
            Self::Secp384r1 => "secp384r1",
        }
    }

    fn named_group(self) -> NamedGroup {
        match self {
            Self::X25519Mlkem768 => NamedGroup::X25519MLKEM768,
            Self::X25519 => NamedGroup::X25519,
            Self::Secp256r1 => NamedGroup::secp256r1,
            Self::Secp384r1 => NamedGroup::secp384r1,
        }
    }

    /// The provider's group by this name. A provider without it is
    /// [`TlsError::Rustls`].
    fn kx_group(
        self,
        provider: &CryptoProvider,
    ) -> Result<&'static dyn SupportedKxGroup, TlsError> {
        provider
            .kx_groups
            .iter()
            .copied()
            .find(|g| g.name() == self.named_group())
            .ok_or_else(|| {
                TlsError::Rustls(format!(
                    "the aws-lc-rs provider has no {} key-exchange group",
                    self.token()
                ))
            })
    }
}

/// Which browsers a server reaches, for [`TransportPolicy::browsers`]
/// *(0.12.0)*.
///
/// What a mode holds can change from one release of nettls to the next. A
/// program that wants a fixed list states it with [`TransportPolicy::exactly`].
/// No mode allows AES-128, a CBC cipher suite, or TLS 1.1 and older: a peer
/// that offers only those is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BrowserSupport {
    /// TLS 1.3, X25519MLKEM768 and AES-256-GCM, the same as
    /// [`TransportPolicy::default`]: reaches browsers that have X25519MLKEM768.
    Strict,
    /// TLS 1.3, X25519MLKEM768 and then X25519, secp256r1 and secp384r1, and
    /// AES-256-GCM: reaches browsers and tools that have TLS 1.3 with
    /// AES-256-GCM.
    Normal,
    /// TLS 1.3 and TLS 1.2, the groups of `Normal`, and AES-256-GCM and then
    /// ChaCha20-Poly1305: also takes peers on TLS 1.2 that have ECDHE with
    /// one of the two ciphers, older browsers and tools among them.
    Legacy,
}

impl BrowserSupport {
    /// The token for logs and status — stable, lowercase.
    pub fn token(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Normal => "normal",
            Self::Legacy => "legacy",
        }
    }
}

/// Which TLS versions, key-exchange groups and ciphers a TLS config allows.
///
/// Built once, passed to the `*_with` config builders
/// ([`TlsMaterial::server_config_with`], [`RotatingResolver::server_config_with`],
/// [`pinned_client_config_with`], [`Trust::client_config_with`]). The builders
/// without a policy use [`TransportPolicy::default`]: TLS 1.3, X25519MLKEM768
/// and AES-256-GCM *(0.12.0)*.
///
/// The orders mean different things *(0.12.0)*. Ciphers: a server picks the
/// first in its own list the client also offers. Groups: a client sends a key
/// share for the first group in its list with ML-KEM (X25519MLKEM768) and one
/// for the first classical group in it; a server takes, of the groups in the
/// client's list that it allows, X25519MLKEM768 first, then secp384r1, then
/// X25519 or secp256r1, whichever the client lists first, so a server's group
/// order has no effect.
/// Versions: TLS 1.3 is used whenever both ends allow it, whatever order the
/// list is written in.
///
/// A server config built from a policy offers no session resumption: it sends
/// no TLS 1.3 session tickets and keeps no session for resuming. A policy from
/// [`TransportPolicy::browsers`] is the exception: its server configs leave
/// session resumption as rustls sets it *(0.12.0)*.
///
/// [`TlsMaterial::server_config_with`]: crate::material::TlsMaterial::server_config_with
/// [`RotatingResolver::server_config_with`]: crate::resolver::RotatingResolver::server_config_with
/// [`pinned_client_config_with`]: crate::pin::pinned_client_config_with
/// [`Trust::client_config_with`]: crate::generations::Trust::client_config_with
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportPolicy {
    versions: Vec<TransportVersion>,
    groups: Vec<TransportGroup>,
    ciphers: Vec<TransportCipher>,
    /// Whether [`TransportPolicy::browsers`] made the policy: a server config
    /// built from it keeps rustls' session resumption *(0.12.0)*.
    for_browsers: bool,
}

impl Default for TransportPolicy {
    /// **TLS 1.3, X25519MLKEM768 and AES-256-GCM, each alone** *(0.12.0)*.
    /// The choice that needs no thought between two nettls ends.
    fn default() -> Self {
        Self::only(TransportCipher::Aes256Gcm)
    }
}

impl TransportPolicy {
    /// Exactly one cipher, on TLS 1.3 with X25519MLKEM768 *(0.12.0)*.
    pub fn only(cipher: TransportCipher) -> Self {
        Self {
            versions: vec![TransportVersion::Tls13],
            groups: vec![TransportGroup::X25519Mlkem768],
            ciphers: vec![cipher],
            for_browsers: false,
        }
    }

    /// The consumer's ciphers, in the consumer's order, on TLS 1.3 with
    /// X25519MLKEM768 *(0.12.0)*. Empty lists and repeated entries are
    /// rejected — a policy says exactly what it means, once.
    pub fn new(ciphers: &[TransportCipher]) -> Result<Self, TlsError> {
        check_list("cipher", NO_CIPHER, ciphers, |c| c.token())?;
        Ok(Self {
            ciphers: ciphers.to_vec(),
            ..Self::default()
        })
    }

    /// The ready-made policy for a server that browsers reach, by `mode`
    /// *(0.12.0)*. Each mode has lists [`TransportPolicy::exactly`] accepts,
    /// and `Strict` has the lists of [`TransportPolicy::default`]:
    ///
    /// | Mode | Versions | Groups | Ciphers |
    /// |---|---|---|---|
    /// | `Strict` | TLS 1.3 | X25519MLKEM768 | AES-256-GCM |
    /// | `Normal` | TLS 1.3 | X25519MLKEM768, X25519, secp256r1, secp384r1 | AES-256-GCM |
    /// | `Legacy` | TLS 1.3, TLS 1.2 | X25519MLKEM768, X25519, secp256r1, secp384r1 | AES-256-GCM, ChaCha20-Poly1305 |
    ///
    /// A server config built from one of these policies leaves session
    /// resumption as rustls sets it, which browsers use; a policy made any
    /// other way gives server configs without it. So a policy from here is not
    /// equal to one with the same lists from [`TransportPolicy::exactly`] or
    /// [`TransportPolicy::default`].
    ///
    /// What a mode holds can change from one release of nettls to the next;
    /// a program that wants a fixed list states it with
    /// [`TransportPolicy::exactly`].
    pub fn browsers(mode: BrowserSupport) -> Self {
        use TransportCipher::{Aes256Gcm, ChaCha20Poly1305};
        use TransportGroup::{Secp256r1, Secp384r1, X25519, X25519Mlkem768};
        use TransportVersion::{Tls12, Tls13};
        match mode {
            BrowserSupport::Strict => Self {
                versions: vec![Tls13],
                groups: vec![X25519Mlkem768],
                ciphers: vec![Aes256Gcm],
                for_browsers: true,
            },
            BrowserSupport::Normal => Self {
                versions: vec![Tls13],
                groups: vec![X25519Mlkem768, X25519, Secp256r1, Secp384r1],
                ciphers: vec![Aes256Gcm],
                for_browsers: true,
            },
            BrowserSupport::Legacy => Self {
                versions: vec![Tls13, Tls12],
                groups: vec![X25519Mlkem768, X25519, Secp256r1, Secp384r1],
                ciphers: vec![Aes256Gcm, ChaCha20Poly1305],
                for_browsers: true,
            },
        }
    }

    /// The consumer's TLS versions, key-exchange groups and ciphers, each in
    /// the consumer's order; the order of the versions has no effect
    /// *(0.12.0)*. This is how a program states lists of its own, TLS 1.2 or
    /// the classical groups included; for a server that browsers reach,
    /// [`TransportPolicy::browsers`] has three ready-made ones.
    ///
    /// Refused with [`TlsError::Params`]: an empty list or a repeated entry,
    /// TLS 1.2 without a classical group or without a cipher that has a
    /// TLS 1.2 form, and X25519MLKEM768 or AEGIS-256 when TLS 1.3 is not
    /// allowed. A policy is refused here, when it is made, rather than in a
    /// handshake. A group the aws-lc-rs provider lacks is [`TlsError::Rustls`];
    /// the provider carries all four.
    pub fn exactly(
        versions: &[TransportVersion],
        groups: &[TransportGroup],
        ciphers: &[TransportCipher],
    ) -> Result<Self, TlsError> {
        check_list("TLS version", "", versions, |v| v.token())?;
        check_list("key-exchange group", "", groups, |g| g.token())?;
        check_list("cipher", NO_CIPHER, ciphers, |c| c.token())?;

        let base = crate::provider::provider();
        let kx_groups = groups
            .iter()
            .map(|g| g.kx_group(&base).map(|kx| (*g, kx)))
            .collect::<Result<Vec<_>, _>>()?;
        let group_works_on = |kx: &dyn SupportedKxGroup, v: TransportVersion| {
            kx.usable_for_version(v.rustls().version)
        };

        if versions.contains(&TransportVersion::Tls12) {
            if !kx_groups
                .iter()
                .any(|(_, kx)| group_works_on(*kx, TransportVersion::Tls12))
            {
                return Err(TlsError::Params(
                    "TLS 1.2 is allowed, but no key-exchange group in the policy works on \
                     TLS 1.2 — add x25519, secp256r1 or secp384r1"
                        .into(),
                ));
            }
            if !ciphers.iter().any(|c| c.works_on(TransportVersion::Tls12)) {
                return Err(TlsError::Params(
                    "TLS 1.2 is allowed, but no cipher in the policy works on TLS 1.2 — add \
                     aes256gcm or chacha20poly1305"
                        .into(),
                ));
            }
        }
        if !versions.contains(&TransportVersion::Tls13) {
            if let Some((g, _)) = kx_groups
                .iter()
                .find(|(_, kx)| !versions.iter().any(|v| group_works_on(*kx, *v)))
            {
                return Err(TlsError::Params(format!(
                    "{} works on TLS 1.3 only, and the policy does not allow TLS 1.3",
                    g.token()
                )));
            }
            if let Some(c) = ciphers
                .iter()
                .find(|c| !versions.iter().any(|v| c.works_on(*v)))
            {
                return Err(TlsError::Params(format!(
                    "{} works on TLS 1.3 only, and the policy does not allow TLS 1.3",
                    c.token()
                )));
            }
        }

        Ok(Self {
            versions: versions.to_vec(),
            groups: groups.to_vec(),
            ciphers: ciphers.to_vec(),
            for_browsers: false,
        })
    }

    /// The TLS versions, as written *(0.12.0)*. Their order has no effect.
    pub fn versions(&self) -> &[TransportVersion] {
        &self.versions
    }

    /// The key-exchange groups, in preference order *(0.12.0)*.
    pub fn groups(&self) -> &[TransportGroup] {
        &self.groups
    }

    /// The ciphers, in preference order.
    pub fn ciphers(&self) -> &[TransportCipher] {
        &self.ciphers
    }

    /// The versions as rustls takes them, for `with_protocol_versions`
    /// *(0.12.0)*.
    pub(crate) fn protocol_versions(&self) -> Vec<&'static SupportedProtocolVersion> {
        self.versions.iter().map(|v| v.rustls()).collect()
    }

    /// The aws-lc-rs provider narrowed to this policy: its suites for the
    /// allowed versions and its groups, each in the policy's order *(0.12.0)*.
    /// Everything else in the provider (signature verification, randomness,
    /// key loading) is unchanged. A group the provider lacks is
    /// [`TlsError::Rustls`]; [`TransportPolicy::exactly`] refuses such a policy
    /// first, so here it only guards against a change of provider.
    pub(crate) fn provider(&self) -> Result<Arc<CryptoProvider>, TlsError> {
        let base = crate::provider::provider();
        let versions = self.protocol_versions();
        let cipher_suites = self
            .ciphers
            .iter()
            .flat_map(|c| c.suites())
            .filter(|s| versions.contains(&s.version()))
            .collect::<Vec<_>>();
        let kx_groups = self
            .groups
            .iter()
            .map(|g| g.kx_group(&base))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Arc::new(CryptoProvider {
            cipher_suites,
            kx_groups,
            ..(*base).clone()
        }))
    }

    /// Sets the session resumption of a server config built from this policy
    /// *(0.12.0)*. A policy from [`TransportPolicy::browsers`] leaves rustls'
    /// settings. Any other turns resumption off: no TLS 1.3 session tickets,
    /// also not on a client's ticket request, and no session store, so no
    /// session is kept for a TLS 1.3 ticket or a TLS 1.2 session ID. rustls'
    /// ticketer for stateless tickets is off as the builder makes it, and is
    /// left so.
    pub(crate) fn set_server_resumption(&self, cfg: &mut ServerConfig) {
        if self.for_browsers {
            return;
        }
        cfg.send_tls13_tickets = 0;
        cfg.max_tls13_tickets = 0;
        cfg.session_storage = Arc::new(NoServerSessionStorage {});
    }
}

/// What follows the refusal of an empty cipher list.
const NO_CIPHER: &str = " — there is no \"no encryption\"";

/// Refuses an empty list or a repeated entry in one of a policy's lists, with
/// [`TlsError::Params`] naming the kind of entry; `why` follows the text for
/// an empty list.
fn check_list<T: PartialEq + Copy>(
    kind: &str,
    why: &str,
    list: &[T],
    token: impl Fn(T) -> &'static str,
) -> Result<(), TlsError> {
    if list.is_empty() {
        return Err(TlsError::Params(format!(
            "a transport policy must name at least one {kind}{why}"
        )));
    }
    for (i, entry) in list.iter().enumerate() {
        if list[..i].contains(entry) {
            return Err(TlsError::Params(format!(
                "a transport policy names each {kind} once — {} is repeated",
                token(*entry)
            )));
        }
    }
    Ok(())
}

/// The most entries an ALPN list given to a config builder may hold
/// *(0.12.0)*.
const MAX_ALPN_ENTRIES: usize = 16;
/// The longest ALPN entry, in bytes: the length TLS can carry for one
/// protocol name *(0.12.0)*.
const MAX_ALPN_ENTRY_LEN: usize = 255;

/// Refuses an ALPN list of more than [`MAX_ALPN_ENTRIES`] entries, or with an
/// entry that is empty or over [`MAX_ALPN_ENTRY_LEN`] bytes, with
/// [`TlsError::Params`] *(0.12.0)*. The number of entries is checked before
/// any entry is looked at. Every config builder that takes an `alpn` list
/// calls it, once, where the config is built.
pub(crate) fn check_alpn(alpn: &[Vec<u8>]) -> Result<(), TlsError> {
    if alpn.len() > MAX_ALPN_ENTRIES {
        return Err(TlsError::Params(format!(
            "the ALPN list has {} entries, over the bound of {MAX_ALPN_ENTRIES}",
            alpn.len()
        )));
    }
    for (i, entry) in alpn.iter().enumerate() {
        if entry.is_empty() || entry.len() > MAX_ALPN_ENTRY_LEN {
            return Err(TlsError::Params(format!(
                "ALPN entry {i} is {} bytes; an entry is 1 to {MAX_ALPN_ENTRY_LEN} bytes",
                entry.len()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_alpn_list_over_16_entries_or_with_an_entry_outside_1_to_255_bytes_is_params() {
        // 0.12.0: every config builder that takes an ALPN list refuses it.
        let material = crate::TlsMaterial::load(&crate::CertSource::self_signed(
            crate::SelfSignedParams::default(),
        ))
        .unwrap();
        let resolver = crate::RotatingResolver::new(&material).unwrap();
        let trust = crate::generations::Trust::from_approval(
            crate::generations::Generation::from_der(material.cert_chain()[0].as_ref().to_vec())
                .unwrap(),
        );
        let fp = material.fingerprint_sha256();
        let policy = TransportPolicy::default();
        let enforce = crate::pin::Expiry::Enforce;
        let builders = |alpn: &[Vec<u8>]| {
            [
                material.server_config_with_alpn(alpn).err(),
                material.server_config_with(alpn, &policy).err(),
                resolver.server_config_with_alpn(alpn).err(),
                resolver.server_config_with(alpn, &policy).err(),
                trust.client_config_with_alpn(alpn).err(),
                trust.client_config_with(alpn, &policy, enforce).err(),
                crate::pinned_client_config_with_alpn(&fp, alpn).err(),
                crate::pinned_client_config_with(&fp, alpn, &policy, enforce).err(),
                crate::unverified_client_config_with(alpn, &policy).err(),
            ]
        };

        let at_bound = vec![vec![b'x'; MAX_ALPN_ENTRY_LEN]; MAX_ALPN_ENTRIES];
        assert!(builders(&at_bound).iter().all(Option::is_none));
        let over = vec![b"h2".to_vec(); MAX_ALPN_ENTRIES + 1];
        for err in builders(&over) {
            let err = err.expect("refused");
            assert!(matches!(err, TlsError::Params(_)), "{err:?}");
            assert!(
                err.to_string()
                    .contains("the ALPN list has 17 entries, over the bound of 16"),
                "{err}"
            );
        }
        for entry in [Vec::new(), vec![b'x'; MAX_ALPN_ENTRY_LEN + 1]] {
            let err = check_alpn(&[entry]).unwrap_err();
            assert!(
                err.to_string().contains("an entry is 1 to 255 bytes"),
                "{err}"
            );
        }
    }

    /// Asserts a refusal: `Params`, with `text` in the message.
    fn refused(policy: Result<TransportPolicy, TlsError>, text: &str) {
        let err = policy.expect_err(text);
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(err.to_string().contains(text), "{err}");
    }

    #[test]
    fn empty_and_repeated_are_rejected() {
        use TransportCipher::Aes256Gcm as Aes;
        use TransportGroup::X25519Mlkem768 as Hybrid;
        use TransportVersion::Tls13;
        assert!(TransportPolicy::new(&[]).is_err());
        assert!(
            TransportPolicy::new(&[TransportCipher::Aes256Gcm, TransportCipher::Aes256Gcm])
                .is_err()
        );
        let exactly = TransportPolicy::exactly;
        refused(
            exactly(&[], &[Hybrid], &[Aes]),
            "a transport policy must name at least one TLS version",
        );
        refused(
            exactly(&[Tls13, Tls13], &[Hybrid], &[Aes]),
            "a transport policy names each TLS version once — tls13 is repeated",
        );
        refused(
            exactly(&[Tls13], &[], &[Aes]),
            "a transport policy must name at least one key-exchange group",
        );
        refused(
            exactly(&[Tls13], &[Hybrid, Hybrid], &[Aes]),
            "a transport policy names each key-exchange group once — x25519mlkem768 is repeated",
        );
        refused(
            exactly(&[Tls13], &[Hybrid], &[]),
            "a transport policy must name at least one cipher — there is no \"no encryption\"",
        );
    }

    #[test]
    fn the_default_only_and_new_are_tls13_and_the_hybrid() {
        use TransportCipher::{Aegis256, Aes256Gcm, ChaCha20Poly1305};
        for policy in [
            TransportPolicy::default(),
            TransportPolicy::only(Aegis256),
            TransportPolicy::new(&[ChaCha20Poly1305, Aes256Gcm]).unwrap(),
        ] {
            assert_eq!(policy.versions(), [TransportVersion::Tls13], "{policy:?}");
            assert_eq!(
                policy.groups(),
                [TransportGroup::X25519Mlkem768],
                "{policy:?}"
            );
        }
        assert_eq!(TransportPolicy::default().ciphers(), [Aes256Gcm]);
    }

    #[test]
    fn each_browser_mode_holds_its_lists_and_is_a_policy_exactly_accepts() {
        use TransportCipher::{Aes256Gcm, ChaCha20Poly1305};
        use TransportGroup::{Secp256r1, Secp384r1, X25519, X25519Mlkem768};
        use TransportVersion::{Tls12, Tls13};
        type Lists<'a> = (
            BrowserSupport,
            &'a str,
            &'a [TransportVersion],
            &'a [TransportGroup],
            &'a [TransportCipher],
        );
        let all_groups = [X25519Mlkem768, X25519, Secp256r1, Secp384r1];
        let modes: [Lists; 3] = [
            (
                BrowserSupport::Strict,
                "strict",
                &[Tls13],
                &[X25519Mlkem768],
                &[Aes256Gcm],
            ),
            (
                BrowserSupport::Normal,
                "normal",
                &[Tls13],
                &all_groups,
                &[Aes256Gcm],
            ),
            (
                BrowserSupport::Legacy,
                "legacy",
                &[Tls13, Tls12],
                &all_groups,
                &[Aes256Gcm, ChaCha20Poly1305],
            ),
        ];
        for (mode, token, versions, groups, ciphers) in modes {
            let policy = TransportPolicy::browsers(mode);
            assert_eq!(mode.token(), token);
            assert_eq!(policy.versions(), versions, "{mode:?}");
            assert_eq!(policy.groups(), groups, "{mode:?}");
            assert_eq!(policy.ciphers(), ciphers, "{mode:?}");
            // The same lists; only the fact that it is for browsers differs.
            assert_eq!(
                policy,
                TransportPolicy {
                    for_browsers: true,
                    ..TransportPolicy::exactly(versions, groups, ciphers).unwrap()
                },
                "{mode:?}"
            );
        }
        assert_eq!(
            TransportPolicy::browsers(BrowserSupport::Strict),
            TransportPolicy {
                for_browsers: true,
                ..TransportPolicy::default()
            }
        );
    }

    #[test]
    fn a_server_config_offers_resumption_only_under_a_policy_for_browsers() {
        // 0.12.0: rustls' own settings are two TLS 1.3 tickets and a session
        // store; its ticketer for stateless tickets is off.
        let material = crate::TlsMaterial::load(&crate::CertSource::self_signed(
            crate::SelfSignedParams::default(),
        ))
        .unwrap();
        let resolver = crate::RotatingResolver::new(&material).unwrap();
        let resumption = |policy: &TransportPolicy| {
            [
                material.server_config_with(&[], policy).unwrap(),
                resolver.server_config_with(&[], policy).unwrap(),
            ]
            .map(|cfg| {
                (
                    cfg.send_tls13_tickets,
                    cfg.max_tls13_tickets,
                    cfg.session_storage.can_cache(),
                    cfg.ticketer.enabled(),
                )
            })
        };
        let exactly = TransportPolicy::exactly(
            &[TransportVersion::Tls13, TransportVersion::Tls12],
            &[TransportGroup::X25519],
            &[TransportCipher::Aes256Gcm],
        )
        .unwrap();
        for policy in [TransportPolicy::default(), exactly] {
            assert_eq!(resumption(&policy), [(0, 0, false, false); 2], "{policy:?}");
        }
        for mode in [
            BrowserSupport::Strict,
            BrowserSupport::Normal,
            BrowserSupport::Legacy,
        ] {
            let policy = TransportPolicy::browsers(mode);
            assert_eq!(resumption(&policy), [(2, 0, true, false); 2], "{mode:?}");
        }
    }

    #[test]
    fn a_policy_that_cannot_work_is_refused() {
        use TransportCipher::{Aegis256, Aes256Gcm};
        use TransportGroup::{X25519, X25519Mlkem768};
        use TransportVersion::{Tls12, Tls13};
        let exactly = TransportPolicy::exactly;
        let no_group = "TLS 1.2 is allowed, but no key-exchange group in the policy works on \
                        TLS 1.2 — add x25519, secp256r1 or secp384r1";
        let no_cipher = "TLS 1.2 is allowed, but no cipher in the policy works on TLS 1.2 — add \
                         aes256gcm or chacha20poly1305";
        refused(exactly(&[Tls12], &[X25519Mlkem768], &[Aes256Gcm]), no_group);
        refused(
            exactly(&[Tls13, Tls12], &[X25519Mlkem768], &[Aes256Gcm]),
            no_group,
        );
        refused(exactly(&[Tls12], &[X25519], &[Aegis256]), no_cipher);
        refused(exactly(&[Tls13, Tls12], &[X25519], &[Aegis256]), no_cipher);
        refused(
            exactly(&[Tls12], &[X25519Mlkem768, X25519], &[Aes256Gcm]),
            "x25519mlkem768 works on TLS 1.3 only, and the policy does not allow TLS 1.3",
        );
        refused(
            exactly(&[Tls12], &[X25519], &[Aegis256, Aes256Gcm]),
            "aegis256 works on TLS 1.3 only, and the policy does not allow TLS 1.3",
        );

        // What can work is accepted, TLS 1.2 alone and either version order
        // included; the versions are kept as written.
        exactly(&[Tls12], &[X25519], &[Aes256Gcm]).unwrap();
        let wide = exactly(
            &[Tls12, Tls13],
            &[X25519Mlkem768, X25519],
            &[Aegis256, Aes256Gcm],
        )
        .unwrap();
        assert_eq!(wide.versions(), [Tls12, Tls13]);
    }
}
