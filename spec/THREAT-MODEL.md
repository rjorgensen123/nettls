# THREAT-MODEL (nettls) — post-quantum focus

**Spec version:** 0.2 (2026-12-04) · **Applies from:** nettls 0.12.0
**Status:** the beginning of nettls' own specification, written with the post-quantum question
as the focus. Everything else the full specification will cover is left for later, deliberately.

Changes in 0.2: the post-quantum hybrid key exchange is adopted (§4) — the aws-lc-rs provider
with rustls' `prefer-post-quantum` feature is now the crate's provider, so TLS 1.3 negotiates
X25519MLKEM768 first.

This document says what nettls is meant to withstand, so the design can be judged and not only
the code. It stands on nettls alone and on public sources (References).

## 1. What nettls is, for this purpose

A TLS building block: rustls with one explicit crypto provider, self-signed ECDSA P-256
certificates, SHA-256 fingerprint pinning on the client side, and the announcement protocol for
asynchronous certificate rotation with two-signature continuity. Its primitives are another
crate's; nettls owns the X.509/TLS domain and the rotation formats.

## 2. What is protected

| Ref | Asset | Examples |
|---|---|---|
| A1 | Traffic on the TLS channel | confidentiality and integrity of everything sent over it |
| A2 | Private keys | the serving certificate's key, peers' pinned keys, the operator anchor's Ed25519 key |
| A3 | Rotation state | announcements, receipts, the archive, the pending-rotation file, the lockbox |

## 3. Who is on the other side

| Ref | Actor | Can do |
|---|---|---|
| N1 | Passive network recorder | store all TLS traffic now, decrypt it later if a CRQC arrives (harvest now, decrypt later) |
| N2 | Active network attacker (MITM) | intercept, alter, replay and inject on the channel |
| N3 | Holder of a cryptographically relevant quantum computer (CRQC) | run Shor's algorithm on recorded handshakes and signatures |
| N4 | A peer with a stolen serving key | impersonate until rotation; sign announcements only with two consecutive keys |
| N5 | Writer of nettls' state files | change, remove, replace or replay announcements, receipts, pending rotation |
| N6 | Reader of the source | read all of nettls and of the primitive crate, both public |

## 4. What nettls promises — and what it does not, against quantum

- **Against N2, the pinning model is the promise.** The peer is designated by its SHA-256
  certificate fingerprint, and the handshake *signature* is verified in full (SSH host-key
  model, no CA chain, no name check). A CA compromise does not help N2; only the pinned key
  itself does, and rotation with two signatures limits how long a stolen key works.
- **Against N1/N3 on the channel, the promise since 0.12.0 is the hybrid.** The provider is
  aws-lc-rs built with rustls' `prefer-post-quantum` feature, so TLS 1.3 offers the
  **X25519MLKEM768** group first: classical X25519 and ML-KEM-768 combined, secure as long as
  *either* part holds. A CRQC running Shor breaks the X25519 half, not the ML-KEM-768 half, so
  recorded traffic stays confidential. A peer that does not speak the hybrid falls back to the
  classical groups (X25519, P-256, P-384) — that is TLS negotiation of the best *common* group,
  not a downgrade this crate chooses; both ends of a nettls channel speak the hybrid.
- **What remains open against N3:** the ECDSA P-256 certificates and the Ed25519/P-256 rotation
  signatures. Shor breaks those completely — certificates signed now are forgeable later, and
  the pinning model inherits that. Post-quantum signatures (ML-DSA/SLH-DSA) are a separate
  decision in the primitive crate; until then the exposure is bounded by certificate lifetime
  and rotation cadence, and it is a signature issue, not a confidentiality one.
- **The rotation protocol's signatures are Ed25519/P-256** (counted above). The two-signature
  continuity rule is unchanged by quantum — it is about key compromise, not quantum.
- **The sealed envelope is ephemeral X25519 + HKDF + AEAD assembled in this crate today.** Its
  post-quantum path is HPKE in the primitive crate, which nettls adopts once that crate carries
  it. Until then it has the same X25519 exposure the channel used to have. For data at rest the
  rule is the primitive crate's: write the newest algorithm, read whatever the identifier in
  the data says, and an unknown identifier is a hard failure — never a guess.
- **At rest, the lockbox is argon2id plus the primitive crate's AEAD** — AES-256-GCM/AEGIS-256
  at about 128 bits of quantum security (Grover), not the urgent exposure.
- **Known open item, tracked separately:** the pending-rotation file is plaintext and
  unauthenticated — a file-integrity issue, not a quantum one.

## 5. What is the caller's

- Following the provider rules in the crate manifest (one provider, explicit, no default
  features on anything that touches rustls, configs built with an explicit provider), so a
  second provider cannot enter the build unnoticed.
- Choosing and checking the transport policy — no common suite is a hard failure, never a
  fallback.
- Accepting the build-time cost of the C-based provider (aws-lc-sys), which is the price of
  the hybrid key exchange. (Adopting the HPKE envelope once the primitive crate carries it is
  a maintainer decision — see §4.)
- Alarms and operator approval (the anchor), the rotation cadence, and the storage of keys.

## References

- rustls 0.23 provider model and the hybrid post-quantum key exchange in rustls with the
  aws-lc-rs provider; the X25519MLKEM768 group as specified in `draft-ietf-tls-ecdhe-mlkem`
- NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA, 2024)
- the primitive crate's `spec/THREAT-MODEL.md` (quantum adversary) and its HPKE specification
