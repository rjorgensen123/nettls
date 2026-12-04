# THREAT-MODEL (nettls) — post-quantum focus

**Spec version:** 0.1 (2026-12-04) · **Applies from:** nettls 0.12.0
**Status:** the beginning of nettls' own specification, written with the post-quantum question
as the focus. Everything else the full specification will cover is left for later, deliberately.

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
- **Against N1/N3, today there is no promise — this is the post-quantum gap.** The TLS 1.3 key
  exchange is X25519 with the ring provider: no MLKEM, no hybrid — the provider's own test
  asserts exactly that. Shor's algorithm on a CRQC breaks X25519 and the ECDSA P-256
  certificates completely, so traffic recorded now is decryptable later, and certificates
  signed now are forgeable later. rustls supports the X25519MLKEM768 hybrid only with the
  aws-lc-rs provider, which is viable in this crate's build environment; switching to it —
  including the deliberate changes to the provider rules, the lock-file fence and the
  dependency-audit bans — is the planned change.
- **The rotation protocol's signatures are Ed25519/P-256**, so they too do not outlive a CRQC;
  post-quantum signatures are a separate decision in the primitive crate. The two-signature
  continuity rule is unchanged by that — it is about key compromise, not quantum.
- **The sealed envelope is ephemeral X25519 + HKDF + AEAD assembled in this crate today.** Its
  post-quantum path is HPKE in the primitive crate, which nettls adopts once that crate carries
  it. Until then it has the same X25519 exposure as the channel.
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
- Deciding when to adopt the post-quantum hybrid key exchange and the HPKE envelope, and
  accepting the build-time cost of the alternative provider if it changes.
- Alarms and operator approval (the anchor), the rotation cadence, and the storage of keys.

## References

- rustls 0.23 provider model and the hybrid post-quantum key exchange (X25519MLKEM768) in
  rustls with the aws-lc-rs provider; `draft-ietf-tls-hybrid-design`
- NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA, 2024)
- the primitive crate's `spec/THREAT-MODEL.md` (quantum adversary) and its HPKE specification
