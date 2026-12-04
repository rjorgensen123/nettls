# THREAT-MODEL (nettls) — post-quantum focus

**Spec version:** 0.1 (2026-12-04) · **Applies from:** nettls 0.12.0
**Status:** the beginning of nettls' own specification, written with the post-quantum question
as the focus. Everything else the full specification will cover is left for later, deliberately.

This document says what nettls is meant to withstand, so the design can be judged and not only
the code. It stands on nettls alone and on public sources (References).

## 1. What nettls is, for this purpose

A TLS building block: rustls with one explicit crypto provider (ring), the self-signed ECDSA
P-256 certificates it generates, SHA-256 fingerprint pinning on the client side, and the
announcement protocol for asynchronous certificate rotation with two-signature continuity. TLS
and certificate generation are rustls and rcgen on that provider, except the cipher of the
opt-in AEGIS-256 TLS suite, which is the `aegis` crate. The primitives outside them (signatures,
the envelope's key agreement, key derivation, encryption at rest) are krypto's; nettls owns the
X.509/TLS domain and its own formats.

## 2. What is protected

| Ref | Asset | Examples |
|---|---|---|
| A1 | Traffic on the TLS channel | confidentiality and integrity of everything sent over it |
| A2 | Private keys | the keys of the current, the previous and the next serving certificate; the Ed25519 seeds and the envelope recipient's X25519 key, which the caller holds and hands in for a call |
| A3 | Rotation state | the announcer's own files (its key pairs, the previous-key file, the pending-rotation file), the announcement archive, and the peer state the caller stores |

What nettls holds about a peer is public: a fingerprint, a certificate, or an Ed25519 public key
the caller hands in.

## 3. Who is on the other side

| Ref | Actor | Can do |
|---|---|---|
| N1 | Passive network recorder | store all TLS traffic now, decrypt it later if a CRQC arrives (harvest now, decrypt later) |
| N2 | Active network attacker (MITM) | intercept, alter, replay and inject on the channel |
| N3 | Holder of a cryptographically relevant quantum computer (CRQC) | run Shor's algorithm on recorded handshakes and signatures |
| N4 | Holder of a stolen serving key | impersonate until the next certificate has taken over or the stolen one expires (where the client checks dates, the default); move the identity forward with that one key only where the receiver holds no previous certificate (the first rotation, or a receiver that holds only an anchor), otherwise two consecutive keys are needed |
| N5 | Writer of nettls' state files | change, remove or put back older versions of the announcer's files and of the stored peer state |
| N6 | Reader of the source | read all of nettls and of krypto, both public |

## 4. What nettls promises — and what it does not, against quantum

- **Against N2, the pinning model is the promise.** The peer is designated by its SHA-256
  certificate fingerprint, and the handshake *signature* is verified in full (SSH host-key
  model, no CA chain, no name check). A CA compromise does not help N2; only a key the client
  accepts does. Rotation, and expiry where the client checks dates, limit how long a stolen key
  works, and the two signatures keep one stolen key from moving the identity forward once the
  receiver holds a previous certificate (N4).
- **Against N1/N3, today there is no promise — this is the post-quantum gap.** The key exchange
  is elliptic-curve Diffie-Hellman with the ring provider (X25519, with secp256r1 and secp384r1
  also offered, in TLS 1.3 and 1.2): no ML-KEM, no hybrid, and a test in the crate asserts that
  no ML-KEM group is present. Shor's algorithm on a CRQC breaks these key exchanges and the
  ECDSA P-256 keys of the certificates. Traffic recorded now is therefore decryptable later.
  The private key of a certificate can be computed from the certificate, which is public, and
  whoever has it can impersonate and sign announcements for as long as that certificate is
  accepted. Forging a certificate gains nothing, because the pin is the fingerprint of the
  whole certificate. Of rustls' own providers only aws-lc-rs carries the X25519MLKEM768 hybrid,
  and it is viable in this crate's build environment; switching to it — including the
  deliberate changes to the provider rules, the lock-file fence and the dependency-audit bans —
  is the planned change.
- **The rotation protocol's signatures are ECDSA P-256 and Ed25519**, so they too do not
  outlive a CRQC; post-quantum signatures are a separate decision in krypto. The two-signature
  rule guards against a stolen key, not against a CRQC: both keys it rests on can then be
  computed from the certificates.
- **The sealed envelope is assembled in this crate today**: an ephemeral X25519 key against the
  recipient's long-term X25519 key, HKDF and an AEAD. Its post-quantum path is HPKE in krypto,
  which nettls adopts once krypto carries it. Until then its exposure is that of X25519, and
  one computed recipient key opens every envelope sealed to it.
- **At rest, a locked file is argon2id and krypto's AEAD**, AEGIS-256 unless another is chosen:
  about 128 bits against Grover for the cipher, and no stronger than the password the key is
  derived from. Not the urgent exposure.
- **Known open item, tracked separately:** the pending-rotation file is plaintext and
  unauthenticated — a file-integrity issue, not a quantum one.

## 5. What is the caller's

- Following the provider rules in the crate manifest (one provider, explicit, no default
  features on anything that touches rustls, configs built with an explicit provider), so a
  second provider cannot enter the build unnoticed.
- Choosing and checking the transport policy — no common suite is a hard failure, never a
  fallback. The policy chooses cipher suites only.
- Taking the versions of the crate that carry the hybrid key exchange and the HPKE envelope
  when they come, with the build-time cost of the other provider. The provider and the
  key-exchange groups are the crate's choice, and a caller cannot change them in the configs
  nettls builds.
- Acting on alarms, operator approval (the anchor), calling the rotation when the crate says
  it is time, protecting the directory nettls keeps its keys in, and storing the peer state.

## References

- rustls 0.23 provider model and the hybrid post-quantum key exchange (X25519MLKEM768) in
  rustls with the aws-lc-rs provider; RFC 9954 (hybrid key exchange in TLS 1.3) and RFC 10024
  (the X25519MLKEM768 group)
- NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA, 2024)
- RFC 9180 (HPKE)
- krypto's `spec/THREAT-MODEL.md`, for the primitives
