# THREAT-MODEL (nettls) — post-quantum focus

**Spec version:** 0.12 (2026-12-10) · **Applies from:** nettls 0.12.0
**Status:** the beginning of nettls' own specification, written with the post-quantum question
as the focus. Everything else the full specification will cover is left for later, deliberately.
Changes in 0.2: the post-quantum hybrid key exchange is adopted (§4) — the aws-lc-rs provider
with rustls' `prefer-post-quantum` feature is now the crate's provider, so TLS 1.3 offers
X25519MLKEM768 first.
Changes in 0.3: nothing is negotiated between nettls ends — by default the configs nettls
builds allow TLS 1.3 with X25519MLKEM768 alone, and TLS 1.2 or a classical group only where the
program's transport policy allows it (§4, §5).
Changes in 0.4: krypto now carries the hybrid signature and HPKE with a hybrid KEM; nettls has
not adopted either yet (§4).
Changes in 0.5: the sealed envelope is krypto's HPKE envelope with X-Wing; an X25519 recipient
key is used only where the caller names it (§4, §5).
Changes in 0.6: the approval, the receipt and the handled message are signed with krypto's
hybrid signature; the announcement and the support statement stay on the certificate's key (§4).
Changes in 0.7: nettls reads the earlier forms of its own messages and of the sealed envelope,
and a signing key can be replaced with the old key vouching for the new one (§1, §2, §4).
Changes in 0.8: the sentence on moving from an Ed25519 key to a hybrid key says what nettls
does (§4).
Changes in 0.9: the ready-made policies for a server that browsers reach are the caller's stated
choice, like any other policy (§5).
Changes in 0.10: the signed support statement is retired, so of the messages only the announcement
is signed with the certificates' keys (§4).
Changes in 0.11: a reader of the announcer's directory holds the keys of three generations at
once, and the two-signature rule does not guard against that (§3, §5).
Changes in 0.12: the certificates nettls makes have an ML-DSA-65 key unless the program names
ECDSA P-256, and the announcement is signed with each certificate's key in its own kind; what still
rests on ECDSA P-256, and what aws-lc does when its random source fails (§1, §2, §4).

This document says what nettls is meant to withstand, so the design can be judged and not only
the code. It stands on nettls alone and on public sources (References).

## 1. What nettls is, for this purpose

A TLS building block: rustls with one explicit crypto provider (aws-lc-rs), the self-signed
certificates it generates, with an ML-DSA-65 key unless the program names ECDSA P-256, SHA-256
fingerprint pinning on the client side, and the announcement protocol for asynchronous
certificate rotation with two-signature continuity. TLS
and certificate generation are rustls and rcgen on that provider, except the cipher of the
opt-in AEGIS-256 TLS suite, which is the `aegis` crate. The primitives outside them (signatures,
key derivation, encryption at rest) are krypto's, and so is the sealed envelope nettls makes,
its format included; nettls owns the X.509/TLS domain, its other formats, and the earlier
envelope form, which it opens and never makes.

## 2. What is protected

| Ref | Asset | Examples |
|---|---|---|
| A1 | Traffic on the TLS channel | confidentiality and integrity of everything sent over it |
| A2 | Private keys | the keys of the current, the previous and the next serving certificate, each ML-DSA-65 or ECDSA P-256; the signing keys (the hybrid, ML-DSA-65 with Ed25519, or an Ed25519 key where the program stays on the earlier form) and the envelope recipient's key (X-Wing, or X25519 where the caller has chosen it), which the caller holds and hands in for a call |
| A3 | Rotation state | the announcer's own files (its key pairs, the previous-key file, the pending-rotation file), the announcement archive, and the peer state the caller stores |

What nettls holds about a peer is public: a fingerprint, a certificate, or a public signing key
the caller hands in.

## 3. Who is on the other side

| Ref | Actor | Can do |
|---|---|---|
| N1 | Passive network recorder | store all TLS traffic now, and decrypt later what a CRQC can break (harvest now, decrypt later) |
| N2 | Active network attacker (MITM) | intercept, alter, replay and inject on the channel |
| N3 | Holder of a cryptographically relevant quantum computer (CRQC) | run Shor's algorithm on recorded handshakes and signatures |
| N4 | Holder of a stolen serving key | impersonate until the next certificate has taken over or the stolen one expires (where the client checks dates, the default); move the identity forward with that one key only where the receiver holds no previous certificate (the first rotation, or a receiver that holds only an anchor), otherwise two consecutive keys are needed |
| N5 | Writer of nettls' state files | change, remove or put back older versions of the announcer's files and of the stored peer state |
| N6 | Reader of the source | read all of nettls and of krypto, both public |
| N7 | Reader of the announcer's directory | hold the keys of the previous, the current and, while a rotation is pending, the next certificate at once: they lie in that one directory, under one password where one is set. The two-signature rule guards against one stolen key (N4), not against this reader; keeping others out of the directory is the caller's (§5) |

## 4. What nettls promises — and what it does not, against quantum

- **Against N2, the pinning model is the promise.** The peer is designated by its SHA-256
  certificate fingerprint, and the handshake *signature* is verified in full (SSH host-key
  model, no CA chain, no name check). A CA compromise does not help N2; only a key the client
  accepts does. Rotation, and expiry where the client checks dates, limit how long a stolen key
  works, and the two signatures keep one stolen key from moving the identity forward once the
  receiver holds a previous certificate (N4).
- **Against N1/N3 on the channel, the promise is the hybrid.** The provider is aws-lc-rs, which
  carries the **X25519MLKEM768** group: classical X25519 and ML-KEM-768 combined, secure as
  long as *either* part holds. A CRQC running Shor breaks the X25519 half, not the ML-KEM-768
  half, so traffic recorded from a connection that used the hybrid stays confidential. By
  default a nettls end allows TLS 1.3 and this group only, so two nettls ends use it with
  nothing to negotiate, and a test in the crate asserts that every config built without a
  policy carries this group alone. A classical group (X25519, secp256r1, secp384r1) or TLS 1.2
  is used only where the program has allowed it in its transport policy, typically a server
  that also answers browsers; a connection that ends on one has no protection against N1/N3,
  and that is the program's stated choice, not a fallback this crate makes.
- **Against N3 on the messages signed with keys the caller holds, the promise is the hybrid,
  where a hybrid key is what is held.** The operator's approval, the receipt and the handled
  message are signed by default with krypto's hybrid signature, ML-DSA-65 with Ed25519:
  forging one takes breaking both parts (krypto's `spec/THREAT-MODEL.md` has the exact claim
  and its conditions). Where the program holds a hybrid key for a party, a CRQC cannot forge
  that party's approval, and with it a generation 0, or its answer to an announcement, and a
  message in the earlier form is refused. Where the program holds an Ed25519 key for a
  party, the earlier form is read, and whoever can forge Ed25519 can forge that party's
  messages, an approval included. A key change in which an Ed25519 key vouches for a new key
  is as strong as that Ed25519 key: it is a way through the change for use before a CRQC
  exists, and a party whose old key may be compromised starts again instead. The keys are made
  new. A program that moves from an Ed25519 key to a hybrid key brings the new key to its
  peers by the operator's hand, or by a key change in which the old key vouches for the new
  one.
- **Against N3 on the handshake and the announcement, the promise is the ML-DSA-65
  certificate.** The certificates nettls makes have an ML-DSA-65 key unless the program names
  ECDSA P-256. The handshake is signed with the certificate's key, and the announcement with the
  keys of the certificates the receiver holds, each in its own kind. With ML-DSA-65 certificates
  neither rests on ECDSA P-256: an announcement holds against a CRQC as soon as one of the
  signatures the receiver requires is made with an ML-DSA-65 key. The key in the certificate is
  pure ML-DSA-65, not a hybrid: there is no classical half beside it, so it holds as long as
  ML-DSA-65 does.
- **What remains open against N3: what still rests on ECDSA P-256.** The private key of an ECDSA
  P-256 certificate can be computed from the certificate, which is public, and whoever has it can
  impersonate and sign announcements for as long as that certificate is accepted; the
  two-signature rule guards against a stolen key, not against a CRQC, when both keys it rests on
  can be computed. That holds for a chain that is still on ECDSA P-256; for the first step of a
  change, where the first ML-DSA-65 certificate is vouched for by the ECDSA P-256 signatures of
  the keys already trusted, so whoever computes those keys while they are trusted can announce a
  certificate of their own in its place; and for a certificate a program keeps on ECDSA P-256,
  such as one that browsers reach. Forging a certificate gains nothing, because the pin is the
  fingerprint of the whole certificate. This needs a CRQC while the certificate is still
  accepted, so it is an attack on connections made then, not on traffic recorded earlier.
- **aws-lc ends the process when its random source fails.** In the source of aws-lc-sys at the
  version in `Cargo.lock`, `RAND_bytes` always returns 1: when its entropy source fails, aws-lc's
  random generator calls `abort()` itself (`crypto/fipsmodule/rand/rand.c`). ML-DSA key
  generation and signing draw from that generator, like every other use of it, so a failing
  source ends the process there too, and no error comes back. nettls makes the key of an
  ML-DSA-65 certificate with rcgen, and rustls signs the handshake, both on aws-lc-rs, so a random
  source that fails there ends the program; nettls cannot turn it into an error. The announcement
  is signed with krypto, which gives a failing random source back as an error.
- **Against N1/N3 on the sealed envelope, the promise is the hybrid too.** The envelope is
  krypto's HPKE envelope with X-Wing as its key encapsulation: ML-KEM-768 and X25519 combined,
  secure as long as either part holds, with AES-256-GCM for the content. An envelope recorded
  today stays closed to a CRQC. A caller that holds an X25519 recipient key from before can go
  on using it by naming that choice; an envelope sealed to such a key has the exposure of
  X25519, and one computed recipient key opens every envelope sealed to it. nettls also opens
  an envelope in its own earlier form with the X25519 key it was sealed to, and such an
  envelope has that exposure too.
- **At rest, a locked file is argon2id and krypto's AEAD**, AEGIS-256 unless another is chosen:
  about 128 bits against Grover for the cipher, and no stronger than the password the key is
  derived from. Not the urgent exposure. Data at rest follows krypto's rule: the data names its
  format and algorithm, a reader opens what the data names, and an unknown one is refused —
  never a guess.
- **Known open item, tracked separately:** the pending-rotation file is plaintext and
  unauthenticated — a file-integrity issue, not a quantum one.

## 5. What is the caller's

- Following the provider rules in the crate manifest (one provider, explicit, no default
  features on anything that touches rustls, configs built with an explicit provider, and a
  check that fails when a second provider enters), so a second provider cannot enter the build
  unnoticed.
- Choosing and checking the transport policy: the TLS versions, key-exchange groups and cipher
  suites a config allows. A policy that cannot work is refused when it is made; a peer outside
  it is a hard handshake failure, never a fallback. For a server that browsers reach, nettls
  has ready-made policies that allow classical groups, and one that also allows TLS 1.2;
  choosing one is the caller's stated choice like any other policy, and a connection that ends
  on a classical group has no protection against N1/N3 (§4).
- Accepting the build-time cost of the C-based provider (aws-lc-sys), which is the price of the
  hybrid key exchange. The provider is the crate's choice; which of its key-exchange groups and
  TLS versions a config allows is the caller's, through the transport policy, and the default
  is TLS 1.3 with X25519MLKEM768 alone. The envelope's key encapsulation is the caller's choice
  in the same way: X-Wing unless the caller names X25519 (§4).
- Acting on alarms, operator approval (the anchor), calling the rotation when the crate says
  it is time, protecting the directory nettls keeps its keys in (N7), and storing the peer state.

## References

- rustls 0.23 provider model and the hybrid post-quantum key exchange in rustls with the
  aws-lc-rs provider; RFC 9954 (hybrid key exchange in TLS 1.3) and RFC 10024 (the
  X25519MLKEM768 group)
- NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA, 2024)
- RFC 9180 (HPKE)
- krypto's `spec/THREAT-MODEL.md`, for the primitives
