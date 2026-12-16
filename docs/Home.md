# nettls

**In short:** the building block that lets services talk to each other encrypted — and lets them
change identity along the way without losing the trust. Think of it as the padlock in the
browser, plus the machinery for changing the lock without handing out new keys.

## Why does it exist?

Because TLS looks like something that "just works", and the hard parts live somewhere other than
you'd think.

**The crypto engine can refuse to start.** The library we build on gives up if it is served two
different engines at once — and because dependencies stack on top of each other without asking,
that happens easily by accident. The ugly part is *when* it is discovered: not at build time, but
the moment someone actually connects. Which tends to be after things have been switched on.

**Recognizing each other without a third party is easy — until something has to change.** Two
services can recognize each other by a fingerprint instead of trusting a certificate authority.
But then the fingerprint must never change, and a key that sits unchanged for years is a key
someone has time to steal. If keys are to change often, the recognition has to survive it.

**And the same setup repeated in two services is the same mistakes made twice.**

The library gathers this in one place, with tests.

**Where it came from.** It was built for an application that needed its own traffic
encrypted — two services, one operator secret passing through both — and it has carried that
traffic ever since.

The shape of it comes from [RFC 8061](https://www.rfc-editor.org/rfc/rfc8061.html), on
confidentiality in the data plane: how two endpoints keep traffic between them confidential
without a certificate authority in the middle. They establish who the other is directly, and
the channel rests on that alone. That is why this crate looks the way it does — self-signed
certificates rather than a CA chain, a fingerprint as the identity, and a way for that identity
to change without the recognition breaking.

The cryptography itself is not here: every primitive outside TLS and certificate generation
comes from the `krypto` crate, on purpose, so the same algorithms are not written twice in two
places that then have to agree about them. TLS and certificate generation are rustls and rcgen
on the aws-lc-rs provider, and the AEGIS-256 TLS suite calls the `aegis` crate directly, the
same crate krypto uses for AEGIS at rest.

## What can you use it for?

| | |
|---|---|
| **Turn on HTTPS in a service** | gives you a finished config; you bind the port yourself |
| **Make a certificate yourself** | and remember it until the next start, so the fingerprint does not change on every restart |
| **Take a certificate you were given into use** | from files or pasted text — checked before use, so an invalid one never replaces one that works |
| **Recognize a peer by its fingerprint** | no certificate authority, no name lookups |
| **Change keys while the service runs** | no restart, no broken connections |
| **Let the peer follow you onto the new one** | the old identity vouches for the new, signed |
| **Require the peer to confirm** | a switch does not complete until the other side has acknowledged, unless you choose to switch 14 days after the announcement anyway *(0.12.0)* |
| **Send something secret to one specific recipient** | sealed so only the holder of the right key can open it |
| **Know when the certificate expires** | well in advance, as a number you can alert on |

**[Usage](Usage.md)** shows how to get started and in what order things are done, and
**[Python](Python.md)** the same from Python. **[API](API.md)** is the lookup reference for every
type and function, in both languages.

## Two ways to use it

The library is built for two different situations, and it is worth knowing which one you are in:

| | Right when | Certificate lifetime |
|---|---|---|
| **Pinning** | the peer is a human with a browser, or a party that cannot follow a switch | long |
| **Rolling** | both sides are services we control | short, changed regularly |

The first is simple: one fingerprint, approved once. The second is the secure one: keys change so
often that a key that leaks is already out of use. The price is that both sides have to take part
— and the library enforces it: a switch does not complete until the peer has acknowledged, unless
you choose to switch 14 days after the announcement anyway, and then a peer that did not store it
must be approved anew *(0.12.0)*.

**Both parties must agree on which mode they are in.** If they do not, the library says so
instead of guessing.

## What it does not do

Just as important as what it can:

- **It does not run by itself.** It gives you the config; you bind the port, and you decide when
  a rotation happens. No background thread, no timers.
- **It logs nothing.** It returns facts — fingerprint, origin, days to expiry — and lets the
  service log them where it wants. A library that logged on its own would log in the wrong place.
- **It does not tie you to a framework.** No web server, no async runtime. That is why different
  services can use it without becoming alike.
- **It does not administer certificates.** No admin pages, no upload surface, no CSR generation.
  That belongs in the service that has an operator to talk to.
- **It does not decide your trust.** The root is always that a human approved the first identity.
  The library can extend a trust that exists; it cannot create one.
- **It does not negotiate on its own.** The channel's TLS versions, key-exchange groups and
  cipher are the consumer's choice (`TransportPolicy`, 0.8.3). By default a nettls end allows
  TLS 1.3 with the X25519MLKEM768 hybrid alone and AES-256-GCM alone, so between two nettls ends
  nothing is negotiated *(0.12.0)*. Anything wider is what the program has written in its policy:
  TLS 1.2 and the classical groups for a server that also answers browsers, also as a
  ready-made mode of `TransportPolicy::browsers` *(0.12.0)*,
  ChaCha20-Poly1305 or AEGIS-256 as ciphers. A peer outside the policy is a hard failure, never a
  fallback.
- **It does not set HSTS.** Deliberately — switched on once while running your own certificate,
  it locks the operator out permanently in that browser.

## What it is built on

| Purpose | Choice |
|---|---|
| TLS | [rustls](https://github.com/rustls/rustls) with **aws-lc-rs** as the crypto engine, `prefer-post-quantum` (X25519MLKEM768 hybrid on TLS 1.3) |
| Protocol versions | TLS 1.3 by default; TLS 1.2 where the program allows it, for compatibility *(0.12.0)* |
| Key type on own certificates | **ML-DSA-65** by default, served in TLS 1.3 only; ECDSA P-256 by choice, for browsers and TLS 1.2 *(0.12.0)* |
| Signatures when identity changes | the certificate's key for the announcement, each signature in the kind of its certificate, ML-DSA-65 or ECDSA P-256 *(0.12.0)*; **ML-DSA-65 with Ed25519**, krypto's hybrid, for the approval, the receipt and the handled message *(0.12.0)*, whose earlier Ed25519 form is read from a peer whose key is held in that kind *(0.12.0)* — via krypto |
| Sealing to one recipient | **HPKE with X-Wing** (ML-KEM-768 with X25519) — krypto's envelope; an existing X25519 key only by choice *(0.12.0)*; nettls' own earlier form opened, never made *(0.12.0)* |
| Secrets in memory, encryption at rest | **krypto** — nettls's `lock` uses AEGIS-256 by default, AES-256-GCM as the interop bridge |
| Max lifetime of an own certificate | 397 days — browsers reject longer |
| Python | **PyO3** — `nettls-py` runs this same Rust code *(0.11.0)* |

Since 0.8.0 **every cryptographic primitive outside TLS and certificate generation is krypto's**
(signatures, key agreement, hashing, hex, randomness) — nettls implements none of its own and no
longer depends directly on `ring` or `x25519-dalek`. TLS and certificate generation are rustls
and rcgen on the aws-lc-rs provider, and the AEGIS-256 TLS suite calls the `aegis` crate
directly. What nettls owns is the TLS domain and its
**formats**: the locked state file and the §6 messages (the envelope is krypto's *(0.12.0)*) — and, since 0.8.3, the
seam that puts AEGIS-256 into the TLS record layer (`aegis`).

> **⚠ One-time consequence of the migration:** krypto 0.5.0 fixed a key/nonce swap in the
> AEGIS-256 layer, and lockbox files are AEGIS by default — anything written
> with krypto ≤ 0.4.4 must be re-created (lock the content again). AES-256-GCM data is
> unaffected.

**About the choices:** they were made with reasons and should not be "improved" without reading
them. ECDSA over RSA is not a tightening — it actually gives *better* backwards compatibility.
TLS 1.2 is off by default, but the `tls12` feature stays compiled in: removing it would take away
a program's choice to allow TLS 1.2 for older browsers *(0.12.0)*. How a server that browsers reach
allows it is in **[Usage](Usage.md)**.

`#![forbid(unsafe_code)]` — the library contains zero `unsafe`.

**Python** runs this same crate through PyO3: **`nettls-py`** has the same modules, names and
types, with the Rust code inside — the TLS too, which is rustls *(0.11.0)* — plus two parts for
the connection that exist only in Python. A Python service
creates its own identity, takes part in the rotation, and connects through the same verifier as a
Rust one. Up to 0.10.0 Python had its own implementation, `python/nettls.py`; there is one now.
See **[Python](Python.md)**.

## Who uses it

More than one application already runs on it: a portal that terminates HTTPS for an operator,
and a gateway toward network equipment — both recognizing each other through this crate.

The crate knows nothing about them. It has no opinion about what your services do — it gives
them an encrypted channel and a way of recognizing each other.

## Maturity

The core is built and tested: certificate handling, pinning, swapping certificates in flight, and
the entire announcement-and-receipt flow. The tests include **real TLS handshakes over TCP** —
the right fingerprint gets through, the wrong one is stopped, and a connection that is already up
survives the server changing certificates.

The tests also cover the cheating attempts: a confirmation signed with the wrong key is rejected
even when it otherwise looks right, and one where a single character was altered afterwards is
rejected too.


## Reviews

Reviewed independently by DeepSeek, Qwen, Gemini, Fable, MiMo and Mistral. The reviews are
listed in [Reviews.md](Reviews.md).

A person with long experience in cryptography has also read parts of the code and the design and
given comments. That was not a full review, and it is not an endorsement.


## Author

**Roger Jorgensen** — rogerj@gmail.com

Design, architecture and structure; the security model and what it means to fail closed; the
contracts the crate presents outwards; and the decisions about what it does and deliberately
does not do. 

The code is written by Claude AI (Opus and Fable) and Mistral Vibe.


## License

Open source: **MIT / Apache-2.0** — you pick. Free to use and build on.
