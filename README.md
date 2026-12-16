# nettls — shared TLS building block

*(Directory `nettls/`. No codename — the crate has had a functional name from day one.)*

> **This repository is a mirror.** Development happens elsewhere and is pushed here;
> every sync overwrites what is here, so a pull request cannot be merged and a commit
> made here is lost. Issues are read — see [CONTRIBUTING.md](CONTRIBUTING.md) for the
> form a change has to arrive in, and [SECURITY.md](SECURITY.md) for vulnerabilities.

A standalone TLS building block — it grew out of building a real application, but
is fully self-contained (its only sibling dependency is the `krypto` crate). One place for
your TLS setup: a crypto provider without traps, self-signed
certificates with SANs, PEM in and out, SHA-256 fingerprints, fingerprint pinning on the client
side — and the **§6 announcement protocol**: asynchronous certificate rotation with two-signature
continuity, signed receipts, generation pairs and an operator anchor.

- **Type:** Rust crate (library), also run from Python as `nettls-py` *(0.11.0)*
- **Lifetime:** Long-lived — semver from day one, and every entry in the API contract carries
  the version it applies from, so the crate can change without a reader having to guess
- **License:** MIT/Apache-2.0 dual
- **Dependencies:** rustls 0.23 (aws-lc-rs provider, `prefer-post-quantum`), rcgen 0.14, rustls-pki-types, x509-parser,
  serde/serde_json, time, aegis, zeroize, krypto 0.10.0. **No `axum`, no async runtime, no logging** —
  the crate returns `ServerConfig`/`ClientConfig` and facts; the consumer binds and logs.
  **No direct `ring` or `x25519-dalek`** since 0.8.0 — every primitive outside TLS and certificate
  generation is krypto's; TLS is rustls on the aws-lc-rs provider, certificates are made by rcgen
  on the same provider, and the AEGIS-256 TLS suite calls the `aegis` crate directly.
- **In use:** already carrying traffic in more than one application.
- **Platform:** Linux. CI builds and tests on Linux, and the Python package declares Linux.
- **Python:** the same crate, run from Python through PyO3: [`nettls-py`](nettls-py/) (module
  `nettls_py`, Python 3.11 or newer). One implementation, two languages *(0.11.0)* — see
  [`docs/Python.md`](docs/Python.md).
- **Docs:** [`docs/`](docs/) — **authoritative for the crate** (externally validated: a third
  party built against this repo alone). The complete, machine-verified contract is
  [`docs/API.md`](docs/API.md) — every public name, enforced by a doc-guard test; guide:
  [`docs/Usage.md`](docs/Usage.md); overview: [`docs/Home.md`](docs/Home.md); how the code is
  laid out and the rules a change follows: [`DEVELOPMENT.md`](DEVELOPMENT.md).
- **Changes:** [`CHANGELOG.md`](CHANGELOG.md) · **Version:** declared in [`Cargo.toml`](Cargo.toml)
  and [`nettls-py/Cargo.toml`](nettls-py/Cargo.toml)


## Why does the crate exist?

Data had to move safely between two modules in two separate applications. The quick answer
would have been an SSH tunnel, or something similar bolted on from the outside. The alternative
was to do it once, properly, and then never think about it again. This crate is that one time —
and the application it was written for has been running on it since.

A separate crate rather than folding it into `krypto`: `krypto` is data-at-rest; TLS is
data-in-transit with a completely different rate of change. And
no existing crate covers self-signed + SAN + fingerprint pinning + the provider trap in one
place.

**Where the shape comes from.** Part of the motivation was plain certificate handling. The rest
is [RFC 8061](https://www.rfc-editor.org/rfc/rfc8061.html) — confidentiality in the data plane.
That work asks how two endpoints keep the traffic between them confidential *without* a
certificate authority in the middle: they establish who the other is directly, and the channel
rests on that alone. Nearly everything distinctive here follows from taking that seriously —
self-signed certificates instead of a CA chain, a fingerprint as the identity rather than a
signature from a third party, and the §6 rotation protocol so that identity can change without
the recognition breaking. Secure transport is the subject, not a feature.

**The cryptography is not this crate's.** Every primitive nettls itself calls — AEAD, key
derivation, signatures, key exchange, constant-time comparison — lives in
[`krypto`](https://crates.io/crates/krypto), and since 0.8.0 nothing here reaches a primitive
directly. That was a decision, not an accident of layering: writing the same handful of primitives
a second time, in a crate whose subject is transport, is how two implementations of the same thing
end up disagreeing about it. What stays here is the TLS end — X.509, PEM, fingerprints, and the
rotation protocol. TLS itself is rustls with the aws-lc-rs provider (which carries the
X25519MLKEM768 hybrid; `prefer-post-quantum` puts it first in the provider, and the configs nettls
builds offer it alone on TLS 1.3 by default), and certificates are generated with rcgen. The one exception to the rule about primitives is the AEGIS-256 TLS suite: it calls
the `aegis` crate, the same crate krypto uses for AEGIS at rest, because rustls needs the bare
record cipher and krypto offers AEGIS only as sealing.

## The provider trap — the crate's most important job

`rustls` fails closed if **zero or more than one** crypto provider is compiled in:
*"Could not automatically determine the process-level CryptoProvider from Rustls crate
features."* Cargo features are additive, so
`rustls = { version = "0.23", features = ["ring"] }` gives you ring **in addition to**
aws-lc-rs, not instead of it — rustls' own defaults pull in aws-lc-rs via `aws_lc_rs` +
`prefer-post-quantum`. This crate picks **aws-lc-rs** deliberately, so here the back door to
watch is any crate that enables a *different* provider — `ring`. Frameworks that pick a
provider for you (`axum-server`'s `tls-rustls` enables rustls features itself) are exactly the
kind to check against *your* provider. **The failure only shows up the first time a TLS config
is built without an explicit provider** — that is, potentially not until production. This is
what stranded the July 2026 attempt.

The crate solves it three ways at once:

1. `default-features = false` on everything that touches rustls (see the comment at the top of
   `Cargo.toml`).
2. `install_crypto_provider()` — idempotent, explicit, called first in `main()`.
3. Every config is built with `builder_with_provider(...)`, **never** `builder()`. That keeps
   the crate's own code correct even if the dependency tree one day pulls in a second provider.

The fence also exists as a **test**: `our_provider_is_in_cargo_lock` fails if
`aws-lc-sys`/`aws-lc-rs` is missing (the provider this crate deliberately uses). The ring side
of the fence cannot be a lockfile-text check — `Cargo.lock` lists `ring` under rustls-webpki,
whose `alloc` feature names it, although ring is not built — so it lives in `deny.toml`, which
bans the `ring` crate: cargo-deny sees enabled edges only, and a real second provider fails
`cargo deny check bans` in CI.

**Consuming services must follow the same rules in their own manifests** — the crate cannot
force it through for them. Use `axum-server` with `tls-rustls-no-provider`, never `tls-rustls`,
and `tokio-rustls` with `default-features = false`.

## The API in one glance

The complete, machine-verified contract is [`docs/API.md`](docs/API.md). The shape of it:

| Module | What it gives you |
|---|---|
| `provider` | `install_crypto_provider()` · `provider()` — one engine, explicit, once |
| `material` | `CertSource` (files/pem/self_signed/auto) → `TlsMaterial` → `server_config()` + facts (`fingerprint_sha256`, `origin`, `days_until_expiry`, …) |
| `pin` | `pinned_client_config()` — static fingerprint pinning, full handshake-signature verification |
| `resolver` | `RotatingResolver` — swap the served certificate without a restart |
| `announcement` | `Announcement` (two-signature "here is my next certificate"), `Receipt` (signed ack), `Handled` (the ack once more, for an announcement already handled), `IdentityJson`, append-only archive |
| `approval` | `Approval` (the operator's approval as a signature, ML-DSA-65 with Ed25519 *(0.12.0)*; the earlier Ed25519 form read, and written by choice *(0.12.0)*), `Recognition` — one verification path for generation 0 and n |
| `keychange` | `KeyChange` — the old signing key vouches for the new one, by choice; `verify` against the key held gives the new key back *(0.12.0)* |
| `generations` | `Generations` (previous/current/next — two non-overlapping roles), `Trust` (live client config) |
| `announcer` | `Schedule` (state machine), `Announcer` (binds it all: prepare → acked → `roll_if_ready_gated`), `Mode`/`check_mode`, `Status`, `ClockDrift`, `FallToMode1` |
| `lockbox` | `lock`/`unlock` local state with a password (argon2id + FAFN; AEGIS-256 default) |
| `envelope` | sealed envelopes to one recipient, krypto's HPKE with X-Wing (ML-KEM-768 with X25519) by default (0.12.0) — the carrier never sees the contents; nettls opens its own earlier envelope form with its X25519 key, and never makes it *(0.12.0)* |
| `canonical` + `signature` | the normative byte forms and the two signature types (the certificate's key, ECDSA P-256 or ML-DSA-65 *(0.12.0)*, each in its own kind; ML-DSA-65 with Ed25519, krypto's hybrid *(0.12.0)*, and Ed25519 alone for the earlier form *(0.12.0)*) |
| `pem` | `encode(label, der)` — PEM out in RFC 7468 form; reading goes through `rustls-pki-types` |
| `capability` | `SupportStatement`/`choose` — the signed AEAD support statement, deprecated *(0.12.0)*: its calls return `TlsError::Negotiation`, because nettls does not negotiate an algorithm between its ends; the program chooses the algorithm in its own code |
| `transport` | `TransportPolicy`/`TransportCipher` (0.8.3), `TransportVersion`/`TransportGroup`/`BrowserSupport` (0.12.0) — the channel's TLS versions, key-exchange groups and cipher are the consumer's choice; TLS 1.3, X25519MLKEM768 and AES-256-GCM, each alone, by default |
| `aegis` | AEGIS-256 as a TLS 1.3 record AEAD — our own suite, a documented deviation built to be replaced (0.8.3) |
| `status` | `Report`/`Summary` — the About contribution: two views for two audiences, no I/O, the caller owns the clock |
| `error` | `TlsError` — one error type, `#[non_exhaustive]`, never carrying key material |

### Use in a service

```rust
nettls::install_crypto_provider();                       // first thing in main()

let params = nettls::SelfSignedParams::new(
    "my service",
    ["service.internal", "localhost", "10.0.0.5", "127.0.0.1"],
);
let m = nettls::TlsMaterial::load(&nettls::CertSource::auto("/tls", params))?;

tracing::info!(fingerprint = %m.fingerprint_sha256(), origin = ?m.origin(),
               days_left = m.days_until_expiry(), "TLS ready");
let config = m.server_config()?;                          // Arc<rustls::ServerConfig>
```

### Rotation in one glance (§6)

```rust
// One-time setup: resolver + announcer (load-or-init, fail-closed).
let resolver = Arc::new(nettls::RotatingResolver::new(&material)?);
let config = resolver.server_config()?;                   // bind ONCE — it follows the swaps
let announcer = nettls::announcer::Announcer::new(
    "my-service", "/tls", nettls::announcer::mode2_params("my-service", ["my-service"]),
    resolver, anchor, schedule, Some(password))?;

// The rhythm is yours — the crate never acts on its own:
let ann = announcer.prepare(now)?;                        // create + persist + announce
announcer.acked("peer", &receipt, &pinned_key)?;          // verifies, then strikes "peer" (0.12.0)
announcer.roll_if_ready_gated(now, || device_idle())?;    // switch — chain and serving together
```

Times such as `now` are Unix seconds as `i64`, taken as given: the crate does not check their
range. A calculation on a time that cannot be done is reported, as a `TlsError::Params` or, for a
clock drift, as a warning; it is never a panic or a silent wrong answer *(0.12.0)*.

## Choices that are made, and are not to be "improved" casually

| Choice | Why |
|---|---|
| **aws-lc-rs**, not ring | Post-quantum readiness: with rustls' `prefer-post-quantum` feature the provider offers the X25519MLKEM768 hybrid (classical X25519 + ML-KEM-768) first on TLS 1.3 — secure as long as either part holds. The classical groups are there for a program that allows them in its `TransportPolicy` *(0.12.0)*. The cost is the C build of aws-lc-sys, accepted deliberately: it needs a C compiler, and CMake only for special builds such as FIPS or bindings generated at build time. When aws-lc-sys finds a suitable AWS-LC already installed on the build host (through the `OPENSSL_*` variables or pkg-config; new enough, with Rust bindings), it links that one instead; `AWS_LC_SYS_USE_SYSTEM=0` turns this off. |
| **ML-DSA-65** on self-generated certs by default, **ECDSA P-256** by choice *(0.12.0)* | ML-DSA-65 is designed to stand against a quantum computer, and it signs the TLS handshake and the announcement of a rotation; it is served in TLS 1.3 only, to a peer that offers it. A certificate that browsers or peers on TLS 1.2 must accept names ECDSA P-256 (`SelfSignedParams::key`, and `mode1_params` does): ECDSA gives *better* backwards compatibility than RSA, since Win7/IE11 has ECDHE_ECDSA+GCM, not ECDHE_RSA+GCM, and Ed25519 is supported by no mainstream browser. |
| **TLS 1.3 by default, TLS 1.2 on request** | The default allows TLS 1.3 only *(0.12.0)*. The `tls12` feature stays compiled in so that a program can allow TLS 1.2 in its `TransportPolicy`, for peers such as older browsers. Removing it looks like cleanup, and is a compatibility regression. |
| **`auto` reuses the stored cert** | A new cert per boot = a new fingerprint = a new browser warning every time. Warnings the operator learns to click away don't work the day there is a real MITM. Expired stored certs are reused too (`ReusedExpired`) — regeneration must be deliberate, or every pinned pairing breaks silently. A stored pair that cannot be loaded is an error, never replaced *(0.10.0)*. |
| **Max 397 days lifetime** | Safari and Chrome reject longer, self-signed included. |
| **No HSTS helpers** | `Strict-Transport-Security` set once while running self-signed locks the operator out of the app in that browser permanently. Do not add it here. |
| **Pinning without a CA chain and without a name check** | Deliberate — the same model as SSH host-key pinning. The handshake **signature** is verified in full; that is what makes pinning safe. |
| **A window of exactly two generations** | A rotation is not atomic across two services; with one fingerprint the connection would break mid-transition. With three or more, the trust surface would grow with every rotation, and an old leaked key would keep its value. |
| **Two signatures on the announcement** | Forging it requires two *consecutive* private keys. Generation 0 is the deliberate start of that sequence: the operator, in control of the system, checks the identity and approves it, and that approval is the second signature for the first rotation, which carries one of its own. If it goes wrong, generation 0 is simply started again. The §5 model's single signature let one stolen key sign itself forward indefinitely — that is why §5 is deprecated. |
| **The receipt gates the switch** | If A rolls before B has stored the new cert, B's handshake breaks at that instant. No receipt, no roll — unless the consumer chooses to switch 14 days after the announcement anyway; a peer that did not store the new cert must then be approved anew *(0.12.0)*. |
| **Mode is announced, never negotiated** | A party that can *ask* for a mode can ask for the weakest one. `check_mode` compares; it never converges. |
| **Rotation cadence (7 d) vs. lifetime (30 d)** | Two numbers on purpose: if rotation fails there are 23 days to fix it — the app does not fall over. When the consumer has chosen to switch 14 days after the announcement anyway, the switch comes then, also without every receipt *(0.12.0)*. |
| **AEGIS-256 at rest, AES-256-GCM as the interop bridge** | The menu is krypto's, the choice is per store (§6.0b). Readers take the algorithm from the FAFN header and fail hard, never silently. |
| **The TLS channel is the consumer's choice, never negotiated between nettls ends** | `TransportPolicy` (0.8.3): default **TLS 1.3, X25519MLKEM768 and AES-256-GCM, each alone** *(0.12.0)* — two nettls ends on the default have nothing to negotiate. Anything wider is what the program has written in its policy: TLS 1.2 and the classical groups for a server that also answers browsers, also as a ready-made mode of `TransportPolicy::browsers` *(0.12.0)*, ChaCha20-Poly1305 and AEGIS-256 as ciphers, each list in the consumer's order. A policy that cannot work is refused when it is made *(0.12.0)*; a peer outside the policy is a hard failure, never a fallback. AEGIS in the channel is *our own suite*, a documented deviation from the standard (rustls has no 32-byte IV) built to be replaced — see `src/aegis.rs`. |
| **Session resumption OFF on the client side** | A resumed TLS 1.3 session does not resend the certificate — the pinning verifier would not run, and "pinned" would mean "checked once". A server config offers resumption only under a policy of `TransportPolicy::browsers`, where it is useful for the browsers and there is no pinning to undermine *(0.12.0)*. |

## What the crate does not do

Certificate administration (`/admin/tls/*`), the approval surface in the startup ceremony, the
rotation *job* (what runs every 7 days), CSR generation and the always-works port belong to the
consuming service, not here. The crate provides the building blocks, not the flow. It also logs nothing: `tls_rotated`, `tls_chain_check` and
`tls_static_pinning` are the consumer's responsibility.

## Test

```sh
cargo test                     # unit, integration and doctests; real TLS handshakes included
cargo clippy --all-targets -- -D warnings
# The Python binding, in a venv from nettls-py/requirements-ci.txt (pinned, like CI):
python3 -m venv .venv && .venv/bin/pip install -r nettls-py/requirements-ci.txt
VIRTUAL_ENV=.venv .venv/bin/maturin develop --locked -m nettls-py/Cargo.toml
PYO3_PYTHON=.venv/bin/python cargo test -p nettls-py   # the Python API is the Rust API
.venv/bin/pytest nettls-py/tests -q                    # vectors, error corpus, stream, the ring
```

The tests hold secrets in locked memory. CI runs them under a memlock limit of 1 MiB;
`ulimit -l 1024` sets the same locally.

## Reviews

Reviewed independently by DeepSeek, Qwen, Gemini, Fable, MiMo and Mistral. The reviews are
listed in [docs/Reviews.md](docs/Reviews.md).

A person with long experience in cryptography has also read parts of the code and the design and
given comments. That was not a full review, and it is not an endorsement.

## Author

**Roger Jorgensen** — rogerj@gmail.com

Design, architecture and structure; the security model and what it means to fail closed; the
contracts the crate presents outwards; and the decisions about what it does and deliberately
does not do. 

The code is written by Claude AI (Opus and Fable) and Mistral Vibe.

## License

MIT **or** Apache-2.0, at the recipient's choice.
See [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE).

Both permit the same use. They differ on patents, and that is the reason for offering both:
MIT is silent on them, Apache-2.0 grants one explicitly and withdraws it from anyone who sues
over it (§3). Organisations differ on which of the two their own rules already accept — and for
a crate that carries traffic the question comes up more often than elsewhere. Offering both
means you take the one you are already cleared for, without having to ask.

### Contributions

**Reports are what is wanted here — not patches.** If something behaves differently from what
the documentation says, or a guarantee does not hold, say so and show how to see it. That is
the most useful thing anyone outside can send. The crate is deliberately narrow, with one
canonical way of doing each thing, so a fix has to fit that canon — and it is quicker and safer
for the fix to be made here than for a patch to be reviewed and reshaped into it.

Code is not refused. It is simply not what is being asked for, and it is not prioritised.
**If you do send it, it is accepted only under the same terms as the crate.** By submitting
code for inclusion you license it as MIT **or** Apache-2.0, at the recipient's choice, with no
additional conditions. Code offered on other terms cannot be merged — not as a judgement on it,
but because the choice this crate gives its users only holds if it holds for every line in it.
A single file on other terms breaks that promise for everyone downstream.

[CONTRIBUTING.md](CONTRIBUTING.md) says how to file a report. [SECURITY.md](SECURITY.md) covers
anything security-related, which does not belong in an issue.
