# Using nettls

This page is the overall guide: what you do, in what order, and what to watch out for. If you
need to look up a specific type or function, **[API](API.md)** is the reference.

## The short picture

nettls gives you two things: **a TLS config you can bind a port with**, and **a way for two
services to recognize each other** without a certificate authority.

Everything the library does, it does on request. It starts no threads, takes no initiative and
logs nothing. The rhythm is yours.

## Step 1 — put it in

One rule before everything else: **call `install_crypto_provider()` first in `main()`.**

```rust
fn main() {
    nettls::install_crypto_provider();
    // … the rest of startup
}
```

The reason is the most important trap the library exists to avoid. The crypto engine under TLS
refuses to start if it finds two engines compiled in at once, and the failure only shows up the
**first time a TLS configuration is created** without naming an engine — not at build time. This
call makes the choice explicit.

> ⚠ **The crate cannot fix this for you alone.** It cleans up its own dependency tree; yours you
> must clean up yourself. In practice that means `default-features = false` on everything that
> pulls in TLS, and picking the variant *without* a built-in engine when a framework offers both.
> Add a check that fails if a second engine sneaks into the dependency graph — that is how the
> crate does it itself: a lockfile test for the chosen provider plus a `cargo deny` ban on the
> other one (`our_provider_is_in_cargo_lock`, `deny.toml`).

## Step 2 — turn on HTTPS

You say where the certificate comes from, and get a finished config back.

```rust
let params = nettls::SelfSignedParams::new("my service", ["localhost", "10.0.0.5"]);
let material = nettls::TlsMaterial::load(&nettls::CertSource::auto("/tls", params))?;
let config = material.server_config()?;   // bind the port with this
```

Four sources exist: **`files`** (two PEM files), **`pem`** (PEM you hold in memory),
**`self_signed`** (make one now, store nothing) and **`auto`** (reuse what is in the directory,
make a new one if it is missing).

`auto` is the usual one. The point is the reuse: make a new certificate on every start, and the
fingerprint changes every time — and everyone who recognized you no longer does.

> ⚠ **Always log `origin()` at startup.** If the generated pair cannot be saved, for any reason,
> `auto` falls back to the certificate it holds in memory (`Ephemeral`). Everything works — until
> the next restart, when the fingerprint may be new and the peers no longer recognize you. That is
> a failure you want to discover at once, not in three weeks.
>
> ⚠ **A stored identity that cannot be loaded is an error, not a reason for a new one** *(0.10.0)*:
> a file that cannot be read, corrupt PEM, a key that does not belong to the certificate, or one of
> the two files missing. The error names the directory, and the files are left untouched. The cause
> is often a manual change gone wrong, and the operator needs to know. To start over, remove both
> files. What an interrupted save left beside them is settled before they are read: a save that
> put nothing in place is cleaned up, and one that stopped between the certificate and the key is
> finished when the key belongs to the certificate *(0.12.0)*. A key left there that does not
> belong, or has no certificate beside it, is reported and left untouched, since it may be the only
> copy of a key; `repaired()` lists what was done *(0.12.0)*. The two files are nettls' own: a
> symbolic link in their place is an error, while the files you give `CertSource::files` may be
> links; what they lead to must be regular files, and a named pipe or a device is refused before it
> is opened *(0.12.0)*.
>
> ⚠ **An expired stored certificate is reused too** — marked `ReusedExpired`. The service comes
> up, and clients complain about the date; a nettls client refuses it with an expiry error unless
> it was built with `Expiry::Ignore` *(0.11.0)*. That is deliberate: silently generating a new one
> would change the fingerprint and break every pinned pairing, turning a clear date error into an
> inexplicable connection failure. Replacing it is an operator action. Log this one loudly.

Worth logging at the same time: `fingerprint_sha256()` (what the peer pins) and
`days_until_expiry()`.

The config `server_config()` gives is made for another nettls end: TLS 1.3 with the
X25519MLKEM768 hybrid alone and AES-256-GCM alone. Between two nettls ends nothing is negotiated,
because each has one choice. A peer without TLS 1.3 or without the hybrid, such as an older
browser, is refused.

**A server that browsers reach** makes its certificate with an ECDSA P-256 key (below), and gives
`server_config_with` a transport policy that says what it allows. The ready-made way is one line
*(0.12.0)*:

```rust
use nettls::{BrowserSupport, KeyKind, TransportPolicy};

let params = nettls::SelfSignedParams::new("my service", ["localhost", "10.0.0.5"])
    .key(KeyKind::EcdsaP256);
let material = nettls::TlsMaterial::load(&nettls::CertSource::auto("/tls", params))?;
let browsers = TransportPolicy::browsers(BrowserSupport::Normal);
let config = material.server_config_with(&[b"h2".to_vec(), b"http/1.1".to_vec()], &browsers)?;
```

| Mode | Versions | Groups | Ciphers, in order | Reaches |
|---|---|---|---|---|
| `Strict` | TLS 1.3 | X25519MLKEM768 | AES-256-GCM | browsers that have X25519MLKEM768; the lists of the default |
| `Normal` | TLS 1.3 | X25519MLKEM768, X25519, secp256r1, secp384r1 | AES-256-GCM | browsers and tools that have TLS 1.3 with AES-256-GCM |
| `Legacy` | TLS 1.3, TLS 1.2 | X25519MLKEM768, X25519, secp256r1, secp384r1 | AES-256-GCM, ChaCha20-Poly1305 | also peers on TLS 1.2 that have ECDHE with AES-256-GCM or ChaCha20-Poly1305: older browsers and tools |

No mode allows AES-128, a CBC cipher suite, or TLS 1.1 and older: a peer that offers only those is
refused.

What a mode holds can change from one release of nettls to the next. A program that wants a fixed
list, or something else, states the whole list with `exactly` and gives it to `server_config_with`
the same way:

```rust
use nettls::{TransportCipher, TransportGroup, TransportPolicy, TransportVersion};

let browsers = TransportPolicy::exactly(
    &[TransportVersion::Tls13, TransportVersion::Tls12],
    &[TransportGroup::X25519Mlkem768, TransportGroup::X25519,
      TransportGroup::Secp256r1, TransportGroup::Secp384r1],
    &[TransportCipher::Aes256Gcm],
)?;
```

A nettls client on the default still meets each of these servers on TLS 1.3 and the hybrid: the
client's order of groups decides, and it offers the hybrid alone. A policy that cannot work, such as
TLS 1.2 without a classical group, is refused when it is made, not in a handshake.

**The kind of key** *(0.12.0)*. A certificate nettls makes has an ML-DSA-65 key, which is designed
to stand against a quantum computer, unless the parameters name another. ECDSA P-256 is one call
away, and `mode1_params` names it:

```rust
use nettls::KeyKind;

let params = nettls::SelfSignedParams::new("my service", ["localhost"]).key(KeyKind::EcdsaP256);
```

An ML-DSA-65 certificate is served in TLS 1.3 only, and only to a peer that offers ML-DSA-65; every
nettls client whose policy allows TLS 1.3 does. A peer on TLS 1.2, or one without ML-DSA-65, fails
the handshake. A server that browsers reach, or whose policy allows TLS 1.2, names ECDSA P-256.
`material.key_kind()` says which kind a loaded certificate has. A stored pair that loads is reused
as it is, whatever kind its key has. The announcement of a rotation is signed with the
certificates' keys, each in its own kind (Step 5) ([API](API.md#keykind-0120)).

## Step 3 — the client side

If you talk to someone with their own certificate, you recognize them by the fingerprint:

```rust
let client = nettls::pinned_client_config(&fingerprint)?;
```

No certificate authority, no name check — the fingerprint *is* the identity. The handshake
signature itself is verified in full, and that is what makes this safe.

If you need the fingerprint of a certificate you have merely *seen* — for instance to show an
operator who is about to approve it — use `cert_fingerprint_sha256()`.

> **Where does the fingerprint come from the first time?** Not from the connection. The root of
> the whole model is that a human compared the fingerprint with the peer's own startup log and
> said yes. The library can extend a trust that exists; it cannot create one.

That yes reaches the program as an `Approval`: the operator's surface signs the peer's name and
the fingerprint it approved with its own key, `key_id` `portal` (or `op:<name>` for an operator's
own key). `Trust::from_approval` takes the certificate, not the approval, so the program ties the
two itself: it verifies the approval against the public key it pins for that `key_id`, checks that
the approval names the certificate it fetched, and only then builds the trust:

```rust
use nettls::approval::{Approval, ApprovalJson};
use nettls::generations::{Generation, Trust};

// On the operator's surface, with its 64-byte private key:
let generation = Generation::from_der(der)?;
let fingerprint = generation.fingerprint();
let approval = Approval::new("gateway", fingerprint, "operator", now, "portal", &portal_key)?;
let approval_text = serde_json::to_string(&approval.to_json()?)?;

// In the program that is to trust "gateway", with the 1984-byte key it pins for "portal":
let approval = Approval::from_json(&serde_json::from_str::<ApprovalJson>(&approval_text)?)?;
let keys = |key_id: &str| (key_id == "portal").then(|| portal_public.clone());
approval.verify("gateway", &keys)?;
if approval.fingerprint() != generation.fingerprint() {
    return Err("the approval names another certificate".into());
}
let trust = Trust::from_approval(generation);
```

## Step 4 — choose a mode

Here the use splits in two, and the choice should be deliberate.

### Mode 1 — pinning

One certificate, long lifetime, approved once. No rotation.

Right when the peer is **a browser**, or a party that cannot follow a switch. Use
`mode1_params(...)` to build the parameters; you can set the lifetime yourself within the bounds
(47–365 days, default 90). You must warn ahead of expiry yourself — `days_until_expiry()` gives
you the number, and `mode1_should_warn()` gives you the threshold (30 days).

### Mode 2 — rolling

Short lifetime, changed regularly. Right when **both sides are services you control**.

This is the secure variant: keys change so often that a key that leaks is already out of use.
Use `mode2_params(...)` — the lifetime is always 30 days, on purpose not tunable: the rotation
*is* the security mechanism, and a lifetime the operator can tune would make it a setting instead
of a guarantee.

The price is that both sides take part. The library enforces it — a rotation does not complete
until the peer has acknowledged, unless you choose to switch 14 days after the announcement anyway
(Step 5) *(0.12.0)*.

> **Both parties must agree on the mode.** `check_mode(ours, theirs)` says so if you are not,
> with a message you can display. It never guesses, and it never negotiates: a party that can
> *ask* for a mode can ask for the weakest one.

## Step 5 — if you chose mode 2

This is the part that asks the most of you, so here is the whole flow in broad strokes:

1. **You announce.** When the time approaches, you create an announcement: *"here is my next
   certificate"*, signed with the identities the peer already trusts (previous + current key —
   forging it takes two consecutive private keys; the first rotation, from generation 0, has
   only the current key to sign with). How it reaches the peers is yours: you can send it to
   each peer, or serve it where the peers ask for it. nettls carries nothing either way. If you
   send it, telling the peers is in your hands; if they fetch it, you know they have it only
   when the receipt comes.
2. **The peers verify.** Each checks the signatures of the announcement it got against what it
   has stored.
   If they hold, they store the new certificate as accepted — *next to* the old one.
3. **The peers acknowledge.** The receipt is signed too, and it is the gate. Without it, nothing
   more happens, unless you have turned on the switch after 14 days (below) *(0.12.0)*. A peer
   acknowledges every announcement that verifies, also one it has already stored: then it sends
   the receipt again, followed by a *handled* message — "this I have
   handled; here is the acknowledgement once more" — since its first receipt may have been lost
   *(0.12.0)*.
4. **You roll.** When everyone has acknowledged, or 14 days after the announcement if you have
   chosen so *(0.12.0)*, you switch certificates. It happens while the
   service runs — no restart, no broken connections.

In practice `Announcer` keeps track of this for you: call `prepare()` when you want to announce,
`acked()` with the peer's name, its receipt and the key you pinned for it when a peer has answered,
and `roll_if_ready()` regularly. The last one does nothing until everyone has acknowledged, or
until the 14 days have passed when you have turned that on *(0.12.0)*.
`acked()` **verifies** the receipt before it strikes the peer from the list *(0.12.0)*: the receipt
must be to you, from that peer, which must be one of your peers, signed with its pinned key, and for
the fingerprint you announced. A refused receipt changes nothing.

A `Handled` from a peer counts as a receipt once it verifies: an earlier receipt may have been
lost, but the peer is ready. Hand it to `acked_handled()`, which checks it the same way. A peer
that has already acknowledged and sends a valid message again gets `Ok`, and nothing changes
*(0.12.0)*.

**On the receiving side,** `Trust::receive` verifies the announcement, given the name of the peer
it must come from *(0.12.0)*, and answers `Stored` or `Known`. It verifies first, also when the
announcement names the certificate already stored as next *(0.12.0)*. Acknowledge every time: on
`Stored`, send the `Receipt`; on `Known`, send the `Receipt` first, unchanged, and then a
`Handled`. The one who announces counts a verified `Handled` as a receipt, and once the peer is
struck, another valid acknowledgement from it changes nothing *(0.12.0)*.

**The keys the peers sign with** *(0.12.0)*. The receipt, the handled message and the operator's
approval are signed with ML-DSA-65 with Ed25519, krypto's hybrid signature: it holds as long as
either half does, and ML-DSA-65 is designed to stand against a quantum computer. Each service makes
its key with `krypto::sign::mldsa65_ed25519_keypair` and keeps the 64-byte private key; its peers
pin the 1984-byte public key, which the operator distributes. An existing Ed25519 key is not taken
into a hybrid key: every service makes a new one. A node reads the earlier form, signed with
Ed25519 alone (`nettls-approve/v1`, `nettls-rotate-ack/v2`, `nettls-rotate-handled/v1`), from a
peer whose key it holds in the earlier kind, a 32-byte Ed25519 key, and writes it only by
choice, with `new_with(…, SignatureKind::Ed25519)`, for a peer that holds its own key in that
kind; a node from before the hybrid signature refuses the newest form by its version. A message is
verified with the kind of the key held for its sender, told by the key's length, and one whose form
does not fit is refused. While a program holds an Ed25519 key for a peer or an operator, that
party's messages can be forged by whoever can forge Ed25519, which a quantum computer can; krypto
marks Ed25519 as on the way out, so the earlier form is read for as long as krypto has it. A receipt
is about 7 KB of JSON. krypto states that signing runs on a thread with a stack of 320 KiB in an
optimised build and 576 KiB in a debug build, as it measured them on x86-64 Linux. The
announcement and the TLS handshake are signed with the certificate's key, in the kind of that
key: ML-DSA-65 for the certificates nettls makes, or ECDSA P-256 when the program names it
*(0.12.0)*; ECDSA P-256 does not hold against a quantum computer. An approval is verified, and
checked against the certificate, before the trust is built, as
[Step 3](#step-3--the-client-side) shows.

**The kind of the certificates' keys in a rotation** *(0.12.0)*. Each signature in an
announcement is in the kind of the certificate whose key made it, and the receiver verifies it
with the certificate it holds for that key; nothing in the message names the kind. The new
certificate has the kind your parameters name. A program that upgrades to this version and leaves
the kind at its default makes an ML-DSA-65 certificate at its next rotation: the ECDSA P-256 keys
the peers already trust sign for it, at the rotation after that the ML-DSA-65 key signs as current
and the ECDSA P-256 key as previous, and from the third both are ML-DSA-65. No new generation 0 is
needed. Every end must run a nettls that knows ML-DSA-65 before that first rotation. The first
announcement of the change still carries ECDSA P-256 signatures, and an end on an earlier nettls
meets it like this:

- nettls 0.12.0-rc2 refuses it, since its new certificate is not ECDSA P-256, so no receipt
  comes from that end;
- nettls 0.11.0 and 0.12.0-rc1 do not look at the kind of the new certificate: they verify the
  announcement and store the certificate, and the end acknowledges it. They build on rustls with
  the `ring` provider, which has no ML-DSA, so that end cannot complete a handshake once the
  announcer has switched.

What the announcer then does follows its own setting: without a receipt from every peer the
rotation waits, and the current certificate keeps working; with the switch 14 days after the
announcement (`Schedule::set_roll_without_acks`) it switches anyway, and an end that cannot
follow loses the connection. When one end rotates to the newer kind, every end should. To help
that along there is one temporary call *(0.12.0)*, `Announcer::follow_newer_kind`, for the change
from ECDSA P-256 to ML-DSA-65; it will be removed in a later version. Give it a certificate of the
peer as your receiving side holds it, its next or its current: when that certificate has a newer
kind of key than this end's current one, the parameters you gave `Announcer::new` name a newer
kind, and no rotation of this end's own is under way, it brings this end's next attempt to within
five minutes, and your ordinary loop then makes the rotation. Make the call where you take in an
announcement, after `Trust::receive` has answered, or in each round of your loop:

```rust
let held = trust.state()?;
announcer.follow_newer_kind(held.next().unwrap_or(held.current()), now)?;
```

The previous-key file a switch writes carries the certificate of the
previous generation: nettls 0.12.0-rc2 does not know that field and refuses the file, so a
program that has switched once on this version cannot be started on 0.12.0-rc2 from the same
directory; 0.11.0 and 0.12.0-rc1 pass over the field. A program that wants to stay
on ECDSA P-256 says so from the start, with `.key(KeyKind::EcdsaP256)` in the parameters it gives
`Announcer::new`, and a server that browsers reach names ECDSA P-256. A chain only moves forward
*(0.12.0)*: once it has reached ML-DSA-65 it cannot be moved back, and parameters that name ECDSA
P-256 for it make `prepare()` refuse with `TlsError::Params` before it makes or writes anything; a
receiver refuses an announcement that goes back. An ML-DSA-65 signature is 3309 bytes, so an
announcement with two of them and an ML-DSA-65 certificate is about 21 KB of JSON. krypto states
that signing with an ML-DSA-65 key runs on a thread with a stack of 296 KiB in an optimised build
and 472 KiB in a debug build; an ECDSA P-256 key is signed with krypto's ECDSA P-256 functions
alone, which run on one of 36 KiB and 123 KiB.

**Moving a peer to a new key** *(0.12.0)*. Hand out the new public key, as the first one was handed
out; or, by choice, take a key change from the peer (`keychange`), in which its old key vouches for
the new one. `KeyChange::verify`, with the key you hold for that peer, gives back the new key; store
it in the old one's place. A key change is only as strong as the old key: where the old key may be
compromised, start fresh with a new key the operator hands out, and for an operator's key a new
approval.

> **Every `verify` takes the name of the peer you expect, and refuses a message about another**
> *(0.12.0)*: a genuine message for one peer says nothing about another. Give the name the peer is
> pinned under. An operator key `op:<name>` may sign only approvals that name `<name>` as approver.

> `Announcer::new` restores the chain and any pending switch itself, fail-closed: state on disk
> is used; state that exists but cannot be read fails construction loudly; nothing on disk, or
> only your anchor's own pair, means your anchor is generation 0. There is no startup call left to
> forget. The restored certificate
> is put into the resolver too, so build the resolver from your anchor at every start *(0.12.0)*.
> A switch that stopped after it wrote the previous-key file and before it wrote the new pair, as
> at a crash, is finished at the next start: `new/` is checked as the switch checks it, without
> asking the gate, and the new pair is written and read back. There is nothing for you to do; if a
> check fails, the start fails with its error *(0.12.0)*. When the previous-key file is missing
> and the directory holds another certificate than your anchor, the start serves that certificate,
> but unless a rotation is already pending it cannot rotate: see *When something is off*
> *(0.12.0)*.

**Why two generations?** Because two services do not switch in the same second. Both are held
valid for a period, otherwise the connection would break mid-transition. Never more than two —
the trust surface would grow with every rotation, and an old leaked key would keep its value.

**Have work that must not be interrupted?** Use `roll_if_ready_gated(now, || safe_now())`. The
receipt answers for the peer; the gate answers for **you** — a gateway holding a device session
open mid-configuration returns `false` and is asked again later. The gate is consulted only once
everyone has acknowledged (or the 14 days have passed, when turned on *(0.12.0)*), the rate limit
allows a switch, something is pending and the next
rotation time can be computed, and a `false` postpones with no side effects. After a yes, the
switch reads the pair in `new/` and checks that it is the certificate that was announced and that
it is valid by the system clock; if not, the switch is still refused *(0.12.0)*.

**A peer that never acknowledges?** By default the switch waits for every receipt, however long that
takes. You can choose otherwise *(0.12.0)*: `schedule.set_roll_without_acks(true)`
(`set_roll_without_acks(True)` in Python), on the `Schedule` before you give it to `Announcer::new`,
lets the switch go through `ROLL_WITHOUT_ACKS_AFTER_S` (14 days) after the announcement was first
published, with peers still on the waiting list; the 24-hour cap still applies (a start that found
the previous-key file missing does not restore it, so the first switch after such a start is not
held by it). It is off unless you set it, and it is not saved: set it at every start, as you give
the peer list. Each choice has its cost. Off, a rotation that never gets every receipt never
switches, and the certificate in use runs on until it expires. On, a peer that did not store the
announcement no longer trusts your new certificate after the switch, and has to be brought back with
a new operator approval, as at generation 0.

### The switch and the live connections

These are the questions everyone asks at the first rotation, so here are the answers straight
out:

- **You never need to close anything for the switch to work.** The rotation applies to *new*
  connections. Open connections have already done their handshake and live on their own key
  material — the library does not touch them.
- **New connections get the new certificate automatically.** The server side
  (`RotatingResolver`) and the client side (`Trust`) read live state at every handshake. You
  build the config **once**; it follows the switches by itself. You never rebuild it for a
  rotation.
- **"Renegotiate" does not exist, and you do not need it.** Identity is checked only when a
  connection opens. After that the traffic keys protect it — they live their own life inside the
  connection.

So the important thing you *must* know, stated here because it cannot live in the code:

> ⚠ **Do not let connections live forever.** Identity is checked only as the connection opens —
> a connection is a snapshot of the trust *at that moment*. Never let it outlive the certificate
> it was approved under: recycle connections within the certificate's lifetime. (HTTP client
> pools often do this by themselves; hand-built long-lived connections do not.)
>
> ⚠ **If you rotate because you believe the key is compromised, you must close old connections
> yourself.** The library does not know *why* you rotate — and someone already inside an
> established connection stays there until it closes. `roll_if_ready` returns the old
> fingerprint as the handle for exactly this.

(Session resumption is already disabled on the client side — a resumed session would have
skipped the identity check.)

**Note the division of labour inside `Announcer`:** the chain and the serving switch **together,
inside `roll_if_ready`** — there is no way to roll the chain without the resolver following. If
you build on the primitives directly (`Schedule` + `RotatingResolver::swap`) instead, keeping
those two in one place in your code is on you: switch only one and you sign with the new key
while serving the old certificate, and the peer rejects you. And never use
`pinned_client_config` against a rotating peer — it accepts exactly one fingerprint forever;
against a rotating peer, `Trust` is the tool.

### When something is off

The library does not guess. An announcement that does not verify is refused, and nothing is
stored: one that does not hold, such as a signature that fails, is `TlsError::ProofInvalid`, and
one issued for another current or previous certificate than the one stored for the peer is
`TlsError::Chain`. In a handshake, a certificate that is neither the peer's current nor its
stored next is refused, and `pin::classify` gives `Rejection::Untrusted`. nettls does not mend the
relation: starting it again is the program's and the operator's step, with a new generation 0
that an operator approves anew with the peers.

There is a defined way down too: `FallToMode1` describes the transition to static pinning when
the rotation cannot continue. The point is that the downgrade is a choice someone makes, never
something that happens silently — and it is never retried on its own: a retry against an identity
we cannot verify is one more chance for whoever stands in the middle.

**A certificate outside its dates** *(0.12.0)*. Before the switch installs the new certificate, it
checks the certificate's dates against the system clock, not against the `now` you pass, which may
be simulated. One that is not valid yet, as when it was made while the clock ran ahead, or one that
expired while it waited, is refused with `TlsError::Io`, naming `new/`. The text says which, gives the date and
what the system clock says, each in UTC with its Unix seconds, and names a clock that was set wrong
as a possible cause; nothing is switched, and the current certificate stays. A certificate that is
not valid yet stays announced and is checked again at the next call, so the switch goes through once
the system clock reaches its date; if it will not become valid in time, start over with a new
generation 0 and have an operator approve the identity anew with the peers. For an expired one,
start over the same way. Starting over means an empty directory for the announcer and a new anchor:
with nothing on disk, the anchor you give is generation 0. The status report covers the certificate
in use: when the `now` you give it lies before the certificate's validity, it is `Alert` with the
headline `certificate not valid yet — peers refuse it`.

**A missing previous-key file** *(0.12.0)*. The previous-key file, `previous-key.json` or, with a
password, `previous-key.locked`, holds the key that signs the next announcement together with the
current one. When a start does not find it and the directory holds the pair of another certificate
than your anchor, the node serves that certificate, but unless a rotation was already pending it
cannot rotate: peers that hold a previous certificate refuse an announcement without that key's
signature. A rotation that was pending is switched as usual, and the switch gives the node a
previous key again. While it cannot rotate, the node says so: `status(now, expires)`, with `expires`
the `not_after` of the certificate in use, has `previous_key_missing` set and a message that begins
with `ERROR:`; the status report is `Alert`, with the headline
`previous key missing — cannot rotate; an operator must restore it or start over` unless something
more urgent takes it; and `prepare()` refuses with `TlsError::Io`, naming the file, before it makes
or writes anything. `should_announce()` may still say yes, and `prepare()` then refuses each time.
The announcer's own pair in the directory (`material.locked` with a password, `cert.pem` and
`key.pem` without) that cannot be loaded fails the start with the load's own error, also when the
previous-key file is missing.

There are two ways out; take one before the certificate in use expires and communication stops.
First, put the previous-key file back, from a backup of the announcer's directory taken since the
switch to the certificate in use, and restart: that is an ordinary start, and the node can rotate
again. The file names the certificate it belongs to, so one from an older backup does not fit, and
the start refuses it; take it out again, and the node starts and serves as before. Do not put the
whole directory back from an older backup: the start takes it as it is, and the node serves a
certificate the peers no longer trust. Otherwise, start over, as above: an empty directory for the
announcer and a new anchor, which an operator approves anew with the peers.

**A damaged previous-key file** *(0.12.0)*. A previous-key file whose fingerprint, `current` field
or key cannot be used fails the start with `TlsError::Proof`, naming the file and the field, before
anything is written. The file carries the certificate of the previous generation too, and the start
checks the key against it, the same way for every kind of key: a certificate the file's fingerprint
does not name, or a key that is not the certificate's, fails the start the same way. A
previous-key file is without the certificate in two cases only: an earlier nettls wrote it, or the
first switch away from your anchor could not take the anchor's certificate from the resolver,
because the resolver does not serve it, the anchor's key is not its key, or it is over
`MAX_CERT_PEM_LEN` as PEM. Such a file is read without the check, and the next switch writes it
with the certificate.
The ways out are the same two: a good copy of the file back, or starting over.

**The promise file is not protected.** `pending-rotation.json`, which remembers an announced
rotation across a restart, is cleartext and not authenticated, also with a password: someone who can
write in the announcer's directory can make a rotation switch before every peer has answered. No key
is exposed by it. Keep that directory writable only by the service itself. It is a known limit
(issue #57).

## Step 6 — what you do yourself

The library provides the building blocks. This is yours:

| | |
|---|---|
| **Bind the port** | you get a config, not a server |
| **Decide when** | no timers in the library — you call when you want |
| **Judge freshness** | the time fields in the messages are for logs — what is too old is yours to decide |
| **Log** | fingerprint, origin, days left, and every rotation |
| **Show the operator something** | approving the first identity is a human action |
| **Carry the announcement** | the library builds it; you send it to the peers, or serve it where they ask for it |
| **Keep the files** | the directory must survive restarts, or you lose the identity; back up the announcer's directory whole after every switch (it holds the private keys, in cleartext without a password): a node that has lost its previous-key file serves, but its next rotation does not get through (see *When something is off*) *(0.12.0)* |
| **Run one announcer per directory** | an `Announcer` holds its directory while it lives, and a second one on it, in this process or another, is refused; to restart in the same process, drop the old `Announcer` first. A process that ends lets go of it *(0.12.0)* |

## Easy ways to trip

- **Forgetting `install_crypto_provider()`.** Everything builds, nothing connects.
- **Not logging `origin()`.** Hides that the certificate is ephemeral — or expired.
- **Leaving the directory unwritable.** Same symptom, different cause.
- **Assuming rotation is automatic.** It happens when you call.
- **Binding a port that browsers reach with `server_config()`.** The default allows TLS 1.3 with
  the hybrid only; a browser without it is refused. Allow what it needs in a transport policy, and
  make its certificate with an ECDSA P-256 key, since an ML-DSA-65 certificate is served only to a
  peer that offers ML-DSA-65 (Step 2).
- **Setting HSTS yourself.** With your own certificate it locks the operator out permanently in
  that browser.
- **Loading your anchor from the files the announcer writes.** Without a password the announcer
  keeps its pair as `cert.pem` and `key.pem` in its directory. If your anchor is read from those
  files, a lost previous-key file cannot be told from a first start, and the node does not say
  that the key is missing: its next announcement lacks the previous key's signature, the peers
  refuse it, and the alarm names the peers. Keep the anchor in a directory of its own *(0.12.0)*.

## Further

- **[Home](Home.md)** — what nettls is, and what it is not
- **[API](API.md)** — the reference for every type and function
- **[Python](Python.md)** — the same steps, from Python
