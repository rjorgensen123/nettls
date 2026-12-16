# How to use nettls from Python

**In short:** `nettls-py` is nettls in Python *(0.11.0)*. It has the same modules, functions, types
and constants as the Rust crate, with the same names, plus two parts that exist only in Python
(`stream` and `sslcontext`, below), and the same Rust code runs inside it — the TLS too, which is
rustls. There is one implementation, not two.

This page shows the Python code. The *why* behind each step is the same in both languages and
lives in **[Using nettls](Usage.md)**, the Rust guide; each section here links to its counterpart
there. **[API](API.md)** is the reference for both, and its section on
[what differs](API.md#what-is-guaranteed-and-where-python-differs) says exactly what Python cannot
guarantee.

---

## Getting started

```sh
pip install nettls-py
```

It needs Python 3.11 or newer.

```python
import nettls_py as nettls
```

`install_crypto_provider()` is there as in Rust. nettls's own configs do not need it — they carry
their provider — but other rustls code in the same process does.

## Turn on HTTPS — [Usage: step 2](Usage.md#step-2--turn-on-https)

```python
params = nettls.SelfSignedParams.new("my service", ["localhost", "10.0.0.5"])
material = nettls.TlsMaterial.load(nettls.CertSource.auto("/tls", params))
print(material.origin(), material.fingerprint_sha256(), material.days_until_expiry())
```

Log `origin()` at startup, for the reason Usage gives, and `repaired()`, the list of what the load
repaired in the directory *(0.12.0)*. A stored identity that cannot be loaded is an error, not a
reason for a new one.

The certificate's key is ML-DSA-65 unless the parameters name another *(0.12.0)*:

```python
params = nettls.SelfSignedParams.new("my service", ["localhost"])
params.key = nettls.KeyKind.EcdsaP256              # or nettls.SelfSignedParams(key=nettls.KeyKind.EcdsaP256)
material = nettls.TlsMaterial.load(nettls.CertSource.auto("/tls", params))
print(material.key_kind())                         # ECDSA P-256; KeyKind.of_certificate(der) reads any certificate
```

`KeyKind` is ordered as in Rust, from older to newer: `KeyKind.EcdsaP256 < KeyKind.MlDsa65`
*(0.12.0)*.

An ML-DSA-65 certificate is served in TLS 1.3 only, and only to a peer that offers ML-DSA-65, as
every nettls client whose policy allows TLS 1.3 does; a server that browsers reach, or whose policy
allows TLS 1.2, names ECDSA P-256, as above, and so does `announcer.mode1_params`.
[Usage: step 2](Usage.md#step-2--turn-on-https) says more.

The connection is `nettls_py.stream`, which exists only in Python, as does `nettls_py.sslcontext`
(below): Rust consumers drive rustls themselves, and Python has nothing that can. A caller with its
own event loop uses its
[`TlsConnection`](API.md#tlsconnection--the-same-connection-without-a-socket-0120), which has no
socket; a transport that ends during its handshake is a `ConnectionResetError` from
`receive_eof`, and from then on `receive`, `receive_eof`, `read`, `write` and `pending` raise it
again *(0.12.0)*. A panic from rustls where it opens the peer's records, on `TlsConnection` and on
`Stream`, is a plain `OSError` after which the connection is dead: it sends nothing more, and the
calls that read or write raise the same error again *(0.12.0)*. `Stream` takes a socket Python has
accepted or connected, and runs TLS over it with the config nettls gives:

```python
import socket
from nettls_py.stream import Stream

listener = socket.create_server(("0.0.0.0", 8443))
sock, _ = listener.accept()
sock.settimeout(30)
with Stream.accept(sock, material.server_config()) as tls:
    request = tls.read()
    tls.write(b"hello\n")
```

The stream takes the socket over, completes the handshake before it returns, keeps the socket's
timeout, and waits without holding the GIL — so serve each connection from its own thread. It
does one thing at a time: a read that waits holds the stream, so another thread's `write`, `flush`
and `close` wait until it returns, and `close` does not wake it; `peer_fingerprint`,
`peer_certificate`, `alpn_protocol` and `repr()` do not wait *(0.12.0)*. Keep each connection in
one thread.

With ALPN, the configs that take it (`server_config_with_alpn`, `pinned_client_config_with_alpn`,
`Trust.client_config_with_alpn`) offer it, and `tls.alpn_protocol()` says what was agreed.

## The client side — [Usage: step 3](Usage.md#step-3--the-client-side)

```python
config = nettls.pinned_client_config(fingerprint)
sock = socket.create_connection(("10.0.0.5", 8443), timeout=30)
with Stream.connect(sock, config, "localhost") as tls:
    tls.write(b"hello\n")
    print(tls.read(), tls.peer_fingerprint())
```

The fingerprint is the identity; the name is only what is sent. A refused certificate fails the
handshake with an `OSError` subclass from `nettls_py.stream`, as Python's own `ssl` has
`SSLCertVerificationError`: `UntrustedPeerError` for a certificate the config does not trust,
`CertificateExpiredError` and `CertificateNotYetValidError` for one outside its dates, with `now`
and `not_after` or `not_before` in Unix seconds, and `HandshakeSignatureError` *(0.12.0)* for a
server whose handshake signature does not verify against the key in the certificate it showed: the
server has not shown that it holds that key. The message of each of the four says in plain words
why the handshake was refused, with the dates where there are any, before rustls' own text
*(0.12.0)*. The dates are checked before the signature, so where they are enforced, a
certificate outside them is `CertificateExpiredError` or `CertificateNotYetValidError` whether or
not the server holds its key. A handshake with no TLS version, key-exchange
group or cipher suite in common is a plain `OSError`. Its message says in plain words what this
end found missing, or which alert the peer refused the handshake with and what that can mean,
before rustls' own text *(0.12.0)*. nettls names no alert but `handshake_failure` and
`protocol_version`: any other fatal alert the peer sends is a plain `OSError` whose message is
rustls' text alone (`received fatal alert: …`), on either end and whatever TLS stack the peer runs.
That includes the end whose certificate the peer refused, such as a nettls server whose
certificate a nettls client does not trust. A timeout is a `TimeoutError`.

```python
from nettls_py.stream import CertificateExpiredError, UntrustedPeerError

try:
    tls = Stream.connect(sock, config, "localhost")
except UntrustedPeerError:
    ...                      # not who we trust — treat as a possible attack
except CertificateExpiredError as e:
    ...                      # trusted, but expired at e.not_after — someone must renew it
```

An expired certificate can be accepted on purpose:
`nettls.pinned_client_config_with(fp, [], policy, nettls.Expiry.Ignore)`, and the same last
argument on `Trust.client_config_with`.

The default `TransportPolicy()` allows TLS 1.3 with the X25519MLKEM768 hybrid alone and
AES-256-GCM alone, so two nettls ends have nothing to negotiate *(0.12.0)*. It is made for another
nettls end. A server that browsers reach makes its certificate with an ECDSA P-256 key, as above,
and chooses a transport policy; the ready-made way is one line *(0.12.0)*:

```python
browsers = nettls.TransportPolicy.browsers(nettls.BrowserSupport.Normal)
server_config = material.server_config_with([b"http/1.1"], browsers)
```

`BrowserSupport` has three modes, `Strict`, `Normal` and `Legacy`; what each holds and which
browsers it reaches is in the table in [Usage: step 2](Usage.md#step-2--turn-on-https). What a mode
holds can change from one release of nettls to the next. A program that wants a fixed list, or
something else, writes the whole list with `exactly`, and a policy that cannot work raises
`ParamsError` when it is made:

```python
v, g = nettls.TransportVersion, nettls.TransportGroup
browsers = nettls.TransportPolicy.exactly(
    [v.Tls13, v.Tls12],
    [g.X25519Mlkem768, g.X25519, g.Secp256r1, g.Secp384r1],
    [nettls.TransportCipher.Aes256Gcm],
)
server_config = material.server_config_with([b"http/1.1"], browsers)
```

## Libraries that take an `ssl.SSLContext` *(0.12.0)*

`nettls_py.sslcontext.SSLContext` makes an `ssl.SSLContext` from a nettls config, for asyncio and
the servers and clients that take one. The TLS is still rustls, with the config's decisions.

```python
import uvicorn
from nettls_py.sslcontext import SSLContext

server_config = material.server_config_with_alpn([b"http/1.1"])
uvicorn.run(app, host="0.0.0.0", port=8443,
            ssl_context_factory=lambda config, default: SSLContext(server_config))
```

```python
import httpx

with httpx.Client(verify=SSLContext(nettls.pinned_client_config(fingerprint))) as client:
    client.get("https://localhost:8443/")
```

Give an HTTP/1.1 server `server_config_with_alpn([b"http/1.1"])`: the default server config offers
`h2` first. For a server that browsers reach, use `server_config_with` with a policy that allows
them, as above. On the synchronous path (`httpx.Client`), `h2` is dropped from the ALPN list httpx sets;
a `ClientConfig` made with its own ALPN list is used as it is. Methods that would configure
OpenSSL, such as `load_cert_chain` or `set_ciphers`, raise `ValueError`, and a refused certificate
is `ssl.SSLCertVerificationError` and the nettls exception at once, which httpx reports as
`httpx.ConnectError`. Under an asyncio server such as uvicorn, a client that the nettls server
refuses because they have no TLS version, key-exchange group or cipher suite in common can see the
connection end instead of the server's alert *(0.12.0)*. The details are in
[API](API.md#nettls_pysslcontextsslcontext--for-libraries-that-take-an-sslsslcontext-0120).

On the synchronous path, a connection that ends without `close_notify` before the response is
complete is `httpx.ReadError`, and that includes a response with neither `Content-Length` nor
chunked encoding, which ends when the connection ends. A response with `Content-Length` or chunked
encoding that has arrived in full is still a successful call when the connection then ends that way.
`context.suppress_ragged_eofs = True`, on the `SSLContext` given to httpx, reads such an end as a
clean one, as Python's own `ssl` does by default. The setting has no effect on the asynchronous
path (`wrap_bio`): there, with asyncio and httpx's asynchronous client on it, an end without
`close_notify` reads as a clean end whatever is set, so a response with neither `Content-Length`
nor chunked encoding that ends that way is taken as complete.

## Enrollment: looking before trusting — [API: the enrollment rule](API.md#the-enrollment-rule--trust-over-an-unverified-connection-contract)

Before a peer is approved there is nothing to pin, and its certificate has to be fetched over a
connection nobody has verified. `unverified_client_config()` is the client for that *(0.11.0)*: it
accepts any certificate, whatever its dates, but the server must prove it holds the key, so a
copied certificate does not get through.

```python
from nettls_py.generations import Generation, Trust

sock = socket.create_connection((host, port), timeout=30)
with Stream.connect(sock, nettls.unverified_client_config(), "localhost") as tls:
    der = tls.peer_certificate()
print(nettls.cert_fingerprint_sha256(der))   # compare with the peer's own startup log
```

That connection is for looking, never for transferring: no secrets, no changes, nothing that
carries data. The contract in API.md says exactly what is allowed.

The operator's yes reaches the program as an `Approval`: the operator's surface signs the peer's
name and the fingerprint it approved with its own key, `key_id` `"portal"` (or `"op:<name>"` for
an operator's own key). `Trust.from_approval` takes the certificate, not the approval, so the
program ties the two itself: it verifies the approval against the public key it pins for that
`key_id`, checks that the approval names the certificate it fetched, and only then builds the
trust:

```python
from nettls_py.approval import Approval, ApprovalJson

# On the operator's surface, with its 64-byte private key:
generation = Generation.from_der(der)
approval = Approval.new("gw", generation.fingerprint(), "operator", now, "portal", portal_key)
approval_text = approval.to_json().dumps()

# In the program that is to trust "gw", with the 1984-byte key it pins for "portal":
approval = Approval.from_json(ApprovalJson.loads(approval_text))
approval.verify("gw", lambda key_id: portal_public if key_id == "portal" else None)
if approval.fingerprint() != generation.fingerprint():
    raise ValueError("the approval names another certificate")
trust = Trust.from_approval(generation)
```

`approved_by` and `key_id` follow the free-text rule given under
[The status report](#the-status-report) *(0.12.0)*.

## Mode 2: rotation — [Usage: step 5](Usage.md#step-5--if-you-chose-mode-2)

**The side that trusts** keeps a `Trust` per peer. Its client config accepts `current` and `next`,
and promotes `next` by itself once a handshake proves the key (§6.7):

```python
from nettls_py.generations import Generation, Trust

trust = Trust.from_approval(Generation.from_pem(approved_cert_pem))   # generation 0, once the
                                       # approval verifies and names it (Enrollment, above)
trust.receive(announcement, "gw")      # the peer's announcement, verified as from "gw" (0.12.0),
                                       # stored as `next`
with Stream.connect(sock, trust.client_config(), "localhost") as tls:
    ...
state = trust.state()                  # previous, current and next, to store and restore
```

`trust.receive` takes the name of the peer the trust is for, and refuses an announcement from
another *(0.12.0)*. It verifies the announcement first, also when it names the `next` already
stored, and answers `Received.Stored` or `Received.Known` *(0.12.0)*. Acknowledge every time: on
`Stored`, send a `Receipt`; on `Known`, send the `Receipt` first, unchanged, and then a `Handled`,
made the same way, with `Handled.new(acker, announcer, new_fp, sent_at, signing_key)`. The one who
announces counts a verified `Handled` as a receipt, and once the peer is struck, another valid
acknowledgement from it changes nothing *(0.12.0)*. A peer on a nettls from before the hybrid
signature refuses both in their newest form by their version.

The receipt, the `Handled` and the operator's `Approval` are signed with the signer's ML-DSA-65
with Ed25519 key, krypto's hybrid signature *(0.12.0)*. The caller makes the key with krypto and
keeps it; nettls takes the 64-byte private key as `bytes`, and the peer pins the 1984-byte public
key:

```python
from krypto_py import sign
from nettls_py.announcement import Receipt

private, public = sign.mldsa65_ed25519_keypair()   # keep private; hand public to the peers
signing_key = private.expose(lambda b: b)            # the 64 bytes `Receipt.new` takes
receipt = Receipt.new("peer", "gw", new_fp, now, signing_key)
receipt.verify("peer", public, new_fp)                # what the announcer's side does
```

A private key of another length raises `SignError`; a public key of neither 1984 nor 32 bytes raises
`ParamsError`; a signature that does not hold raises `ProofInvalidError`; and a `sig` read with
`from_json` that is not exactly the length of its form's signature in lowercase hex raises
`ProofError`.

The earlier form *(0.12.0)*, signed with Ed25519 alone (`nettls-approve/v1`,
`nettls-rotate-ack/v2`, `nettls-rotate-handled/v1`), is read, and verified with a 32-byte Ed25519
public key held for the sender. It is written only by choice, for a peer that holds the
sender's key in that kind: `Receipt.new_with(…, signing_key, SignatureKind.Ed25519)` with a 32-byte
private key, and the same for `Handled` and `Approval`, where `SignatureKind` is
`nettls_py.signature.SignatureKind`; `new` writes the newest form, and `kind()` says which form a
message is in. A message is verified with the kind of the key held for its sender, told by the key's
length: an earlier-form message against a 1984-byte key, or a hybrid one against a 32-byte key,
raises `ProofInvalidError`. While a program holds an Ed25519 key for a peer or an operator, that
party's messages can be forged by whoever can forge Ed25519, which a quantum computer can; krypto
marks Ed25519 as on the way out, so the earlier form is read for as long as krypto has it.

To move a peer to a new key, hand out the new public key, or, by choice, take a key change from it,
in which the old key vouches for the new one. The JSON carries the new key as the message states
it, unverified; store only what `verify` returns, which it gives only when the change verifies
against the key held:

```python
from nettls_py.keychange import KeyChange, KeyOwner
from nettls_py.signature import SignatureKind

change = KeyChange.new(KeyOwner.Component, "peer", now, old_key, SignatureKind.Ed25519, new_key)
new_public = change.verify(KeyOwner.Component, "peer", held_public)   # store it in place of the old
```

A key change is only as strong as the old key: where the old key may be compromised, start fresh
with a new key the operator hands out *(0.12.0)*. krypto states that
signing runs on a thread with a stack of 320 KiB in an optimised build and 576 KiB in a debug
build, as it measured them on x86-64 Linux; a Python thread whose stack is too small, as one set
with `threading.stack_size` can be, ends the interpreter. The announcement and the TLS handshake
are signed with the certificate's key, in the kind of that key: ML-DSA-65 for the certificates
nettls makes, or ECDSA P-256 when the program names it *(0.12.0)*. Each signature in an
announcement is verified with the certificate the receiver holds for its key, so a chain moves from
ECDSA P-256 to ML-DSA-65 by ordinary rotations, and every end must run a nettls that knows
ML-DSA-65 before the first of them, as [Usage: step 5](Usage.md#step-5--if-you-chose-mode-2)
says. A chain does not move back: `prepare()` refuses parameters that name ECDSA P-256 for a chain
on ML-DSA-65, and a receiver refuses an announcement that goes back *(0.12.0)*. Signing with an
ML-DSA-65 certificate key runs, by krypto's measure, on a thread with a stack of 296 KiB in an optimised build and 472 KiB in a debug build; an ECDSA P-256 certificate key needs
krypto's ECDSA P-256 functions alone, which run on one of 36 KiB and 123 KiB. `nettls_py.signature` has
`mldsa65_public_key`, `sign_mldsa65` and `verify_mldsa65` beside the ECDSA P-256 functions, with
the same answers as in Rust *(0.12.0)*.

**The side that rotates** binds a `RotatingResolver` once and lets the `Announcer` drive it. The
announcer keeps its own keys on disk, locked with the password, and picks up where it was after a
restart. With `None` for the password it stores them in cleartext, and `keys_locked()` says which,
and `repaired()` lists what the start repaired in its directory *(0.12.0)*:

```python
from nettls_py import announcer as an

anchor = nettls.TlsMaterial.load(nettls.CertSource.auto("/tls", an.mode2_params("gw", ["gw"])))
resolver = nettls.RotatingResolver(anchor)
server_config = resolver.server_config()          # bind once; it follows the swaps

announcer = an.Announcer.new(
    "gw", "/tls/rotation", an.mode2_params("gw", ["gw"]), resolver,
    an.OwnMaterial(None, (anchor.fingerprint_sha256(), anchor.anchor_pkcs8())),
    an.Schedule(["peer"], 0), password,           # 0: a rotation is due at once
)

announcement = announcer.prepare(now)             # make, store, announce
announcer.acked("peer", receipt, pinned_pubkey)   # verifies, then strikes "peer" (0.12.0)
old = announcer.roll_if_ready(now)                # by default, switches only when everyone has acked
```

An `Announcer` holds its directory for as long as the Python object lives; a second one on the same
directory raises `IoError` *(0.12.0)*. To start again on it in the same process, release the old
object first (`del announcer`), and keep no other reference to it: a list, another variable or a
traceback that holds the object holds the directory too. A child process made with `os.fork()`, or
by `multiprocessing` with the fork start method, shares the hold for as long as it lives, and must
not use the announcer: every call that changes it, and `own_trio`, `should_announce`, `status` and
`pending`, raises `IoError` there. Make the announcer in the
process that runs it *(0.12.0)*.

The rhythm is yours, as in Rust: nothing happens unless you call it. `announcer.acked` verifies the
receipt before it strikes the peer *(0.12.0)*: it must be to this announcer, from `"peer"`, which
must be one of the peers, signed with the key pinned for that peer, an ML-DSA-65 with Ed25519
public key from `krypto_py.sign` *(0.12.0)*, or an Ed25519 key for a receipt in the earlier form
*(0.12.0)*, and for the fingerprint announced. A refused receipt raises
`ProofInvalidError` and changes nothing, while a `peer` that is not a component name, or a
fingerprint given to `Schedule.acked` that is not 64 lowercase hex characters, raises `ParamsError`
*(0.12.0)*. A `Handled` from the peer counts as a receipt:
`announcer.acked_handled("peer", handled, pinned_pubkey)` checks it the same way *(0.12.0)*.
`Schedule.acked` and `Schedule.acked_handled` take the announced fingerprint as well, last.

The switch waits for every receipt unless you choose otherwise *(0.12.0)*: call
`schedule.set_roll_without_acks(True)` on the `Schedule` before you give it to `Announcer.new`, and
the switch also goes through `an.ROLL_WITHOUT_ACKS_AFTER_S` (14 days) after the announcement was
first published, with peers still waiting. It is off unless set and is not saved, so set it at
every start. [Usage: step 5](Usage.md#step-5--if-you-chose-mode-2) says what each choice costs.

When one end rotates to the newer kind of key, every end should. `announcer.follow_newer_kind(peer,
now)` is temporary *(0.12.0)*: help for the change from ECDSA P-256 to ML-DSA-65; it will be
removed in a later version. `peer` is a `Generation` the receiving side holds for another party, its
next or its current; when it has a newer kind of key than this end's current one, the parameters
name a newer kind, and no rotation of this end's own is under way, the next attempt is brought to
within five minutes of `now`. It returns the next attempt, or `None` when it does nothing, and the
ordinary loop makes the rotation. Call it after `trust.receive`, or in each round of the loop:

```python
held = trust.state()
announcer.follow_newer_kind(held.next() or held.current(), now)
```

> **Every `verify` takes the name of the peer you expect, first, and refuses a message about
> another** *(0.12.0)*: a genuine message for one peer says nothing about another. A recognition
> takes it as `peer` in `approval.Context(peer, keys, previous_der, current_der)`, and
> `trust.receive` after the announcement. An operator key `op:<name>` may sign only approvals that
> name `<name>` as approver.

## Errors

Every failure is an exception, one per `TlsError` variant, all under `nettls_py.TlsError`:

```python
try:
    nettls.TlsMaterial.load(nettls.CertSource.files("cert.pem", "key.pem"))
except nettls.KeyMismatchError as e:
    print("the key does not belong to the certificate:", e)
except nettls.TlsError as e:
    print("nettls:", e)
```

JSON that cannot be read is a `ValueError`, as `json.loads` gives. The messages travel as the JSON
serde writes in Rust: `announcement.to_json().dumps()` out, and
`Announcement.from_json(AnnouncementJson.loads(text))` in.

## Lock and envelope

```python
from nettls_py import envelope, lockbox

locked = lockbox.lock(password, b"what must be kept")
assert lockbox.unlock(password, locked) == b"what must be kept"

key, public = envelope.RecipientKey.generate()
sealed = envelope.seal(public, b"only the recipient may see")
assert envelope.open(key, sealed) == b"only the recipient may see"
```

The key is X-Wing by default. `RecipientKey.generate()` keeps the private key inside the key,
which gives no way to read it. A key that must outlive the process is made with
`krypto_py.hpke.hpke_kem_keypair()`, which gives the 32-byte private key as a `krypto_py.SecretBuf`
and the 1216-byte public key as `bytes`. The program stores the private key's bytes (`expose`
gives them) and, when it starts, hands them as `bytes` to
`envelope.RecipientKey.from_private(private)`, which computes the public key from them
*(0.12.0)*; or it stores the public key too and hands both to
`envelope.RecipientKey.from_bytes(private, public)`, which checks that they belong together.

The private key does not say which KEM it is for: it is 32 bytes for both, and any 32 bytes are
a private key of either *(0.12.0)*. Naming another KEM than the key was made for, in
`RecipientKey.from_private_with(private, kem)`, is not an error: it gives a valid key of that
other KEM, with another public key, which opens nothing sealed to the first. A program that
stores the private key alone stores which KEM it is for, or uses the default throughout.
`from_bytes` and `from_bytes_with` detect it: the public key handed in has the length of the KEM
it was made for, 32 bytes for X25519 and 1216 for X-Wing, and a public key of the other KEM's
length raises `ParamsError`.

An existing X25519 key is used only by choice. `envelope.RecipientKey.from_private_with(private,
Kem.X25519)` *(0.12.0)* and `envelope.RecipientKey.from_bytes_with(private, public, Kem.X25519)`
take the 32 private bytes as `bytes`, and a `SecretBuf` raises `TypeError`; the public key
`from_bytes_with` takes is what `krypto_py.exchange.x25519_public` gives when handed the private
key as a `krypto_py.SecretBuf`. `envelope.seal_with(public, plaintext, Kem.X25519)` seals to it;
`Kem` is `nettls_py.Kem`, and krypto_py's own `krypto_py.hpke.Kem` given to nettls_py's functions
raises `TypeError`. `RecipientKey.generate_with(Kem.X25519)` makes a new X25519 key by the same
choice and keeps its private key inside the key. A new X25519 key that must be stored is made
with `krypto_py.hpke.hpke_kem_keypair_with(krypto_py.hpke.Kem.X25519)`, which gives the 32-byte
private key as a `krypto_py.SecretBuf` and the 32-byte public key as `bytes` *(0.12.0)*. Such an
envelope has no protection against a quantum computer *(0.12.0)*.

An envelope in nettls' own earlier form, magic `NETENV`, is opened by `envelope.open` with the X25519
key it was sealed to, made with `RecipientKey.from_private_with(private, Kem.X25519)` or
`RecipientKey.from_bytes_with(private, public, Kem.X25519)`. An
X-Wing key raises `EnvelopeError`, and so does an envelope shorter than its magic and the sender's
key, or one whose content is not a krypto blob; another X25519 key, or an envelope altered so that
it does not authenticate, raises `ProofInvalidError`. nettls never makes one *(0.12.0)*.

krypto states that the HPKE operations run on a thread with a stack of 96 KiB in an optimised
build and 192 KiB in a debug build. A thread with less may overflow its stack, which ends the
process and is not an error nettls can return.

What comes back is `bytes` Python holds, neither locked nor wiped; the keys stay in nettls's
locked memory. See [what differs](API.md#what-is-guaranteed-and-where-python-differs).

## The status report

```python
from nettls_py import status

report = status.Report.collect(now, material, None, [])
print(report.dumps())            # the same JSON as in Rust
```

`report` is the detailed view, with identity, rotation state and per-peer trust: serve it on the
admin surface only, since peer names and waiting lists are operations data. `report.summary()` is
the general view, with only the version, the traffic light and the headline, for every logged-in
user. A headline that names peers is given there without the names, judged by the headline alone,
so changing `report.peers` or the waiting list afterwards cannot put a name into it; any other
headline comes through as it stands *(0.12.0)*.

`Report.collect` raises `ParamsError` for more than 1024 peers or names waited for, a peer's name
outside the free-text rule below, a fingerprint that is not 64 lowercase hex characters, or a name
waited for that is not a component name *(0.12.0)*. A `PeerReport` attribute you set yourself is
checked there too, as in Rust; the error does not repeat the value.

The free-text rule holds for a peer's name in the report and for an approval's `approved_by` and
`key_id` *(0.12.0)*: 1 to 64 characters; each character is a Latin letter with case (`A`–`Z`,
`a`–`z`, U+00C0 to U+024F and U+1E00 to U+1EFF, which leaves out the signs U+00D7 and U+00F7 and
the five letters without case, U+01BB and U+01C0 to U+01C3), an ASCII digit, the space U+0020 or
printable ASCII punctuation (U+0021 to U+007E); no space first or last.

With an announcer, give `announcer.status(now, expires)` in place of `None`, where `expires` is
`resolver.not_after()`, the `not_after` of the certificate being served, not of the material
loaded at start *(0.12.0)*. Its `seconds_until_stop` comes into the report as
`report.rotation.seconds_until_stop` and decides nothing: the expiry level and headline come
from `material` and `now` alone *(0.12.0)*. Its `previous_key_missing`,
`report.rotation.previous_key_missing` in the report, is `True` while the announcer has no previous
key and nothing is pending, after a start that found no previous-key file and took the certificate
in the directory, another than the anchor, as current. The node then cannot rotate: the report is
`Level.Alert`, and `announcer.prepare(now)` raises `IoError` *(0.12.0)*.
[Usage](Usage.md#when-something-is-off) says what an operator does then. A `Status` you build
yourself takes `previous_key_missing` as an optional fourth argument, `False` when left out
*(0.12.0)*.

---

## Further

- **[Using nettls](Usage.md)** — the order, the traps, and why
- **[API](API.md)** — the reference for both languages, and what Python cannot guarantee
- **[Home](Home.md)** — what nettls is, and what it is not
