# Changelog — nettls

Every notable change to this crate is recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/).

> **Note:** the API can change between minor versions. Every entry in `docs/API.md` is
> marked with the version it applies from, so a reader sees what holds for their version
> without guessing.

## [0.12.0] — 2026-12-17

*nettls 0.12.0 takes in the three pre-releases below, 0.12.0-rc1 to 0.12.0-rc3,
and the entries here. Against 0.11.0: Python libraries that take an
`ssl.SSLContext` can run on nettls's TLS. Nothing is negotiated between nettls
ends: TLS 1.3, X25519MLKEM768 and AES-256-GCM, each alone, by default. A
certificate carries an ML-DSA-65 key by default, and the TLS 1.3 handshake and
the rotation announcement are signed with it; a chain on ECDSA P-256 moves
there by its ordinary rotations and never back, and every end must run this
version before the first of them. The sealed envelope is krypto's HPKE
envelope with X-Wing, and the approval, the receipt and the handled message
carry krypto's hybrid signature. One file layer handles every file nettls
owns, and `spec/` holds the first parts of nettls's specification. nettls
builds on krypto 0.10.0. Since 0.12.0-rc3, what the independent review of
2026-12-07 pointed out is handled, and the resolver gives the certificate it
serves. The entries marked ⚠ say what can break a user; where an entry of a
pre-release differs from a later one, the later one holds.*

### ⚠ Changed — nettls builds on krypto 0.10.0 *(2026-12-16)*

The requirement is exact (`=0.10.0`), so a program that names krypto's types
must depend on that version; nothing nettls uses has changed since 0.10.0-rc4.
`Cargo.lock` moves to the newest versions, among them rustls 0.23.49 and
aws-lc-rs 1.20.0. With rustls 0.23.49, `provider()` lists secp384r1 before
X25519; the configs nettls builds keep the order of their transport policy.

### Fixed — a directory the announcer found after its start is not made again *(2026-12-16)*

An announcer started before its directory was there, where a later call
found the directory and took the hold on it, answers `Io` at `prepare` when
the directory is gone. It made a new directory, which nothing held.

### Fixed — the removal of an unpromised `new/` goes on after a failure *(2026-12-16)*

At a start, every file is tried even when one cannot be removed; each failure
is listed by `repaired()`, and so is what was removed. The removal stopped at
the first failure.

### Changed — `ClockDrift::message` says an abrupt jump *(2026-12-16)*

When `observe` gave `Warning` for a jump alone, with the deviation within
30 seconds, `message` returns a text that names the jump, in Python too. It
was `None`.

### Changed — a random answer of the wrong length is `Random` *(2026-12-16)*

Where the announcer draws a random delay, an answer from krypto that is not
8 bytes is `TlsError::Random`. It was a panic that no input could reach.

### ⚠ Fixed — a P-256 certificate key with unused bits is refused *(2026-12-16)*

`p256_public_key` answers `ProofInvalid` for a key whose BIT STRING has unused
bits, by the same check as `mldsa65_public_key`, and `KeyKind::of_certificate`
gives `None` for it. Such a key was accepted when its point was on the curve.

### Fixed — a certificate's dates and facts are read by the common reader *(2026-12-16)*

The date check of the pinning verifiers and the facts `TlsMaterial` takes
from its certificate go through the reader every other certificate does: one
over 1 MiB, or with bytes after it, is refused there too.

### Fixed — `classify` finds a rustls error in several `io::Error`s *(2026-12-16)*

A `rustls::Error` wrapped in an `io::Error` inside another `io::Error` is
classified as the rustls error. It was `Other`.

### Fixed — a key put in place after an interrupted save is synced *(2026-12-16)*

When the next load finishes a save that stopped between its two renames, the
key file is synced after it gets its mode and before it is renamed.

### Changed — four guard tests and two documents *(2026-12-16)*

The `key_id` test of an approval and the guard that keeps file-system calls
in `files` now fail when what they guard is taken out; corrupted `KeyChange`
input and an equal `rust-version` in the two manifests are tested.
`SECURITY.md` no longer says fingerprints are compared in variable time, and
`DEVELOPMENT.md` names what `transport` holds. No code is changed.

### ⚠ Changed — the announcer's read calls refuse in a forked copy *(2026-12-16)*

`own_trio`, `should_announce`, `status` and `pending` answer `Io` in another
process than the one the announcer was made in, as the calls that change it
do. They answered from the copy's memory before.

### ⚠ Fixed — an announcer without a password refuses `material.locked` in its directory *(2026-12-16)*

Only an announcer with a password writes that file, so the start is `Io`
naming it and saying that the password setup has changed. It went on with
the anchor when the previous-key file was missing.

### Changed — a locked file that holds no krypto blob is refused before a key is derived *(2026-12-16)*

`check_locked_file`, and `unlock` through it, lets krypto read the header of
the blob without a key. `unlock` answers as before; the answer now comes
before the key is derived from the password.

### Added — the resolver gives the certificate it serves *(2026-12-16)*

`RotatingResolver` has `certificate_der()`, `certificate_pem()` and
`not_after()`, in Python too: the certificate being served now, also after a
rotation, and its expiry for `Announcer::status`. The kind of its key is
`KeyKind::of_certificate` on the DER.

### ⚠ Changed — nettls requires rustls 0.23.49, which picks the key-exchange group by strength *(2026-12-17)*

A server takes, of the groups a client offers and its policy allows,
X25519MLKEM768 first, then secp384r1, then X25519 or secp256r1; a client that
lists a classical group first still ends on the hybrid. With an older rustls
the client's first group decided, so the requirement is raised from 0.23.43
and every build behaves alike. Two nettls ends on the default policy are not
affected.

### Changed — `docs/API.md` checked against the code, and the README names who wrote the code *(2026-12-17)*

For what changed since the last pre-release, one sentence was corrected, the
one on how the key-exchange group is picked, and five things the code has
were added. `README.md` and `docs/Home.md` say that the code is written by
Claude AI (Opus and Fable) and Mistral Vibe. No behaviour changed.

## [0.12.0-rc3] — 2026-12-10

*A third pre-release. A certificate can carry an ML-DSA-65 key, and that is the
default: the TLS 1.3 handshake and the rotation announcement are signed with
the certificate's key, so for an end that has moved neither rests on ECDSA
P-256. A chain on ECDSA P-256 moves there by its ordinary rotations and never
back, and every end must run this version before the first of them. nettls
builds on krypto 0.10.0-rc4. Not everything the independent review of
2026-12-07 pointed out is handled here. The entries marked ⚠ say what can
break a user.*

### ⚠ Changed — nettls builds on krypto 0.10.0-rc4 *(2026-12-10)*

The requirement is exact (`=0.10.0-rc4`), so a program that names krypto's
types must depend on the same version. An envelope within krypto's largest
envelope size but over the limit for the KEM it names is `ProofInvalid`, as
krypto answers it; it was `Envelope`.

### ⚠ Changed — locked memory and the random source are named where an envelope is sealed and a message signed *(2026-12-10)*

krypto tells the two apart, and so does nettls. Memory that cannot be locked
as an envelope's key pair is made or an envelope is sealed is `LockedMemory`,
and a random source that does not answer there is `Random`; both were
`Envelope`. A random source that does not answer as a receipt, a handled
message, an approval or a key change is signed is `Random`; it was `Sign`.

### Changed — the lockfile takes ecdsa 0.17.1 *(2026-12-10)*

`ecdsa` 0.17.0 was yanked from crates.io.

### ⚠ Added — a certificate can carry an ML-DSA-65 key *(2026-12-10)*

`SelfSignedParams` names the kind of key in `key`: `KeyKind::EcdsaP256`, the
default, or `KeyKind::MlDsa65`, pure ML-DSA-65 as RFC 9881 puts it in a
certificate. nettls makes, stores, loads and serves both, and a TLS 1.3
handshake between nettls ends completes with either. An ML-DSA-65 certificate
works in TLS 1.3 only, with a peer that offers ML-DSA-65. A rotation cannot be
announced from one yet. ⚠ A struct literal of `SelfSignedParams` names the new
field.

### Changed — the lockfile takes rcgen 0.14.12 *(2026-12-10)*

From 0.14.10 rcgen makes ML-DSA keys behind the feature nettls already uses.
`base64` 0.23.1 and `pem` 4.0.0 come with it.

### ⚠ Changed — the announcement is signed in the kind of each certificate's key *(2026-12-10)*

A signature in an announcement is ECDSA P-256 or ML-DSA-65, as the certificate
whose key made it: a receiver takes the kind from the certificate it holds,
never from the message. The form `nettls-rotate/v2` is unchanged, and the new
certificate is of either kind. A chain on ECDSA P-256 so reaches ML-DSA-65 by
ordinary rotations: from the third, both signatures are ML-DSA-65.
`mldsa65_public_key`, `verify_mldsa65` and `sign_mldsa65` are new, in Python
too. A signature field is read up to 6618 hex characters; it was 144.

### ⚠ Changed — ML-DSA-65 is the kind of key by default *(2026-12-10)*

`SelfSignedParams::new` and `default`, and with them `mode2_params`, name
ML-DSA-65; `mode1_params`, the certificate users see, names ECDSA P-256. An
announcer whose parameters name no kind makes its next certificate with
ML-DSA-65. Every end must run a nettls that takes ML-DSA-65 before that
rotation: 0.12.0-rc2 refuses the announcement, and 0.11.0 and 0.12.0-rc1
acknowledge it and cannot connect after the switch. ML-DSA-65 works in TLS 1.3
only, with a peer that offers it: a server that browsers reach, a policy that
allows TLS 1.2, and a program that stays on ECDSA P-256 name it with
`.key(KeyKind::EcdsaP256)`.

### Changed — the specification says what rests on ECDSA P-256 now *(2026-12-10)*

`spec/SPEC-rotation.md` 0.3 and `spec/THREAT-MODEL.md` 0.12. With ML-DSA-65
certificates the handshake and the announcement no longer rest on ECDSA P-256.
What still does is named: a chain still on ECDSA P-256, the first step of a
change, and a certificate a program keeps on ECDSA P-256.

### Changed — a handshake refused for the kind of key says so *(2026-12-10)*

When a certificate with an ML-DSA-65 key meets a peer on TLS 1.2, the answer
`NoCommonCipherSuite` reads «no cipher suite in common: the peer offers none
that this end can use with its certificate». It did not name the certificate.

### ⚠ Changed — the previous key is checked against its certificate at start, the same for every kind of key *(2026-12-10)*

The previous-key file carries the certificate of the previous generation
(`cert_pem`), written at the switch. When the file is read, the certificate
must have the fingerprint the file names, and the key must be its key, by the
check the current pair gets; what does not hold is `Proof` naming the file. A
file without the certificate is read without the check, and the next switch
writes it with the certificate. ⚠ nettls 0.12.0-rc2 refuses a file that
carries the certificate; 0.11.0 and 0.12.0-rc1 pass over the field.

### ⚠ Changed — a chain only moves to a newer kind of key *(2026-12-10)*

`KeyKind` is ordered from older to newer, ECDSA P-256 before ML-DSA-65. A
rotation to an older kind than the chain is on is refused: `prepare` answers
`Params` before anything is made or written, and `Announcement::new` and
`verify` answer `ProofInvalid`, so a receiver stores nothing. A program that
stays on ECDSA P-256 names it from the start.

### Added — a temporary call that brings a rotation forward when a peer is on a newer kind of key *(2026-12-10)*

`Announcer::follow_newer_kind(peer, now)`, in Python too. When the certificate
this end holds for a peer has a newer kind of key than its own, its parameters
name a newer kind than it is on, and no rotation of its own is under way, the
next attempt is set to a time within five minutes of `now`. The program's
ordinary loop makes the rotation. The call is temporary help for the change
from ECDSA P-256 to ML-DSA-65 and will be removed in a later version.

### Changed — `docs/API.md` checked against what changed since the last pre-release *(2026-12-10)*

One sentence was made exact and five things the code has were added, among
them that the previous-key file carries the previous certificate, and that
`KeyKind` is ordered in Python too. No behaviour changed.

## [0.12.0-rc2] — 2026-12-09

*A second pre-release, made to test today's code as a whole, end to end, before
0.12.0. Much has changed since the first: nothing is negotiated between nettls
ends (TLS 1.3 and X25519MLKEM768 alone by default), nettls builds on krypto
0.10.0-rc3, the sealed envelope is krypto's HPKE envelope with X-Wing, the
approval, the receipt and the handled message carry krypto's hybrid signature,
one file layer handles every file nettls owns, and `spec/` holds the first
parts of nettls' own specification. This is a test release: an independent
review of 2026-12-07 pointed out things that are not all handled here; they are
taken up after it. The entries marked ⚠ say what can break a user.*

### Changed — both security audits named with the skill they used *(2026-11-22)*

`docs/Reviews.md` said that the MiMo security audit used Cloudflare's
`security-audit` skill. The Gemini security audit used it too, and the
sentence now names both.

### Changed — nettls does not judge the age of a message *(2026-11-22)*

The docs now say it: the time fields are the sender's clock, for logs, and
freshness is the caller's rule. No behaviour changed.

### Changed — fingerprints are compared the same way everywhere *(2026-11-22)*

The rolling path and the message checks compared fingerprints as text. They
now use `krypto::ct_eq`, as the fixed pin does. No behaviour changed.

### ⚠ Changed — a previous-key file from before 0.10.0 is refused at start *(2026-11-22)*

The file with the previous key must say which certificate it belongs to and
when the pair came about. A file without them was accepted; it now gives an
error that says what is missing.

### Changed — CI checks what it downloads, and only reads the repository *(2026-11-22)*

The `cargo-deny` release file is checked against its SHA-256 before it is
unpacked, and both workflows declare `permissions: contents: read`.

### Changed — the test suite is tidied *(2026-11-22)*

66 tests that repeated another test are removed, five weak ones now check
what their names say, and five are added for core behaviour that had none.
No code outside the tests changed.

### Changed — the two ring nodes say what they are *(2026-11-22)*

The Rust ring node now checks what it is given, and the Python one stays as
simple as it was. The top of each file says so, and that both are test tools.
No change to the crate itself.

### Changed — comments and docs say what the code does *(2026-11-22)*

Ten texts that said more, or something else, than the code are corrected,
and the rotation constants now say why they have their values. No code
changed.

### Fixed — an announcement that names one certificate twice is refused *(2026-11-22)*

The previous, current and new certificate of a rotation must be different
ones. A received announcement where two were the same was accepted and left
the receiver out of step. It is now refused, on receipt and when made.

### Fixed — after a restart the server presents the restored certificate *(2026-11-22)*

`Announcer::new` restored the stored chain but left the resolver on the
certificate the caller built it from. It now puts the restored certificate
into the resolver, as a rotation does.

### Fixed — the short status view names no peers *(2026-11-23)*

`Report::summary()` copied the headline, which names peers at three alarms:
a broken trust chain, a peer that does not answer and a rotation alarm. It
now gives those headlines without the names. `Report` itself is unchanged.

### Fixed — the switch installs only the certificate that was announced *(2026-11-23)*

At the switch the new certificate is read back from `new/`. It was installed
without a check; it must now be the one that was announced, or the switch is
refused and the current certificate stays.

### ⚠ Changed — a certificate is read as a certificate where it comes in *(2026-11-23)*

A peer's certificate, the new certificate in an announcement, stored state
and an identity reply are now read as X.509 and refused if they are not.
A loaded certificate with an unreadable name list or a control character
in a name is refused too.

### Changed — the archive file is written safely *(2026-11-23)*

`archive` creates the file for the owner only and writes each record in one
call. `read_archive` skips a line that is not UTF-8 instead of failing, and
its text says that what it returns is not verified.

### Fixed — the Python stream takes over a real socket only *(2026-11-23)*

`Stream.connect` and `Stream.accept` took any object with the right two
methods. They now require a `socket.socket` and raise `TypeError` for
anything else, before the object is asked to hand anything over.

### Fixed — saving the certificate and key cannot leave half a pair *(2026-11-24)*

Both files are written before either is put in place, and an interrupted
save is finished or cleaned up at the next save or load. The errors for a
failed directory sync and for a key that does not belong say what happened.

### Fixed — a key in SEC1 form is repacked in locked memory *(2026-11-24)*

The scalar of an `EC PRIVATE KEY` could be left unwiped when repacking
failed. It now goes straight into krypto's locked memory.

### Fixed — two error texts lose a run of stray spaces *(2026-11-24)*

The errors for an oversized `new_cert_pem` and for a character outside a
component name had a long gap in the middle of the sentence.

### ⚠ Changed — a wildcard name needs two labels after it *(2026-11-24)*

A name for a generated certificate may have a wildcard only as in
`*.example.no`. `*`, `*.` and `*.no` were accepted and are now refused;
`is_valid_san` answers by the same rule.

### ⚠ Changed — an announcement is verified before it is answered, and a repeat gets a second message *(2026-11-24)*

`receive` answered `Known` without verifying. It now verifies first. On
`Known` the receiver sends the receipt and then the new `Handled` message,
which the announcer takes as a receipt.

### ⚠ Changed — every `verify` takes the counterpart it expects *(2026-11-24)*

A genuine message for one peer verified when presented for another. Each
`verify`, and `receive`, now takes the expected name and refuses another.
An operator key `op:<name>` may sign only approvals by `<name>`.

### ⚠ Changed — `acked` takes the receipt and verifies it *(2026-11-24)*

`acked` took a name and trusted the caller to have verified the receipt.
It now takes the receipt and the peer's key and verifies before the peer
is struck; `acked_handled` does the same for a `Handled`.

### Fixed — two copies of a secret are no longer left unwiped *(2026-11-24)*

The Python binding made an extra copy of a secret on its way out and
dropped it unwiped; `bytes` is now made straight from the locked memory.
A key loaded with its certificate is now wiped also when the pair is
refused.

### Fixed — the AEGIS suite checks the length of its key *(2026-11-24)*

A record key that was not 32 bytes made the suite panic. Every record is
now refused with an error that says which length came. rustls gives 32
bytes; if it did not, its sending side would unwrap the error and panic.

### ⚠ Changed — three calls report a poisoned lock *(2026-11-24)*

`RotatingResolver::fingerprint_sha256`, `Announcer::should_announce` and
`Announcer::pending` return `Result`: a poisoned lock is `LockPoisoned`,
where they answered `""`, `false` and `None`. `prepare` stops on it before
it writes anything.

### Changed — the Python binding reports a poisoned lock *(2026-11-25)*

After a panic the binding took the object's lock back into use and went
on. The object now refuses further use with `LockPoisonedError`; `close`
on a `Stream` or a socket from `wrap_socket` releases the socket first.

### Changed — comments name no person, old case number or wish number *(2026-11-25)*

Comments and docs said who decided a thing and pointed to old case and
wish numbers that a reader cannot look up. They now state what holds. The
AEGIS note keeps its date, with its issue and internal case number.

### Fixed — the docs agree with the code *(2026-11-25)*

`docs/API.md` and `docs/Home.md` are corrected and brought up to date
with the code.

### ⚠ Changed — an unknown JSON key is refused *(2026-11-25)*

A key a message or a state file does not know was ignored. It is now
refused, with an error that names it.

### ⚠ Changed — what nettls reads or parses has an upper bound *(2026-11-26)*

Files, PEM and DER, JSON text, signatures, fingerprints, peer names, ALPN
lists and certificate names are refused above a bound, before they are read
or parsed; `docs/API.md` gives each bound. `Schedule::new` and
`Schedule::add_peer` now return a `Result`.

### Changed — nettls writes nothing to stderr *(2026-11-26)*

An `Announcer` made without a password printed a note to stderr. The note
is gone, and `Announcer::keys_locked()` gives the fact instead.

### Fixed — README and SECURITY.md agree with the code *(2026-11-27)*

They now name the AEGIS-256 TLS suite as the one place that calls a
primitive outside krypto, the platform, and the locked memory the tests
need.

### Added — a test that corrupted input does not make the crate panic *(2026-11-28)*

`tests/corrupted_input.rs` corrupts a valid instance of each kind of input
nettls reads and requires that every call returns.

### Changed — the guard between docs/API.md and the code looks both ways *(2026-11-28)*

What the code has must be in the document, and what the document declares
must be in the code.

### Changed — the Python binding denies unsafe code *(2026-11-28)*

`nettls-py` has `#![deny(unsafe_code)]`, with one marked exception: taking
over a socket's descriptor.

### Changed — CI builds the documentation and its examples *(2026-11-28)*

A warning from rustdoc and an example that no longer compiles now fail CI.

### ⚠ Fixed — a time that cannot be calculated with is an error *(2026-11-29)*

An extreme time could make the crate panic, or answer wrongly without a
word. `Schedule::next_retry` and `Schedule::status` now return a `Result`.

### Fixed — a certificate outside its dates is not switched in *(2026-11-29)*

The switch refuses a new certificate that is not valid yet or has expired
by the system clock, and the status report is `Alert` for one in use.

### Changed — the lockfile takes the fixed curve25519-dalek *(2026-11-29)*

`Cargo.lock` moves curve25519-dalek to 5.1.0 (RUSTSEC-2026-0620). No
requirement in `Cargo.toml` changes; a crate that depends on nettls resolves
the version itself.

### ⚠ Changed — a refused value is not repeated in the error *(2026-11-29)*

A value from a peer is checked before it is compared, stored or shown. A
name or fingerprint outside its rule, given to `verify`, `acked` or
`Announcer::new`, is now `Params` at once.

### Added — a switch 14 days after the announcement, when the program chooses it *(2026-11-29)*

`Schedule::set_roll_without_acks(true)` lets the switch go through 14 days
after the announcement was first published, also when receipts are missing.
It is off unless set, and nothing changes for a program that does not set it.

### Fixed — the Python guide says how the switch after 14 days is turned on *(2026-11-30)*

`docs/Python.md` names `Schedule.set_roll_without_acks` and `ROLL_WITHOUT_ACKS_AFTER_S`.

### Changed — the lockfile takes krypto 0.9.1 *(2026-11-30)*

`Cargo.lock` moves krypto to 0.9.1, and the Python tests install krypto-py
0.9.1. The requirement in `Cargo.toml` stays `krypto = "0.9"`.

### Changed — a load error names the directory also when locked memory cannot be had *(2026-11-30)*

A stored identity that `auto` cannot load gives an error that names the
directory for `LockedMemory`, `Params` and `Encode` too.

### Fixed — comments and two documents say what the code does *(2026-12-01)*

Comments in `src/material.rs` and the Python binding, `nettls-py/README.md` and `docs/Usage.md`
are corrected where they said something other than the code.

### Changed — a key is held in locked memory in two more places *(2026-12-01)*

The key in `material.locked` is parsed where it lies, with no copy in ordinary memory, and the
base64 of a key nettls writes is held in a `SecretBuf`. `pem::encode` is unchanged.

### Fixed — a key given in a tuple from Python is wiped as it is taken in *(2026-12-01)*

`Announcement.new` and `OwnMaterial` give the buffer PyO3 made for the key to krypto, which
wipes it. What Python passes and gets is unchanged.

### ⚠ Changed — an identity is refused at reading when the announcement it carries has an invalid form *(2026-12-01)*

Reading an `IdentityJson` (serde, and `loads` in Python) checks its `announcement` as
`Announcement::from_json` does; the error begins with `announcement:`. Signatures are still
`verify`'s.

### ⚠ Changed — `wrap_socket` in Python takes only a `socket.socket` *(2026-12-01)*

Anything else is a `TypeError`, the socket `wrap_socket` itself returns included. `docs/API.md`
also says that `==` on a `ChainState` compares `waiting_for` as the list stands.

### Changed — the previous key is read and written through locked memory also without a password *(2026-12-01)*

`previous-key.json` is read straight into a `SecretBuf` and written straight from one. Reading it
can now fail with `LockedMemory` when no more memory can be locked.

### Fixed — a start finishes a switch that stopped between its two writes *(2026-12-01)*

A start recognises a switch that wrote the previous-key file but not the new pair, checks `new/`
as a switch does, and finishes it; before, every start failed. The gate is not asked.

### ⚠ Changed — a start without the previous-key file serves the certificate in the directory and says it cannot rotate *(2026-12-01)*

`Status` and the status report get the field `previous_key_missing`, and `prepare` refuses with
`Io` while it holds; a pair in the directory that cannot be loaded now fails such a start.
`docs/Usage.md` says what an operator does.

### Changed — the tests run faster, and four overlapping Python tests are gone *(2026-12-02)*

`Cargo.toml` builds `argon2` and `blake2` optimised in development and test builds, as krypto
does for its own. Only nettls's own builds are affected.

### Fixed — the switch signs with the key of the pair it has just checked *(2026-12-02)*

The key a switch installs is the key of the pair it read from `new/`, not the copy taken at
start. A wrong pair in `new/` at a start could leave the announcer signing with the wrong key.

### ⚠ Changed — a damaged previous-key file is refused at start, and `prepare` checks its signing keys first *(2026-12-02)*

A start refuses a previous-key file whose fingerprint or key cannot be used, with `Io` naming the
file. `prepare` refuses with `Sign` before anything is made or written when a signing key is not
ECDSA P-256.

### Fixed — the usage guide says that either way of carrying an announcement works *(2026-12-02)*

`docs/Usage.md` said the peers fetch the announcement. nettls carries nothing: the program sends it
to the peers, or serves it where they ask for it.

### ⚠ Changed — two errors that are not about a peer's certificate no longer give `Chain` *(2026-12-03)*

A previous key that cannot be held in locked memory at a switch gives `LockedMemory`, and an
announcement verified without a current generation gives `Params`. Both gave `Chain` before.

### ⚠ Changed — faults in the announcer's own files and certificate no longer give `Chain` *(2026-12-03)*

A previous-key file, a pair in `new/` or a read-back that cannot be used gives `Io` naming the file
or directory; a previous-key file that cannot be parsed or lacks a field gives `Proof`. `Chain` is
now given only for a peer's announcement or approval that does not fit what the receiver holds.

### ⚠ Changed — a value that is read and breaks its rule gives `Proof`, not `Params` *(2026-12-03)*

A field of an announcement, receipt, handled message, approval or support statement read with
`from_json` or `verify`, and `new_cert_pem` in the pending file, give `Proof` with the same text.
The same value given by the program still gives `Params`.

### ⚠ Changed — a previous-key file with a field that cannot be used gives `Proof` *(2026-12-03)*

A `fingerprint` of the wrong form and a `pkcs8` that is not a usable key gave `Io`. They give
`Proof`, as the other faults in the content of that file do, with the file's path in the text.

### ⚠ Fixed — no error text quotes a key file or a previous-key file *(2026-12-04)*

An error for a PEM or a previous-key file that cannot be read quoted the input, which could be a
private key. It now gives the kind of fault. Two error texts also changed their wording.

### Added — `spec/THREAT-MODEL.md`: the beginning of nettls' own threat model, post-quantum focus *(2026-12-04)*

Actors N1–N6 including the passive network recorder and the CRQC holder; what fingerprint
pinning promises (full handshake-signature verification, no CA chain); what is not promised
against quantum today (X25519-only key exchange with the ring provider, ECDSA P-256
certificates, the X25519-based sealed envelope); and the migration paths (X25519MLKEM768 hybrid
key exchange, HPKE envelope).

### Fixed — `spec/THREAT-MODEL.md` agrees with the code *(2026-12-04)*

The key exchange with the ring provider is X25519, secp256r1 and secp384r1, not X25519 only. The
text also says correctly which keys nettls holds and what one stolen key allows.

### Changed — the crypto provider is aws-lc-rs; TLS 1.3 negotiates the X25519MLKEM768 hybrid first *(2026-12-04)*

rustls is built with `aws_lc_rs` + `prefer-post-quantum` (still `default-features = false`), so
TLS 1.3 offers the X25519MLKEM768 hybrid key exchange (classical X25519 + ML-KEM-768 — secure
while either part holds) before the classical groups, which remain for peers without the
hybrid. rcgen and the dev-only tokio-rustls use the same provider, so `ring` leaves the
dependency tree entirely. The provider-trap rules now run the other way: `ring` must never
arrive — banned in `deny.toml`, and the lockfile test (`our_provider_is_in_cargo_lock`) asserts
aws-lc-rs is present. `spec/THREAT-MODEL.md` is at v0.2. No API or data-format change: pinned
fingerprints and existing certificates keep working; the behaviour change is the negotiated
key-exchange group on TLS 1.3. Build cost: aws-lc-sys compiles C (prebuilt assembly on standard
targets; cmake only where prebuilt bindings are unavailable).

### Changed — the texts around the provider say what holds with aws-lc-rs *(2026-12-05)*

A program that copied the earlier lock-file check, or turned on rustls' `ring`
feature in its own manifest, must turn that around: `ring` is the provider to
keep out, and `deny.toml` is the fence, since `Cargo.lock` still lists the
unbuilt `ring` package. The provider also accepts ECDSA P-521 and ML-DSA keys;
as before, nothing with SHA-1 and no RSA key under 2048 bits. The rustls
failure text and when it appears are corrected, and the README says what
generation 0 is.

### ⚠ Added — a handshake refused for lack of anything in common is named in plain words *(2026-12-05)*

`pin::classify` now names a handshake that failed because the two ends share no
TLS version, key-exchange group or cipher suite: `NoCommonVersion`,
`NoCommonGroup` and `NoCommonCipherSuite` when this end found it,
`ProtocolVersionAlert` and `HandshakeFailureAlert` when the peer refused.
`Rejection` has `Display`, one plain sentence per answer, and in Python that
sentence comes first in the `OSError` message. `Rejection` is now
`#[non_exhaustive]`, so a `match` on it outside the crate needs a `_` arm.

### ⚠ Changed — nothing is negotiated between nettls ends: TLS 1.3 and X25519MLKEM768 alone by default *(2026-12-05)*

Every config nettls builds now allows TLS 1.3 with the X25519MLKEM768 hybrid
and AES-256-GCM, each alone; a peer with only TLS 1.2 or without the hybrid is
refused, and that includes every earlier nettls. A program that needs more,
typically a server that also answers browsers, writes it with
`TransportPolicy::exactly(versions, groups, ciphers)` (`TransportVersion`,
`TransportGroup`; the same in Python) and passes it to a `*_with` builder; a
policy that cannot work is refused when it is made. `spec/THREAT-MODEL.md` is
at 0.3.

### ⚠ Changed — one file layer handles every file nettls owns *(2026-12-05)*

All reading, writing and removing of nettls' own files goes through one module,
with the goal written in `spec/SPEC-files.md`: a file that is a link or not a
regular file is refused (files the caller points at may still be links),
leftovers from an interrupted write are settled at start, a directory that
vanished is reported and not made again, and what a start repaired is listed
by the new `TlsMaterial::repaired()` and `Announcer::repaired()`. An `Io` error
now begins «could not use {path}: …», a key that cannot be loaded is `Pem` and
no longer `KeyMismatch`, an oversized locked file is `Io` and no longer
`Envelope`, and a leftover `key.tmp` that an interrupted save cannot explain
stops the start and is left untouched. No file format, name or mode changes: a
directory written by an earlier nettls is read as before.

### ⚠ Fixed — an announcer shared between threads, and start-up errors that advised the wrong thing *(2026-12-05)*

The operations of one `Announcer` now run one at a time: two threads switching
at once could destroy the previous key or leave a certificate with the wrong
key. A failure to load the pair in `new/` at start keeps its own class and
text, and says that the promise stands unless the pair is missing or damaged;
before, every such failure advised an operator to clean up. A start removes
what nettls wrote in a `new/` that no promise names and lists it in
`repaired()`, a file the caller points at must lead to a regular file, and
memory that cannot be had while unlocking is `LockedMemory`, not `Envelope`.

### ⚠ Changed — one announcer per directory *(2026-12-05)*

An `Announcer` now holds its directory for as long as it lives: a second one on
the same directory, in the same process or in another, is refused with `Io`
before it reads or changes anything. A program that makes a new announcer on a
directory must let the old one go first, and a copy of the process made by
forking must not use the announcer. The hold is a lock on the directory itself:
no file is added, and it ends with the process.

### ⚠ Changed — nettls builds on krypto 0.10.0-rc2 *(2026-12-05)*

The requirement is exact (`=0.10.0-rc2`) while krypto is a release candidate,
so a program that names krypto's types must depend on the same version.
Nothing new in it is used yet: the envelope and the signed messages are as
before, and files written with krypto 0.9.1 open unchanged. krypto marks the
Ed25519 and ECDSA P-256 functions that nettls signs with as deprecated; nettls
keeps using them until its signed messages move to krypto's hybrid signature.

### ⚠ Changed — the sealed envelope is krypto's HPKE envelope with X-Wing *(2026-12-05)*

`envelope::seal` and `open` use krypto's HPKE envelope with X-Wing (X25519 with
ML-KEM-768) and AES-256-GCM, so what is sealed holds against a recorded
envelope and a later quantum computer. A recipient's public key is 1216 bytes
(was 32), and an envelope is 1147 bytes longer than its content.
`RecipientKey::from_bytes` takes the private and the public key, `public()`
returns the bytes, and `seal_with` takes a `krypto::hpke::Kem` in place of an
`Alg`: an X25519 key is used only where the caller names it. An envelope sealed
by an earlier nettls is refused with `Envelope` and must be sealed again.

### ⚠ Changed — the approval, the receipt and the handled message are signed with krypto's hybrid signature *(2026-12-06)*

The three messages signed with keys the caller holds use ML-DSA-65 with
Ed25519 and have new versions: `nettls-approve/v2`, `nettls-rotate-ack/v3` and
`nettls-rotate-handled/v2`. The constants and functions in `canonical` are
renamed with them, and the parameter in Python is `signing_key`. A signing key
is 64 bytes and is made new with krypto, a pinned key is 1984 bytes and a
signature 6746 characters of hex, and every node of a relation must move at
once. The announcement and the support statement are still signed with ECDSA
P-256, with the certificate's key.

### Added — `spec/SPEC-rotation.md`; `docs/API.md` and `docs/Usage.md` corrected *(2026-12-06)*

`spec/SPEC-rotation.md` says how a certificate is replaced and the identity
kept: the parties, generation 0, the messages and what each proves, the rules
and the times. `docs/API.md` says `Encode`, not `Proof`, for a promise that
cannot be serialized, and explains `attempt_at` in `Schedule::new`.
`docs/Usage.md` says what nettls reports when an announcement or a certificate
is refused, and that starting the relation again is the program's and the
operator's step.

### ⚠ Changed — the approval, the receipt and the handled message read their earlier form again *(2026-12-06)*

A message in the form before the hybrid signature (`nettls-approve/v1`,
`nettls-rotate-ack/v2`, `nettls-rotate-handled/v1`, signed with Ed25519) is
read and verified where the key the program holds for its sender is an Ed25519
key. It is refused where that key is a hybrid key, and a hybrid message is
refused against an Ed25519 key. `new` writes the newest form, `new_with` with
`signature::SignatureKind::Ed25519` writes the earlier one, and `kind()` says
which form a message has, so a node need not move at the same time as its
peers.

### Added — a key change, in which the old signing key vouches for the new one *(2026-12-06)*

`keychange::KeyChange` (`nettls-keychange/v1`) is signed by the key a program
holds for a service or an operator and by the new key, and `verify` gives the
new public key back for the program to store. It is optional: the operator can
always hand out the new key instead. The new key is always a hybrid key, and a
change is as strong as the old key.

### ⚠ Changed — the sealed envelope opens nettls' own earlier form again *(2026-12-06)*

`envelope::open` opens an envelope in the form nettls made before the HPKE
envelope (magic `NETENV`), with the X25519 key it was sealed to; an X-Wing key
is refused with `Envelope`. `seal` and `seal_with` make krypto's HPKE envelope
only.

### Changed — `spec/SPEC-rotation.md` says how a format or a key kind changes *(2026-12-06)*

nettls reads the form before the newest and writes the newest, staying on the
old is a stated choice, and what is accepted from a peer follows the key the
program holds for it. `spec/THREAT-MODEL.md` says what that means while a
program holds an Ed25519 key for a peer or an operator.

### Changed — `spec/THREAT-MODEL.md` on moving to a hybrid signing key *(2026-12-06)*

The threat model said which keys a hybrid key may be made from. It now says
what nettls does: a program brings the new key to its peers by the operator's
hand, or by a key change in which the old key vouches for the new one.

### ⚠ Changed — `status::Report::collect` returns a `Result` and bounds what it takes *(2026-12-06)*

`Report::collect` refuses with `Params` more than 1024 peers, more than 1024
names waited for, a peer name that is not 1 to 64 characters without control
characters, a name waited for that is not a component name, and a fingerprint
that is not 64 lowercase hex characters; in Python it raises `ParamsError`. The
messages of `Status`, `ModeCheck`, `ClockDrift` and `Deviation` keep their
form: a name outside that rule is shown by its length, a waiting list over
1024 by its count, and a detail over 1024 characters is cut and says so.
`Report::summary` goes by the headline alone, so a report whose peers were
changed after `collect` cannot put a peer's name into the general view.

### ⚠ Changed — nettls builds on krypto 0.10.0-rc3 *(2026-12-06)*

The requirement is exact (`=0.10.0-rc3`), so a program that names krypto's
types must depend on the same version. Nothing new in it is used yet, and no
format, limit or error of krypto that nettls rests on has changed: files,
envelopes and messages written with krypto 0.10.0-rc2 are read as before.

### Changed — four secrets are built in place in locked memory *(2026-12-06)*

With `SecretBuf::fill_with`, which krypto has from 0.10.0-rc3, the copy of a
key at a switch, the cleartext an `Announcer` locks with its password, the
JSON of its previous-key file and the key material of an envelope in the
earlier form are built in locked memory, where they were assembled in an
ordinary buffer and then moved there. What is written to disk is the same
bytes as before. The `Io` error for a buffer that could not be reserved for
the two announcer files is gone with that buffer.

### Added — a recipient key from its private key alone *(2026-12-06)*

`envelope::RecipientKey::from_private` and `from_private_with`, in Rust and in
Python, build the key from the private key, and krypto computes the public
key, so a program can store the private key alone. `from_bytes` and
`from_bytes_with` keep their form and still refuse a public key that does not
belong to the private one; they now compare the two instead of sealing and
opening a probe. The private key does not say which KEM it is for: a program
that stores it alone stores that too, or uses the default throughout.

### ⚠ Fixed — the status report takes expiry from the certificate alone *(2026-12-06)*

`status::Report::collect` said "certificate expired" when the announcer status
it was given had `seconds_until_stop` at 0 or below, whatever the certificate
said. The level and the headline now come from the certificate and `now`
alone, and the countdown is shown as given. The report counts a certificate
as expired from the first second after `not_after`, as the rest of the crate
does, and one day reads "1 day".

### Added — ready-made transport policies for a server that browsers reach *(2026-12-06)*

`TransportPolicy::browsers(BrowserSupport)`, in Rust and in Python, gives one of
three policies to hand to `server_config_with`: `Strict`, `Normal` or `Legacy`.
`docs/Usage.md` lists what each allows. The default between two nettls ends is
unchanged, and `TransportPolicy::exactly` still states any other list.

### ⚠ Deprecated — the signed support statement is retired *(2026-12-06)*

nettls does not negotiate an algorithm between its ends: the program chooses it.
`capability::SupportStatement::signed`, `verify` and `capability::choose` return
`TlsError::Negotiation` (`NegotiationError` in Python), whose message carries no
prefix, and are marked deprecated with the module and its helpers. No code is
removed.

### ⚠ Changed — Python: the socket form of `SSLContext` refuses an end without `close_notify` *(2026-12-06)*

A connection from `nettls_py.sslcontext.SSLContext.wrap_socket` that ends without
`close_notify` gives `ssl.SSLEOFError` where it read as a clean end, so synchronous
httpx gives `httpx.ReadError` for a response cut that way. The new property
`context.suppress_ragged_eofs = True` chooses the lenient reading, a value that is
not `True` or `False` is refused, and `wrap_bio` is unchanged.

### Added — a named answer for a handshake signature that does not verify *(2026-12-06)*

`pin::classify` answers `Rejection::BadHandshakeSignature`, where it answered
`Other`, when a peer's handshake signature does not verify against the key in the
certificate it showed, as with a server that shows a pinned certificate without
holding its key. In Python it is `HandshakeSignatureError`. Such a handshake was
refused before as well.

### ⚠ Fixed — a peer added after the announcement is waited for *(2026-12-07)*

An announcer that starts with a rotation pending waits for every peer on the
program's list that has not answered, also one added after the announcement, and
that peer is given the same announcement. `pending-rotation.json` gets the field
`answered`; a file without it is read as before. `prepare` writes the file before
the announcement can be read, and `Pending.new_pkcs8` is marked deprecated.

### Changed — the lockfile takes the fixed serde_json *(2026-12-07)*

`Cargo.lock` moves serde_json to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650).
No requirement in `Cargo.toml` changes; a crate that depends on nettls resolves
the version itself.

### Fixed — an announcer's start leaves a directory made after its first look, and names a promise it cannot read *(2026-12-07)*

A start that finds no directory reads and changes nothing there. After an
interrupted switch, a promise file that cannot be read is the error, with its
path, where the start named another cause. The error for a temporary key file
nettls cannot explain says that it may be the only copy of a key. CI runs the
tests that rest on file permissions as a user that is not root.

### ⚠ Fixed — Python: a blocking read does not stop the other threads, and a refusal says what it is *(2026-12-07)*

`Stream.peer_fingerprint`, `peer_certificate`, `alpn_protocol` and `repr` return
at once while another thread reads, and `roll_if_ready_gated` holds the GIL only
around the gate. The messages of `UntrustedPeerError`, `CertificateExpiredError`
and `CertificateNotYetValidError` give nettls' sentence before rustls' text.
`Stream` takes a socket over through CPython's own `detach`, not a subclass's.

### Fixed — a poisoned trust lock is not reported as an untrusted peer, and an announced key is checked against the curve *(2026-12-07)*

A handshake refused because the lock around the trust state is poisoned says so,
and `pin::classify` does not answer `Untrusted` for it. The key in an announced
certificate must be a point on P-256 where the certificate is read. A stored
key-change message is added to the test vectors.

### Fixed — an envelope that cannot get locked memory says so *(2026-12-07)*

Opening an envelope in the earlier form gives `LockedMemory`, where it gave
`Envelope`, when locked memory cannot be had for the key it derives. `seal_with`
and `lock_with` check the size bound before they copy the plaintext.
`src/secret.rs` also names the PEM reader's buffer and the secrets of a TLS
connection among the places where key material is outside locked memory.

### ⚠ Fixed — what goes out is checked, and a transport that ends in a handshake is an error *(2026-12-07)*

`Announcement::new` refuses a certificate whose key is not a point on P-256, as
`verify` does. In Python, `TlsConnection.receive_eof` raises `ConnectionResetError`
when the transport ends before the handshake is done, and the connection refuses
to read or write after it. The lockbox refuses an input over the bound before it
takes the password; `lockbox::check_plaintext` and `check_locked_file` are new.

### ⚠ Fixed — Python: the `wrap_bio` object says when the connection is dead or closed *(2026-12-08)*

On the object from `SSLContext.wrap_bio`, `write` raises where it returned a byte
count: after the transport ended in the handshake, after a reported end without
`close_notify`, and after `unwrap`. A failure is raised again by `do_handshake`,
`read`, `write`, `pending` and `unwrap`; `unwrap` sends nothing on a dead
connection and is refused during a handshake. After the handshake `write` still
does not read the incoming data.

### ⚠ Changed — a free-text name holds Latin letters, ASCII digits, spaces and ASCII punctuation *(2026-12-08)*

`approved_by` and `key_id` in an approval, the owner of a key change given by key id,
and a peer's name in the status report hold 1 to 64 characters: Latin letters with
case (`A`–`Z`, `a`–`z`, U+00C0–U+024F and U+1E00–U+1EFF, which leaves out the signs
U+00D7 and U+00F7 and the five letters without case, U+01BB and U+01C0–U+01C3), ASCII
digits, the space (not first or last) and printable ASCII punctuation. Everything else
is refused, among it characters that turn the writing direction, characters without
width and letters of other scripts. An approval or a key change already signed with
such a name is refused when it is read.

### Fixed — `docs/API.md`: thirteen statements say what the code does *(2026-12-08)*

Every statement in the document was held against the code. Among the corrections: a
symbolic link where a temp file goes is removed, not refused; an error about locked
memory from a locked file does not get the path added; `ReusedExpired` also covers a
certificate that is not yet valid; the old key of a key change may be of either kind;
and `Announcer::prepare` creates `new/`.

### Changed — `docs/API.md` says what the public code does *(2026-12-08)*

The public surface of the code was held against the document, and 82 statements the
code carries were added. Among them: the headlines of the status report in their
order, each with its level; the forms of `Status::message`, and that the countdown
stops at zero; the format of a locked file; the order of the lines in the signed
strings; that a generated certificate lives the days asked for and one hour; and that
the resolver given to `Announcer.new` in Python is shared, not copied.

### Fixed — Python: a panic in rustls while it reads the peer's bytes is an ordinary error *(2026-12-08)*

rustls 0.23.46 stops on an internal check when bytes it cannot open or read as a record
arrive after the connection's own close_notify. The check is in rustls, exists only in
builds with debug assertions, and was not fixed in any released rustls on this date; a
release build, such as the published wheel, does not have it. nettls-py now catches a
panic in the calls where rustls takes in and opens the peer's bytes: `TlsConnection`,
the `sslcontext` objects and `Stream` raise an ordinary error (`OSError`,
`ssl.SSLError`), the connection is dead after it, and its lock is not poisoned. Before,
a program in such a build met `PanicException`, and `LockPoisonedError` from every
later call.

### Fixed — small texts say what the code does *(2026-12-08)*

A hidden name of one byte reads `1 byte`. Four code comments and one docstring are
corrected.

### ⚠ Changed — a certificate text in a message is one certificate block and nothing else *(2026-12-08)*

An announcement and an identity refuse, with `Pem`, a certificate text that holds another
PEM block or text outside the block, when the message is made and when it is read.
`der_from_pem`, `fingerprint_from_pem` and `Generation::from_pem` follow the same rule.

### Fixed — Python: a write after the connection's own close_notify raises *(2026-12-08)*

`TlsConnection.write` raised nothing and put a data record on the wire that the peer
dropped. It now raises `BrokenPipeError`; the socket form raises `ssl.SSLError` for a
send after its own `close()`.

### ⚠ Changed — a server sends no session tickets unless the policy is one for browsers *(2026-12-08)*

A server config offers no session resumption: nettls clients never resume, and the
unread tickets made a client's `close` reset the connection. A policy from
`TransportPolicy::browsers` keeps resumption, and no longer compares equal to a policy
with the same lists made another way.

### Changed — the threat model names the reader of the announcer's directory *(2026-12-09)*

`spec/THREAT-MODEL.md` says that whoever can read the announcer's directory holds the
previous, the current and the next key at once, and that the two-signature rule does
not guard against that.

### Changed — the lockfile takes serde 1.0.230 *(2026-12-09)*

`serde`, `serde_core` and `serde_derive` 1.0.229 were yanked from crates.io.

### Changed — two reviews added to `docs/Reviews.md` *(2026-12-09)*

The Gemini 4 review of 2026-12-07 and the second opinion on it are in the list.

### Changed — `docs/API.md` checked against the code in both directions *(2026-12-09)*

Nothing in the file had to go. Fourteen things the code has were added, among
them that `Receipt::verify`, `Handled::verify` and `Schedule::acked` do not
compare a message's `announcer` with anything: a program that calls them
directly does. No behaviour changed.

## [0.12.0-rc1] — 2026-11-21

*A pre-release, made to test two new things in real use before 0.12.0. Python
libraries that take an `ssl.SSLContext`, such as uvicorn and httpx, can use
nettls's TLS, so HTTP in Python can run on it. And nettls builds on krypto 0.9:
functions that encode return a `Result`, and errors name what krypto refused.
The repository also has a `DEVELOPMENT.md`, a code of conduct, the third-party
licenses and a list of the reviews. The entries marked ⚠ say what can break a
user.*

### Added — an `ssl.SSLContext` for Python libraries *(2026-11-16)*

Since 0.11.0 the TLS in Python is rustls, and a `ClientConfig` or `ServerConfig`
could only be used by `nettls_py.stream.Stream`. Libraries that take an
`ssl.SSLContext`, such as asyncio, uvicorn and httpx, had no way to use them.
`nettls_py.sslcontext.SSLContext(config)` is an `ssl.SSLContext` whose
connections are rustls, with the config's decisions: the pin or `Trust`, and
the certificate a `RotatingResolver` shows. A refused certificate is
`ssl.SSLCertVerificationError` and the nettls exception at once.

In front of an HTTP/1.1 server, make the server config with
`server_config_with_alpn([b"http/1.1"])`: the default offers `h2` first.
Methods that would configure OpenSSL, such as `load_cert_chain`, raise
`ValueError`. See `docs/Python.md`.

### Added — `TlsConnection`, a connection without a socket *(2026-11-16)*

`nettls_py.stream.TlsConnection` is the rustls connection with no socket: the
caller moves the ciphertext (`receive`, `take_outgoing`) and the plaintext
(`read`, `write`). The context above is built on it.

### Changed — `nettls-py` holds Python code *(2026-11-16)*

The package now has Python modules beside the compiled one. Existing imports
are unchanged. The tests use uvicorn and httpx, pinned in
`nettls-py/requirements-ci.txt`; the package itself still depends on nothing.
The packages uvicorn and httpx pull in are pinned too: anyio, certifi, click,
h11, httpcore, idna and typing_extensions. `nettls-py/pyproject.toml` now
names the Python source directory (`python-source = "python"`) and keeps
`__pycache__` and `.pyc` files out of the wheel and the sdist.

### Changed — krypto 0.8.1 in the lock file *(2026-11-16)*

`Cargo.lock` moves from krypto 0.8.0 to 0.8.1. The requirement is still
`krypto = "0.8"`. The Python tests take `krypto-py` 0.8.1, pinned in
`nettls-py/requirements-ci.txt`.

### Changed — the supported version in `SECURITY.md` *(2026-11-16)*

The table of supported versions now names 0.12.x, and versions below 0.12 get
no fixes.

### Fixed — `docs/API.md` agrees with the code *(2026-11-16)*

The document was compared with the code in both directions. `next_retry` and
`alarm` are shown under `Schedule`, where they are, not under `Status`. The
envelope and lock errors name each variant the code returns: `Params`,
`ProofInvalid`, `Random` and `LockedMemory` besides `Envelope`. The GIL row
names the calls that release it, `Stream.read` raises `OSError` at an end
without `close_notify`, and the context's ALPN rule says that a list given
with `set_alpn_protocols` replaces the config's own. Signatures, defaults and
field types that were missing are now given.

### Changed — why the private AEGIS-256 code point stays, stated in `src/aegis.rs` *(2026-11-16)*

The comment now names the public suite, `TLS_AEGIS_256_SHA512` (`0x1306`,
from `draft-denis-tls-aegis`), and the three ways this one differs: code
point, hash and IV. It says that rustls 0.23 has a 12-byte IV, so the public
suite cannot be built yet, and that the public number on this construction
would make it fail against the real suite and against a later nettls. No
code changed.

### Fixed — the AEGIS reminder test notices a changed IV type *(2026-11-16)*

The test `the_deviation_still_has_its_reason` checked only `NONCE_LEN == 12`.
rustls's development line keeps that constant but makes `Iv` a buffer with a
length, up to `Iv::MAX_LEN`, so a longer IV would have passed unnoticed. The
test now also checks that `Iv` is exactly a 12-byte array.

### ⚠ Changed — krypto 0.9 *(2026-11-21)*

nettls requires `krypto = "0.9"`. A caller that names `krypto::SecretBuf`,
`krypto::SecretString` or `krypto::Alg` must depend on krypto 0.9 too.

### ⚠ Changed — functions that encode return a `Result` *(2026-11-21)*

Encoding can fail in krypto 0.9, so `pem::encode`, `cert_fingerprint_sha256`,
`Generation::from_der`, `IdentityJson::new` and the three `to_json` return
`Result`. The error is the new `TlsError::Encode`, `EncodeError` in Python.

### Changed — tests, example and internal names in English *(2026-11-21)*

The Python tests, the Rust tests, `examples/ringnode.rs` and private names in
`src/` had Norwegian words, and are English now. No public name, stored value
or message is changed.

### Fixed — errors name what krypto refused *(2026-11-21)*

An input over krypto's limits, or locked memory that could not be had, gave an
error naming another cause, such as a wrong password. It is now `Params` for a
password or secret that is too large, `Envelope` for a locked file or envelope
that is too long, and `LockedMemory` when the content cannot be held.

### Fixed — more errors name the real cause *(2026-11-21)*

A locked file or envelope that krypto refuses as malformed, or as too large
after opening, is `Envelope`, not `ProofInvalid`. A password over krypto's limit
is `Params` before anything is locked or read, also in `Announcer::new`. The
text of `Random` no longer names the operating system.

### Added — `DEVELOPMENT.md`, a code of conduct and the third-party licenses *(2026-11-21)*

`DEVELOPMENT.md` says how the code is laid out and which rules a change follows,
with the test that guards each. `THIRD_PARTY_LICENSES.md` lists the crates and
Python packages nettls builds on, held to `Cargo.lock` by a test. A test now
holds the version in `nettls-py/Cargo.toml` to the crate's.

### Changed — the reviews are listed in `docs/Reviews.md` *(2026-11-21)*

The README and `docs/Home.md` name the models that have reviewed nettls; the
dates, versions and kinds are in `docs/Reviews.md`.

## [0.11.0] — Python runs the Rust code

### Changed — Python uses the Rust code, through `nettls-py` *(2026-11-06)*

The Python twin, `python/nettls.py`, is gone. Python now runs this crate through
PyO3: `nettls-py` (module `nettls_py`) has the same modules, names and types, and
its TLS is rustls. There is one implementation to maintain. A test holds the
Python API to the Rust API, and CI builds the module and runs the Python tests
against it; the parity test and the cross-test went with the twin. See
`docs/Python.md`.

### Changed — two parameters *(2026-11-06)*

The `require_*` checks in `canonical` take `field: &str` instead of
`&'static str`, so a name from Python fits. The second parameter of
`Receipt::verify` is now called `expected_new_fp`. No call changes.

### Fixed — the expiry colour in the status report *(2026-11-08)*

`Report::collect` warned at 30 days left, so a mode 2 certificate, which lives
30 days, was amber from its first hour and the report was never green. It now
warns once half the certificate's lifetime has passed, whatever the lifetime,
and is red from the last day before expiry and after it. Everything counts from
`now`; the report no longer reads the clock. `days_until_expiry` rounds down, so
it is negative from the first second after expiry instead of 0 for the first
day.

### Fixed — errors name what failed *(2026-11-08)*

New `TlsError` variants `Envelope`, `LockedMemory`, `Random` and `LockPoisoned`
replace `Pem`, `Generate`, `Sign`, `Rustls` and `Chain` where those named the
wrong cause. Python has a matching exception for each.

### Fixed — the envelope text *(2026-11-08)*

It said a man in the middle could not swap an envelope. The envelope has no
sender, and the text now says so.

### Changed — clients stop at an expired certificate *(2026-11-08)*

The pinned client and `Trust` refuse a certificate that is expired or not yet
valid, with rustls' error carrying the dates. `Expiry::Ignore`, a new last
argument of the `_with` forms, turns this off. `pin::classify` tells untrusted
from expired; Python raises `UntrustedPeerError`, `CertificateExpiredError` or
`CertificateNotYetValidError`. `TlsError::NotValidNow`, which nothing produced,
is gone.

### Added — a peer that does not answer *(2026-11-08)*

`PeerState::Unreachable`, set with `PeerReport::unreachable`, makes the status
report red with "no answer from <names>". `PeerState` is now `#[non_exhaustive]`:
a `match` on it outside the crate needs a `_` arm, and later states change
nothing for anyone.

### Added — a client for enrollment *(2026-11-08)*

`unverified_client_config` and `unverified_client_config_with` accept any
server certificate, so a peer nobody has approved can be looked at, but still
require the handshake signature, so a copied certificate does not get through.
Python has both, and `Stream.peer_certificate()` gives the certificate. The
home-made verifier in `examples/ringnode.rs` and the `ssl` workaround in
Python are gone.

### Fixed — no cleartext key on disk in password mode *(2026-11-08)*

With a password, `Announcer` wrote the private key in cleartext to a staging
directory, `.tmp-material`, before locking it, and a crash could leave it there.
The key is now built and locked in memory, and only the locked file is written.
A staging directory left by an earlier version is removed at start. The locked
file is the same as before.

### Fixed — the trust-failure message *(2026-11-08)*

`Deviation::message` cut the observed value after 16 bytes, so a multi-byte
character there made it panic; it now cuts after 16 characters. It also said the
connection "now stands in mode 1", but nettls switches no mode itself; it now
says the connection must go back to mode 1.

### Fixed — a delete that fails is reported *(2026-11-08)*

With nothing pending, `save_pending` removed an old pending-rotation file and
ignored a failure. It now returns an error naming the file and what a leftover
would do. A branch for the previous key that did the same was never reached and
is gone.

### Added — adding and removing a peer while running *(2026-11-08)*

`Announcer::add_peer` and `remove_peer` change who must ack and save the promise
at once, so a decommissioned peer no longer blocks every rotation. After a
restart, `Schedule::restore_announced` waits only for peers in the list the
consumer gives, so a peer taken out of that list is not waited for either.
Python has both methods.

### Removed — the test helpers for the Python twin *(2026-11-08)*

`pkcs8_for_test`, `pem_encode_for_test` and `fingerprint_for_test` are gone: they
were hidden, made for the cross-test against the Python twin, and nothing used
them. Use `TlsMaterial::anchor_pkcs8`, `pem::encode` and
`cert_fingerprint_sha256`. Two doc comments in the wrong place are fixed.

## [0.10.0] — krypto 0.8, and fixes for the reported bugs

### Changed — krypto 0.8 *(2026-11-03)*

nettls builds against krypto 0.8 (`krypto = "0.8"`), the line on the new
RustCrypto generation: p256 0.14, sha2 0.11, ed25519-dalek and x25519-dalek 3,
getrandom 0.4. Every krypto item nettls uses keeps its signature, so no code in
nettls changes. The krypto types in nettls's API (`SecretBuf`, `SecretString`,
`Alg`) are krypto 0.8's, so a crate that hands them to nettls uses krypto 0.8 too.
crypto-bigint 0.5.5 leaves the lockfile with p256 0.13, and `deny.toml` no longer
ignores RUSTSEC-2026-0387.

### Changed — CI runs the tests under a real memlock limit *(2026-11-03)*

In krypto 0.8 each secret holds at least one whole locked page, and the test
suite, running its tests in parallel, locks a little over 100 KiB at its peak. The
test job in both CI files runs in a container with a memlock limit of 1 MiB. The
GitHub file set no limit before, and the Gitea file used the runner's default.

### Fixed — key files are private from the first byte *(2026-11-03)*

Files are created 0600 and only if nothing is there; a leftover temp file or a
symlink is removed first. The temp file is removed on error, the directory is
synced after the rename, and key directories are created 0700.

### Fixed — `next` is promoted only after the key is proven *(2026-11-03)*

`Trust` promoted `next` as soon as the peer presented it. It now waits until the
handshake signature holds, so the public `next` without its key changes nothing.

### Changed — `auto` makes a new identity only when there is none *(2026-11-05)*

A stored identity that cannot be loaded (unreadable, corrupt, a key that does not
match, or one file missing) is now an error that names the directory, and the
files are left untouched. Before, `auto` replaced it with a new one and the
fingerprint changed silently. `save_pem` locks the key in memory before writing
`cert.pem`, so a failure there no longer leaves a new certificate with the old key.

### Fixed — a rotation survives a restart and a failed write *(2026-11-05)*

`prepare` and `acked` save the promise themselves, so a restart resumes it. A
switch writes the new pair and reads it back before anything in memory moves:
a failed write changes nothing, and the next call tries again. The promise is
removed once the switch is done. At start, the stored chain is checked against
the material, and the 24-hour cap holds across the restart. The Python twin
stores the waiting list and both times in its state.

## [0.9.2] — 2026-11-03

No functional change. Not one public signature moved; the crate is brought onto
the newest Rust.

### Changed — Rust 1.99.1 and edition 2024

`rust-version` is 1.99.1, the newest stable Rust, and the crate is written in
edition 2024. Building nettls now needs Rust 1.99.1 or newer. The old value, 1.75,
no longer held: the locked `time` 0.3.55 needs 1.88, and krypto from 0.7.2 needs
1.89. Edition 2024 reserves `gen` as a keyword, so two test helpers that carried
the name are renamed; nothing public changes. The code is formatted in the 2024
style, and `Cargo.lock` is written in format version 4. With the new
`rust-version`, clippy asks for what that Rust offers: nested `if let` become let
chains, and a fixed-size `chunks_exact` becomes `as_chunks`. Behaviour is unchanged.

### Added — CI builds with the Rust named in `rust-version`

Both CI files gain a job that reads `rust-version` from `Cargo.toml`, installs
exactly that Rust and builds every target with it. The other jobs run on the
newest stable Rust, so nothing checked the promise before.

## [0.9.1] — 2026-10-07

No functional change. Not one public signature moved; the round is about what
someone who builds or downloads the crate meets.

### Changed — `krypto` comes from crates.io, and only from there

The manifest named krypto by a path to a sibling checkout, and both CI files
stripped that path again before building. The dependency is now `krypto = "0.7"`,
as published: no build depends on a local checkout, CI builds the tree exactly as
it is checked out — so `cargo package` runs without `--allow-dirty` — and the
cross-test bridge copies nettls's own dependency line instead of guessing where
krypto lives. Building against a local krypto checkout is a command-line patch,
shown next to the dependency in `Cargo.toml`.

### Changed — CI configuration is no longer packaged

`exclude` keeps `.gitea/` and `.github/` out of the published crate, and
`publish = ["crates-io"]` refuses any other destination.

### Fixed — stale words about a private registry

`repository` pointed at `…/NetTLS`; the repository is `nettls`. Comments in
`Cargo.toml`, `deny.toml` and both CI files still described a private registry
the crate no longer uses, and one of them named an internal document.

### Changed — the lockfile takes the fixed rustls, rustls-webpki and tokio

`Cargo.lock` moves rustls to 0.23.46 (RUSTSEC-2026-0346, RUSTSEC-2026-0347,
RUSTSEC-2026-0348, RUSTSEC-2026-0349), rustls-webpki to 0.103.16 (RUSTSEC-2026-0382)
and tokio, which only the tests use, to 1.54.1 (RUSTSEC-2026-0386). No requirement in
`Cargo.toml` changes; a crate that depends on nettls resolves these versions itself.
`deny.toml` ignores RUSTSEC-2026-0387: crypto-bigint 0.5.5 arrives only through
krypto 0.7.0, and the fix is krypto's move to p256 0.14.

## [0.9.0] — 2026-09-21 (the repository starts over)

### Note — the history starts here, on purpose

The repository this crate lived in was cleaned out and started fresh at this version. The
earlier commits were written while a larger private system was being built, and they describe
it: sibling services, internal documents, decisions that belong to that system rather than to
this crate. 128 of them also carried an author identity that is no longer the right one, and
their messages were largely in a language this crate stopped using at 0.7.0. Carrying them
along would have mixed design for other things into a crate meant to stand on its own.

What each release changed is in this file. The code is what it was — the tree at 0.9.0 is the
tree that was there at 0.8.6, minus nothing. Only the commit history was left behind, and the
untouched original is archived where the people who need it can reach it.

### Added — the crate declares itself to a registry

`keywords` and `categories` in the manifest, and `repository` now points somewhere the outside
world can actually reach.

### Fixed — the description promised something removed in 0.8.2

It advertised "sliding pinning (a continuity chain with rotation proofs)". The rotation proofs
went with the §5 model, and the words appear nowhere else in the crate — not in the code, not in
the docs, not in the README, which has described the §6 protocol correctly all along. The
description is the first thing a reader sees on a registry, and it was the last place still
saying the old thing.

## [0.8.6] — 2026-09-21 (prepared for release outside this project)

No functional change. Not one public signature moved; the whole round is about what a reader
outside meets when they open the crate.

### Changed — the crate no longer names what it was built for

Doc comments, test data and test names identified the services around this crate, the internal
documents that held a rule, and the deployment it ran in. None of that reaches someone who has
never seen any of it, so the names are out and the meaning stays: a sender seals, a recipient
opens, a consuming service keeps the state. Test fixtures use role names — `gateway`, `service`,
`portal`, `operator` — and both vector files are regenerated rather than edited, because the
names sit inside the signed canonical bytes.

What is *not* removed is where the crate came from. It was built for an application where two
services both needed HTTPS and an operator's device password passed through both, and it has run
there ever since. That belongs in the README, and it is there.

### Added — `SECURITY.md`, `CONTRIBUTING.md`, and SPDX identifiers

A security policy that says what a report must contain, that an AI-assisted finding must be
checked by a person before it is sent, and that a flaw in rustls, rcgen, x509-parser or `krypto`
belongs upstream — but say that it exists. Contribution terms: reports are what is wanted, code
is accepted only under the crate's own licence. And `SPDX-License-Identifier: MIT OR Apache-2.0`
as the first line of all 46 source files.

### Changed — the README says why the licence is dual, and what the design came from

The dual licence is about patents, not about what other crates do: MIT is silent on them,
Apache-2.0 grants one explicitly. And RFC 8061 — confidentiality in the data plane — moves from a
footnote to the reason the crate looks the way it does: endpoints that keep traffic confidential
without a certificate authority between them.

The promise of an API freeze at 1.0 is gone from every file. There is no such plan. What makes
the API safe to build on is that each entry in `docs/API.md` carries the version it applies from.

### Fixed — the README described a crate that no longer existed

Four errors, all of them things nothing was checking. The dependency list named `rustls-pemfile`
(out since 0.8.1), said `krypto 0.6`, and omitted `aegis` and `zeroize` — both direct
dependencies since 0.8.3. The module table was missing four public modules: `capability`,
`status`, `pem` and `error`. And two test counts were wrong.

`docs/API.md` had drifted on none of this, because a test fails the build when a public name is
missing from it. The README was guarded by nothing. The test counts are now gone rather than
corrected — a number in a README is a claim nobody maintains.

### Fixed — three error messages named something that no longer exists

`TlsError::Proof`, `ProofInvalid` and `Sign` are used across the whole §6 surface —
announcements, approvals, support statements, envelopes, the lockbox, hex parsing. Their
messages still described the retired §5 rotation proof, so a failure to open a sealed envelope
reported that *the rotation proof does not hold*. The variant names are part of the API and stay;
the text now says what actually happened: a signed value could not be parsed, a signature or
sealed value does not hold, a signature could not be produced.

Their doc comments went the same way, along with eight references to §5 sections in other modules
and an error string telling the caller that *rotation proofs* require ECDSA P-256 when what
requires it is signing. Nothing tested any of this text, which is precisely why it could rot.

### Fixed — docs/API.md documented two names that never existed

The doc guard fails the build when a public name is missing from the API contract. It does not
look the other way, so the contract could name something the code does not have — and it did:
`pinning_pending` and `pinning_broken`, in the enrollment rule. The states are called
`PeerState::RotationPending` and `PeerState::Broken`.

Checked in both directions now. Of the 169 names the contract mentions, the seven that are not in
this crate are krypto's two Ed25519 constants (labelled as krypto's) and the five §5 items in the
removed-history section, which is where they belong.

### Changed — the code is English throughout

The crate declared its language English at 0.7.0 and 147 identifiers stayed Norwegian anyway:
`feil`, `hemmelig`, `forste`, `andre`, `hva`, `svar`, `koble_til`, `slaa_opp`, `forrige_sti`,
`Vektor`, `linje`, `laast` and more. All local variables and private helpers — no public name
changed. Four comments and one assertion message were half-translated and are now whole.

### Changed — the version is declared in one place

`Cargo.toml` is now the only file that writes it down. The `VERSION` file is gone, and the Python
twin reads the manifest instead of carrying a copy.

It used to stand in three places held in step by two tests. That worked, and it is still three
places to edit and two tests to explain — a guard against drift is an admission that drift is
possible. A derived value has nothing to drift from. The Rust side was already derived
(`env!("CARGO_PKG_VERSION")`); now the Python side is too, and the test that compared them is
replaced by one that checks the derivation actually resolves rather than quietly reporting
"unknown".

`nettls::VERSION` and `nettls.__version__` are unchanged as names. Only where they get their
value changed.

### Changed — requires krypto 0.7

The path dependency points at a sibling checkout that moved to 0.7.0. `registry = "gitea"` stays:
resolving from the private registry is what lets a release be tried before it goes anywhere else.

### Changed — the changelog starts at 0.7.0

Everything before it is gone from this file and archived, untouched, outside the crate. It
described which internal case drove a release and which sibling service needed it. Every design
reason in those entries already lives in the doc comments — checked before cutting, not assumed.

## [0.8.5] — 2026-09-20 (security fix: a rustls advisory out of the lockfile)

### Fixed — RUSTSEC-2026-0285

`Cargo.lock` stood at **rustls 0.23.43**, which is affected by *"TLS 1.3 handshake messages
incorrectly accepted across encryption level boundaries"*
([RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285)). Raised to
**0.23.45**, and `rustls-webpki` followed from 0.103.13 to 0.103.15.

This crate's own CI runs `cargo deny`, and the step was **red**: `advisories FAILED`.
It now reads `advisories ok, bans ok, licenses ok, sources ok`.

The consumers had already raised their own lockfiles on 2026-09-15 (L2-115); this crate's
was the one left behind. No code change, no surface change — the lockfile only.

## [0.8.4] — 2026-09-04 (documentation only)

### Fixed — README and docs/Home brought up to date with 0.8.3

No code change. 0.8.3 shipped with a README that still carried §5 leftovers (the module table
listed `chain` + `rotation`, removed in 0.8.2; a "sliding pinning" status; "holds the proof"),
the claim "no cipher filtering" (untrue from 0.8.3), and adoption status for other services
(which belongs to those services, not to this crate). Roger: "I would rather have things
correct" — hence a release of its own. `transport` and `aegis` are in the module table; Home no
longer mentions "the rotation proof".

## [0.8.3] — 2026-09-04 (the code round after the spec round)

### Added — `aegis`: AEGIS-256 in the TLS channel as a **deliberate deviation**, built to be replaced (L2-076)

The premise in the case was wrong, and I am the one who wrote it: PR rustls#2737 made the IV
length variable, but never raised the ceiling — `Iv::MAX_LEN` is 16 both in 0.24.0-dev.1 and on
git main (read in the source 2026-09-04), AEGIS-256 needs 32, and nobody upstream is working on
it. Roger 2026-09-04: this crate only talks to itself in this channel, so we build our own suite
and write down exactly what we do and why — in the spec, in the code, and here:

| Deviation | What we do |
|---|---|
| Nonce | rustls' 12-byte TLS 1.3 nonce (`iv XOR seq`), left-aligned and zero-extended to 32 — unique per key because the TLS nonce is |
| Code point | `0xFF06` (TLS private use), an echo of `0x1306` — a non-standard suite has no business sitting on the IANA point |
| Hash pairing | SHA-384 HKDF, reused from ring's `TLS13_AES_256_GCM_SHA384`; the standard pairs SHA-512, but ring's hash types are private in rustls, and we are not adding primitive glue of our own |

The AEAD itself is untouched: the `aegis` crate (the same primitive `krypto` uses at rest,
vector-verified), 256-bit key, 128-bit tag, record AAD exactly as rustls computes it. TLS 1.3
only. `aegis` is a new direct dependency (it was already in the tree via `krypto`). Offered
**only** when the consumer lists `TransportCipher::Aegis256`; the default in transport is
AES-256-GCM. Foreign parties (Python/OpenSSL, browsers) skip an unknown suite — the fallback rule
realised by TLS itself.

**The way out:** the day rustls ships AEGIS suites or a 32-byte IV, `aegis.rs` is *replaced*
(out with the extension and the private code point, in with `0x1306` and SHA-512);
`TransportCipher::Aegis256` survives as the consumer's name. The unit test
`the_deviation_still_has_its_reason` fails the moment rustls changes the nonce length, so the
switch is announced by the build rather than by memory. Nine handshake tests over loopback
(`tests/aegis.rs` + `tests/transport.rs`), including 64 KiB across several records.

### Added — `transport`: the TLS channel's cipher is the consumer's choice (SPEC-nettls §6.0b)

`TransportCipher { Aes256Gcm, ChaCha20Poly1305 }` and `TransportPolicy` (the consumer's list, in
the consumer's order; empty or repeated → `Params`). All four config builders gained a
`*_with(alpn, &TransportPolicy)` variant (`TlsMaterial::server_config_with`,
`RotatingResolver::server_config_with`, `pinned_client_config_with`, `Trust::client_config_with`);
the old builders use `TransportPolicy::default()`.

**The default is AES-256-GCM alone (Roger 2026-09-04)** — the one AEAD every party speaks
(rustls, OpenSSL/Python, every browser since 2014). Up to and including 0.8.2 the configs offered
ring's whole list (nine suites, AES-128 among them); that is gone. One choice covers both
protocol versions (the TLS 1.3 suite plus the TLS 1.2 ECDHE pair with the same AEAD), so TLS 1.2
for older browsers does not open the door to a weaker AEAD. No suite in common → a hard handshake
failure, never a silent fallback. Servers set `ignore_client_order` — the consumer's order wins,
not the peer's (rule 3; rustls' default is the opposite, and the handshake test caught it).

The process-global provider (`install_crypto_provider`, for *other* libraries in the process) is
still ring's full default. Five handshake tests over loopback in `tests/transport.rs`.

### Changed — private keys in memory as `krypto::SecretBuf` (SPEC-nettls §8, "outstanding" → built)

Every private key the crate *holds* now sits in locked memory (mlock, zeroed on drop,
`[REDACTED]` in `Debug`, readable only through `expose`): the generation trio in
`OwnMaterial`/`Pending`, the anchor from `TlsMaterial::anchor_pkcs8`, PEM read from and written to
disk, and the plaintext on its way into the lockbox. Short-lived buffers that cannot be a
`SecretBuf` (PEM the consumer passes in via `CertSource::pem`, the DER intermediate in the PKCS#8
construction, rustls' own `PrivateKeyDer`) are `zeroize::Zeroizing` — guaranteed zeroing, no
lock. `pem::wipe` (the best-effort loop under `forbid(unsafe_code)`) is removed; `zeroize` is a
new direct dependency (already in the tree via rustls-pki-types). The boundary is written down in
`src/secret.rs` and the API file: rustls/ring keep their own copy of the key for as long as a
`ServerConfig` lives, and rcgen holds the key pair during generation — neither can be locked from
here. If `mlock` fails, that is a hard error, never a silent fallback to ordinary memory.

**API changes (0.x — the consumers follow in their own rounds and build `OwnMaterial` themselves):**

| Before | Now |
|---|---|
| `TlsMaterial::anchor_pkcs8() -> Result<Vec<u8>, _>` | `-> Result<krypto::SecretBuf, _>` |
| `OwnMaterial { previous: Option<(String, Vec<u8>)>, current: (String, Vec<u8>) }` | `(String, krypto::SecretBuf)` for both |
| `Pending { new_pkcs8: Vec<u8> }`, `Clone` | `new_pkcs8: krypto::SecretBuf`, **not** `Clone` |
| `Announcement::new(_, Option<(&str, &[u8])>, (&str, &[u8]), …)` | `&krypto::SecretBuf` instead of `&[u8]` |
| `signature::sign_p256(pkcs8: &[u8], _)` | `pkcs8: &krypto::SecretBuf` |
| `SupportStatement::signed(_, _, _, anchor_pkcs8: &[u8])` | `&krypto::SecretBuf` |
| `pem::wipe` (crate-internal) | removed |

The wire format is unchanged; every normative vector, the error corpus and the Python cross-test
are green.

### Removed — `KRYSSJEKK.md`

The working document from 2026-08-11 (a cross-check of target picture → spec → code, against the
archived `SPEC-nettls-v1`) is out of the repository and kept outside it. The crate is to stand on
its own and does not carry scaffolding.

### Fixed — comment references to documents that no longer exist

`SIKKERHETSMODELL §8.x` (the document is dissolved) now points at whatever owns the rule today
(`SPEC-nettls` §6.3/§6.11/§6.11b); `SPEC-nettls §6.17.3` (the section is gone — the anchor norm
lives in §6.11b) and `SPEC-nettls-v1` (superseded by v2) are corrected. No code change.

### Changed — the krypto lock followed to 0.6.2

`Cargo.lock` stood at krypto 0.6.0; 0.6.1/0.6.2 are published (cleanup plus optional process
hardening), no API break.

## [0.8.2] — 2026-08-27 (the module round)

### Added — `pub const VERSION`

Mirrors `Cargo.toml` — the anchor that says which feature set is active (the mapping from version
to capabilities lives in this file).

### Documented — docs/API.md IS the contract (Roger 2026-08-26)

One API file: `docs/API.md` is the normative, reimplementable contract (enforced by a doc-guard
test); a verbatim copy is kept outside the crate. What was unique to the old spec contract has
moved in: the wire-format table (FROZEN), the enrollment rule (CONTRACT), the error-model
principles (never empty messages; Chain = the best-explained error), the stability section and
the normative top-level rules (input/output plus the feedback contract). The bindings to
consumers live in SPEC-nettls.

### Removed — the entire §5 model (`chain` + `rotation`) (BREAKING; Roger's decision)

"We are building completely clean now and breaking what we must — the consumers are taken right
after and corrected there; there is no backwards compatibility to consider, the application is in
its build phase." Out: `TrustChain`, `RotationProof`, `PROOF_VERSION`, `ROTATION_PROOF_FILE`,
`TlsMaterial::{sign_successor, sign_rotation, verify_successor}` and the `rotation.proof` file.
The §5 model signed with ONE key (one stolen key = a rotation that looks legitimate forever) and
had been superseded by §6 since 0.3.0. **Survived:** `cert_fingerprint_sha256` (the
observe-without-trusting path) — moved to `material`; the PKCS#8 helpers behind `anchor_pkcs8` —
moved to an internal module. The §5.5 health check (an unspecified alerting check in the §5
cadence) fell away with the model — §6 has `Status` and the deviation diagnostics.

### Added — `capability`: the signed AEAD support statement (Roger's request)

The decided pattern, now built: **the best algorithm (AEGIS-256) is the default, a fallback is an
explicit AUTHENTICATED exception, and a fallback to nothing does not exist.** A new canonical
prefix `nettls-algsupport/v1` (additive; fixed token order, fail-closed on unknown tokens,
duplicates or wrong order) · `SupportStatement` (build and sign with the party's P-256 anchor /
verify against a pinned certificate — only the party that does NOT support something can
authorise the downgrade, and only with a signature) · `choose` (the rule: with no statement the
requested one stands; a verified statement without it → the best declared one by preference
order; nothing acceptable → **a new `TlsError::Negotiation`, a hard error — never silently
weaker**). lockbox and envelope already defaulted to AEGIS-256 with a `_with` choice per call
(the 0.8 round). The Python twin carries the same surface (`algsupport_v1`,
`build/verify_support_statement`, `choose_alg`); byte parity is proven by a new normative vector
`algsupport-01-python-bridge`.

### Added — the `status` module: the About contribution (Roger's request)

An application's About page shows the status of every part — the TLS part is this crate's to
describe. The crate owns the vocabulary, the derivation (the thresholds live in ONE place —
`expiry_warning` reuses the rotation rule's threshold) and the headline; the consumer owns the
transport. **Two views, two audiences (the instruction to consumers, written into the
contract):** `Report::summary()` (version + traffic light + headline) for everyone logged in on
the general About page; the whole `Report` (identity, rotation state, per-peer trust) ONLY on the
admin surface — peer names, waiting lists and deviations are operational data. All
serde-serialisable; no I/O, the caller owns the clock.

### Added — a version anchor in the Python twin

`nettls.__version__` (guarded against the `VERSION` file by a test, as on the Rust side); the
parity map cleaned of the §5 entries.

### Maintenance

The krypto dependency followed to 0.6 (`krypto = "0.6"`).

## [0.8.1] — 2026-08-16

**Wishes #2, #3 and #4 from `ØNSKER-byggeklosser.md` — all realised**, plus the base64
consequence of wish #1 (local variants go when `krypto` has the building block).

### Added
- **`nettls::pem::encode(label, der)` is PUBLIC** (wish #2): PEM is the TLS domain, so building it
  belongs here. RFC 7468 form (64-character lines), the intermediate buffer is wiped (the DER may
  be a private key). Consumers that built PEM by hand switch to this.
- **`TlsMaterial::anchor_pkcs8()`** (wish #4): the ONE documented place where the key CROSSES from
  the TLS domain into the §6 domain (the Announcer anchor). A consumer had been using the hidden
  test helper for this in production — the function did the right thing, the name and visibility
  lied. Not a general key export.

### Changed
- **`rustls-pemfile` is OUT** (wish #3 — an unmaintained advisory): PEM reading now goes through
  `rustls-pki-types`' built-in `pem` module (the same underlying types; no wire change).
  *(The wish text assumed a "pem" feature — the module is built in.)*
- **The internal base64 encoder is gone** (`pem.rs`, ~40 lines): the body is built with
  `krypto::base64` (0.5.1). Requires `krypto = "0.5.1"`.
- `pkcs8_for_test` and `pem_encode_for_test` are **deprecated** (they point at the real APIs; to
  be removed in a later y-bump).

## [0.8.0] — 2026-08-15

**The migration to krypto 0.5 — the crate no longer carries primitives of its own.** krypto 0.5
was built precisely to take over what this crate had been pulling in itself: signatures, key
agreement, hex, SHA-256, constant-time comparison and CSPRNG bytes. Roger's direction for the
round: "no history, nothing to take into account — we remove our home-made functions that krypto
can now solve." The wire format, the canonical strings and **every test vector are unchanged byte
for byte** (`testvectors/canonical.json` passed without regeneration — krypto's Ed25519 and P-256
are bit-compatible with what `ring` produced).

### ⚠ Security — AEGIS blobs from krypto ≤ 0.4.4 must be regenerated

krypto 0.5.0 fixed a key/nonce swap in the AEGIS-256 layer. `lock()` and `seal()` default to
AEGIS-256, so **lockbox files and envelopes written with krypto ≤ 0.4.4 give an `Auth` error
under 0.8.0 and have to be made again** (lock or seal the content afresh). Nothing is in
production; the crate itself has no frozen sealed vectors. Blobs sealed with `Alg::Aes256Gcm`
(the interop bridge) are unaffected.

### Removed — the primitives, replaced by krypto

| Gone from `nettls` | Use instead |
|---|---|
| `signature::to_hex` | `krypto::hex::encode` |
| `signature::sign_ed25519` | `krypto::sign::ed25519_sign` (seed as a `SecretBuf`) |
| `signature::verify_ed25519` | `krypto::sign::ed25519_verify` |
| `signature::ed25519_public_from_seed` | `krypto::sign::ed25519_public` |
| `signature::ED25519_PUBKEY_LEN` / `ED25519_SEED_LEN` | `krypto::sign::ED25519_PUBLIC_LEN` / `ED25519_SEED_LEN` |
| *(internal: fingerprint hex/sha256/ct_eq, the rotation's `hex_to_bytes`, x25519-dalek and ring calls)* | `krypto::{hex, sha256, ct_eq, exchange, random_bytes}` |

The dependencies **`ring` and `x25519-dalek` are removed** from the manifest (both are still
present transitively: ring through the rustls/rcgen provider, x25519-dalek through krypto). The
provider trap is unchanged — krypto does not touch rustls' `CryptoProvider`.

### Changed — breaking

- **`Approval::new` and `Receipt::new` take the seed as `&krypto::SecretBuf`** (was `&[u8]`) —
  correcting a breach of invariant #1: a private key crossed the API boundary as raw bytes.
- **`RecipientKey::from_bytes` takes a `krypto::SecretBuf`** (was `&[u8]`) and **consumes** it —
  same reason, same pattern as `krypto::MasterKey::from_bytes`.
- `signature::from_hex` is now the §6.5 field rule (non-empty) over `krypto::hex::decode` — the
  same fail-closed semantics as before (lowercase, even length, never a panic on UTF-8), proven by
  the error corpus (`testvectors/errors.json`) passing unchanged.
- The rotation proof's signature field is parsed by the same rule — **uppercase is now rejected**
  there too (the field is machine-written in lowercase; the tolerance was an inconsistency, not a
  feature).
- Requires `krypto = "0.5"` (was `0.4.4`).

### Added

- **Non-contributory X25519 is rejected**: `envelope::seal*` against a low-order recipient point
  (all-zero, for instance) now gives an error instead of an envelope with a predictable key — a
  free property from `krypto::exchange::x25519_shared`.

### Unchanged

- This crate's own formats and domain: the NETENV envelope, the NETTLS lockbox file, rotation
  proofs, the §6 messages, X.509 parsing (`p256_public_key`), the operator-tolerant
  `parse_fingerprint`. The boundary is §8d.1: krypto owns the primitives, the consumer owns its
  formats.
- The whole §6.14 contract: test vectors, error corpus and the Rust ↔ Python cross-tests — 209
  cargo tests plus 312 pytest green with no vector changes.

### Known wait

- ~~CI builds against **registry** krypto and stays red until krypto 0.5.0 is published.~~
  **Resolved the same day:** krypto 0.5.0 and nettls 0.8.0 were both published 2026-08-15. The
  blocker was never the token — cargo ≥ 1.74 requires `global-credential-providers =
  ["cargo:token"]` in `~/.cargo/config.toml`, and the line was missing. Publish-verify compiled
  against registry krypto, the same path CI takes.

## [0.7.0] — 2026-08-15

**The 0.7 wave: the §6.17 and §6.19 API decisions are realised.** One migration
for consumers, with the changed behaviour listed below. Wire format, canonical
strings and all test vectors are byte-for-byte unchanged.

### Changed — `Announcer::new` is load-or-init, fail-closed (SPEC-nettls §6.17.3)

**Breaking.** `Announcer::new(…, anchor, …) -> Result<Self, TlsError>`:

- The material parameter is now named what it is: `anchor` — the identity the
  consumer shares with the crate at first boot, generation 0. From generation 1
  the keys are created and owned by the crate; a persisted chain on disk
  therefore **overrides** the anchor.
- `new` restores the chain **and** any pending announced-but-not-switched
  rotation itself, fail-closed: state that exists but cannot be read fails
  construction loudly (a fault, not an absence). It is no longer possible to
  hold an `Announcer` in a silently wrong state.
- `restore_material()` and `restore_pending()` are absorbed into `new` and are
  no longer public. There is no startup call to forget — the trap the external
  reference implementation walked into is gone.

### Changed — an anchor-only receiver accepts a double-signed announcement (A8, decided 2026-08-14)

Generation numbering is **local to the receiver**: the chain belongs to the
relation, not the announcer. A receiver holding only an anchor (fresh
approval — first boot, restart-with-loss, or a late joiner meeting a
long-running announcer) verifies what it *can* — `sig_curr` against the
anchor the operator just vouched for — and a stated `prev` it cannot check is
not grounds for rejection. From generation 1 (the receiver's own counting)
the two-signature rule applies as before. Security equals bootstrap; the
anchor-only state cannot be induced by an attacker; replay fails the
curr-vs-anchor check. The ring test that documented the old blocking as a
strict xfail flipped to unexpectedly-green on this change — as designed — and
is rewritten as the positive `test_rotation_after_restart_resumes`.

### Changed — component names are enforced exactly as §6.5 writes them

New `require_component_name` (both languages): `announcer`, `acker`, `peer`
and the pair-rotation party names must match `[a-z0-9-]{1,32}` — enforced at
**parse level**, not just at signing. Previously the generic name rule let
uppercase and underscores through, so two implementations could produce
different bytes for the same party. Usernames (`approved_by`) keep the looser
rule (no control characters, 1–64) — a different category on purpose. The
error corpus gained `announcer_uppercase` and `announcer_underscore`, read by
both sides.

### Changed — the AEAD choice is lifted out; the default at rest is now AEGIS-256 (SPEC-nettls §6.0b)

`lockbox::lock` and `envelope::seal` now default to **AEGIS-256** — at rest
there is no cross-reading (whoever writes, reads), so a Rust-owned store uses
the default. New `lock_with`/`seal_with` take an explicit
`krypto::Alg` for the per-recipient, static choice; `Alg::Aes256Gcm` remains
the documented interop bridge toward Python. Unlocking/opening reads the
algorithm from the FAFN header; a reader without the algorithm fails hard,
never silently (the A1 rule). Existing locked state written by earlier
versions (AES-GCM) still opens — the header decides.

### Added — `Announcer::roll_if_ready_gated` (SPEC-nettls §6.7e / §6.18.1 — the A4/A5 switch point)

The receipt answers for the peer; the gate answers for **us**. `roll_if_ready_gated(now,
safe_now)` consults the consumer at the last moment, only when everything else is ready, and a
`false` postpones the switch with no side effects. The chain and the serving still switch
**together**, inside the call — there is no way to roll the chain without the resolver
following. `roll_if_ready` is unchanged and delegates with an always-open gate.

(The Python twin already gives the consumer the last word by construction: the switch there
happens through the consumer-supplied `bytt_til` callback.)

### Added — `Announcer::own_trio()` (SPEC-nettls §6.17.3 pt. 3)

A read-only view of our own generation triple — `previous_fingerprint`,
`current_fingerprint`, `next_fingerprint` (`OwnTrio`). Fingerprints only,
never keys: the crate tells what it knows; the consumer needs insight for
status, logging and operator display.

### Note — the changelog starts here, on purpose

Releases before this one are not in this file. They were written while the crate
was being built inside a larger private system, and they describe it: sibling
services, internal documents, case numbers from a tracker nobody outside can
reach. Most of it is noise to someone reading the crate, and the part that is not
noise is already somewhere better.

Dropping them lost no design reason. Those reasons live in the doc comments,
where a reader meets them next to the thing they explain — why certificates are
ECDSA P-256 and why that is also the more compatible choice, why the lifetime is
capped at 397 days, why an IP address has to be in the SAN list, why permissions
are set on the temp file before the rename, why the crypto provider is installed
idempotently and why the fence against a second one is a test rather than a CI
step. All of it is in `src/`, stated more fully there than it ever was here.

This release is where the crate as it exists now begins.
