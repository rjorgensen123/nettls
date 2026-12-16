# Development

How nettls's code is laid out, and the rules a change has to follow. Several of the rules are
held by tests, named as the guard under the rule. A guard checks what is said beside it; where
that is only a part of the rule, the text says which part. What nettls is and how to use it is in
the [README](README.md) and under [`docs/`](docs/Home.md).

## Layout

| Path | What it is |
|---|---|
| `src/` | The crate. `lib.rs` is the public root; each module is one area: `provider` (the crypto provider), `material` (certificate and key, and what can be said about them), `pin` (fingerprint pinning on the client side), `resolver` (swapping the served certificate without a restart), `announcement` (the announcement, the receipt, the handled message and the archive), `approval` (recognitions), `generations` (the generation pair), `announcer` (the rotation), `canonical` (what gets signed), `signature` (signing and verification), `keychange` (the old signing key vouching for the new one), `lockbox` (local state locked with a password), `envelope` (sealed envelopes), `capability` (the signed AEAD support statement, deprecated: its calls return `Negotiation`), `transport` (the TLS channel's versions, key-exchange groups and ciphers), `aegis` (the AEGIS-256 TLS suite), `status` (the status report), `pem` (PEM out), `error`; private: `files` (nettls' own files, the one module that touches the file system), `fingerprint`, `pkcs8`, `secret` (private keys in memory) |
| `nettls-py/` | The Python binding, built from the same code. `src/` has one file per public nettls module, and `stream.rs`, which only Python has; `python/nettls_py/` is the Python package, with `sslcontext.py`; `tests/` holds the binding's tests |
| `tests/` | Integration tests, one file per area |
| `testvectors/` | `canonical.json`, the normative vectors, and `errors.json`, the error corpus; `canonical-earlier.json`, the earlier form of the approval, the receipt and the handled message as nettls made them before the hybrid signature, and `envelope-earlier.json`, envelopes in the earlier form made by the released code *(0.12.0)*; `keychange.json`, one key change from an Ed25519 key to a hybrid key *(0.12.0)* |
| `examples/ringnode.rs` | A ring node in Rust, which the Python ring tests run |
| `docs/` | `API.md` is the contract; `Usage.md`, `Python.md` and `Home.md` explain; `Reviews.md` lists the reviews |
| `.gitea/workflows/`, `.github/workflows/` | CI on Gitea and on GitHub, with the same checks in both |

## Fixed design constraints

- **No cryptographic primitive of its own.** Signatures, key agreement, key derivation, hashing,
  encryption at rest and random numbers are krypto's; TLS is rustls with the aws-lc-rs provider
  (`prefer-post-quantum`), and certificates are made by rcgen on the same aws-lc-rs backend. One
  deliberate exception, stated in `src/aegis.rs`: the AEGIS-256 TLS suite takes its primitive from
  the `aegis` crate.
- **One crypto provider, chosen explicitly.** `install_crypto_provider()` makes aws-lc-rs the
  process default when none is installed, and every configuration the crate builds names its
  provider. A second provider (ring) must not enter the build. Guards: `our_provider_is_in_cargo_lock`
  in `tests/provider.rs` (fails when `aws-lc-rs`/`aws-lc-sys` is missing from `Cargo.lock`) and
  the `ring` ban in `deny.toml` (cargo-deny sees enabled edges only, the lockfile text cannot).
- **No async runtime and no web framework in the library.** It returns configurations and facts;
  the consumer binds, schedules and logs. nettls's own code does not log and writes nothing to
  stdout or stderr. rustls is built with its `logging` feature, so it writes `log` records when
  the consumer installs a logger.
- **Fail-closed.** What cannot be done as promised is an error, never a weaker result.
- **Private keys the crate holds are in krypto's locked memory** and wiped when dropped. The
  exceptions are stated in `src/secret.rs`, among them: rustls' copy of the key is not locked,
  short-lived buffers are wiped but not locked, except the PEM reader's, which is not wiped, and
  a new key passes through rcgen before the crate holds it.
  Types that hold a key do not show it in `Debug`. Guards, for `TlsMaterial`, `CertSource` and
  `RecipientKey`: `debug_never_leaks_the_key` in `tests/selfsigned.rs` and
  `the_key_is_redacted_in_debug` in `src/envelope.rs`.
- **`unsafe`:** the library forbids it (`#![forbid(unsafe_code)]`). The binding denies it
  (`#![deny(unsafe_code)]`) *(0.12.0)* and has one marked exception, the block in
  `nettls-py/src/stream.rs` that takes over a socket's descriptor, with its reason written
  beside it.
- **State on disk is kept in the directories the consumer gives:** the announcer's files, the
  certificate pair and the archive. A peer's state is the consumer's to keep.
- **nettls' own files go through one module** *(0.12.0)*: `src/files.rs`, by the rules in
  `spec/SPEC-files.md`. No other module touches the file system. Guard:
  `no_module_but_this_one_touches_the_file_system` in `src/files.rs`.
- **The rotation is held against `spec/SPEC-rotation.md`** *(0.12.0)*: how a certificate is
  replaced and the identity kept, with the parties, generation 0, the messages and what each
  proves, the rules and the course of a rotation. This rule has no guard: it is read against
  the code.
- **The minimum Rust version is `rust-version` in `Cargo.toml`.** CI checks every target with
  exactly that version, and runs the rest on the newest stable Rust. CI runs on Linux; the build,
  test and minimum-version jobs run in the `rust:1-bookworm` container. The Python package
  declares Linux, and the stable ABI from Python 3.11 (`abi3-py311`).

## Input

**Input is validated before it is used:** type, length, range and character set, fail-closed,
except that a time value is not checked for range *(0.12.0)*. `docs/API.md` states this rule at
its top.

**An input a change adds gets an upper bound,** an error that says so, and a line in
`docs/API.md`. Bounded: certificate names (SANs and the common name) and their number,
fingerprints in messages and the pin an operator writes, signatures read from messages, the version
field `v` of the messages *(0.12.0)*, a certificate as PEM wherever nettls parses one for an
announcement, an identity or a `Generation`, a certificate as DER wherever nettls parses one, the
DER `cert_fingerprint_sha256` hashes and the receiver's certificates `Announcement::verify` hashes
*(0.12.0)*, the size of a certificate nettls generates, the validity in days, certificate and key
files and PEM given directly, the files the announcer keeps, the archive and its lines, peer names
and their number, the name a `verify` expects, the peer and the fingerprint `acked` and
`acked_handled` take, the announcer's `name` and the fingerprints in its `OwnMaterial` *(0.12.0)*,
the peers `Report::collect` takes, with their names and fingerprints, and the names waited for in
the announcer status it is given *(0.12.0)*, the `component` and the `supported` list of a support
statement and an AEAD token *(0.12.0)*, the `fingerprint` and `not_after` of an identity
(`IdentityJson`) *(0.12.0)*, ALPN lists, PEM labels, the JSON text `loads` takes in Python, the
`server_name` a Python client takes *(0.12.0)*, the ciphertext a Python `TlsConnection` holds, the
locked file and the envelope, and passwords; whatever reaches krypto is bounded by krypto's limits.
A file is checked against its bound before it is read, and no more than one byte past the bound is
ever read.

**A call that only makes a message keeps its form** *(0.12.0)*: the `message` calls of `Status`,
`ModeCheck`, `ClockDrift` and `Deviation` show a value outside its rule by its length instead of
repeating it, a waiting list over 1024 names by its count, and a detail of `InvalidSignature` over
1024 characters cut, saying so; an empty detail reads `(no detail)`. A name is shown when it
follows the free-text rule `Report::collect` holds a peer's name to: 1 to 64 characters, each a
Latin letter with case (`A`–`Z`, `a`–`z`, U+00C0 to U+024F and U+1E00 to U+1EFF, which leaves out
the signs U+00D7 and U+00F7 and the five letters without case, U+01BB and U+01C0 to U+01C3), an
ASCII digit, the space U+0020 or printable ASCII punctuation (U+0021 to U+007E), with no space
first or last.

Not every existing input has a bound. Among those without one: the list
`Schedule::restore_announced` takes, which is walked without a bound but keeps only names that are
among the schedule's peers, so what it stores is always inside the rule; text that is only compared,
such as the peer given to `remove_peer` and the fingerprint given to `Generations::observed`; the
public fields of a struct, which a caller can set after a value is built and which are checked only
where a call reads them (the constructors of `PeerReport` store the name and the fingerprint as
given, and `Report::collect` checks them); serialization and `Debug`, which write the fields as
they stand (an `IdentityJson` is serialized as its fields stand); and the `field` and `max`
parameters of the public `require_*` helpers in `canonical`, which name the field in the error and
set its bound. Time values (Unix seconds as `i64`, such as `now`) have no bound and are not checked
for range at all; the arithmetic on them is checked or saturating instead *(0.12.0)*.

**No input makes the crate panic.** Arithmetic on a time value is checked, with `Params` where a
result does not fit in an `i64`; saturating where a yes or no answer stays right; or done in
`i128` where the result always fits in an `i64`, as the day count of the status report. A clock
deviation that does not fit is kept at the edge of `i64` and reported as a warning. No time makes
it panic or wrap *(0.12.0)*. Guard, for the announcement, the receipt and the approval, and
the cases in the corpus (the handled message *(0.12.0)* is not in it): the error corpus
`testvectors/errors.json`, run by `incoming_announcement_is_rejected`,
`incoming_receipt_is_rejected` and `incoming_approval_is_rejected` in `tests/errors.rs`, and by
the same tests with a `test_` prefix in `nettls-py/tests/test_errors.py`. A panic fails them.
Guard, for corrupted input: `tests/corrupted_input.rs` takes one valid instance of the
announcement, the receipt, the handled message, the approval, the key change, the identity (`IdentityJson`), a
certificate as PEM and as DER, the certificate and key PEM `CertSource::pem` takes, the pin, the
envelope, the locked file, the announcer's `pending-rotation.json`,
`previous-key.json`, `cert.pem` and `key.pem`, and the archive. It replaces, cuts off, inserts and
repeats bytes in it, each corruption drawn from a fixed seed, and hands the corrupted instance to
the public call that reads it. A panic fails the test; what a call answers to a corrupted instance
is not checked. A valid instance made with a fresh key, salt or signature differs from run to run,
so a panic is reported with the corrupted input. The locked file is corrupted only in what
`lockbox::unlock` checks before it derives a key from the password (the header, and that the file
holds header and salt), and an instance that would pass those checks is not handed on. The
announcer's files are read without a password, so its locked files are not covered, and neither is
the pair in `new/`, which is loaded by the same code as `cert.pem` and `key.pem`.

## Answers

**An error names what actually failed.** When locking, sealing, opening, signing, encoding or
holding a secret fails because krypto refused what it was given as too large or malformed, or
could not hold a secret in locked memory, krypto's own text is in the message. A signature, a
sealed value or a public key that does not verify, or cannot be checked, gets nettls's own text.
The classes are the `TlsError` variants in `src/error.rs`, and `docs/API.md` says which one each
case gives. In Python each variant is its own exception, a subclass of `TlsError`. Guards, for
the texts of `LockedMemory`, `Random`, `LockPoisoned`, `Envelope`, `Encode`, and `Params` for
content krypto refuses: `the_new_variants_say_what_failed`,
`not_held_tells_refused_content_from_locked_memory` and `encode_says_what_could_not_be_encoded`
in `src/error.rs`.

**No error carries key material, a password or plaintext.** This rule has no guard: it is read
against the code.

## Formats

**What is on the wire and on disk is frozen:** the table at the top of `docs/API.md` (canonical
prefixes and form, JSON field names, mode values, file names on disk, blob magics and KDF labels). A
new need gets a new version beside the old one. The handled message *(0.12.0)* is one:
`nettls-rotate-handled/v2` beside the receipt, `nettls-rotate-ack/v3`. The one who receives an
announcement it has already handled sends the receipt first, unchanged, and then the handled
message; the one who announces treats a verified handled message as a receipt, and once the peer
is struck, another valid acknowledgement from it changes nothing. A format may also be replaced,
and then nettls reads its own earlier form and writes the newest *(0.12.0)*: the sealed envelope is
krypto's HPKE envelope, and an envelope in the form nettls had before, magic `NETENV`, is opened
with the X25519 key it was sealed to and never made. The approval, the receipt and the handled
message are signed with krypto's hybrid signature, ML-DSA-65 with Ed25519, under new versions
(`nettls-approve/v2`, `nettls-rotate-ack/v3`, `nettls-rotate-handled/v2`); their Ed25519 form
before them is read, verified with an Ed25519 key the program holds for the sender, and written
only by choice, with a `new_with` that names `SignatureKind::Ed25519`. A message is verified with
the kind of the key held for its sender, and a form that does not fit is refused. A node on a
nettls from before the hybrid signature refuses the new versions as unknown. A key change
(`nettls-keychange/v1`) lets an old signing key vouch for a new one *(0.12.0)*. Section numbers such as `§6.5` in comments and
docs refer to the specification the crate was built from; it is not in this repository.

**The canonical bytes are held by normative vectors** in `testvectors/canonical.json`. Guard:
`vectors_match_byte_for_byte` in `tests/testvectors.rs`; from Python,
`test_vectors_match_byte_for_byte` and `test_no_vector_is_missing` in
`nettls-py/tests/test_nettls.py`. `testvectors/canonical.json` is regenerated with
`WRITE_VECTORS=1 cargo test --test testvectors`, which writes what the code builds and does not
compare. The earlier form is held by `testvectors/canonical-earlier.json`, the three messages as
nettls made them before the hybrid signature (the approval and the receipt were released in that
form), with their Ed25519 signatures compared byte for byte, and by
`testvectors/envelope-earlier.json`, envelopes the released code made, one per AEAD *(0.12.0)*. No
test writes either. Guards: `the_earlier_vectors_match_byte_for_byte` and
`messages_the_released_code_made_in_the_earlier_form_verify` in `tests/testvectors.rs`,
`the_envelopes_of_the_earlier_form_open_with_their_x25519_key` in `src/envelope.rs`; from Python,
`test_the_earlier_vectors_come_out_byte_for_byte_and_verify` and
`test_the_envelopes_of_the_earlier_form_open_with_their_x25519_key`. The key change's signatures
are held by `testvectors/keychange.json`, one key change from the Ed25519 key of the earlier
vectors to the hybrid key of `canonical.json`, which no test writes *(0.12.0)*. Guard:
`the_stored_key_change_verifies_and_nettls_makes_it_again` in `tests/testvectors.rs`; from Python,
`test_the_stored_key_change_verifies_and_nettls_makes_it_again` in `nettls-py/tests/test_nettls.py`.

## The public surface

**`docs/API.md` is the contract.** Guard:
`the_api_document_names_what_the_code_has_and_nothing_else` in `tests/docs.rs`. It reads every `.rs`
file directly under `src/` and the `pub mod` lines of `src/lib.rs`, and checks that each public
module, function, method, type, constant, enum variant and field is declared in a `rust` block of
the document or written in backticks in its text, whole: a method as `Type::name`. A field or a
variant also passes on the name after its `.` or `::`, as in a list of a type's fields. The other
way, each name a `rust` block declares must be in the code. A public item of a kind the guard does
not know is listed as it stands, so it fails the test rather than passing. The guard does not see:

- a parameter or return type that changes under the same name;
- where a function, type, constant or module is named: its bare name in backticks anywhere in the
  document passes, so the module it stands under is not checked, and a name that equals another
  backticked word passes;
- which type a field or variant is named under: its last word in backticks anywhere passes, so one
  type's list covers another type's field of the same name;
- an item of another crate re-exported with `pub use`, or a module declared inside a module file:
  neither is read;
- whether the Python section matches `nettls-py/`;
- a name in a table or in prose that the code no longer has.

What the text says about behaviour has no guard: it is read against the code.

**Rust and Python have the same surface.** Anything only one side has is listed with a written
reason. Guard: `the_python_api_is_the_rust_api` in `nettls-py/tests/surface.rs`.

## Dependencies

`Cargo.lock` is committed, and CI builds with `--locked`. `cargo deny --workspace check` runs in CI
against `deny.toml`: advisories (yanked crates refused), a license allow list, banned crates
(`ring`, `rsa` — ring must never become a second provider) and sources (crates.io only). The Python packages CI needs are
pinned in `nettls-py/requirements-ci.txt`. A new crate or Python package gets a row in
`THIRD_PARTY_LICENSES.md`. Guard: the tests in `tests/third_party.rs`.

`rustls`, `rcgen` and `tokio-rustls` (the last for the tests only) are taken with
`default-features = false`: their default features turn on a provider on their own, and the
provider choice belongs to this crate (aws-lc-rs) — any dependency that enables a *different*
provider (ring) would be a second provider. The comment at the top of the dependencies in
`Cargo.toml` gives the rules. krypto comes from crates.io as published.

## Language, changelog and commits

- Everything in the repository is in English: code and names, comments, documentation,
  `CHANGELOG.md` and commit messages.
- `CHANGELOG.md` has an entry for every change, with its date, and describes the result for the
  one who uses nettls. A change that breaks an existing use is marked ⚠. It refers to nothing
  outside nettls: no case or issue numbers, reviews or other systems.
- The documentation says what the code does, and no more.
- The developer approves every changelog entry and every commit message before the commit is made.

## Reviews

A review of nettls is added to `docs/Reviews.md` with its date, reviewer, version and kind, and its
reviewer is named in the Reviews section of `README.md` and `docs/Home.md`.

## Versions and comments

- The version is written in `Cargo.toml` and in `nettls-py/Cargo.toml`, which the Python package
  takes its version from, and `CHANGELOG.md` has a heading for it. The code derives it from
  `Cargo.toml`: `nettls::VERSION` and `nettls_py.__version__`. Guards:
  `changelog_has_an_entry_for_the_current_version`, `version_constant_mirrors_cargo_toml` and
  `the_binding_has_the_crates_version` in `tests/version.rs`, and `test_the_version_is_the_crates`
  in `nettls-py/tests/test_nettls.py`.
- Every Rust and Python source file starts with its SPDX license line.
- Documentation and doc comments mark the version a statement applies from: `*(x.y.z)*` in
  Markdown and doc comments, `(x.y.z)` in plain comments and strings.
- Comments are in English and say what and why. They contain no status such as "tested" or
  "pending".

## Tests

- CI runs, the same in both workflow files:
  - `cargo fmt --all --check`, `cargo clippy --all-targets --locked -- -D warnings`,
    `cargo test --locked --all-targets`, `cargo test --locked --doc` for the examples in the doc
    comments *(0.12.0)*, `cargo doc --locked --no-deps` with `RUSTDOCFLAGS="-D warnings"`
    *(0.12.0)*, and `cargo package --locked`;
  - as a user that is not root, the tests that rest on file permissions and skip themselves as
    root, each by name: in `src/files.rs`,
    `a_directory_of_its_own_whose_contents_cannot_be_reached_is_named_itself` and
    `a_removal_that_fails_names_the_path_and_what_it_means`; in `src/announcer.rs`,
    `a_failed_removal_of_new_after_a_switch_keeps_the_promise_for_the_next_start`; and in
    `tests/files_and_auto.rs`, `auto_reports_an_unreadable_stored_file_and_leaves_it`. The step
    fails unless each of them ran and none skipped *(0.12.0)*;
  - for the binding, in a virtual environment with the packages from
    `nettls-py/requirements-ci.txt`:
    `cargo clippy --locked -p nettls-py --all-targets -- -D warnings`,
    `maturin develop --locked -m nettls-py/Cargo.toml`, `cargo test --locked -p nettls-py` and
    `pytest nettls-py/tests`; the two cargo commands need `PYO3_PYTHON` set to its Python;
  - with the Rust named in `rust-version`:
    `PYO3_NO_PYTHON=1 PYO3_BUILD_EXTENSION_MODULE=1 cargo check --workspace --all-targets --locked`;
  - `cargo deny --workspace check`.
- The tests hold secrets in locked memory, and CI runs them under a memlock limit of 1 MiB
  (`ulimit -l 1024` sets the same locally). The Python ring tests start
  `cargo run --locked --example ringnode`, so `cargo`, with a Rust no older than `rust-version`,
  must be on the path; without `cargo` they are skipped.
- A new rule the code is to keep gets a test that fails when it is broken; the rules above that
  have no guard say so. CI runs on pull requests and on `main`.
