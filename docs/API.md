# API — the contract

Every public type and function in `nettls`, grouped by module — precise enough to reimplement
the crate from. To get started, or to understand the order things are done in, read
**[Usage](Usage.md)** first. What the crate is and is not, is in **[Home](Home.md)**.

**The authoritative source is `src/` + `CHANGELOG.md`; on divergence the code wins.** The
version (the `VERSION: &str` constant, derived from `Cargo.toml`; in Python also
`nettls_py.__version__`, the same value) is the anchor for the active feature set — the mapping
version → capabilities lives in `CHANGELOG.md`. Every public name must appear in this file
(enforced by a doc-guard test).

Everything returns `Result<_, TlsError>` where something can fail. The crate does not panic on
input. rustls, which runs the connections made with the crate's configs, can: in a build with
debug assertions it panics when the connection is given bytes it cannot open or read as a record
after its own `close_notify`. In Python, `stream` catches a panic from rustls where it takes in or
opens the peer's bytes and raises a plain `OSError`; the connection is dead after it and sends
nothing more (below, under `stream`) *(0.12.0)*.

Some signatures name types from the `krypto` crate: `krypto::SecretBuf`, `krypto::SecretString`,
`krypto::Alg` and *(0.12.0)* `krypto::hpke::Kem`. They are the types of krypto 0.10 *(0.12.0)*, so a caller that names them
depends on krypto 0.10 itself; nettls requires exactly 0.10.0.

Two normative rules bind whoever *changes* the surface:

- **Verify input and output.** All input is validated (type, length, range, character set —
  fail-closed; unknown values are rejected, never silently skipped), and output never carries
  key material. An uncovered case → update this document. The exception is a time value (Unix
  seconds as `i64`): it is not checked for range, and the arithmetic on it cannot panic or wrap
  *(0.12.0)*.
- **The feedback contract.** What the crate answers — success, errors and status — lives HERE:
  `Result` with [`TlsError`](#error--tlserror) (never empty error messages — every variant
  carries enough context for the operator to see WHAT is wrong), plus the announcer's
  [`Status`](#status--for-alerting) for alerting. No error path carries key material. An answer
  not written here is a gap in the contract and should be reported — not interpreted.

## The wire format — all-English, FROZEN

The wire went English in 0.7.0 while it was still free (no service spoke the
§6 wire yet); the signed canonical bytes were unchanged. **The table below is frozen — changing
it is breaking regardless of semver:**

| What | Value |
|---|---|
| Canonical prefixes | `nettls-approve/v2` *(0.12.0)* · `nettls-rotate/v2` · `nettls-rotate-ack/v3` *(0.12.0)* · `nettls-pairsecret/v1` · `nettls-algsupport/v1` *(additive, 0.8.2)*, deprecated *(0.12.0)* · `nettls-rotate-handled/v2` *(0.12.0)* · `nettls-keychange/v1` *(0.12.0)*. The approval, the receipt and the handled message are signed with ML-DSA-65 with Ed25519, krypto's hybrid signature, under their prefix as the context. Their earlier versions, `nettls-approve/v1`, `nettls-rotate-ack/v2` and `nettls-rotate-handled/v1`, are signed with Ed25519 alone over the canonical bytes, with no context; they are read, verified with an Ed25519 key the program holds for the sender, and written only by choice *(0.12.0)* |
| Canonical form | UTF-8, LF between lines, **no** trailing LF; `prev` serializes as `-` when absent |
| JSON field names | all English: `approved_by`, `timestamp`, `mode`, `announcement`, …; a key the type does not know is refused when the JSON is read *(0.12.0)* |
| Mode values | `"pinning"` and `"rolling"` |
| File names on disk | `cert.pem` · `key.pem` · `pending-rotation.json` · `announcements.jsonl` · `material.locked` (the material, locked with the password) · `previous-key.locked`, or `previous-key.json` without a password (the previous key, and the certificate of the previous generation *(0.12.0)*) · `new/` (the next identity, before the switch) |
| Blob magics | `NETTLS\x01\x00` (lockbox) · FAFN (krypto) · `FAFH` (the envelope, which is krypto's HPKE envelope as it is *(0.12.0)*) · `NETENV\x01\x00` (nettls' own earlier envelope form: opened with the X25519 key it was sealed to, never made *(0.12.0)*) |
| KDF labels | `nettls/local-state/v1` (lockbox); the `key_id` in the FAFN header beside it is `nettls-local-st1`, not part of the derivation · `nettls/envelope/v2`, the HPKE `info` of the envelope, with no associated data *(0.12.0)* · `nettls/envelope/v1`, the HKDF `info` of the earlier envelope form, read only, with the sender's key as the salt; the `key_id` in its FAFN header is `nettls-envelope1`, not part of the derivation *(0.12.0)* |
| Test vectors | `testvectors/canonical.json` + `errors.json` — `canonical_hex` values byte-identical since 0.6, except the first line of the approval, the receipt and the handled message, whose versions changed *(0.12.0)*; their hybrid signatures are verified, never compared *(0.12.0)* · `testvectors/canonical-earlier.json`: the earlier form of those three, with their Ed25519 signatures, compared byte for byte *(0.12.0)* · `testvectors/envelope-earlier.json`: envelopes in the earlier form, made by the released code *(0.12.0)* · `testvectors/keychange.json`: one key change from an Ed25519 key, its old signature and hashes compared byte for byte, its hybrid new signature verified *(0.12.0)* |

---

## Root — what you meet first

```rust
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub fn install_crypto_provider() -> bool;   // idempotent; true if THIS call installed it
pub fn provider() -> Arc<rustls::crypto::CryptoProvider>;
```

`provider()` is rustls' aws-lc-rs default provider *(0.12.0)*, made once: every call returns the
same `Arc`. The configs nettls builds use it narrowed to their `TransportPolicy`, so they do not
depend on the process default. `install_crypto_provider` installs such a provider as the process
default only when none is installed; when one is, of any kind, it returns `false` and leaves it in
place.

Re-exported from the root: `TlsMaterial`, `CertSource`, `SelfSignedParams`, `CertOrigin`,
`KeyKind` *(0.12.0)*, `is_valid_san`, `CERT_FILE`, `KEY_FILE`, `MAX_VALID_DAYS`, `RotatingResolver`, `TlsError`,
`pinned_client_config`, `pinned_client_config_with_alpn`, `pinned_client_config_with`,
`cert_fingerprint_sha256`, `TransportCipher`, `TransportPolicy` *(0.8.3)*, `TransportVersion`,
`TransportGroup`, `BrowserSupport` *(0.12.0)*, `Expiry`,
`unverified_client_config`, `unverified_client_config_with` *(0.11.0)*.

`pub use rustls` — so you do not have to list rustls as a dependency just for the types (and
risk a line of your own with the wrong features).

The test helpers `pkcs8_for_test`, `pem_encode_for_test` and `fingerprint_for_test` are gone
*(0.11.0)*; they were made for the cross-test against the Python twin. Use
`TlsMaterial::anchor_pkcs8()`, `pem::encode` and `cert_fingerprint_sha256`.

**`pem` — building PEM** *(public since 0.8.1)*:

```rust
pub fn encode(label: &str, der: &[u8]) -> Result<Vec<u8>, TlsError>;   // RFC 7468, 64-char lines
```

PEM is TLS domain, so building it lives here. The base64 body is `krypto::base64` (canonical);
the intermediate is zeroized — the DER may be a private key. The returned buffer is the caller's
to protect; `save_pem` holds a key's PEM in a `SecretBuf` until it is on disk (0.8.3). Reading PEM goes through
`rustls-pki-types`' built-in `pem` module (0.8.1 — `rustls-pemfile` is out; it was flagged
unmaintained).

The block is `-----BEGIN {label}-----`, the base64 in lines of 64 characters, the last one possibly
shorter, and `-----END {label}-----`, each line ending in LF, the last one too.

`encode` fails with `TlsError::Encode` when the DER is over krypto's size limit, or the memory for
the base64 or the PEM text could not be reserved *(0.12.0)*. The label is 1 to 64 characters:
capital letters `A`–`Z`, digits and single spaces, with no space first or last; any other label is
`Params`, refused before the DER is encoded *(0.12.0)*.

**Traits of the public types:**

| Traits | Types |
|---|---|
| `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq` | `CertOrigin`, `Received`, `Drift`, `SignatureKind` and `KeyOwner` *(0.12.0)*; `Rejection` with `Display` *(0.12.0)*; `Expiry` with `Default`; `TransportCipher`, `TransportVersion`, `TransportGroup` and `BrowserSupport` *(0.12.0)* with `Hash`; `Level`, `PeerState` with `Serialize`; `Mode` with `Serialize`, `Deserialize` and `Display` (`pinning`, `rolling`); `KeyKind` with `Display` (`ECDSA P-256`, `ML-DSA-65`) *(0.12.0)*, and with `PartialOrd` and `Ord`, from older to newer *(0.12.0)* |
| `Debug`, `Clone`, `PartialEq`, `Eq` | `Generations`, `TransportPolicy` (with `Default`), `Announcement`, `Receipt`, `Handled`, `Approval`, `KeyChange` *(0.12.0)*, `Recognition`, `ChainState`, `Status`, `ModeCheck`, `Deviation`, `FallToMode1`, `OwnTrio` |
| `Debug`, `Clone`, `Serialize`, `Deserialize` | `AnnouncementJson`, `ReceiptJson`, `HandledJson`, `ApprovalJson`, `KeyChangeJson` *(0.12.0)*, `IdentityJson`, `SupportStatement` (deprecated *(0.12.0)*) |
| `Debug`, `Clone`, `Serialize` | `PeerReport`, `IdentityReport`, `RotationReport`, `Report`, `Summary` |
| `Debug`, `Clone` | `SelfSignedParams` (with `Default`), `Schedule`, `ClockDrift` (with `Default`), `RotatingResolver` (a clone shares the state) |
| `Clone`, `PartialEq`, `Eq`; `Debug` shows the first 16 hex digits of the fingerprint | `Generation` |
| `Clone` (a clone shares the state), `Debug` | `Trust` |
| `Clone` (a clone of a `pem` source copies the key PEM), `Debug` with the key redacted | `CertSource` |
| `Debug` with the key redacted | `TlsMaterial`, `RecipientKey`, `Pending` |
| `Debug`, `Display`, `std::error::Error`; no `From` conversions | `TlsError` |
| none | `OwnMaterial`, `Announcer`, `Context` |

---

## `material` — the certificate

| | |
|---|---|
| `CERT_FILE: &str` · `KEY_FILE: &str` | the file names `auto`/`save_pem` use (`cert.pem`, `key.pem`) |
| `MAX_VALID_DAYS: u32` | 397 — browsers reject lifetimes longer than 398 days; 397 leaves a margin |
| `is_valid_san(name: &str) -> bool` | is this a valid SAN? (syntax only, never DNS lookups), by the SAN rules under `SelfSignedParams`. A wildcard is accepted only as the whole first label with at least two labels after it, as in `*.example.no`; `*` and `*.no` are refused *(0.12.0)*. The rule counts labels and knows no list of two-part top-level names, so `*.co.uk` is accepted |

### `CertOrigin`

Where the certificate came from. **Log this.**

`Files` · `Pem` · `Generated` · `Reused` · `ReusedExpired` · `Ephemeral` — `#[non_exhaustive]`

`Files` and `Pem` are loaded by `CertSource::files` and `CertSource::pem`, whatever their dates.
`Generated` is made by `self_signed`, which writes nothing, or by `auto` and saved. `Reused` is the
pair stored in the `auto` directory, valid now by the system clock.

> `Ephemeral` means `save_pem` failed, for any reason, for the identity `auto` generated. When
> the certificate was not put in place, the next start generates another → a new fingerprint →
> everyone who pinned you loses you. When it was, the pair is settled and reused at the next
> start. `ReusedExpired` means an expired, or not yet valid, certificate was kept
> deliberately — regeneration must be an operator action, or every pinned pairing breaks
> silently. Both deserve loud log lines.
>
> `auto` makes a new identity only when the directory holds none. A stored one it cannot load is
> returned as an error, and the files are left untouched *(0.10.0)*. The error names the
> directory, also when it is `Params`, `LockedMemory` or `Encode` *(0.12.0)*.
> What an interrupted save left in the directory is settled first, as described under
> `TlsMaterial` below, and `repaired()` lists what was done *(0.12.0)*. `cert.pem` and `key.pem`
> in the directory are nettls' own files: a symbolic link, or anything else that is not a regular
> file, where one of them lies is `Io` naming it *(0.12.0)*.

### `SelfSignedParams`

```rust
pub struct SelfSignedParams {
    pub common_name: String,
    pub sans: Vec<String>,
    pub valid_days: u32,
    pub key: KeyKind,                                 // 0.12.0
}

impl SelfSignedParams {
    pub fn new(common_name: impl Into<String>, sans: impl IntoIterator<Item = impl Into<String>>) -> Self;
    pub fn valid_days(self, days: u32) -> Self;
    pub fn key(self, key: KeyKind) -> Self;           // 0.12.0
}
```
`Default` is CN `"nettls self-signed"`, SANs `localhost` and `127.0.0.1`, 365 days, an ML-DSA-65
key; `new` also sets 365 days and an ML-DSA-65 key *(0.12.0)*. `key` is the kind of key the
certificate carries, `KeyKind::MlDsa65` unless set *(0.12.0)*; `mode2_params` leaves it so, and
`mode1_params`, the certificate users see, sets `KeyKind::EcdsaP256` *(0.12.0)*. A certificate that
browsers or peers on TLS 1.2 must accept names `KeyKind::EcdsaP256`. Strings that parse as IP addresses become IP SANs, the rest DNS SANs. A generated
certificate is valid from one hour before it is made, so that a clock a little behind does not find
it not yet valid, until `valid_days` days after it is made: it lives `valid_days` days and one hour.

The parameters are checked when a certificate is generated (`self_signed`, `auto` when it
generates, `Announcer::prepare`); a stored pair that loads is reused without them being checked.
Each failure is `Params`: the SAN list is empty, or has more than 100 names *(0.12.0)*;
`valid_days` is outside 1 to 397; the common name
is empty or only whitespace, longer than 64 characters, or has a control character. A SAN that
parses as an IP address is taken as it is. A DNS name is at most 253 bytes, a trailing dot
counted (a longer one is refused by its length, and is not shown *(0.12.0)*), may end in one dot,
has no empty part, and each part is at most 63 bytes of ASCII letters
(either case), digits and hyphens, with no hyphen first or last; the wildcard rule is under
`is_valid_san`. A failure inside rcgen is `Generate`. A generated certificate whose PEM is over
`MAX_CERT_PEM_LEN` (16 KiB), the most an announcement carries, is refused with `Params`
*(0.12.0)*.

### `KeyKind` *(0.12.0)*

```rust
#[non_exhaustive]
pub enum KeyKind { EcdsaP256, MlDsa65 }

impl KeyKind {
    pub fn of_certificate(cert_der: &[u8]) -> Result<Option<KeyKind>, TlsError>;
}
```
The kind of key in a certificate: what `SelfSignedParams::key` asks a generated certificate to
carry, and what `of_certificate` and `TlsMaterial::key_kind` read from one. `EcdsaP256` is an
`id-ecPublicKey` key on the curve P-256. `MlDsa65` is ML-DSA-65 alone (FIPS 204), an
`id-ml-dsa-65` key (2.16.840.1.101.3.4.3.18) as RFC 9881 puts it in a certificate; the key nettls
generates for it is PKCS#8 in the seed form. `Display` gives `ECDSA P-256` and `ML-DSA-65`.

The kinds are ordered from older to newer, in the order they are declared: `EcdsaP256 <
MlDsa65` *(0.12.0)*. A rotation only moves forward in that order: the new certificate's kind is
never older than the current certificate's. `Announcer::prepare` refuses parameters that name an
older kind than the current key's, and `Announcement::new` and `verify` refuse an announcement of
such a certificate.

`of_certificate` gives `Some(EcdsaP256)` for a key `signature::p256_public_key` takes, and
`Some(MlDsa65)` for an `id-ml-dsa-65` key as RFC 9881 writes it: no parameters in its
AlgorithmIdentifier, no unused bits in the key's BIT STRING, and a key of 1952 bytes. It gives
`None` for any other key: RSA, Ed25519, EC on another curve, ML-DSA of another level, an
`id-ml-dsa-65` key that breaks one of those three rules, and an EC key on P-256 whose unused bits
or point `p256_public_key` refuses. Bytes that are not exactly one
certificate are `Certificate`, and more than 1 MiB is `Params`, refused before it is parsed.

**An ML-DSA-65 certificate is served in TLS 1.3 only, and only to a peer that offers ML-DSA-65**
among its signature schemes. Every client config nettls makes under a transport policy that allows
TLS 1.3 offers it, and completes the handshake with it on TLS 1.3, with each of the three
verifiers; under a policy that allows TLS 1.2 only, a client offers no ML-DSA scheme. A peer
that negotiates TLS 1.2 is refused: TLS 1.2 has no cipher suite for the key, so the server's error
is rustls' `PeerIncompatible(NoCipherSuitesInCommon)`, which `pin::classify` reads as
`NoCommonCipherSuite`: there is no suite for the kind of key in the certificate, though both ends
may offer the same cipher. The client hears
`handshake_failure` (`HandshakeFailureAlert`). Against a client that does not offer ML-DSA-65 the
server's error is `PeerIncompatible(NoSignatureSchemesInCommon)`, `Other` to `classify`, and the
client hears `handshake_failure`. A server that browsers reach, or whose policy allows TLS 1.2,
names ECDSA P-256.

The sizes, as measured: a generated ML-DSA-65 certificate with the default names is about 5.5 KB as
DER and 7.5 KB as PEM, against about 350 and 530 bytes for ECDSA P-256, and its private key is 54
bytes of PKCS#8, against 138. Under the 16 KiB a generated certificate's PEM may take, an ML-DSA-65
certificate with a short common name holds 25 names of 253 bytes, or 100 names of 64 bytes.

An announcement is signed with the certificates' keys, each in its own kind, so a chain moves
from one kind to the other by ordinary rotations: see `Announcer::prepare` and
`Announcement::verify` *(0.12.0)*.

### `CertSource`

```rust
impl CertSource {
    pub fn files(cert_path: impl Into<PathBuf>, key_path: impl Into<PathBuf>) -> Self;
    pub fn pem(cert_pem: impl Into<Vec<u8>>, key_pem: impl Into<Vec<u8>>) -> Self;
    pub fn self_signed(params: SelfSignedParams) -> Self;
    pub fn auto(dir: impl Into<PathBuf>, params: SelfSignedParams) -> Self;
}
```
`Debug` is redacted — it never reveals key material.

`self_signed` generates in memory and writes nothing: every `load` of it makes a new key and
certificate, so a new fingerprint. A service that restarts uses `auto`.

`files` and `pem` need at least one CERTIFICATE block, the first being the leaf the key is checked
against, and a PRIVATE KEY, RSA PRIVATE KEY or EC PRIVATE KEY block; a missing or unreadable
block is `Pem` at `load`, and so is a key that cannot be loaded, damaged or of a kind the
provider does not take *(0.12.0)*. A key that does not belong to the leaf is `KeyMismatch`, and a
leaf certificate that cannot be read is `Certificate` *(0.12.0)*. Every CERTIFICATE block of the
certificate PEM, in order, is the chain the server sends. Of the key PEM, the first PRIVATE KEY,
RSA PRIVATE KEY or EC PRIVATE KEY block is the key, and what follows it is not parsed.

Each file of `files` is at most 1 MiB: a longer one is `Io` at `load`, refused before it is read,
and so is a file that grows past 1 MiB while it is read. The certificate PEM and the key PEM given
to `pem` are each at most 1 MiB; a longer one is `Params` at `load`, refused before it is parsed
*(0.12.0)*. The files of `files` are the caller's and may be symbolic links; a missing one is `Io`
naming it, and an error about their content names both files *(0.12.0)*. What each path leads to
must be a regular file: a named pipe, a device or a directory is `Io` saying what it is, refused
before it is opened, and a link whose target is not there is `Io` saying so *(0.12.0)*.

### `TlsMaterial`

```rust
impl TlsMaterial {
    pub fn load(src: &CertSource) -> Result<Self, TlsError>;

    // facts
    pub fn fingerprint_sha256(&self) -> String;      // hex of the SHA-256 of the leaf DER — what clients pin
    pub fn not_after(&self) -> Option<i64>;          // unix
    pub fn not_before(&self) -> Option<i64>;
    pub fn days_until_expiry(&self) -> i64;          // negative when expired
    pub fn is_valid_now(&self) -> bool;
    pub fn sans(&self) -> &[String];
    pub fn subject(&self) -> &str;
    pub fn origin(&self) -> CertOrigin;
    pub fn repaired(&self) -> &[String];             // what loading it repaired, one sentence each (0.12.0)
    pub fn cert_chain(&self) -> &[CertificateDer<'static>];
    pub fn key_kind(&self) -> Result<Option<KeyKind>, TlsError>;   // the leaf's, by KeyKind::of_certificate (0.12.0)

    // use
    pub fn certified_key(&self) -> Result<Arc<rustls::sign::CertifiedKey>, TlsError>;
    pub fn server_config(&self) -> Result<Arc<ServerConfig>, TlsError>;   // default transport policy, ALPN h2+http/1.1
    pub fn server_config_with_alpn(&self, alpn: &[Vec<u8>]) -> Result<Arc<ServerConfig>, TlsError>;
    pub fn server_config_with(&self, alpn: &[Vec<u8>], transport: &TransportPolicy)
        -> Result<Arc<ServerConfig>, TlsError>;                           // 0.8.3 — see `transport`
    pub fn save_pem(&self, dir: &Path) -> Result<(), TlsError>;           // atomic; cert.pem 0644, key.pem 0600; both staged first (0.12.0)
    pub fn anchor_pkcs8(&self) -> Result<krypto::SecretBuf, TlsError>;    // 0.8.1 — see below
}
```

`load` refuses a leaf certificate whose SAN extension cannot be read, or that has a control
character in its subject or in a name in its SAN list, with `TlsError::Certificate` *(0.12.0)*.
Only control characters are refused; the stricter rules for names nettls generates itself do not
apply to a certificate that is loaded. `load` does not compare the dates with the clock: an expired
or not yet valid certificate loads from `files`, `pem` and `auto`; `is_valid_now` and
`days_until_expiry` are the calls for the dates.

**The facts.** `not_before` and `not_after` are the leaf's `notBefore` and `notAfter` in Unix
seconds, always `Some` for a loaded `TlsMaterial`. `is_valid_now` and `days_until_expiry` read the
system clock: the certificate is valid from `notBefore` through `notAfter`, both included, and
`days_until_expiry` is the time left in whole days, rounded down. `sans` is the leaf's SAN list in
the certificate's order, empty when it has none: a DNS name as written, an IP address as text (an
IP SAN that is neither 4 nor 16 bytes as `<IP SAN with N bytes>`), and any other kind of name as the
`x509-parser` crate writes it. `subject` is the subject's distinguished name as `x509-parser` writes
it. `cert_chain` is the chain as loaded, leaf first. `key_kind` is the kind of the leaf's key, as
`KeyKind::of_certificate` reads it: `None` for a key of another kind, such as RSA *(0.12.0)*.

`certified_key` builds rustls' `CertifiedKey` from the chain and the key with `provider()`, and
checks again that the key belongs to the leaf; a refusal is `KeyMismatch`, or `Certificate` or
`Pem` *(0.12.0)*, as at `load`. `RotatingResolver::new` refuses as it does.

**Saving the pair** *(0.12.0)*. `save_pem` writes both files to temp files beside them,
`cert.tmp` and `key.tmp`, and syncs the directory, before either is put in place; then it renames the certificate and
syncs the directory, then renames the key and syncs the directory again, so the certificate's
rename is on disk before the key's is made. A failure before the first rename leaves the stored
pair as it was and removes the temp files it made; if one cannot be removed, the error says so.
If the sync after the first rename or the key's rename fails, the new certificate
is in place, its key is left in `key.tmp`, and the error says so. If only the last sync fails,
the error says that the files are in place. What an interrupted save left is settled before
every save, before `auto` loads the pair, and when an `Announcer` starts: `cert.tmp`,
with or without `key.tmp`, means nothing was put in place, and both are removed; `key.tmp` alone
is given mode 0600, synced and put in place when it belongs to the certificate in place, by the same
check `load` makes. A `key.tmp` alone that does not belong to it, or has no certificate beside
it, is `Io` naming it: the save cannot explain it, so it is left untouched, since it may be the
only copy of a key, and removing it is the operator's. A temp file that is a symbolic link is
removed and never read; one that is not a regular file, or cannot be read or removed, is an
error that names it. A `key.tmp`, or the certificate in place it is checked against, over 1 MiB
is `Io` and is not read *(0.12.0)*. `save_pem` creates `dir` and any missing parent with mode
0700, set explicitly so the umask does not change it; an existing directory keeps its mode. A
symbolic link, or anything else that is not a regular file, where `cert.pem` or `key.pem` goes is
`Io`, and nothing is written. A private key form it cannot write as PEM is `Pem`. A chain or a
key whose PEM would be over 1 MiB, which the next load refuses, is `Params`, and nothing is
written or changed on disk *(0.12.0)*. `cert.pem` holds every certificate of the chain as a
CERTIFICATE block, leaf first. `key.pem` holds the key in the form it was loaded in: PRIVATE KEY
(PKCS#8, the form of a key nettls generates), RSA PRIVATE KEY (PKCS#1) or EC PRIVATE KEY (SEC1).
Both are PEM as `pem::encode` writes it.

**What a load repaired** *(0.12.0)*. `repaired()` lists what loading the material repaired in its
directory, one plain sentence each with the path: what was done, and why it was the only right
answer. Only `auto` repairs anything: temp files of a save that put nothing in place, removed;
a `key.tmp` that belongs to the certificate in place, put in place; a symbolic link where a temp
file goes, removed. For any other source, and when nothing was left, the list is empty. When
`auto` fails after it has repaired something, the error ends with "; before this, " and those
sentences, and keeps its class. What `save_pem` settles before it writes is not listed: it
returns nothing but its error.

**`anchor_pkcs8` (0.8.1)** is the ONE documented place the key crosses from the TLS domain into
the §6 domain: it feeds `Announcer::new`'s anchor, so announcements are signed with the same
identity the server serves. It is not a general key export — the output is PKCS#8 for the anchor
construction, nothing else. **Since 0.8.3 it is a `krypto::SecretBuf`** (was `Vec<u8>`): locked
memory, wiped on drop, `[REDACTED]` in `Debug`, readable only through `expose`. A PKCS#8 key is
passed through as it is, whatever its algorithm and form *(0.12.0)*: an ML-DSA-65 key nettls
generates is the 54-byte seed form, and one loaded from elsewhere in another PKCS#8 form is given
in that form. An `Announcer` whose anchor key is neither ECDSA P-256 nor ML-DSA-65 in the seed
form starts and serves, and `prepare` refuses with `Sign` *(0.12.0)*. A SEC1 key (EC PRIVATE KEY) is
built into PKCS#8 with the public point from the certificate: a certificate whose key is not an
uncompressed P-256 point is `ProofInvalid`, and a SEC1 key not in the strict P-256 form is `Sign`.
Any other key, an RSA PRIVATE KEY, is `Sign`.

**Private keys in memory (0.8.3).** Every key the crate *holds* — the generation triple in
`OwnMaterial`/`Pending`, the anchor above, PEM read from or written to disk — is a `SecretBuf`.
Short-lived buffers that cannot be (the key PEM handed in via `CertSource::pem`, the base64 inside
`pem::encode`, a leftover `key.tmp` as it is read back, and *(0.12.0)* the previous key as it is
checked against the certificate the previous-key file carries) are `zeroize::Zeroizing` — guaranteed
wipe, no lock. What the announcer locks, and the previous-key file it writes, are built in place
in locked memory; the previous key read back from `previous-key.json` goes into one buffer
reserved once at that file's bound of 1 MiB, and is wiped *(0.12.0)*. What nettls does not wipe:

- The digits `serde_json` formats or reads for each byte of the previous key, on its stack, as
  the key is written to JSON and read back from it, with or without a password. The buffers
  themselves are the ones named above, and are wiped *(0.12.0)*.
- The copies of the key `TlsMaterial` hands to rustls (`clone_key()`), also of the previous key at
  that check *(0.12.0)*; rustls' provider
  (aws-lc-rs) loads them under `Zeroizing`.
- The buffer of the PEM reader of `rustls-pki-types`, which reads every private key nettls reads
  from PEM: it copies the key's base64 into the buffer, in ordinary memory, and frees it without
  wiping it. When the buffer grows for a long key, the blocks it leaves are freed the same way;
  and when the base64 cannot be decoded, so is the part of the key decoded before the fault. A
  private-key block in the certificate PEM a program gives or names, a combined file or the same
  PEM given as both, lies in an ordinary buffer that is not wiped, and the reader of the
  certificates decodes every block it knows, so it copies and decodes that key too, into ordinary
  buffers it frees unwiped, also when the load succeeds.
- The handshake secrets and record keys of a TLS connection, held by rustls and the cipher
  library in their own memory, not locked. For the AEGIS-256 suite nettls adds, nettls holds the
  record key in a `Zeroizing` array, wiped when rustls drops the suite's encrypter or decrypter
  but not locked, and copies it for each record into a value of the `aegis` crate that is not
  wiped.
- What krypto's Ed25519 signing leaves on the stack, when a message is signed with an Ed25519
  key, which is only by the caller's choice, and when a key change is made from one: krypto
  overwrites the stack afterwards *(0.12.0)*.
- What krypto's P-256 signing leaves on the stack, when a message is signed with a certificate's
  ECDSA P-256 key, with `krypto::sign::ecdsa_p256_sign`, and when such a key is checked with
  `ecdsa_p256_public`: krypto parses the key into the `p256` crate's signing key, which wipes its
  scalar when it is dropped, and overwrites the stack afterwards *(0.12.0)*.
- What krypto's ML-DSA-65 signing leaves on the stack, when a message is signed with a
  certificate's ML-DSA-65 key, with `krypto::sign::mldsa65_sign`, and when such a key is checked
  with `mldsa65_public`: krypto hands ML-DSA the seed where it lies in locked memory, wipes the key
  expanded from it when it is dropped, and overwrites the stack afterwards *(0.12.0)*.
- What krypto's X25519 key agreement leaves on the stack when an envelope in nettls' own earlier
  form is opened: `krypto::exchange::x25519_shared` copies the recipient's X25519 private key onto
  the stack and builds the shared secret in x25519-dalek's types, and krypto overwrites the stack
  afterwards *(0.12.0)*.
- What krypto expands from a recipient's X-Wing private key each time it opens with it, at
  `envelope::open`, each time it gives its public key with `hpke_kem_public`, at
  `RecipientKey::from_private`, `from_private_with` and in the pair check of `from_bytes` and
  `from_bytes_with`, and when `generate` or `generate_with` makes an X-Wing pair *(0.12.0)*: the
  32-byte key lies on the stack, and X-Wing expands it into the ML-KEM decapsulation key and an
  X25519 secret in ordinary memory, not locked. X-Wing wipes them when they are dropped, and krypto
  overwrites the stack afterwards. For an X25519 recipient key, `hpke_kem_public` copies the private
  key onto the stack into x25519-dalek's secret type to give the public key; krypto overwrites the
  stack afterwards here too.

**The honest limit:** `TlsMaterial` keeps the
key as rustls' `PrivateKeyDer` (wrapped in `Zeroizing`, ordinary heap), and rustls holds
its own parsed copy for as long as a `ServerConfig` lives; rcgen holds the fresh key pair
during generation. Neither can be locked from here. `SecretBuf::from_vec`, or *(0.12.0)*
`SecretBuf::fill_with` where a secret is built in place, failing (`mlock`, `RLIMIT_MEMLOCK`, or
*(0.12.0)* content over krypto's size limit, `krypto::MAX_DATA_BYTES`) is a hard error — never a
silent fallback to ordinary memory.

---

### `cert_fingerprint_sha256`

```rust
pub fn cert_fingerprint_sha256(cert_der: &[u8]) -> Result<String, TlsError>;
```

The SHA-256 fingerprint of a certificate in DER — the same value as
`TlsMaterial::fingerprint_sha256`, but for a certificate you have merely **seen**. The way into
"observing is not trusting": connect unverified only to *read* the peer's identity and show it
to the operator (the certificate is sent in cleartext in every handshake anyway). *(Lived in the
retired `rotation` module before 0.8.2.)*

It fails with `TlsError::Encode` when the fingerprint cannot be encoded as hex *(0.12.0)*. It
hashes the bytes it is given and does not check that they are a certificate. More than 1 MiB of
DER is `Params`, refused before it is hashed *(0.12.0)*.

Every fingerprint nettls gives out (`TlsMaterial::fingerprint_sha256`, `Generation::fingerprint`,
`cert_fingerprint_sha256`) is 64 lowercase hex characters, with no prefix and no separators. Where
a fingerprint comes in as text to compare (`Generations::observed`, the `expected_new_fp` of
`Receipt::verify` and `Handled::verify`), the text is compared exactly, so another form of the same
fingerprint never matches.

## `provider` · `pin` · `resolver`

```rust
// provider
pub fn provider() -> Arc<CryptoProvider>;
pub fn install_crypto_provider() -> bool;

// pin — static pinning; against a ROTATING peer, use generations::Trust instead
pub fn pinned_client_config(fingerprint_sha256: &str) -> Result<Arc<ClientConfig>, TlsError>;
pub fn pinned_client_config_with_alpn(fingerprint_sha256: &str, alpn: &[Vec<u8>]) -> Result<Arc<ClientConfig>, TlsError>;
pub fn pinned_client_config_with(fingerprint_sha256: &str, alpn: &[Vec<u8>], transport: &TransportPolicy,
                                 expiry: Expiry) -> Result<Arc<ClientConfig>, TlsError>;   // 0.8.3, expiry 0.11.0

pub enum Expiry { Enforce, Ignore }                                          // 0.11.0; Default = Enforce
#[non_exhaustive]
pub enum Rejection { Untrusted, Expired { now: i64, not_after: i64 },
                     NotYetValid { now: i64, not_before: i64 }, BadHandshakeSignature,
                     NoCommonVersion, NoCommonGroup, NoCommonCipherSuite,
                     ProtocolVersionAlert, HandshakeFailureAlert, Other }    // 0.11.0; the six before Other, non_exhaustive, Display: 0.12.0
pub fn classify(err: &(dyn std::error::Error + 'static)) -> Rejection;      // 0.11.0

// enrollment only — see the enrollment rule (0.11.0)
pub fn unverified_client_config() -> Result<Arc<ClientConfig>, TlsError>;
pub fn unverified_client_config_with(alpn: &[Vec<u8>], transport: &TransportPolicy)
    -> Result<Arc<ClientConfig>, TlsError>;
```

**Enrollment** *(0.11.0)*. `unverified_client_config` accepts any server certificate, whatever its
dates, so a peer nobody has approved yet can be looked at. The handshake signature is still
verified in full: the server must hold the key for the certificate it shows. Read the certificate
from the connection (`peer_certificates()`) and approve its fingerprint out of band; the
connection itself is for looking only — [the enrollment rule](#the-enrollment-rule--trust-over-an-unverified-connection-contract).

**Dates** *(0.11.0)*. The client checks the identity first, then the certificate's dates against
the handshake's time. One that is expired or not yet valid is refused with rustls' own
`CertificateError::ExpiredContext` or `NotValidYetContext`, which carry the dates; an unknown
certificate is refused as untrusted whatever its dates. The short forms always check;
`Expiry::Ignore` in the `_with` forms turns the date check off, as an explicit choice. The same
holds for `Trust`. `classify` takes the error a connection returned — a `rustls::Error`, the
`io::Error` tokio-rustls gives, or any error with one in its `source()` chain — and says whether it
was untrusted, expired or not yet valid, with the dates in Unix seconds. It follows an `io::Error`
to the error it wraps through `get_ref()`, at every layer, so a `rustls::Error` in an `io::Error`
in another `io::Error` is found *(0.12.0)*. The server side does not
check its own dates: it serves what it has, and the status report warns. The `Announcer`'s switch
does check the certificate it is about to install, against the system clock, and refuses one that
is not valid yet or has expired; the status report is `Alert` for a certificate that is not valid
yet at the `now` it is given *(0.12.0)*. A certificate is valid from `notBefore` through
`notAfter`, both included. Under `Expiry::Enforce`, a certificate that passes the identity check
but whose dates cannot be read is refused with rustls' `CertificateError::BadEncoding`, which
`classify` gives as `Other`.

**Refused handshakes** *(0.12.0)*. `classify` also names a handshake that failed because the two
ends have nothing in common, on a client or a server. `NoCommonVersion`, `NoCommonGroup` and
`NoCommonCipherSuite` are what this end found itself: the peer uses no TLS version this end has
enabled, or offers no key-exchange group this end can use, or no cipher suite this end can use
with its certificate; rustls finds a missing group or suite only on the server side. `ProtocolVersionAlert` and `HandshakeFailureAlert` are the
alert the peer sent: a nettls (rustls) peer sends `protocol_version` for a missing version and
`handshake_failure` for a missing group or suite where the code that drives its connection writes
the alert before closing, as tokio-rustls' `TlsAcceptor` and Python's `Stream` do. In Python,
`TlsConnection` and `SSLContext.wrap_bio` leave the alert among the bytes to send (`take_outgoing`,
the outgoing BIO), and the other end receives it only if the code that carries the bytes sends
them before it closes the transport. Another TLS stack may answer with a different alert, which stays `Other`. A `handshake_failure` alert alone does not say what is missing — no common group, no common
suite, or another reason — and its text says so. On a nettls client, `BadHandshakeSignature` says
that the server's handshake signature does not verify against the key in the certificate it
showed, so the server has not shown that it holds that key, as with a server that shows a
certificate the client trusts, within its dates, without holding its key; the server sees only the
client's alert, which `classify` leaves as `Other`. The dates are checked before the signature:
where they are enforced, a certificate outside them is `Expired` or `NotYetValid` whether or not
the server holds its key. nettls' own configurations check no certificate chain; a rustls
configuration that does gives `CertificateError::BadSignature` for a certificate its issuer did
not sign, which `classify` also names `BadHandshakeSignature` *(0.12.0)*. `Display` gives each answer as one plain
sentence. `Rejection` is `#[non_exhaustive]`: a `match` on it outside the crate needs a `_` arm.

**The pin.** `fingerprint_sha256` is 64 hex digits, either case. Whitespace around it is trimmed,
one prefix `sha256:`, `SHA256:` or `sha256-` is dropped, and colons, spaces, hyphens, tabs and line
breaks between the digits are skipped; any other character, or another number of digits, is
`TlsError::Fingerprint`. A text over 256 bytes is `Fingerprint` too, refused before it is read
*(0.12.0)*.

**What is checked.** The pinned and `Trust` verifiers ignore the server name and any intermediate
certificates: the identity is the SHA-256 of the leaf alone. `RotatingResolver` ignores SNI. A poisoned lock
during a handshake makes `Trust` refuse the handshake with rustls' `Error::Other` holding
`TlsError::LockPoisoned`, which `classify` gives as `Other` *(0.12.0)*, and the resolver offer no
certificate. The refusing client sends `handshake_failure`, so a nettls server's `classify`
answers `HandshakeFailureAlert` when the alert reaches it *(0.12.0)*. The client configs without an `alpn` argument (`pinned_client_config`,
`unverified_client_config`, `Trust::client_config`) set no ALPN, and an empty `alpn` list turns
ALPN off in every config builder that takes one. Every call that takes an ALPN list, each
`_with_alpn` and `_with` builder of `TlsMaterial`, `RotatingResolver`, `Trust` and `pin`, and
`TlsConnection.client` in Python, takes at most 16 entries of 1 to 255 bytes each; any other list is
`Params` *(0.12.0)*. The client configs of `pin` send no client certificate and turn session
resumption off, so the server's certificate is checked at every handshake, also on a reconnect.
The server configs of `TlsMaterial` and `RotatingResolver` ask for no client certificate and offer
no session resumption: they send no TLS 1.3 session tickets and keep no session for resuming, by a
ticket or a TLS 1.2 session ID *(0.12.0)*. Built from a policy of `TransportPolicy::browsers`, they
leave session resumption as rustls sets it *(0.12.0)*.

### `transport` — the channel's versions, groups and cipher are the consumer's choice *(new in 0.8.3; versions and groups 0.12.0)*

The same principle as the at-rest cipher menu — the crate offers, the consumer chooses —
applied to the TLS channel itself. Every config builder has a `*_with`
variant taking a `TransportPolicy`; the builders without one use `TransportPolicy::default()`.

```rust
#[non_exhaustive]
pub enum TransportCipher { Aes256Gcm, ChaCha20Poly1305, Aegis256 }   // wire names: TLS has ChaCha20, not XChaCha20
impl TransportCipher { pub fn token(self) -> &'static str; }   // "aes256gcm" · "chacha20poly1305" · "aegis256"

#[non_exhaustive]
pub enum TransportVersion { Tls13, Tls12 }                                  // 0.12.0
impl TransportVersion { pub fn token(self) -> &'static str; }   // "tls13" · "tls12"

#[non_exhaustive]
pub enum TransportGroup { X25519Mlkem768, X25519, Secp256r1, Secp384r1 }    // 0.12.0
impl TransportGroup { pub fn token(self) -> &'static str; }   // "x25519mlkem768" · "x25519" · "secp256r1" · "secp384r1"

#[non_exhaustive]
pub enum BrowserSupport { Strict, Normal, Legacy }                          // 0.12.0
impl BrowserSupport { pub fn token(self) -> &'static str; }   // "strict" · "normal" · "legacy"

pub struct TransportPolicy { .. }   // Default = TLS 1.3, X25519MLKEM768, AES-256-GCM, each alone (0.12.0)
impl TransportPolicy {
    pub fn only(cipher: TransportCipher) -> Self;                             // on TLS 1.3 with X25519MLKEM768 (0.12.0)
    pub fn new(ciphers: &[TransportCipher]) -> Result<Self, TlsError>;   // consumer's order; empty/repeated → Params; TLS 1.3 with X25519MLKEM768 (0.12.0)
    pub fn browsers(mode: BrowserSupport) -> Self;                            // 0.12.0, the table below
    pub fn exactly(versions: &[TransportVersion], groups: &[TransportGroup],
                   ciphers: &[TransportCipher]) -> Result<Self, TlsError>;     // 0.12.0
    pub fn versions(&self) -> &[TransportVersion];                           // 0.12.0, as written
    pub fn groups(&self) -> &[TransportGroup];                               // 0.12.0
    pub fn ciphers(&self) -> &[TransportCipher];
}
```

**Ready-made policies for a server that browsers reach** *(0.12.0)*. `TransportPolicy::browsers`
gives one policy per `BrowserSupport` mode. It cannot fail; each mode has lists `exactly`
accepts, and `Strict` has the lists of `TransportPolicy::default()`. A server config built from a
policy of `browsers` leaves session resumption as rustls sets it, which browsers use; one built
from a policy made any other way offers none *(0.12.0)*. So a policy of `browsers` is not equal to
a policy with the same lists from `exactly` or `default()` *(0.12.0)*. What a mode holds can change
from one release of nettls to the next; a program that wants a fixed list states it with `exactly`.

| Mode | Versions | Groups | Ciphers, in order | Reaches |
|---|---|---|---|---|
| `Strict` | TLS 1.3 | X25519MLKEM768 | AES-256-GCM | browsers that have X25519MLKEM768 |
| `Normal` | TLS 1.3 | X25519MLKEM768, X25519, secp256r1, secp384r1 | AES-256-GCM | browsers and tools that have TLS 1.3 with AES-256-GCM |
| `Legacy` | TLS 1.3, TLS 1.2 | X25519MLKEM768, X25519, secp256r1, secp384r1 | AES-256-GCM, ChaCha20-Poly1305 | also peers on TLS 1.2 that have ECDHE with AES-256-GCM or ChaCha20-Poly1305: older browsers and tools |

No mode allows AES-128, a CBC cipher suite, or TLS 1.1 and older: a peer that offers only those is
refused.

- **Between nettls ends nothing is negotiated** *(0.12.0)*. The default is **TLS 1.3 with
  X25519MLKEM768 alone and AES-256-GCM alone**, so two nettls ends on the default have one
  choice each and nothing to agree on. Anything wider is what the program has chosen in its
  policy, a mode of `browsers` or lists of its own with `exactly`: TLS 1.2 and the classical
  groups, typically for a server that also answers browsers, and the other ciphers. A peer
  without TLS 1.3 or without the hybrid is refused by the default: `classify` gives
  `NoCommonVersion` or `NoCommonGroup` on the end that found it and, when the alert reaches it,
  `ProtocolVersionAlert` or `HandshakeFailureAlert` on the other.
- **No session resumption on the server side** *(0.12.0)*. A server config built from a policy
  not made by `browsers` sends no TLS 1.3 session tickets and keeps no session for resuming, so
  each connection to it makes a full handshake; nettls clients resume nothing either. A policy
  made by `browsers` leaves the server's session resumption as rustls sets it, for the browsers.
- **A policy that cannot work is refused when it is made** *(0.12.0)*, with `Params`: an empty
  list or a repeated entry in any of the three; TLS 1.2 without a classical group, or without a
  cipher that has a TLS 1.2 form (`Aes256Gcm`, `ChaCha20Poly1305`); `X25519Mlkem768` or
  `Aegis256` when TLS 1.3 is not allowed, since both are TLS 1.3 only. TLS 1.2 alone is allowed.
- **What the orders mean** *(0.12.0)*. Groups: a client sends a key share for the first group in
  its list with ML-KEM (`X25519Mlkem768`) and one for the first classical group in it; a server
  takes, of the groups in the client's list that it allows, `X25519Mlkem768` first, then
  `secp384r1`, then `X25519` or `secp256r1`, whichever the client lists first, so a server's group
  order has no effect and a client that puts a classical group first still ends on
  `X25519Mlkem768` against a server that allows it. Versions: TLS 1.3 is used whenever both ends
  allow it, whatever order the list is written in. A config carries only the suites of its ciphers
  for its versions.
- **AES-256-GCM, the default cipher** (decided 2026-09-04) — the one AEAD every party in the
  party speaks: rustls, OpenSSL, every browser since 2014. Up to 0.8.2 the configs
  offered ring's full list (nine suites, AES-128 included); that list is gone.
- **The consumer's list, in the consumer's order.** rustls picks the first suite in *our* list
  the peer also offers; the server's list decides. Nothing outside the list is ever used.
- **No common suite → hard handshake failure** (`NoCipherSuitesInCommon` server-side, an alert
  client-side when it is delivered; `classify` gives `NoCommonCipherSuite` and `HandshakeFailureAlert` *(0.12.0)*). No
  fallback, no renegotiation on the peer's word. Widening a server policy
  never breaks a default client: keep `Aes256Gcm` in the list.
- One choice covers **both protocol versions** when the policy allows TLS 1.2 — the TLS 1.3 suite
  and the TLS 1.2 ECDHE pair with the same AEAD — so allowing TLS 1.2 for older browsers does not
  reopen a weaker AEAD.
- The suites: `Aes256Gcm` is `TLS13_AES_256_GCM_SHA384`, then
  `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` and `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`;
  `ChaCha20Poly1305` is `TLS13_CHACHA20_POLY1305_SHA256`, then
  `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` and `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`;
  `Aegis256` is `aegis::suite()` alone. A config lists them in the policy's cipher order, each
  cipher's suites in that order.
- AEGIS-256 in the transport is the third choice, built as a deliberate deviation — see
  `aegis` below. The process-global provider (`install_crypto_provider`, for *other*
  libraries in the process) is the aws-lc-rs full default and is not touched by a policy.

### `aegis` — AEGIS-256 in the channel: a deliberate deviation, built to be replaced *(0.8.3)*

```rust
pub const CODEPOINT: u16 = 0xFF06;        // TLS private use — NOT the IANA TLS_AEGIS_256_SHA512 (0x1306)
pub fn suite() -> SupportedCipherSuite;   // what TransportCipher::Aegis256 puts in the list
```

Offered only when a consumer lists `TransportCipher::Aegis256`; **never the default**. Two nettls
ends speak it, from Rust or from Python (`nettls-py`, 0.11.0); a foreign peer (OpenSSL, a browser)
skips it as an unknown suite — the fallback rule realised by TLS itself: list `[Aegis256, Aes256Gcm]`
and a nettls peer lands on AEGIS, everyone else on AES-256-GCM, with no negotiation code of ours.

**Why it deviates (decided 2026-09-04):** rustls 0.23 gives every TLS 1.3 AEAD a fixed 12-byte
IV (`NONCE_LEN`), its development line allows at most 16 (`Iv::MAX_LEN`), and AEGIS-256 needs
32; rustls issue #3428 (opened 2026-11-13) asks for 32 and had no maintainer answer on
2026-11-16. So this suite, written down as what it is:

| Deviation | What we do |
|---|---|
| nonce | rustls' 12-byte TLS 1.3 nonce (`iv XOR seq`), left-aligned, zero-padded to 32 — unique per key because the TLS nonce is |
| code point | `0xFF06` (private use), echoing `0x1306` — a non-standard suite does not squat on the IANA point |
| hash pairing | SHA-384 HKDF, reusing the provider's `TLS13_AES_256_GCM_SHA384` suite; the standard pairs SHA-512, but the provider's hash types are private to rustls and we add no primitive glue |

The AEAD is the `aegis` crate (the primitive krypto uses at rest, vector-verified), 256-bit key,
128-bit tag, record AAD exactly as rustls computes it. TLS 1.3 only. Nothing cryptographic is
implemented here — the file is the seam between rustls' record layer and the primitive.

The suite gives rustls a limit of 2^48 records under one key; at the limit rustls updates its
sending key with a TLS 1.3 key update. It offers no key export: rustls'
`dangerous_extract_secrets` (kernel TLS) fails for a connection on this suite.

**The exit:** when rustls ships AEGIS suites or a 32-byte IV, `aegis.rs` is *replaced* — drop the
padding and the private point, use `0x1306` with SHA-512 — and `TransportCipher::Aegis256` stays
as the consumer's name. The unit test `the_deviation_still_has_its_reason` fails once rustls'
TLS 1.3 IV is no longer a fixed 12-byte array (`NONCE_LEN` or the size of `Iv` changes), so the
exit is announced by the build.

### `RotatingResolver` — change certificates without a restart

```rust
impl RotatingResolver {
    pub fn new(material: &TlsMaterial) -> Result<Self, TlsError>;
    pub fn swap(&self, material: &TlsMaterial) -> Result<String, TlsError>;  // → the old fingerprint
    pub fn fingerprint_sha256(&self) -> Result<String, TlsError>;            // what is served NOW
        // a poisoned lock is `LockPoisoned` (0.12.0)
    pub fn certificate_der(&self) -> Result<Vec<u8>, TlsError>;      // the leaf served NOW, DER (0.12.0)
    pub fn certificate_pem(&self) -> Result<String, TlsError>;       // the same, one CERTIFICATE block (0.12.0)
    pub fn not_after(&self) -> Result<i64, TlsError>;                // its notAfter, unix time (0.12.0)
    pub fn server_config(&self) -> Result<Arc<ServerConfig>, TlsError>;   // default transport policy, ALPN h2+http/1.1
    pub fn server_config_with_alpn(&self, alpn: &[Vec<u8>]) -> Result<Arc<ServerConfig>, TlsError>;
    pub fn server_config_with(&self, alpn: &[Vec<u8>], transport: &TransportPolicy)
        -> Result<Arc<ServerConfig>, TlsError>;                           // 0.8.3 — see `transport`
}
```
Implements `ResolvesServerCert`. **Build the config once** — it is live, and `swap` takes effect
on it. `Clone` shares state. `swap` validates before switching: a rejected pair (`KeyMismatch`,
or `Certificate` or `Pem` for a certificate or a key rustls cannot use *(0.12.0)*) never replaces
one that works. `swap` changes the certificate for new handshakes only; connections already open
keep the one they were made with. A poisoned lock is `LockPoisoned`, and nothing is swapped.

`certificate_der`, `certificate_pem` and `not_after` give the certificate served now, also after
a `swap` *(0.12.0)*: the leaf as DER, the same as one CERTIFICATE block made with `pem::encode`
(the form `IdentityJson::new` and `TlsMaterial` take), and its `notAfter` as unix time. Its kind of
key is `KeyKind::of_certificate(&resolver.certificate_der()?)`. Each fails with `LockPoisoned` for
a poisoned lock, and with `Certificate` when the resolver holds no certificate; `certificate_pem`
also as `pem::encode` does, and `not_after` with the reader's own error when the certificate
cannot be read.

---

## `generations` — which certificates apply

```rust
pub struct Generation { .. }
impl Generation {
    pub fn from_der(der: impl Into<Vec<u8>>) -> Result<Self, TlsError>;
    pub fn from_pem(pem: &str) -> Result<Self, TlsError>;
    pub fn der(&self) -> &[u8];
    pub fn fingerprint(&self) -> &str;
}

pub enum Received { Stored, Known }   // Known = idempotent re-receipt, not an error
```

A `Generation` is always exactly one X.509 certificate, of any key type: `from_der`, and `from_pem`
after reading the one CERTIFICATE block, refuse anything else, bytes left over after the
certificate included, with `TlsError::Certificate` *(0.12.0)*. `from_pem` refuses PEM that has
not exactly one CERTIFICATE block with `Pem`, PEM with another PEM block or with text outside the
CERTIFICATE block with `Pem` too *(0.12.0)*, and PEM over `MAX_CERT_PEM_LEN` with `Params`, as
`der_from_pem` does *(0.12.0)*. A `Generation` may hold any key type, but `receive` verifies an
announcement with the key of `current`, and of `previous` when there is one, each in its own kind,
ECDSA P-256 or ML-DSA-65 *(0.12.0)*: with a key of another kind there, no announcement verifies,
and the signature check is `ProofInvalid`, naming `sig_curr` or `sig_prev` *(0.12.0)*.

`Generation::from_der` fails with `TlsError::Encode` when the fingerprint cannot be encoded as hex
*(0.12.0)*.

A certificate given as DER is at most 1 MiB in the calls that parse it *(0.12.0)*:
`Generation::from_der`, `p256_public_key`, `verify_p256`, `mldsa65_public_key` and
`verify_mldsa65` *(0.12.0)*, and the verify call that reads a key from a certificate with them, `Announcement::verify` (the receiver's certificates, also through
`Recognition::verify` and `Context`). More is `Params`, refused before it is parsed.
`Announcement::verify` compares the receiver's fingerprints before it reads a key, and refuses a
certificate of the receiver's over 1 MiB with `Params` before it hashes it, naming `curr_cert_der`
or `prev_cert_der` *(0.12.0)*. The deprecated `SupportStatement::verify` reads no certificate: it
returns `Negotiation` *(0.12.0)*.

### `Generations` — the state for ONE peer

```rust
impl Generations {
    pub fn from_approval(current: Generation) -> Self;
    pub fn restore(previous: Option<Generation>, current: Generation, next: Option<Generation>)
        -> Result<Self, TlsError>;   // your own storage back in; shape-checked, trust not verifiable (0.12.0)
    pub fn receive(&mut self, k: &Announcement, expected_announcer: &str)
        -> Result<Received, TlsError>;   // another announcer is refused, nothing stored (0.12.0)
    pub fn observed(&mut self, fp: &str) -> bool;                    // promotion ON OBSERVATION
        // call only after the handshake signature has held (0.12.0)
    pub fn accepted_in_handshake(&self) -> Vec<&Generation>;         // current + next — NEVER previous
    pub fn for_signing(&self) -> (Option<&Generation>, &Generation); // (previous, current)
    pub fn current(&self) -> &Generation;
    pub fn previous(&self) -> Option<&Generation>;
    pub fn next(&self) -> Option<&Generation>;
    pub fn is_bootstrap(&self) -> bool;                              // no previous yet
}
```

The two roles do not overlap: `previous` verifies announcements but lets no one into a
handshake.

`observed` promotes on the fingerprint alone, and `next` is public: call it only after the
handshake signature has held, as `Trust` does *(0.12.0)*. `observed` returns `true` when `fp` is
`next`, and promotes the state: the old `current` becomes `previous`, `next` becomes `current`,
there is no `next`, and the old `previous` is dropped. For `current`, or any other fingerprint, it
returns `false` and changes nothing.

`restore` checks the shape only: `previous`, `current` and `next` must be pairwise different, else
`Params`.

`receive` takes the name of the peer the state belongs to, and passes it on to
`Announcement::verify`: an announcement from another announcer is refused, and nothing is stored
*(0.12.0)*.

`receive` verifies the announcement first, also when it names the certificate already stored as
`next`: `Stored` and `Known` are given only to an announcement that verifies, and one that does not
is an error *(0.12.0)*. The one who receives acknowledges every time. On `Stored` it sends the
[`Receipt`](#receipt--the-gate). On `Known` it has handled this announcement before: it sends the
`Receipt` first, unchanged, and then a [`Handled`](#handled--the-acknowledgement-once-more-0120)
*(0.12.0)*. `Trust::receive` verifies and answers the same way. An announcement that verifies and
names another certificate than the stored `next` replaces it, and `receive` returns `Stored`: the
earlier `next` is no longer accepted in a handshake.

### `Trust` — the thread-safe wrapper, wired to TLS

```rust
impl Trust {
    pub fn from_approval(current: Generation) -> Self;
    pub fn from_state(g: Generations) -> Self;
    pub fn receive(&self, k: &Announcement, expected_announcer: &str)
        -> Result<Received, TlsError>;   // &self, not &mut; expected_announcer (0.12.0)
    pub fn state(&self) -> Result<Generations, TlsError>;                    // snapshot for storage
    pub fn client_config(&self) -> Result<Arc<ClientConfig>, TlsError>;      // LIVE — build once
    pub fn client_config_with_alpn(&self, alpn: &[Vec<u8>]) -> Result<Arc<ClientConfig>, TlsError>;
    pub fn client_config_with(&self, alpn: &[Vec<u8>], transport: &TransportPolicy, expiry: Expiry)
        -> Result<Arc<ClientConfig>, TlsError>;                           // 0.8.3, expiry 0.11.0
}
```

An expired or not yet valid certificate is refused as in `pin` *(0.11.0)*. `receive` and `state`
return `TlsError::LockPoisoned` when the lock around the state is poisoned.

The verifier promotes `next` only after the handshake signature holds *(0.10.0)*.
`client_config` and `client_config_with_alpn` build with `TransportPolicy::default()`. Every config
`Trust` builds turns session resumption off, as `pin`'s do: each connection makes a full handshake,
so the certificate is checked, and `next` promoted, at each one.

---

## `announcement` — "here is my next certificate"

```rust
pub fn fingerprint_from_pem(pem: &str) -> Result<String, TlsError>;
pub fn der_from_pem(pem: &str) -> Result<Vec<u8>, TlsError>;   // exactly ONE CERTIFICATE block

pub const MAX_CERT_PEM_LEN: usize = 16 * 1024;      // DoS cap on incoming PEM
pub const ARCHIVE_FILE: &str = "announcements.jsonl";
pub fn archive(dir: &Path, k: &Announcement) -> Result<(), TlsError>;             // append-only audit
        // created 0600; a missing `dir` → Io, nothing created; one write per record, synced (0.12.0)
        // a record over 64 KiB → Params; nothing is written, the file is not opened (0.12.0)
        // past 64 MiB → Io, nothing is written; a link → Io; Encode if it cannot be serialized (0.12.0)
pub fn read_archive(dir: &Path) -> Result<(Vec<Announcement>, usize), TlsError>;  // → (read, skipped)
        // form-checked only, nothing verified; a line that is not UTF-8 is skipped too (0.12.0)
        // no file → (empty, 0); a line of only ASCII whitespace is ignored and not counted
        // over 64 MiB → Io, not read; a line over 64 KiB is skipped and counted (0.12.0)
        // a link, or anything else that is not a regular file → Io (0.12.0)
```

`der_from_pem` refuses a PEM over `MAX_CERT_PEM_LEN` (16 KiB) with `Params`, before it is parsed
*(0.12.0)*. Every certificate PEM nettls parses for an announcement, an identity or a `Generation`
goes through it: `fingerprint_from_pem`, `Announcement::new` and `verify`, `Generation::from_pem`
and the reading of an `IdentityJson`, and *(0.12.0)* `Announcement::from_json` and
`IdentityJson::new`. A certificate PEM is exactly one PEM block labelled `CERTIFICATE` and nothing
else: no other PEM block, and nothing outside the block but ASCII white space (space, tab, CR, LF);
blank lines before or after the block, and CRLF line ends, are taken; the BEGIN and END lines begin
their line, and only spaces may follow the BEGIN marker on its line *(0.12.0)*. Inside, the block
holds base64 and white space only (space and U+0009 to U+000D); a header line, such as
`Proc-Type:`, is `Pem` *(0.12.0)*. `der_from_pem`
returns the bytes of the one CERTIFICATE block and does not read them as an X.509 certificate; PEM
it cannot read, no CERTIFICATE block, or more than one, is `Pem`, and so is *(0.12.0)* a PEM with
another PEM block or with text outside the CERTIFICATE block, in a text that repeats no part of
the PEM. `fingerprint_from_pem` is the SHA-256 of those bytes, 64 lowercase hex
characters without prefix, and fails with `Encode` when it cannot be encoded as hex *(0.12.0)*.
`read_archive` gives the records in the order of the file, oldest first. A `dir` that is not there
reads as an archive that is not there, `(empty, 0)`, where `archive` refuses it with `Io`.
`read_archive` refuses an archive over 64 MiB, and one that
grows past 64 MiB while it is read, with `Io`. `archive` refuses a record longer than the 64 KiB
`read_archive` reads with `Params`, and writes nothing, so it never writes a line `read_archive`
skips *(0.12.0)*. A record that would take the file past the 64 MiB `read_archive` reads is `Io`
naming the file, and nothing is written, so the consumer replaces the archive before it is full
*(0.12.0)*. The archive is one of nettls' own files: `archive` creates it with mode 0600, set
explicitly; a file that exists keeps its mode. A `dir` that is not there is `Io` naming it, and
nothing is created. Each record
is synced; a write that is cut short, as by a limit on the file's size, is `Io` saying that part of
the record may be in the file and the reader passes over it. A record that was written but could
not be synced is `Io` saying so, and so is a file just created whose directory could not be synced:
the record is in the file, and a second call adds it again *(0.12.0)*. When the file does not end in a line
break, as when a record was cut short, the next
record is written after one, so the piece that was cut short stays a line of its own, which
`read_archive` skips and counts. A symbolic link, or anything else that is not a regular file,
where the archive lies is `Io` for both calls *(0.12.0)*.

### `Announcement`

```rust
impl Announcement {
    pub fn new(
        announcer: &str,
        prev: Option<(&str, &krypto::SecretBuf)>,   // (fingerprint, PKCS#8) — None at the very first rotation
        curr: (&str, &krypto::SecretBuf),           // (fingerprint, PKCS#8) — SecretBuf since 0.8.3
        new_cert_pem: &str,
        sent_at: i64,
    ) -> Result<Self, TlsError>;

    pub fn canonical(&self) -> Result<Vec<u8>, TlsError>;
    pub fn verify(&self, expected_announcer: &str, prev_cert_der: Option<&[u8]>, curr_cert_der: &[u8])
        -> Result<(), TlsError>;   // expected_announcer (0.12.0)
    pub fn to_json(&self) -> Result<AnnouncementJson, TlsError>;
    pub fn from_json(j: &AnnouncementJson) -> Result<Self, TlsError>;   // fail-closed

    pub fn announcer(&self) -> &str;
    pub fn new_fingerprint(&self) -> &str;
    pub fn new_cert_pem(&self) -> &str;
    pub fn sent_at(&self) -> i64;
    pub fn is_bootstrap(&self) -> bool;   // no prev_fingerprint: single-signed
}
```

> If `prev` is available, both signatures **must** be made. An announcement that could have been
> double-signed but is not, is a weakened announcement.
>
> `verify` checks against the **receiver's own** state: a single signature is accepted only when
> the receiver has no previous — and (A8) a receiver holding **only an anchor** accepts a
> double-signed announcement whose `curr` matches the anchor: generation numbering is local to
> the receiver.

`verify` checks the announcer first: an announcement from another peer than `expected_announcer`
is refused before anything else *(0.12.0)*. Before it is compared, `expected_announcer` must be a
component name; one outside the rule is `Params`, and is not shown *(0.12.0)*.

`verify` requires `new_cert_pem` to be an X.509 certificate whose key is of a kind nettls makes,
ECDSA P-256 or ML-DSA-65, right after the fingerprint check and before the rest is checked: it is
the key the next announcement is signed with *(0.12.0)*. `new` refuses a `new_cert_pem` that is
not such a certificate by the same check, with the same class and text, before anything is signed
*(0.12.0)*. A `new_cert_pem` without exactly one CERTIFICATE block is `Pem`, and so is one with
another PEM block or with text outside the CERTIFICATE block, by the rule of `der_from_pem`
*(0.12.0)*; one whose block is not exactly one X.509 certificate is `Certificate`, and one whose
key is of neither kind is `ProofInvalid`: an EC key with the reason `p256_public_key` gives, an
`id-ml-dsa-65` key not as RFC 9881 writes it with the reason `mldsa65_public_key` gives, any other
key with its OID; the last two texts begin with `new_cert_pem in the announcement:` *(0.12.0)*. In
`verify`, a `new_fingerprint` that is not the SHA-256 of `new_cert_pem` is `ProofInvalid`. `new`
does not check that a fingerprint in `prev` or `curr` belongs to the key beside it: a wrong pair
makes an announcement that does not verify.

**A chain only moves forward** *(0.12.0)*. A `new_cert_pem` whose key is of an older kind, in the
order of `KeyKind`, than the current certificate's is `ProofInvalid`, its text beginning with
`new_cert_pem in the announcement:` and saying that a rotation does not go back to an older kind:
`verify` takes the current kind from `curr_cert_der`, once the current signature holds, and `new`
from the current key itself, before anything is signed, with the same class and text. The
previous certificate plays no part in it. A receiver that refuses stores nothing.

**Each key signs in its own kind** *(0.12.0)*. `new` reads the kind of each key from the key
itself: an ECDSA P-256 key in PKCS#8 makes an ECDSA P-256 signature, as `sign_p256` does, and an
ML-DSA-65 key in the seed form an ML-DSA-65 signature, as `sign_mldsa65` does. The key's length
decides which reader krypto is asked: a key of 54 bytes, the length of the seed form, goes to the
ML-DSA-65 reader alone, any other to the ECDSA P-256 reader alone. A key the reader refuses is
`Sign`, naming the key ("the current signing key", "the previous signing key"), the reader asked,
and krypto's reason. `verify` verifies each signature in the kind of the receiver's
certificate that holds its key: `sig_curr` with `curr_cert_der`, `sig_prev` with `prev_cert_der`,
an ECDSA P-256 certificate as `verify_p256` does and an ML-DSA-65 certificate as `verify_mldsa65`
does. Nothing in the message names the kind, and nothing is tried in the other kind: a signature of
the other kind does not hold. An ML-DSA-65 signature that is not 3309 bytes is refused by krypto as
a format error before it verifies anything, and nettls gives that as `ProofInvalid`, with krypto's
text, which gives the length. A receiver's certificate whose key is of neither kind is
`ProofInvalid`. Each of these names `sig_curr` or `sig_prev`. So a chain moves from ECDSA P-256 to
ML-DSA-65 by ordinary rotations, and a receiver follows without knowing that a change is under
way.

The order of the checks in `verify`: the expected announcer and the announcer, `new_fingerprint`
against `new_cert_pem`, the key in `new_cert_pem`, `curr_cert_der` against `curr_fingerprint`,
the canonical form (which refuses an announcement that names one certificate twice), the current
signature, the kind of the key in `new_cert_pem` against the kind of `curr_cert_der`'s
*(0.12.0)*, and last what the receiver's previous calls for: with a previous and a double-signed
announcement, `prev_cert_der` against `prev_fingerprint` and then the previous signature. Each of
the receiver's certificates is checked against the 1 MiB bound where it is first hashed, so an
over-large `curr_cert_der` or `prev_cert_der` is `Params` at its place in that order *(0.12.0)*.

`AnnouncementJson` (serialized form; the field names are contract): `v` · `announcer` ·
`prev_fingerprint` · `curr_fingerprint` · `new_fingerprint` · `new_cert_pem` · `sent_at` ·
`sig_prev` · `sig_curr`. `prev_fingerprint` and `sig_prev` are optional, and left out of the JSON
when absent. `from_json` reads each signature up to 6618 hex characters, the 3309 bytes of an
ML-DSA-65 signature, the longer of the two kinds; a longer one is `Proof`, refused before it is
decoded *(0.12.0)*. An announcement with two ML-DSA-65 signatures and an ML-DSA-65 certificate with
the default names is about 21 KB of JSON, well within the bounds it meets: a line of the archive
(64 KiB), the pending-rotation file (1 MiB) and the JSON text the Python binding reads (1 MiB).

`to_json` fails with `TlsError::Encode` when a signature cannot be encoded as hex *(0.12.0)*.

### `Receipt` — the gate

```rust
impl Receipt {
    pub fn new(acker: &str, announcer: &str, new_fp: &str, sent_at: i64, signing_key: &krypto::SecretBuf)
        -> Result<Self, TlsError>;   // hybrid private key, 64 bytes (0.12.0)
    pub fn new_with(acker: &str, announcer: &str, new_fp: &str, sent_at: i64,
                    signing_key: &krypto::SecretBuf, kind: SignatureKind) -> Result<Self, TlsError>;   // (0.12.0)
    pub fn canonical(&self) -> Result<Vec<u8>, TlsError>;
    pub fn kind(&self) -> SignatureKind;   // (0.12.0)
    pub fn verify(&self, expected_acker: &str, pinned_pubkey: &[u8], expected_new_fp: &str)
        -> Result<(), TlsError>;   // expected_acker (0.12.0); pinned_pubkey: 1984 or 32 bytes (0.12.0)
    pub fn to_json(&self) -> Result<ReceiptJson, TlsError>;
    pub fn from_json(j: &ReceiptJson) -> Result<Self, TlsError>;
    pub fn acker(&self) -> &str;
    pub fn announcer(&self) -> &str;   // (0.12.0)
    pub fn new_fingerprint(&self) -> &str;
    pub fn sent_at(&self) -> i64;
}
```

`ReceiptJson`: `v` · `acker` · `announcer` · `new_fingerprint` · `sent_at` · `sig`

`to_json` fails with `TlsError::Encode` when the signature cannot be encoded as hex *(0.12.0)*.

**The signature** *(0.12.0)*. A receipt is signed once with the acker's key, ML-DSA-65 with
Ed25519, krypto's hybrid signature, under its first line, `nettls-rotate-ack/v3`, as the context.
The hybrid holds as long as either half does: ML-DSA-65 is designed to stand against a quantum
computer, and Ed25519 still holds against anyone without one. The private key, which the caller
makes with `krypto::sign::mldsa65_ed25519_keypair` and holds, is 64 bytes; the public key the peer
pins is 1984 bytes; `sig` is 3373 bytes, exactly 6746 lowercase hex characters. `new` with a
private key of another length is `Sign`, with krypto's text, which gives both lengths; a failure
inside krypto is `Sign` with krypto's reason, and a random source that does not answer is `Random`
*(0.12.0)*. For a receipt in this form, `verify` refuses a
`pinned_pubkey` of neither 1984 nor 32 bytes, or a 1984-byte key whose Ed25519 half krypto refuses,
with `Params`, after the acker and the fingerprint are checked and before the signature is; a
32-byte key is the earlier kind, below; a signature that does not hold is `ProofInvalid`.
`from_json` refuses a `sig` that is not exactly 6746 lowercase hex characters with `Proof`. The
signature's ML-DSA half is randomized, so two receipts with the same fields have different
signatures. krypto states that signing runs on a thread with a stack of 320 KiB in an optimised
build and 576 KiB in a debug build, as it measured them on x86-64 Linux; a thread with less may
overflow its stack, which ends the process and is not an error nettls can return. The handled
message and the approval are signed the same way.

**The earlier form** *(0.12.0)*. `nettls-rotate-ack/v2` is the receipt signed with the acker's
Ed25519 key alone, over the canonical bytes, with no context: `sig` is 64 bytes, exactly 128
lowercase hex characters. `new_with(…, SignatureKind::Ed25519)` makes it, with a 32-byte Ed25519
private key, for a peer that holds the acker's key in that kind; a key of another length is
`Sign`, with krypto's text. `new` and `new_with(…, SignatureKind::MlDsa65Ed25519)` make the newest
form. `from_json` reads both versions, and `v` decides the form; another `v` is `Proof`, naming
both, and a `sig` that is not exactly the length of the form's signature in lowercase hex is
`Proof`. `kind()` says which form a receipt is in. `to_json` writes the version of the receipt's
form.

**Which key verifies which form** *(0.12.0)*. The length of `pinned_pubkey` decides, before any
signature is checked: 1984 bytes is an ML-DSA-65 with Ed25519 key, 32 bytes an Ed25519 key. A
receipt whose form does not fit the kind of the key is `ProofInvalid`: one in the earlier form
against a 1984-byte key ("a message weaker than the key held is not accepted"), and the Ed25519
half inside that key is never used to check it; a hybrid one against a 32-byte key ("a message is
verified only with the kind of key held for its sender"). A key of any other length is `Params`,
naming the length the form takes. An Ed25519 key krypto refuses, one that is not a curve point or
not the canonical encoding of its point, is `Params`; an Ed25519 signature that does not hold is
`ProofInvalid`, and so, as krypto checks strictly, is one under a key of small order. While the
program holds an Ed25519 key for a peer, that peer's receipts can be forged by whoever can forge
Ed25519, which a quantum computer can. krypto marks its Ed25519 functions as on the way out, so the
earlier form is read and written for as long as krypto has them.

`verify` requires the expected acker, the pinned key and the expected fingerprint: a genuine
receipt from another peer is refused before anything else *(0.12.0)*, and a genuine receipt for a
*different* rotation is a replay and must not make you roll. Before anything is compared,
`expected_acker` must be a component name and `expected_new_fp` 64 lowercase hex characters, by
`require_component_name` and `require_fingerprint`; a value outside its rule is `Params`, and is
not shown *(0.12.0)*. `verify` compares the acker and the fingerprint, not the receipt's
`announcer`, which is signed with it; `announcer()` reads it. `Handled::verify` does the same. A
program that calls `verify` directly compares `announcer()` with its own name itself.
`Announcer::acked` and `Announcer::acked_handled` compare it; `Schedule::acked` and
`Schedule::acked_handled` do not *(0.12.0)*.

### `Handled` — the acknowledgement once more *(0.12.0)*

```rust
impl Handled {
    pub fn new(acker: &str, announcer: &str, new_fp: &str, sent_at: i64, signing_key: &krypto::SecretBuf)
        -> Result<Self, TlsError>;   // hybrid private key, 64 bytes (0.12.0)
    pub fn new_with(acker: &str, announcer: &str, new_fp: &str, sent_at: i64,
                    signing_key: &krypto::SecretBuf, kind: SignatureKind) -> Result<Self, TlsError>;   // (0.12.0)
    pub fn canonical(&self) -> Result<Vec<u8>, TlsError>;
    pub fn kind(&self) -> SignatureKind;   // (0.12.0)
    pub fn verify(&self, expected_acker: &str, pinned_pubkey: &[u8], expected_new_fp: &str)
        -> Result<(), TlsError>;   // expected_acker (0.12.0); pinned_pubkey: 1984 or 32 bytes (0.12.0)
    pub fn to_json(&self) -> Result<HandledJson, TlsError>;
    pub fn from_json(j: &HandledJson) -> Result<Self, TlsError>;
    pub fn acker(&self) -> &str;
    pub fn announcer(&self) -> &str;   // (0.12.0)
    pub fn new_fingerprint(&self) -> &str;
    pub fn sent_at(&self) -> i64;
}
```

`HandledJson`: `v` · `acker` · `announcer` · `new_fingerprint` · `sent_at` · `sig`

"This I have handled; here is the acknowledgement once more." The one who receives an announcement
and gets `Received::Known` sends the `Receipt` first, unchanged, and then this. It carries the
receipt's fields under its own first line, `nettls-rotate-handled/v2`, signed once with the acker's
key as the receipt is, under that line as the context *(0.12.0)*, so a receipt's signature never
holds for it, nor the other way round. `verify` requires the expected acker *(0.12.0)*, the pinned
key and the expected fingerprint, as for a receipt, and checks `expected_acker` and
`expected_new_fp` by their rules first, and the pinned key as for a receipt *(0.12.0)*. `to_json`
fails with `TlsError::Encode` when the signature cannot be encoded as hex. Its earlier form,
`nettls-rotate-handled/v1`, is signed with the acker's Ed25519 key alone, made with
`new_with(…, SignatureKind::Ed25519)`, read, and verified, as the receipt's earlier form is
*(0.12.0)*.

For the one who announces, a `Handled` that verifies counts as a receipt: an earlier receipt may
have been lost, but the peer is ready. Hand it to `Announcer::acked_handled`, which verifies it
before it strikes the peer, as `Announcer::acked` does a receipt *(0.12.0)*.

The announcer takes the receipt and the handled message in either order: once the peer is struck,
another valid acknowledgement from it gets `Ok` and changes nothing. A node on a nettls from before
the hybrid signature refuses both in their newest form by their version *(0.12.0)*.

### `IdentityJson` — what a service publishes

Fields: `fingerprint` (stored as given: `new` neither adds nor removes a `sha256:` prefix, and
takes it with or without one *(0.12.0)*) · `cert_pem` · `not_after` · `mode` · `sent_at` ·
`announcement` *(field names ARE the wire names — the wire went fully English in 0.7.0)*.
`not_after` (optional; the expiry as ISO 8601 text, stored as given and not parsed as a date) and
`announcement` (an optional `AnnouncementJson`) are left out of the JSON when absent; `mode` is a
`Mode`, `sent_at` an `i64`.

```rust
impl IdentityJson {
    pub fn new(fingerprint: impl Into<String>, cert_pem: impl Into<String>,
               not_after: Option<String>, mode: Mode, sent_at: i64,
               announcement: Option<&Announcement>) -> Result<Self, TlsError>;
}
```

Read `fingerprint`/`cert_pem` **from what is actually served** (the resolver's
`fingerprint_sha256()` and `certificate_pem()` *(0.12.0)*), never from a cached startup value.
`new` fails with `TlsError::Encode` when the announcement's signatures cannot be encoded as hex
*(0.12.0)*, and with `Params` for a `cert_pem` over `MAX_CERT_PEM_LEN`
*(0.12.0)*. A `cert_pem` that is not exactly one CERTIFICATE block, by the rule of `der_from_pem`,
is `Pem`, as `Announcement::new` refuses it; `new` does not read the block as an X.509
certificate *(0.12.0)*. It also fails with `Params`, before anything is stored, for a
`fingerprint` that is not 64 lowercase hex characters after an optional `sha256:` prefix (the test
`require_fingerprint` makes), and for a `not_after` that is empty, longer than 64 characters, or
holds a control character; the value is not shown *(0.12.0)*. An empty `not_after` is refused:
leave it out with `None` instead. `new` does not compare `fingerprint` with `cert_pem`.

Reading an `IdentityJson` (serde, and `loads` in Python) requires `fingerprint`, written as
lowercase hex with or without its `sha256:` prefix, to be the SHA-256 of the one certificate in
`cert_pem`. A mismatch, or a `cert_pem` that is not exactly one X.509 certificate, fails the read
*(0.12.0)*, and so does a `cert_pem` with another PEM block or with text outside the CERTIFICATE
block, by the rule of `der_from_pem` *(0.12.0)*, and a `cert_pem` over `MAX_CERT_PEM_LEN`, before
it is parsed *(0.12.0)*. A
`fingerprint` over 71 bytes (`sha256:` and 64 hex characters) fails the read before `cert_pem` is
parsed, and is not shown; a shorter one that is not the certificate's is shown with its control
characters escaped. A `not_after` fails the read by the rule `new` holds it to *(0.12.0)*. The
`announcement`, when present, is checked as `Announcement::from_json` checks it, and a failure fails
the read with `announcement:` and the reason that check gives; that is its form only, and its
signatures are not verified *(0.12.0)*.

---

## `approval` — the operator's approval

```rust
impl Approval {
    pub fn new(peer: &str, fingerprint: &str, approved_by: &str, timestamp: i64,
               key_id: &str, signing_key: &krypto::SecretBuf) -> Result<Self, TlsError>;   // 64 bytes (0.12.0)
    pub fn new_with(peer: &str, fingerprint: &str, approved_by: &str, timestamp: i64, key_id: &str,
                    signing_key: &krypto::SecretBuf, kind: SignatureKind) -> Result<Self, TlsError>;   // (0.12.0)
    pub fn canonical(&self) -> Result<Vec<u8>, TlsError>;
    pub fn kind(&self) -> SignatureKind;   // (0.12.0)
    pub fn verify(&self, expected_peer: &str, look_up_key: &dyn Fn(&str) -> Option<Vec<u8>>)
        -> Result<(), TlsError>;   // expected_peer (0.12.0)
    pub fn fingerprint(&self) -> &str;
    pub fn peer(&self) -> &str;
    pub fn approved_by(&self) -> &str;
    pub fn key_id(&self) -> &str;
    pub fn timestamp(&self) -> i64;   // (0.12.0)
    pub fn to_json(&self) -> Result<ApprovalJson, TlsError>;
    pub fn from_json(j: &ApprovalJson) -> Result<Self, TlsError>;
}

pub struct Context<'a> {
    pub peer: &'a str,                                  // the counterpart expected (0.12.0)
    pub keys: &'a dyn Fn(&str) -> Option<Vec<u8>>,      // key_id → public key: hybrid, 1984 bytes, or Ed25519, 32 (0.12.0)
    pub previous_der: Option<&'a [u8]>,                 // the receiver's previous generation
    pub current_der: Option<&'a [u8]>,                  // the receiver's current generation
}

pub enum Recognition { Operator(Approval), Schedule(Box<Announcement>) }
impl Recognition {
    pub fn verify(&self, k: &Context<'_>) -> Result<(), TlsError>;   // ONE code path for gen 0 and n
    pub fn peer(&self) -> &str;         // the approval's peer or the announcement's announcer (0.12.0)
    pub fn fingerprint(&self) -> &str;  // the approval's fingerprint or the announcement's new_fingerprint
    pub fn is_anchor(&self) -> bool;    // operator approval = the root
}
```

`Recognition::verify` reads `peer` and `keys` for an approval, and `peer`, `previous_der` and
`current_der` for an announcement; the other fields are not read *(0.12.0)*. An announcement with
no `current_der` is `Params` *(0.12.0)*.

`Approval::verify` checks the peer first, then the operator key, before the key is looked up;
**Names** under [`canonical`](#canonical--what-actually-gets-signed) has the rule *(0.12.0)*. An
operator key, `op:<name>`, may sign only approvals by `<name>`: `Approval::verify` refuses an
approval it signed for someone else with `ProofInvalid`, before the key is looked up.
`Approval::new` and `from_json` do not check it, so such an approval can be made and read, and
does not verify.

`ApprovalJson`: `v` · `peer` · `fingerprint` · `approved_by` · `timestamp` · `key_id` · `sig`
*(field names ARE the wire names)*

The approval is signed as a receipt is *(0.12.0)*: with the approving party's ML-DSA-65 with
Ed25519 key, under its first line, `nettls-approve/v2`, as the context; `sig` is exactly 6746
lowercase hex characters. `new` takes the 64-byte private key, and a key of another length is
`Sign`, with krypto's text. A `key_id` for which `look_up_key` gives `None` is `Chain`, naming the
`key_id`. The key `look_up_key` gives for `key_id` is 1984 bytes; one of neither
1984 nor 32 bytes, or an Ed25519 half krypto refuses, is `Params`, named by the `key_id`, before the
signature is checked, and a signature that does not hold is `ProofInvalid`. krypto states the same
stack for signing as for a receipt.

Its earlier form, `nettls-approve/v1`, is signed with the approving party's Ed25519 key alone, made
with `new_with(…, SignatureKind::Ed25519)`, read, and verified against a 32-byte key the registry
gives for `key_id`, as the receipt's earlier form is *(0.12.0)*. The length of the key the lookup
gives decides which form verifies; an approval whose form does not fit it is `ProofInvalid`. While
the registry holds an Ed25519 key for a `key_id`, approvals under it can be forged by whoever can
forge Ed25519, which a quantum computer can, and a forged approval is a generation 0.

`Approval::to_json` fails with `TlsError::Encode` when the signature cannot be encoded as hex
*(0.12.0)*.

---

## `keychange` — the old signing key vouches for the new one *(0.12.0)*

```rust
#[non_exhaustive]
pub enum KeyOwner { Component, KeyId }     // "component" / "key-id" on the wire

impl KeyChange {
    pub fn new(owner_kind: KeyOwner, owner: &str, sent_at: i64,
               old_signing_key: &krypto::SecretBuf, old_kind: SignatureKind,
               new_signing_key: &krypto::SecretBuf) -> Result<Self, TlsError>;
    pub fn canonical(&self) -> Result<Vec<u8>, TlsError>;
    pub fn verify(&self, expected_owner_kind: KeyOwner, expected_owner: &str, held_key: &[u8])
        -> Result<Vec<u8>, TlsError>;   // the new public key, 1984 bytes
    pub fn owner_kind(&self) -> KeyOwner;
    pub fn owner(&self) -> &str;
    pub fn old_kind(&self) -> SignatureKind;
    pub fn sent_at(&self) -> i64;
    pub fn to_json(&self) -> Result<KeyChangeJson, TlsError>;
    pub fn from_json(j: &KeyChangeJson) -> Result<Self, TlsError>;
}
```

`KeyChangeJson`: `v` · `owner_kind` · `owner` · `old_key_sha256` · `new_key_sha256` · `new_key` ·
`sent_at` · `sig_old` · `sig_new` *(field names ARE the wire names)*; a key the type does not know is
refused when the JSON is read.

A signing key the program holds for a peer, the key that signs a component's receipts and handled
messages or the key behind an approval's `key_id`, is replaced in one of two ways: the operator hands
out the new public key, or, by choice, the owner sends a key change. The key change is signed by the
old key, which vouches for the new one, and by the new key, which shows it is held, over the
canonical form `keychange_v1` gives (`nettls-keychange/v1`, the owner kind, the owner, the SHA-256
of the old and of the new public key, `sent_at`). The program that holds the old key verifies it and
gets the new public key back, and stores it in the old one's place; nettls keeps no state. One
message serves both owners: a `Component` by its component name, a `KeyId`, such as `portal` or
`op:<name>`, by the rule of an approval's `key_id`. The owner kind is signed, so a change for the
component `portal` is not one for the key id `portal`.

The old key is Ed25519 (`old_kind` `SignatureKind::Ed25519`, a 32-byte private key, `sig_old` 64
bytes, over the canonical bytes alone) or ML-DSA-65 with Ed25519 (a 64-byte private key, `sig_old`
3373 bytes, under the first line as its context). The new key is always ML-DSA-65 with Ed25519,
and never the same key as the old: `new` has no way to name another kind. The JSON, and so
`to_json().new_key`, carries the new key as the message states it, unverified. `verify` is the only
way to get it with the proof that the held key vouches for it, and a program stores only what
`verify` returns.

**A key change is only as strong as the old key.** Whoever holds a stolen old key, or can forge its
signatures, as a quantum computer can for Ed25519, can carry the trust to a key of their own. Where
the old key may be compromised, start fresh: hand out a new key, and for an operator's key make a new
approval. nettls keeps no record of a key change, so two changes from the same old key both verify
for as long as the old key is held; `sent_at`, the signer's own clock, is there for the program to
choose. A change from an Ed25519 key rests on krypto's Ed25519 functions, which krypto marks as on
the way out.

`new` refuses an `owner` outside its kind's rule, and an old and a new key that are the same key,
with `Params`; a key of the wrong length, or a failure inside krypto, is `Sign`, naming the old or
the new key, and a random source that does not answer is `Random` *(0.12.0)*. krypto states the same stack for signing as for a receipt.

`verify` checks, in this order: `expected_owner` by its kind's rule (`Params`); the owner and its
kind are the expected ones (`ProofInvalid`); `held_key` is 32 bytes (Ed25519) or 1984 bytes
(ML-DSA-65 with Ed25519), which decides its kind before any cryptography (`Params`); its kind is
that of `sig_old`, and its SHA-256 is the one the change names as the old key's (`ProofInvalid`);
the old key's signature holds; the new key's SHA-256 is the one the change names; the new key's
signature holds (`ProofInvalid`, naming which signature). A held key krypto refuses is `Params`; a
new key krypto refuses is `ProofInvalid`, since it comes with the message. The SHA-256 values in
the texts are of public keys.

`from_json` refuses with `Proof`: a `v` that is not `nettls-keychange/v1`; an `owner_kind`, `owner`,
`old_key_sha256` or `new_key_sha256` outside its rule, or two equal hashes, as `keychange_v1` does; a
`new_key` that is not exactly 3968 lowercase hex characters; a `sig_old` that is not exactly 128 or
6746, whose length gives the old key's kind; a `sig_new` that is not exactly 6746; each length
before its field is decoded. `to_json` fails with `TlsError::Encode` when a key or a signature
cannot be encoded as hex.

---

## `announcer` — the rhythm and the state machine

### Constants

| Group | Type | Names |
|---|---|---|
| Time | `i64` | `DAY_S` (86 400) · `NOMINAL_AGE_DAYS` (7) · `SPREAD_DAYS` (±2) · `MIN_BETWEEN_ROLLS_S` (86 400) · `ALARM_AFTER_S` (12 h) · `ROLL_WITHOUT_ACKS_AFTER_S` (14 d) *(0.12.0)* |
| Lifetime | `u32`; `MODE1_WARN_DAYS` is `i64` | `MODE2_LIFETIME_DAYS` (30) · `MODE1_MIN_DAYS` (47) · `MODE1_DEFAULT_DAYS` (90) · `MODE1_MAX_DAYS` (365) · `MODE1_WARN_DAYS` (30) |
| Clock drift | `i64` | `DRIFT_NORMAL_S` (5) · `DRIFT_WARNING_S` (30) · `DRIFT_JUMP_S` (10) |
| File | `&str` | `PENDING_FILE` (`pending-rotation.json`) |

### Mode

```rust
pub enum Mode { Pinning, Rolling }     // wire values: "pinning" / "rolling"
pub enum ModeCheck { Agree(Mode), Disagree { ours: Mode, theirs: Mode } }

pub fn check_mode(ours: Mode, theirs: Mode) -> ModeCheck;  // compares, NEVER negotiates
impl ModeCheck { pub fn message(&self, peer: &str) -> Option<String>; pub fn can_roll(&self) -> bool; }

pub fn mode2_params(common_name: impl Into<String>, sans: impl IntoIterator<Item = impl Into<String>>)
    -> SelfSignedParams;                                   // always 30 days; an ML-DSA-65 key (0.12.0)
pub fn mode1_params(common_name: impl Into<String>, sans: impl IntoIterator<Item = impl Into<String>>,
                    days: Option<u32>) -> Result<SelfSignedParams, TlsError>;
                    // None → 90 days; below 47 or above 365 → Params; an ECDSA P-256 key (0.12.0)
pub fn mode1_should_warn(now: i64, expires: i64) -> bool;                          // at 30 days left
```

`Mode::Pinning` is mode 1: no rotation; the lifetime is the certificate's, and any change of trust
is an operator's action. `Mode::Rolling` is mode 2: active rotation, with the 30-day lifetime of
`mode2_params` and a rotation around day 7; the side that announces makes the switch itself, with
`Announcer::roll_if_ready`, after the announcement. `mode1_params` is for a certificate users see, `mode2_params` for an internal one.

`ModeCheck::message` is `None` when the modes agree; on a disagreement it is
`mode disagreement with <peer>: we stand in «<ours>», <peer> runs «<theirs>». Traffic continues, but rotation will not be attempted until both sides are set alike.`
`can_roll` is `true` only for `Agree(Rolling)`.

`ModeCheck::message` shows `peer` as `Status::message` shows a name: as it is when it is a
free-text name of 1 to 64 characters, by its length otherwise *(0.12.0)*.

### `Schedule` — the state machine (pure logic, no I/O)

```rust
pub enum ChainState { Idle { attempt_at: i64 }, Announced { waiting_for: BTreeSet<String>, first_announced: i64 } }

impl Schedule {
    pub fn new(peers: impl IntoIterator<Item = String>, attempt_at: i64)
        -> Result<Self, TlsError>;               // peers checked (0.12.0)
    pub fn add_peer(&mut self, name: impl Into<String>) -> Result<(), TlsError>;   // checked (0.12.0)
        // a peer already in the schedule is left as it is (0.12.0)
    pub fn remove_peer(&mut self, name: &str);   // no proof: the operator's named way out (0.12.0)
    pub fn should_announce(&self, now: i64) -> bool;
    pub fn announced(&mut self, now: i64);
    pub fn acked(&mut self, peer: &str, receipt: &Receipt, pinned_pubkey: &[u8], expected_new_fp: &str)
        -> Result<(), TlsError>;                 // verifies before it strikes (0.12.0)
    pub fn acked_handled(&mut self, peer: &str, handled: &Handled, pinned_pubkey: &[u8],
                         expected_new_fp: &str) -> Result<(), TlsError>;   // the same, for a Handled (0.12.0)
    pub fn waiting_for(&self) -> Vec<&str>;      // empty = no peer is waited for
    pub fn set_roll_without_acks(&mut self, on: bool);   // switch 14 d after the announcement anyway;
                                       // off unless set, not saved (0.12.0)
    pub fn can_roll(&self, now: i64) -> bool;
    pub fn rate_limit_ok(&self, now: i64) -> bool;
    pub fn rolled(&mut self, now: i64) -> Result<(), TlsError>;
    pub fn state(&self) -> &ChainState;
    pub fn first_announced(&self) -> Option<i64>;
    pub fn status(&self, now: i64, expires: i64) -> Result<Status, TlsError>;   // Result (0.12.0)
    pub fn next_retry(&self, now: i64) -> Result<Option<i64>, TlsError>;       // Result (0.12.0)
    pub fn alarm(&self, now: i64) -> bool;
    pub fn restore_announced(&mut self, waiting_for: Vec<String>, first_announced: i64);  // after restart;
                                       // only peers the schedule holds (0.11.0)
}

pub fn draw_roll_time(issued: i64) -> Result<i64, TlsError>;   // issued + 7 d ± 2 d (CSPRNG)
                                       // Params when the drawn time does not fit in an i64 (0.12.0)
                                       // Random when the random source does not answer, or
                                       // (0.12.0) gives another number of bytes than asked
pub fn interval_after(elapsed_s: i64) -> i64;                  // retry cadence: tight, then sparser
```

`attempt_at` in `Schedule::new` is the time, in Unix seconds, at which the next rotation is due:
while nothing is announced, `should_announce(now)` is true once `now` reaches it. Draw it with
`draw_roll_time` from the certificate's issuance; `0` makes it due at once, and
after each switch `rolled` draws the next time itself, from the time of the switch.

`announced(now)` moves an idle schedule to announced, waiting for every peer it holds, with `now`
as the time of the first announcement; on a schedule already announced it changes nothing.
`Announcer::prepare(now)` does this with its `now`. `waiting_for()` is empty also while nothing is
announced.

Times are Unix seconds as `i64`, and any value is taken; none is checked for range *(0.12.0)*. Where
a call cannot compute the time or the seconds it gives, it is `Params`, saying which time could not
be used, and nothing changes: `draw_roll_time`, and `rolled` through it, when the drawn time does
not fit in an `i64` (only then: the 7 days and the offset are added together before `issued` is);
`next_retry` when `now` plus the interval does not; `status` when `expires - now` does not. Where
the answer is yes or no (`rate_limit_ok`, `can_roll`, `alarm`, `mode1_should_warn`), the difference
saturates, and the answer is right for any value. `next_retry` picks its interval from the saturated
time since the first announcement, which is the right one.

`next_retry(now)` gives `None` while nothing is announced or no peer is waited for, and otherwise
the time to publish the announcement again: `now` plus `interval_after` of the seconds since the
first announcement. `interval_after(elapsed_s)` is 60 seconds while `elapsed_s` is under 15 minutes,
300 seconds while it is under an hour, and 3600 seconds after; a negative `elapsed_s` gives 60. The
retries go on after the alarm: the alarm tells a person, it does not end the attempt. `alarm(now)`
is true when an announcement is pending, at least one peer is still waited for, and
`ALARM_AFTER_S` (12 hours) have passed since the first announcement; `Status::alarm` is that answer
for the `now` given to `status`.

`can_roll` says yes when an announcement is pending, everyone has acknowledged and the rate limit
allows a switch. `rate_limit_ok(now)` is true when the schedule holds no time of a last switch,
none made and none restored at start, and otherwise once `MIN_BETWEEN_ROLLS_S` (24 hours) have
passed since it. After `set_roll_without_acks(true)` it also says yes, with peers still waiting,
once `ROLL_WITHOUT_ACKS_AFTER_S` (14 days) have passed since the pending announcement was first
published; the rate limit still applies *(0.12.0)*. The setting is off unless set and is not saved;
`restore_announced` and `rolled` leave it as it is, and a `Schedule` given to `Announcer::new`
carries it. Give it at every start, as the peer list. A peer that did not store the announcement no
longer trusts the new certificate after such a switch, and must be approved anew by an operator.

`acked` and `acked_handled` take the peer's message and verify it before anything is struck from
the waiting list *(0.12.0)*: something must be announced, `peer` must be one of the peers, and the
message must verify (`Receipt::verify`, `Handled::verify`) as from `peer`, against `pinned_pubkey`
and `expected_new_fp`. The state machine does not know the announcement, so the caller gives the
fingerprint. It holds no announcer name either, and does not compare the message's `announcer`
with anything: a program that calls `Schedule::acked` or `acked_handled` directly compares
`announcer()` with its own name itself; `Announcer::acked` and `acked_handled` make that check
*(0.12.0)*. A peer that has already acknowledged and acknowledges again with a valid message gets
`Ok`, and nothing changes. Before anything else, `peer` must be a component name and
`expected_new_fp` 64 lowercase hex characters; a value outside its rule is `Params`, and is not
shown *(0.12.0)*. A `pinned_pubkey` of neither 1984 nor 32 bytes, or one krypto refuses, is
`Params` from `verify` *(0.12.0)*. Any other refusal is `TlsError::ProofInvalid`, a message whose
form does not fit the kind of `pinned_pubkey` included *(0.12.0)*. A refusal changes nothing.
`remove_peer` takes no proof: it is the operator's named way out, not an acknowledgement.

Peer names are checked when they are given (`Schedule::new`, `add_peer`, `Announcer::add_peer`)
*(0.12.0)*: each must be a component name, by `require_component_name` (`[a-z0-9-]{1,32}`), and a
schedule holds at most 1024 different peers. A name outside the rule, or a peer beyond the bound, is
`Params`, and nothing changes; `Schedule::new` gives the place in the list of a name it refuses. A
peer already in the schedule can be added again at the bound. Adding a peer that is already in the
schedule changes nothing: one that has acknowledged the pending announcement stays acknowledged
*(0.12.0)*. The acker of a receipt or handled message must be a component name and equal to the
peer's name.

### `Status` — for alerting

```rust
pub struct Status { pub waiting_for: Vec<String>, pub alarm: bool, pub seconds_until_stop: i64,
                    pub previous_key_missing: bool }   // previous_key_missing (0.12.0)
impl Status {
    pub fn countdown(&self) -> String;                          // "d days hh:mm:ss"
    pub fn message(&self, own_name: &str) -> Option<String>;      // names WHO is blocking
        // while previous_key_missing, says that instead, starting with "ERROR:" (0.12.0)
        // over 1024 names waited for: their count, no names (0.12.0)
}
```

`seconds_until_stop` is `expires - now`, exact, where `expires` is the `not_after` of the running
certificate: the seconds until the last second the certificate is accepted. The second after,
communication actually **stops**; the count is not to the next retry, not to the alarm. When
`expires - now` does not fit in an `i64`, `Schedule::status` and `Announcer::status` give `Params`
instead of a `Status` *(0.12.0)*. With `set_roll_without_acks` on, the switch comes
`ROLL_WITHOUT_ACKS_AFTER_S` after the announcement, and a waiting peer that has not stored the new
certificate stops trusting ours then, which can be before this count ends *(0.12.0)*.
`Report::collect` copies the count into the report as it is given and decides nothing by it: the
report's expiry level and headline come from the certificate and `now` alone *(0.12.0)*.

`countdown()` shows `seconds_until_stop` as `d days hh:mm:ss`, and a count below zero as
`0 days 00:00:00`: it stops at zero. The word is `days` for every count, `1 days` included.

`previous_key_missing` *(0.12.0)* is `true` when the announcer's start found no previous-key file
and took the certificate in its directory, another one than the anchor, as current, with no
previous, no switch has given it a previous since, and no rotation is pending. The announcer serves
that certificate but cannot rotate: a new announcement needs the previous key's signature.
`Schedule::status` always gives `false`; `Announcer::status` gives the real value. While it is
`true`, `message` gives, in place of the message about waiting peers, one that begins with `ERROR:`,
says the previous key is missing and the node cannot rotate, and that an operator must put the
previous-key file back, or start it over with an empty directory and a new anchor, before the
certificate expires, followed by the countdown.

When `previous_key_missing` is `false`, `message` is `None` when `waiting_for` is empty, and
otherwise
`Waiting: rotation of <own_name> is blocked — waiting for acknowledgement from <names>. <countdown> until internal communication stops.`,
with `ERROR` in place of `Waiting` once `alarm` is set; the names are joined with `, `. This text,
and the one for a missing previous key *(0.12.0)*, end with the countdown and
`until internal communication stops.`, also once the count is 0 or below, when the countdown shows
`0 days 00:00:00`.

`message` keeps its form whatever it is given *(0.12.0)*. `own_name` and each name in
`waiting_for` are shown as they are when they are free-text names of 1 to 64 characters, by
`require_name`, the rule `Report::collect` holds a peer's name to; any other name, the empty one
included, is shown by its length, as `(a name of N bytes, not shown)`, `1 byte` for one, so a long
or malformed name is not repeated. A `waiting_for` of more than 1024 names is shown by its count, as
`N peers, more than the 1024 a schedule holds, not named`. `ModeCheck::message`,
`ClockDrift::message` and `Deviation::message` show their `peer` the same way.

### `Announcer` — the one that binds it together

```rust
pub struct OwnMaterial {                       // keys as SecretBuf since 0.8.3 (were Vec<u8>)
    pub previous: Option<(String, krypto::SecretBuf)>,   // (fingerprint, PKCS#8)
    pub current: (String, krypto::SecretBuf),            // build from TlsMaterial::anchor_pkcs8()
}
pub struct Pending {                           // Debug (redacted) — NOT Clone since 0.8.3
    pub announcement: Announcement, pub new_cert_pem: String, pub new_pkcs8: krypto::SecretBuf }
    // new_pkcs8 is deprecated: nettls does not use it, and it will be removed (0.12.0)
pub struct OwnTrio {                           // fingerprints only — never keys
    pub previous_fingerprint: Option<String>,  // the retired generation still used for signing: the anchor's
                                               // previous until the first switch; None when the anchor has none,
                                               // and after a start that found the previous-key file missing and
                                               // served another certificate from `dir`, until the next switch (0.12.0)
    pub current_fingerprint: String,           // the one served
    pub next_fingerprint: Option<String>,      // the announced successor while a rotation is pending
}

impl Announcer {
    pub fn new(name: impl Into<String>, dir: impl Into<PathBuf>, params: SelfSignedParams,
               resolver: Arc<RotatingResolver>, anchor: OwnMaterial, schedule: Schedule,
               password: Option<krypto::SecretString>) -> Result<Self, TlsError>;
        // load-or-init, fail-closed: disk state overrides the anchor; unreadable state = error
        // the restored certificate is put into the resolver (0.12.0)
        // no previous-key file and another certificate in `dir` than the anchor: that one is
        // current, with no previous, and Status::previous_key_missing is true while it has no
        // previous and nothing is pending (0.12.0)

    pub fn keys_locked(&self) -> bool;   // whether the keys it stores in `dir` are locked with a password (0.12.0)
    pub fn repaired(&self) -> &[String]; // what the start repaired in `dir`, one sentence each (0.12.0)
    pub fn own_trio(&self) -> Result<OwnTrio, TlsError>;
    pub fn prepare(&self, now: i64) -> Result<Announcement, TlsError>;   // create + persist + announce; idempotent
        // Io for the previous-key file while the previous key is missing and nothing is pending (0.12.0)
        // Sign, before anything is made or written, when nothing is pending and the current or the
        // previous signing key is neither a usable ECDSA P-256 key nor a usable ML-DSA-65 key (0.12.0)
        // Params, before anything is made or written, when nothing is pending and `params` name
        // an older kind of key than the current key's: a chain only moves forward (0.12.0)
    pub fn acked(&self, peer: &str, receipt: &Receipt, pinned_pubkey: &[u8])
        -> Result<(), TlsError>;   // verifies before it strikes; persists (0.12.0)
    pub fn acked_handled(&self, peer: &str, handled: &Handled, pinned_pubkey: &[u8])
        -> Result<(), TlsError>;   // the same, for a Handled (0.12.0)
    pub fn add_peer(&self, name: impl Into<String>) -> Result<(), TlsError>;   // persists (0.11.0)
        // the name is checked as Schedule::add_peer checks it; nothing changes on an error (0.12.0)
        // a pending rotation waits for the new peer; nothing is announced again (0.12.0)
    pub fn remove_peer(&self, name: &str) -> Result<(), TlsError>;             // persists (0.11.0)
        // no proof: the operator's named way out (0.12.0)
    pub fn roll_if_ready(&self, now: i64) -> Result<Option<String>, TlsError>;
        // both forms: the old fingerprint on a switch; None when no switch is due, not an error
    pub fn roll_if_ready_gated(&self, now: i64, safe_now: impl FnOnce() -> bool)
        -> Result<Option<String>, TlsError>;   // the consumer's last word; chain+serving switch together
        // a gate that says false gives None, with nothing changed; ask again later
        // refused if what lies in `new/` is not the certificate that was announced (0.12.0)
        // refused if that certificate is not valid by the system clock, not `now` (0.12.0)
        // Params before the gate when now + 9 d - 1 s does not fit in an i64 (0.12.0)
    pub fn follow_newer_kind(&self, peer: &Generation, now: i64) -> Result<Option<i64>, TlsError>;
        // TEMPORARY (0.12.0): help for the change from ECDSA P-256 to ML-DSA-65; it will be removed in a later version
        // a peer on a newer kind brings the next attempt to within 300 s of `now`; Some(next attempt) or None
    pub fn should_announce(&self, now: i64) -> Result<bool, TlsError>;
    pub fn status(&self, now: i64, expires: i64) -> Result<Status, TlsError>;   // Params as Schedule::status (0.12.0)
    pub fn pending(&self) -> Result<Option<Announcement>, TlsError>;
        // should_announce and pending: a poisoned lock is `LockPoisoned` (0.12.0)
    pub fn save_pending(&self) -> Result<(), TlsError>;   // prepare/acked call it (0.10.0); NOT the key
        // acked_handled calls it too (0.12.0); Encode if the promise cannot be serialized
}
```

`acked` and `acked_handled` take the peer's message and the key pinned for that peer, and verify
before anything is struck from the waiting list *(0.12.0)*: an announcement must be pending, the
message must be to this announcer (its `announcer` is this announcer's name), `peer` must be one of
the peers, and the message must verify as from `peer`, against the key and the fingerprint
announced. A peer that has already acknowledged and acknowledges again with a valid message gets
`Ok`, and nothing changes: a receipt and a handled message can arrive one after the other. A `peer`
that is not a component name is refused first with `Params`, and is not shown *(0.12.0)*; a key
of neither 1984 nor 32 bytes, or one krypto refuses, is `Params` from `verify` *(0.12.0)*; any
other refusal is `TlsError::ProofInvalid`, a message whose form does not fit the kind of the key
included *(0.12.0)*. On a refusal neither the waiting list nor the saved promise changes.
`acked_handled` saves the promise as `acked` does. `remove_peer` takes no proof: it is the
operator's named way out, not an acknowledgement. Removing a peer drops its answer to the pending
announcement. The removal holds across a restart only when the program's list no longer names the
peer: one still on that list at the next start is waited for again *(0.12.0)*.

`add_peer` while a rotation is pending puts the new peer on the waiting list. Nothing is announced
again for it: `pending` and `prepare` give the same announcement, with the same certificate and the
same time of the first announcement, for the program to send to it. A peer already in the list is
left as it is: one that has acknowledged stays acknowledged *(0.12.0)*. nettls keeps no register of
its own: the program's list, which goes into `Schedule::new` at every start, must name the new peer
too, or the next start does not wait for it.

`prepare` and `acked` save the promise themselves, so a restart resumes it *(0.10.0)*. `prepare`
saves it before it puts the announcement in memory, so `pending` and `own_trio` cannot give the
announcement to another thread before the promise is on disk *(0.12.0)*. Each new certificate
`prepare` makes is self-signed from `params`. With an announcement pending, `prepare` writes the
promise again and returns the same announcement; when that write fails, it returns the error and
the announcement stays pending. When the
promise cannot be written, the call returns the error and leaves memory as it was before it: a
`prepare` that makes a new announcement then leaves nothing pending, so its announcement has not
been handed out, and `acked`,
`acked_handled`, `add_peer` and `remove_peer` leave the schedule as it was *(0.12.0)*. When only the
directory sync after the write of a `prepare` failed, the promise is in place, and the next start
restores it as pending *(0.12.0)*. With nothing
pending, `prepare` checks the current signing key, and the previous one when there is one, wherever
it came from, before anything is made or written: one that is neither a usable ECDSA P-256 key nor
a usable ML-DSA-65 key in the seed form is `Sign`, naming the key, with the reader asked, read
from the key's length as `Announcement::new` reads it, and krypto's reason *(0.12.0)*. Each key signs the announcement in its own kind, read from the key itself, and
the new certificate has a key of the kind `params` names, `KeyKind::MlDsa65` unless the program
names `KeyKind::EcdsaP256` *(0.12.0)*. So a chain on
ECDSA P-256 whose `params` leave the kind at its default moves to ML-DSA-65 by ordinary rotations:
at the first, the ECDSA P-256 keys already trusted sign for the first ML-DSA-65 certificate; at
the next, the ML-DSA-65 key signs as current and the ECDSA P-256 key as previous; from the third
both signatures are ML-DSA-65. No new generation 0 is needed, and a program stays on ECDSA P-256
through its rotations by naming that kind in `params` from the start. A chain only moves forward
*(0.12.0)*: with nothing pending, `params` that name an older kind, in the order of `KeyKind`, than
the current key's, read from the key itself, are `Params`, before anything is made or written; the
text says that the parameters name an older kind of key than the chain is on and that a rotation
does not go back to an older kind. The previous key plays no part in it, so a chain that has
reached ML-DSA-65 stays on ML-DSA-65. A switch
writes the file with the previous key, then the new pair, and reads them back before anything in
memory moves: if one of these steps fails, nothing in memory moves and the next call tries again,
but nothing already written is undone: the file with the previous key may be written, and the new
pair may be in place, or, without a password, only the new certificate, with its key left in
`key.tmp`. A failure after the file with the previous key is written says so: it names that file,
and says that the certificate in use is unchanged and that the next call, or the next start,
finishes the switch *(0.12.0)*. Once the disk holds the new pair, handing it to the resolver can
still fail, and so can a lock that is poisoned: that error is returned as it is, without a note
that the disk is switched. A start finishes a switch that stopped between the two writes *(0.12.0)*: when the file
with the previous key names as previous the pair in `dir`, or the anchor when no file of the
current pair is in `dir`, and the promise announces the certificate that file names as current,
another one than the previous, it checks `new/` as a switch does, writes the new pair and reads
both back, with the errors a switch gives there. The gate is not asked, the file with the previous
key is not written again, and no new rotation time is drawn. When the rest fits and the promise
cannot be read, the start fails with the error of that read, naming the promise file *(0.12.0)*.
A state that does not fit this is treated as before.
Before a switch asks the gate or reads `new/`, it checks that `now`
plus the most `draw_roll_time` can add, 9 days less a second, fits in an `i64`; when it does not,
the call is `Params`, the gate is not asked, and nothing has been switched *(0.12.0)*. Once it has
read `new/` and found the announced certificate there, and before it writes anything, a switch
checks that certificate's dates against the system clock, the clock `TlsMaterial::is_valid_now`
reads, not against `now`, which may be simulated: one that is not valid yet, or has expired, is
refused with `Io` naming `new/`, with its own text for each, giving the date it is valid from or was valid
until and what the system clock says, each as a date in UTC with its Unix seconds; a time the
`time` crate cannot hold is given as `Unix <t>` alone *(0.12.0)*. Nothing is written or switched,
the promise and `new/` stay, and the current certificate stays. The text names
a clock that was set wrong as a possible cause. For a certificate not valid yet it says that the
next call checks again, so the switch goes through once the system clock reaches the date, and,
if it will not become valid in time, to start over with a new generation 0 that an operator
approves anew with the peers; for an expired one it says to start over. When a start that
finishes a stopped switch meets a certificate outside its dates, the text says what is true there:
the switch had begun, and its previous-key file is written; it cannot be finished now, and this
start changed nothing of it; the start can be tried again when the clock is right *(0.12.0)*. Both checks of `new/`
come after the gate has said yes, so a switch can be refused after the gate was asked
*(0.12.0)*. The key a switch installs, the one the announcer signs with from then on, is the key
of the pair it read and checked in `new/` *(0.12.0)*. At start,
the stored chain is checked against the material,
and the 24-hour cap holds across the restart. The file with the previous key must name the
certificate it belongs to and when the pair came about. One that lacks either, as files written
before 0.10.0 do, is refused at start *(0.12.0)*. Its `fingerprint` and `current` must each be 64
lowercase hex characters, and its `pkcs8` a private key krypto can sign with, an ECDSA P-256 key or
an ML-DSA-65 key in the seed form, the kind read from the key itself, since the file has no field
for it *(0.12.0)*; any of these faults is `Proof`, naming the previous-key file and the field, refused before the pair in
`dir` is loaded or written. The text says that the material was not loaded or written, and that
an operator must put a good copy of the file back, or start the announcer over with an empty
directory and a new anchor; what the start had repaired before it follows after "; before this, "
*(0.12.0)*. The file carries the certificate of the previous generation too, `cert_pem`, one
CERTIFICATE block, written at the switch together with the key *(0.12.0)*: the certificate the
announcer holds beside the key of the generation the switch retires, which it has whenever it
loaded that pair from `dir` at start or made it at a switch. When the generation the switch
retires is the anchor as the program handed it in, the certificate the resolver serves is written
when it passes the check below as the certificate of the anchor's fingerprint and key, and the file
is written without `cert_pem` when it does not. Any other error there, from reading the served
certificate or from the check, such as memory that cannot be had or a poisoned lock, fails the
switch with that error before anything is written; nothing is switched. So a previous-key file is
without `cert_pem` only when an earlier nettls wrote it, or when it was written at the first switch
away from an anchor whose served certificate did not pass that check. Every read of a file that carries
`cert_pem`, at start and when a switch reads back what it wrote, makes one check, the same for
every kind of key, in this order: `cert_pem` is one X.509 certificate, one CERTIFICATE block
within `MAX_CERT_PEM_LEN` holding one certificate and nothing after it; its SHA-256 fingerprint is
`fingerprint`; and `pkcs8` is its key, checked as every pair nettls loads is checked, by rustls,
which refuses a key that is not the certificate's. What does not hold is `Proof`, naming the file
and the field and saying what did not hold, without key material or the file's content; at start
it is refused before the pair in `dir` is loaded or written, with the text above. A file without
`cert_pem` is read without this check, and the next switch writes it with the certificate.

A start without the previous-key file *(0.12.0)*: with no file of the current pair in `dir`, or the
anchor's own, the anchor is current, as before. The pair of another certificate becomes current,
with no previous, and is put into the resolver; a pair that cannot be loaded is the load's own
error. The 24-hour cap is not restored then: the time of the last switch stood in the missing file.
The announcer serves that certificate. A pending rotation is restored, returned by `prepare` and
switched as before, and the switch gives the announcer a previous again. With nothing pending at
start the announcer cannot rotate: `Status::previous_key_missing` is `true`, and `prepare` is `Io`
for the previous-key file, before anything is made or written. What cannot be told from a first
boot says nothing: an emptied directory, and a lost previous-key file when the anchor passed is the
pair the announcer itself wrote in `dir`, as when a program loads its anchor from those files;
`previous_key_missing` then stays `false`. Keep the anchor apart from the announcer's directory
*(0.12.0)*.

`Announcer::new` passes an error from opening `material.locked` or `previous-key.locked` through
as `lockbox::unlock` gives it, with the file's path added to the text, except an error about
memory (`LockedMemory`), which is passed through as it is *(0.12.0)*, not as `Chain`. An
error loading the pair in `new/` to restore a promised rotation at start keeps the class and text
of what failed, and adds that it was met while loading the pair the pending rotation announced
*(0.12.0)*. Only when a file of the pair is not there, or its content is damaged (`Pem`,
`Certificate`, `KeyMismatch`, or `Envelope` for a locked file that is damaged or of the wrong
form), does it add that the promise cannot be kept and an operator must clean up; for anything
else, such as a file that cannot be read for the moment, memory that cannot be had
(`LockedMemory`) or a wrong password, it says that the promise stands and nothing was changed, so
the start succeeds once the cause is gone. When the pair is missing in the form this start reads
but there in the other form, as after a change of the password setup, the start is `Io` naming
that file, saying the password setup has changed, the promise stands and nothing was changed
*(0.12.0)*. One while it finishes a stopped switch is passed through as the load gives
it *(0.12.0)*. A start without a password that finds `material.locked` in `dir` is `Io` naming that
file, saying the password setup has changed and nothing was changed: only an announcer with a
password writes it *(0.12.0)*. It comes before the pair in `dir` is loaded, and after the
previous-key file, when there is one, is read and checked: a fault in that file is refused first
*(0.12.0)*. It
checks the announcer's `name`, which must be a component name, and the fingerprints in `anchor`
(`current`, and `previous` when there is one), which must be 64 lowercase hex characters, first,
before the password and before anything on disk is read or written; a value outside its rule is
`Params`, and is not shown *(0.12.0)*.

| In `dir` | Holds | Mode |
|---|---|---|
| `material.locked`, or `cert.pem` + `key.pem` without a password | the current pair | 0600; `cert.pem` 0644 |
| `previous-key.locked`, or `previous-key.json` without a password | the previous key, and the certificate of the previous generation *(0.12.0)* | 0600 |
| `pending-rotation.json` | the promise; `save_pending` removes it when nothing is pending. Cleartext and not authenticated, also with a password: a known limit (issue #57) | 0600 |
| `new/` | the announced pair: `material.locked`, or `cert.pem` + `key.pem` | 0700 |

The previous-key file and `pending-rotation.json` refuse a JSON key they do not know when they are
read at start *(0.12.0)*. Each file is checked against its bound before it is read, with `Io`
saying the file was not read *(0.12.0)*: `material.locked` and `previous-key.locked` against the
longest file `lockbox::unlock` takes (header, salt and krypto's largest blob), and
`previous-key.json` and `pending-rotation.json` against 1 MiB. A file that grows past
its bound while it is read is refused the same way, also for the pair in `new/` read while a
promised rotation is restored at start *(0.12.0)*.
`pending-rotation.json` holds the announcement (`announcement`, as `AnnouncementJson`), its
certificate (`new_cert_pem`), the time of the first announcement (`first_announced`, Unix
seconds), the peers still waited for (`waiting_for`) and the peers counted as answered
(`answered`, always written) *(0.12.0)*. At start, when `answered` is there, every peer the
`Schedule` given to `Announcer::new` holds that is not in it is waited for, so a peer that came onto
the list after the announcement is waited for too. A file without `answered` is read by its
`waiting_for`: the peers in it that the `Schedule` holds are waited for, and every other peer the
`Schedule` holds counts as answered, one that came onto the list across that start included; the
next write records them in `answered`, so they stay so for that rotation. An `answered` that is not
a list of strings, `null` included, is content not of the file's form *(0.12.0)*.
`pending-rotation.json` that is not JSON of its form, not UTF-8 included, is `Proof` naming the
file, in fixed words that do not show the content *(0.12.0)*. A `new_cert_pem` in `pending-rotation.json`
over `MAX_CERT_PEM_LEN` is `Proof` *(0.12.0)*. The locked and JSON files are written through a temp file beside each (`material.tmp`,
`previous-key.tmp`, `pending-rotation.tmp`, `new/material.tmp`), created 0600; a leftover one is
removed before the next write. `cert.pem` and `key.pem` go through `cert.tmp` and `key.tmp`, as
under `save_pem`. Only the announcer's first save of its material, in `prepare`, creates `dir`,
with any missing parent, when it is not there, and `prepare` creates `new/` in it, each with mode
0700, set explicitly; a directory already there keeps its mode. `dir` is the program's, and may be
reached through a symbolic link. Any
other write into a directory that is not there, as when it vanished while the announcer was
running, is `Io` naming the directory, saying it is not there, and nothing is created *(0.12.0)*.
So is `prepare` when `dir` was there at start, a later call found it there, or the first save made
it, and it is gone now *(0.12.0)*.
The material
save, the previous-key save and `save_pending` each refuse content over the bound the file is read
back with as `Params`, and write nothing *(0.12.0)*. The files in the table, the pair in `new/` and
the temp files beside them are nettls' own, and `new/` must be a real directory: a symbolic link,
or anything else that is not a regular file, or for `new/` a real directory, is `Io` naming it,
and so is a file of the pair that is missing where the other is there; a symbolic link where a
temp file goes is removed instead, without being followed *(0.12.0)*. At start,
`Announcer::new` settles what an interrupted write left in `dir` and in `new/`, before anything is
read, and before anything in `new/` is touched it checks that `new/` is a real directory: each
temp file of a single file is removed, and `cert.tmp` and `key.tmp` are settled by the rule under
`save_pem`, with or without a password; a temp path that holds a symbolic link has the link
removed, without following it, and one that holds a directory or anything else that is neither a
regular file nor a link is `Io` naming it *(0.12.0)*. After a switch, `new/` and then `pending-rotation.json` are
removed *(0.12.0)*; a failure there is `Io`, saying the switch is done. In that order a stop
between the two leaves the promise, naming the certificate in use, and the next start removes
what is left. `Announcer::new` removes the `.tmp-material` staging directories in `dir` and
`new/`, and removes `new/` and the promise when the promised certificate is already the current
one. At the end of a start that succeeds, once the material is restored and found consistent and
the promise is handled, what nettls writes in a `new/` that no promise names is removed (its pair
in either form, their temp files and the old staging directory), and `new/` itself when nothing
else is in it: it was never announced, as when `prepare` stopped before its promise was written,
or its switch is already done. Anything else in `new/` is left, with `new/`. A removal that fails
does not stop the start or the removals after it; it is listed, saying that the file is still
there, or why it was left.
A start that fails does not make this removal; each repair it completed in `new/` before it failed is
named in its error, after "; before this, " *(0.12.0)*. `repaired()` lists what the start repaired, one plain sentence each with the path: what was
done, and why it was the only right answer: a temp file removed; a symbolic link where a temp
file goes removed; the pair settled; a staging directory removed; a switch that stopped after the
previous-key file was written finished; `new/` and the promise, as far as they were still
there, removed after a switch that was done; what nettls wrote in a `new/` no promise names,
removed, or left with what it holds besides; and a removal there that failed. When the start fails after it has repaired
something, the error ends with "; before this, " and those sentences, and keeps its class
*(0.12.0)*.

**Following a peer to a newer kind, temporary** *(0.12.0)*. `follow_newer_kind(peer, now)` is
temporary help for the change from ECDSA P-256 to ML-DSA-65, and will be removed in a later
version. `peer` is a certificate of another party as this end's receiving side holds it,
`Generations::next` or `Generations::current`: something already verified and stored. The program
calls it where it takes in an announcement, after `Trust::receive` has answered, or in each round of
its loop, as often as it likes. It acts only when all three hold, and otherwise changes nothing and
gives `Ok(None)`: the kind of key in `peer`, by `KeyKind::of_certificate`, is newer, in the order of
`KeyKind`, than the kind of this end's current key, read from the key itself as `prepare` reads it
(a certificate of a kind nettls does not make is not newer); the kind `params` name is newer than the
kind this end is on; and no rotation of this end's own is under way: nothing is pending, and the
schedule is idle. When it acts, the next attempt, the time from which `should_announce` is true, is
set to a time drawn uniformly from `now` to `now + 300` seconds, five minutes, unless it already lies
at or before `now + 300`: then it stays. It gives `Ok(Some(t))`, `t` the next attempt as it stands
after the call. A call changes the next attempt only when it lies later than five minutes after that
call's `now`, and never to a later time. The call keeps no record of its own: after a restart the
next call acts again. The rotation itself is made by the program's ordinary loop
(`should_announce`, `prepare`, the receipts, `roll_if_ready`), with the bounds those calls hold. It
runs one at a time with the other calls that change the announcer, and refuses where they refuse:
`Io` in a forked copy or when another announcer holds the directory, `LockPoisoned` for a poisoned
lock. With nothing pending and a certificate in `peer` of a kind nettls makes, a current key of
neither kind is `Sign`, as at `prepare`; otherwise the answer is `Ok(None)` before the key is read.
When it acts and `now + 300` does not fit in an `i64`, it is `Params`, naming the time, and a random
source that does not answer is `Random`; nothing changes on either.

**One call at a time** *(0.12.0)*. The calls that change an `Announcer`, in memory or on disk
(`prepare`, `acked`, `acked_handled`, `add_peer`, `remove_peer`, `save_pending`, `roll_if_ready`,
`roll_if_ready_gated` and `follow_newer_kind`), run one at a time on one `Announcer`, so it may be
shared between threads: switches asked for at the same time give one switch, and the others find
nothing to do;
`prepare` asked for at the same time gives every caller the same announcement. The getters do not
wait for them. The gate of `roll_if_ready_gated` is asked without that lock, so a gate may call the
announcer; after it has said yes, the switch is checked again, and is not made when another call
has switched in the meantime.

**One announcer per directory** *(0.12.0)*. An `Announcer` holds its directory for as long as it
lives: an exclusive lock on the directory itself, taken by `Announcer::new` before anything in it is
settled or read, or, for a directory that is not there yet, by the first `prepare` when it sets
the directory up, before anything is written into it. Nothing is written in the directory for it.
A second `Announcer` on the same directory, in this process or another, is `Io` naming the
directory: "another announcer, in this process or another, is using this directory; there can be
one announcer per directory, so nothing was read or changed"; at `prepare`, nothing is written.
A directory found held is tried again for up to a second before it is refused: a child process
that another thread is starting keeps a copy of every open handle until its program runs, so a
hold that was just let go can look taken for that moment.
The hold ends when the `Announcer` is dropped, or when the process ends, so a crash leaves nothing
behind; a restart in the same process drops the old `Announcer` before it makes the new one. An
`Announcer` that started before its directory was there takes the hold with the first call that
finds the directory there: every call that changes the announcer makes sure it holds the directory
before it writes or removes anything in it, and is refused, changing nothing, when another holds
it. A start that does not find its directory reads and changes nothing in it, also when the
directory comes into being while the start runs.
A child started as a new program does not keep the hold. A forked copy of the process, made
without starting a new program, shares it for as long as it lives, and must not use the
announcer: every call that changes it, and `own_trio`, `should_announce`, `status` and `pending`,
refuses there, before it takes any lock, with `Io` naming the directory, "this
announcer was made in another process, and a forked copy must not use it, so nothing was read or
changed; make a new announcer in the process that is to run it". On a file system that does not support
locking, and on non-unix, the announcer goes on without it. Any other error from the lock call
refuses the announcer: the start, or the call that would take the hold, is `Io` naming the
directory. `TlsMaterial::save_pem` and
`CertSource::auto` do not take it.

`password: None` means **key material in cleartext on disk**. That is right for mode 1, where the
operator owns the certificate; for mode 2 the material must be locked. It is a choice, and it must
be visible as one: nettls prints and logs nothing about it, and `keys_locked()` says whether the
keys the announcer stores in `dir` are locked, for the consumer to show in its own log or status
*(0.12.0)*. A password over `krypto::password::MAX_PASSWORD_BYTES` is `Params`, refused before
anything on disk is read or written *(0.12.0)*.

### Deviation and downgrade

```rust
pub enum Deviation {
    UnknownCertificate { observed: String },
    InvalidSignature(String),
    AbandonedCertificate { observed: String },
}
impl Deviation { pub fn message(&self, peer: &str) -> String; }

pub struct FallToMode1 { pub deviation: Deviation }
impl FallToMode1 {
    pub fn at(deviation: Deviation) -> Self;   // or the struct literal, `deviation` being pub; no way back without an operator
    pub fn mode(&self) -> Mode;            // always Pinning
    pub fn can_retry(&self) -> bool;       // always false
}
```

`Deviation::message` reads
`TRUST FAILURE against <peer>: the peer <what>. Traffic to <peer> must stop, and the connection must go back to mode 1 (pinning). An operator must approve the identity anew before it can be used. This is NOT retried automatically`,
followed by why, where `<what>` is `presented a certificate we do not know <observed>`,
`sent an announcement that did not hold: <detail>` or
`presented a certificate it has abandoned <observed> — a rollback, or a replay`.

`Deviation::message` keeps its form whatever the deviation holds *(0.12.0)*. It shows `peer` as
`Status::message` shows a name. An `observed` that is a fingerprint, 64 lowercase hex characters,
is shown by its first 16 characters and `…`; anything else is shown by its length, as
`(a value of N bytes, not a fingerprint)`. The detail of `InvalidSignature` is shown up to 1024
characters; a longer one is cut there and followed by
`… (cut after 1024 characters; N bytes in all)`; one with a control character among the
characters shown is given as `(a text of N bytes with a control character, not shown)`, and an
empty one as `(no detail)`.

### `ClockDrift` — diagnostics

```rust
pub enum Drift { Normal, Log, Warning }
impl ClockDrift {
    pub fn new() -> Self;                  // + Default
    pub fn observe(&mut self, their_sent_at: i64, our_now: i64) -> Drift;
    pub fn last(&self) -> Option<i64>;     // positive = the peer is ahead
    pub fn max(&self) -> i64;
    pub fn message(&self, peer: &str) -> Option<String>;
}
```
Pure diagnostics — clock drift steers nothing.

`observe` takes the deviation `their_sent_at - our_now` and the jump from the deviation before it
(0 at the first): `Warning` when the deviation's size is over `DRIFT_WARNING_S` (30 s) or the jump
is over `DRIFT_JUMP_S` (10 s); otherwise `Log` from `DRIFT_NORMAL_S` (5 s); otherwise `Normal`.
`last()` is `None` before the first observation, and `max()` is the largest size seen, 0 before the
first. `message` is `None` before the first observation, and when the last observation gave no
`Warning`. When it gave `Warning` for its jump alone, the size of the deviation at most 30 seconds
and the jump over 10, `message` says the jump *(0.12.0)*: `clock jump against <peer>: the deviation
moved 20 seconds since the previous observation and is now -20 seconds.`, the rest of the text as
for drift, with ` or more` after the jump when it is `i64::MAX`.

`observe` takes any two times, and its arithmetic saturates *(0.12.0)*: a deviation beyond `i64`
is kept as `i64::MAX` or `i64::MIN`, and its size, or a jump between two deviations, beyond `i64`
counts as `i64::MAX`. Either is above every threshold, so an extreme deviation or jump gives
`Drift::Warning`. At the edge of `i64` the true deviation may lie beyond it: `last()` at
`i64::MAX` means that many seconds or more, at `i64::MIN` that many seconds or less, and `max()` at
`i64::MAX` that many seconds or more. `message` then says so after the number:
`clock drift against <peer>: 9223372036854775807 seconds or more.` and
`clock drift against <peer>: -9223372036854775808 seconds or less.`, true whether the value is
exact or not, where a deviation inside the edge reads `clock drift against <peer>: 40 seconds.`,
the rest of the text alike. `<peer>` is shown as `Status::message` shows a name *(0.12.0)*.

---

## `capability` — the signed AEAD support statement *(new in 0.8.2)*, deprecated *(0.12.0)*

The module is deprecated, and so are `canonical::algsupport_v1` and `canonical::ALGSUPPORT_V1`
*(0.12.0)*. It let one party declare, in a statement signed with its TLS anchor, which AEAD
algorithms it supports, and `choose` fell back to the best algorithm the peer declared. nettls
does not negotiate an algorithm between its ends: a program that uses nettls controls all of them
and chooses the algorithm in its own code, for example with `lockbox::lock_with`, which takes it
per call (`lockbox::lock` uses AEGIS-256). The envelope has no AEAD choice: it is AES-256-GCM, the
only AEAD of krypto's HPKE *(0.12.0)*.

```rust
#[deprecated] pub const ALGSUPPORT_V1: &str = "nettls-algsupport/v1";        // in `canonical` (0.12.0)
#[deprecated] pub fn algsupport_v1(component: &str, algs: &str, timestamp: i64) -> Result<Vec<u8>, TlsError>;  // in `canonical` (0.12.0)

#[deprecated] pub fn alg_token(alg: Alg) -> &'static str;                    // krypto-cli's vocabulary (0.12.0)
#[deprecated] pub fn alg_from_token(token: &str) -> Result<Alg, TlsError>;   // fail-closed: the three tokens, case-sensitive; else Params (0.12.0)
        // a token over 9 bytes is refused by its length and not shown, here and in algsupport_v1 (0.12.0)

#[deprecated] pub struct SupportStatement { pub component: String, pub supported: Vec<String>, pub timestamp: i64, pub signature: String }  // (0.12.0)
impl SupportStatement {
    #[deprecated] pub fn signed(component: &str, supported: &[Alg], timestamp: i64, anchor_pkcs8: &krypto::SecretBuf) -> Result<Self, TlsError>;  // always Negotiation (0.12.0)
    #[deprecated] pub fn verify(&self, expected_component: &str, signer_cert_der: &[u8]) -> Result<Vec<Alg>, TlsError>;  // always Negotiation (0.12.0)
}

#[deprecated] pub fn choose(requested: Alg, verified_supported: Option<&[Alg]>) -> Result<Alg, TlsError>;  // always Negotiation (0.12.0)
```

- **`signed`, `verify` and `choose` return `TlsError::Negotiation`** before they look at their
  arguments *(0.12.0)*, all three with the same message, which is the text alone, without a
  prefix: `nettls does not negotiate an algorithm between its ends, and the program chooses the
  algorithm in its own code; the signed support statement is retired, and its calls will be
  removed`. They will be removed with the module.
- **`alg_token`, `alg_from_token` and `algsupport_v1` answer as before**; the
  `algsupport-01-python-bridge` vector still fixes the canonical bytes. `alg_token` gives
  `aegis256`, `xchacha20` and `aes256gcm` for `Alg::Aegis256`, `Alg::XChaCha20Poly1305` and
  `Alg::Aes256Gcm`, and `unknown` for an algorithm it has no token for; `alg_from_token` takes
  those three tokens back, and shows another token of at most 9 bytes escaped.
- `SupportStatement` is `Serialize` and `Deserialize`; its field names are the JSON names, and a
  key the type does not know is refused when the JSON is read *(0.12.0)*. Its fields:
  `component`, the declarer's component name; `supported`, the tokens in `algsupport_v1`'s order;
  `timestamp`, Unix seconds on the signer's clock; `signature`, the ECDSA P-256 signature over
  `algsupport_v1`'s bytes, in hex.
- From Python it is the same module, `nettls_py.capability` *(0.11.0)*: `SupportStatement.signed`,
  `SupportStatement.verify` and `choose` raise `NegotiationError` with the same text, and the
  docstrings of the class and of the functions say they are deprecated *(0.12.0)*.
  `SupportStatement.signed` takes the key into locked memory first: a key over krypto's size
  limit raises `ParamsError` before that, and one that cannot be held there `LockedMemoryError`.

## `status` — the About contribution *(new in 0.8.2)*

Every service shows status for its parts; the TLS part is this crate's to describe. The crate
owns the **vocabulary**, the **derivation** (what counts as a warning — thresholds live in ONE
place) and the **headline**; the consumer owns the transport.

```rust
pub enum Level { Ok, Warn, Alert }                       // the traffic light, crate-derived
#[non_exhaustive]
pub enum PeerState { Ok, RotationPending, Broken, Unreachable }   // Unreachable, non_exhaustive: 0.11.0

pub struct PeerReport { pub name: String, pub state: PeerState, pub current_fingerprint: String,
                        pub next_fingerprint: Option<String> }
impl PeerReport {
    pub fn from_generations(name: impl Into<String>, g: &Generations) -> Self;   // derives Ok/RotationPending
    pub fn broken(name: impl Into<String>, last_known_fingerprint: impl Into<String>) -> Self;
        // only the consumer sees Chain errors
    pub fn unreachable(name: impl Into<String>, last_known_fingerprint: impl Into<String>) -> Self;
        // only the consumer tries to connect (0.11.0)
}

pub struct IdentityReport { pub fingerprint_sha256: String, pub origin: String,   // CertOrigin's Debug form
                            pub not_after: Option<i64>, pub days_until_expiry: i64, pub expiry_warning: bool }
pub struct RotationReport { pub waiting_for: Vec<String>, pub alarm: bool, pub seconds_until_stop: i64,
                            pub previous_key_missing: bool }   // previous_key_missing (0.12.0)

pub struct Report { pub version: &'static str, pub level: Level, pub headline: String,
                    pub identity: IdentityReport, pub rotation: Option<RotationReport>, pub peers: Vec<PeerReport> }
impl Report {
    pub fn collect(now: i64, material: &TlsMaterial,
                   announcer_status: Option<&Status>, peers: Vec<PeerReport>)
        -> Result<Report, TlsError>;   // checks what it takes before it builds anything (0.12.0)
    pub fn summary(&self) -> Summary;
}

pub struct Summary { pub version: &'static str, pub level: Level, pub headline: String }
```

`PeerReport::from_generations` gives `RotationPending`, with `next_fingerprint`, when `g` holds a
next generation, and `Ok` otherwise; `current_fingerprint` is the current generation's. `version`
in `Report` is the crate's `VERSION`, and `summary()` copies it. `rotation` is `None` when
`collect` is given no announcer status. `IdentityReport::not_after` from `collect` always holds a
value; `None` is only in a report a program builds itself.

**The instruction to consumers — two views, two audiences:**

| View | Audience | Serve it on |
|---|---|---|
| `Report::summary()` — version, traffic light, headline, a headline that names peers without the names *(0.12.0)*; nothing else | every logged-in user | the general About surface |
| `Report` — identity, rotation state, per-peer trust | admin only (peer names and waiting lists are operations data) | the admin surface |

Everything serializes with serde — drop it straight into your status JSON. The five report types
are `Serialize` only. `Level` serializes as `ok`, `warn`, `alert`; `PeerState` as `ok`,
`rotation_pending`, `broken`, `unreachable`. No I/O, no clock:
you pass `now` (Unix seconds). The `expiry_warning` flag and the `level` are the crate's own
rules — never re-derive them.

**What `collect` takes is checked before anything is built** *(0.12.0)*. The fields are public,
so the check is where they are used: the `PeerReport` constructors store what they are given.
`collect` refuses with `Params`:

- more than 1024 peers, or more than 1024 names in the `waiting_for` of `announcer_status`;
- a peer's `name` that is not a free-text name of 1 to 64 characters, by `require_name`. It is
  the program's own label for a peer, so the component-name rule does not apply: a peer that is
  only pinned may be named otherwise;
- a `current_fingerprint`, or a `next_fingerprint` that is there, that is not 64 lowercase hex
  characters, by `require_fingerprint`;
- a name in `waiting_for` that is not a component name, by `require_component_name`.

A refusal of an entry names the field and its place in the list (`peer 3: name`, `waiting_for 0`)
and does not repeat the value; the text names at most the one character that broke a name rule.
The rest of the announcer status is numbers and flags, taken as they are; `seconds_until_stop` is
copied into `RotationReport` and decides nothing in the report *(0.12.0)*. The report types are
serialized as their fields stand.

**The headline** is the first of these that applies *(0.12.0)*: a broken trust chain,
`trust chain broken to <names> — operator action required`; a certificate not valid yet; expired;
in its last day; a peer that does not answer, `no answer from <names>`; a missing previous key; a
rotation alarm, `rotation alarm: still waiting for <names>`, naming the `waiting_for` of the
announcer status; each of these is `Alert`. Then, as `Warn`, the expiry warning,
`certificate expires in N days`, or `in 1 day`, with N the `days_until_expiry`; and
`rotation pending`, when the announcer status waits for a peer or a peer is `RotationPending`.
Otherwise `TLS ok` (`Ok`). The names are the peers' names, or those in `waiting_for`, in the order
given, joined with `, `.

**What `summary()` gives** *(0.12.0)*. The three headlines that name peers are
`trust chain broken to <names> — operator action required`, `no answer from <names>` and
`rotation alarm: still waiting for <names>`. `summary()` recognises them by their fixed form alone,
the text they begin with and, for the first, the text it ends with, and gives
`trust chain broken — operator action required`, `no answer from a peer` and
`rotation alarm: still waiting for a peer` in their place. It does not read the peers or the
waiting list, so a report changed after `collect` (peers reordered, renamed, added or removed, the
waiting list changed) cannot put a name into the general view. Any other headline comes through as
it stands, a headline the program has set itself included: that is the program's own text.

**A peer that does not answer** *(0.11.0)* is `PeerState::Unreachable`, set by the consumer with
`PeerReport::unreachable` — it decides after how many failed attempts, or how long. The report is
`Alert` with the headline `no answer from <names>`; a broken trust chain, or a certificate of our
own that is expiring or not valid yet *(0.12.0)*, takes the headline first. Expiring means here in
its last day or expired; a certificate only past half its lifetime (`Warn`) comes after
`no answer`. Where the headline
names peers (a broken trust chain, no answer, a rotation alarm), `summary()` gives it without the
names, judged by the headline alone *(0.12.0)*. **`PeerState` is `#[non_exhaustive]` from
0.11.0:** a `match` on it outside the crate needs a `_` arm, and how a state it does not know is
shown is the consumer's own choice. A state added later changes nothing for anyone.

**The expiry rule** *(0.11.0)* is the same for every lifetime and counts from `now`: `Warn`
once half the certificate's lifetime has passed, `Alert` from the last day before expiry and
after it. `expiry_warning` is true once the seconds left until `not_after` are at most half the
lifetime, `(not_after - not_before) / 2` rounded down, or at most 86 400, whichever is more. In
mode 2, which rotates after about a week, `Warn` therefore means the rotation has
failed. `days_until_expiry` is rounded down, so it is negative from the first second after
expiry. `Report::collect` takes any `now` *(0.12.0)*: `days_until_expiry` is exact, and the
comparisons behind `expiry_warning` and `level` saturate, which gives the right answer.

The expiry level and headline come from the certificate the report is made for and `now` alone
*(0.12.0)*: the `seconds_until_stop` of the announcer status decides nothing. The certificate is
valid up to and including its `not_after`, as everywhere in the crate *(0.12.0)*. The headline
`certificate expires within a day — communication stops then` holds from 86 400 seconds before
`not_after` through `not_after` itself, at which `days_until_expiry` is 0. At exactly 86 400
seconds before `not_after` this headline holds, while `days_until_expiry` is still 1. The headline
`certificate expired — communication stops` holds from the first second after `not_after`, at
which `days_until_expiry` is -1. Only a broken trust chain and a certificate not valid yet take
the headline before these two.

**A certificate not valid yet** *(0.12.0)*, with `now` before its `not_before`, makes the report
`Alert` with the headline `certificate not valid yet — peers refuse it`, in place of every other
headline but one: only a broken trust chain takes the headline before it. The report reads no clock:
it judges by the `now` it is given. The headline names no peer, so `summary()` gives it as it is.

**A missing previous key** *(0.12.0)*: `RotationReport::previous_key_missing`, the JSON key
`previous_key_missing` under `rotation`, is copied from the announcer's `Status`. When it is `true`
the report is `Alert` with the headline
`previous key missing — cannot rotate; an operator must restore it or start over`. A broken trust
chain, a certificate not valid yet, expired or in its last day, and a peer that does not answer
take the headline before it; it takes the headline before a rotation alarm. The headline names no
peer, so `summary()` gives it as it is.

---

## `signature` — the §6 rules over krypto's primitives

Since 0.8.0 the primitives live in `krypto` (0.5): encoding is `krypto::hex::encode`, the hybrid
signature of the approval, the receipt and the handled message is `krypto::sign::mldsa65_ed25519_*`
*(0.12.0)* (private keys as `krypto::SecretBuf`; the constants `MLDSA65_ED25519_PRIVATE_LEN` (64),
`MLDSA65_ED25519_PUBLIC_LEN` (1984) and `MLDSA65_ED25519_SIG_LEN` (3373) are krypto's), ECDSA
P-256 is `krypto::sign::ecdsa_p256_*`, and ML-DSA-65 alone, for a certificate's key, is
`krypto::sign::mldsa65_*` *(0.12.0)*. nettls has no public function of its own for the hybrid: the
messages sign and verify with it, and a caller makes its key with krypto. The earlier form of the
approval, the receipt and the handled message, and the old key of a key change when it is held in
the earlier kind, use Ed25519 alone,
`krypto::sign::ed25519_*`, which krypto marks as on the way out *(0.12.0)*. The announcement and
the TLS handshake are signed with the certificate's key, in the kind of that key: ML-DSA-65 for
the certificates nettls makes, or ECDSA P-256 when the program names it; ECDSA P-256 does not hold
against a quantum computer *(0.12.0)*. What remains here is the §6 domain:

```rust
#[non_exhaustive]
pub enum SignatureKind { MlDsa65Ed25519, Ed25519 }        // the kind of a signing key the caller holds (0.12.0)

pub fn from_hex(s: &str) -> Result<Vec<u8>, TlsError>;    // §6.5 field: non-empty + krypto::hex::decode
                                                          // (lowercase, fail-closed; never panics on UTF-8)

pub fn p256_public_key(cert_der: &[u8]) -> Result<Vec<u8>, TlsError>;             // X.509 → SEC1 point
pub fn sign_p256(pkcs8: &krypto::SecretBuf, message: &[u8]) -> Result<Vec<u8>, TlsError>;  // → krypto::sign; key never leaves the lock (0.8.3)
pub fn verify_p256(cert_der: &[u8], message: &[u8], signature: &[u8]) -> Result<(), TlsError>;

pub fn mldsa65_public_key(cert_der: &[u8]) -> Result<Vec<u8>, TlsError>;          // X.509 → the 1952-byte key (0.12.0)
pub fn sign_mldsa65(pkcs8: &krypto::SecretBuf, message: &[u8]) -> Result<Vec<u8>, TlsError>;  // → krypto::sign, 3309 bytes (0.12.0)
pub fn verify_mldsa65(cert_der: &[u8], message: &[u8], signature: &[u8]) -> Result<(), TlsError>;   // (0.12.0)
```

`p256_public_key` refuses bytes left over after the certificate, and a key whose parameters do not
name the curve P-256 (OID 1.2.840.10045.3.1.7) *(0.12.0)*; a key whose parameters name another
curve, or none, is `ProofInvalid` *(0.12.0)*. It needs an EC key (id-ecPublicKey)
with an uncompressed point of 65 bytes: another key kind is `ProofInvalid`, and bytes that are not
exactly one certificate are `Certificate`. A key whose BIT STRING has unused bits, which RFC 5480
leaves out, is `ProofInvalid`, refused before the length of the point is looked at, as
`mldsa65_public_key` refuses one under RFC 9881 *(0.12.0)*. A point of that form that does not lie
on the curve P-256 is `ProofInvalid` *(0.12.0)*. More than 1 MiB of DER is `Params`, refused
before it is parsed *(0.12.0)*. `verify_p256` reads the key the same way.

`from_hex` refuses with `Proof`, also a value the program gives: an empty text, a text
`krypto::hex::decode` refuses (an odd length, a character outside `[0-9a-f]`, more than twice
`krypto::MAX_DATA_BYTES` characters), and one it cannot decode for want of memory. `verify_p256`
gives `ProofInvalid` for a signature that does not hold, and with the same text for everything
else krypto refuses once the key is read: a signature that is not ASN.1 DER or is over 72 bytes,
and a message over `krypto::MAX_DATA_BYTES`. `sign_p256` takes a P-256 private key in PKCS#8 DER
and gives the ASN.1 DER signature over SHA-256, deterministic (RFC 6979), the form `verify_p256`
takes. Every refusal is `Sign` with krypto's reason *(0.12.0)*: a message over
`krypto::MAX_DATA_BYTES`, a key over krypto's 512 bytes for a P-256 PKCS#8 key, or one krypto
cannot read as a P-256 key.

*(0.12.0)* The ML-DSA-65 functions are their neighbours for a certificate with an ML-DSA-65 key,
pure ML-DSA-65 with the empty context as RFC 9881 gives it. `mldsa65_public_key` gives the 1952
bytes of an `id-ml-dsa-65` key as RFC 9881 writes it, by the rules `KeyKind::of_certificate` reads
it with: no parameters, no unused bits, 1952 bytes. Another key, or one that breaks a rule, is
`ProofInvalid`; bytes that are not exactly one certificate are `Certificate`, and more than 1 MiB of
DER is `Params`, refused before it is parsed. `verify_mldsa65` reads the key the same way and gives
`ProofInvalid` for a signature that does not hold, and with krypto's text for everything else
krypto refuses once the key is read: a signature that is not 3309 bytes, and a message over
`krypto::MAX_DATA_BYTES`. `sign_mldsa65` takes the private key as PKCS#8 DER in the seed form of RFC
9881, 54 bytes, the form nettls generates, and signs randomized, so two signatures over one message
differ. A random source that does not answer is `Random`; any other refusal is `Sign` with krypto's
reason: a message over `krypto::MAX_DATA_BYTES`, or a key that is not 54 bytes or not the seed
form. krypto states that signing with an ML-DSA-65 key, and reading the public key of one, run on a
thread with a stack of 296 KiB in an optimised build and 472 KiB in a debug build, as it measured
them on x86-64 Linux; `Announcer::prepare` and `Announcement::new` do both for each ML-DSA-65 key.
For an ECDSA P-256 key they call krypto's ECDSA P-256 functions alone, which krypto states run on a
thread of 36 KiB in an optimised build and 123 KiB in a debug build, so signing with ECDSA P-256
keys does not need the stack krypto's ML-DSA-65 functions take.

`SignatureKind` *(0.12.0)* names the kind of a key the caller holds for the approval, the receipt,
the handled message and the key change. `MlDsa65Ed25519`, krypto's hybrid, is the newest and the
default: a 64-byte private key, a 1984-byte public key, a 3373-byte signature under the message's
first line as its context. `Ed25519` is the earlier form: a 32-byte private key, a 32-byte public
key, a 64-byte signature over the canonical bytes alone; it is written only where a `new_with`, or
the `old_kind` of `KeyChange::new`, names it, and it does not hold against a quantum computer. A
message is verified with the kind of the public key the caller hands in, told by its length; the
message's `v` gives its form, and for a key change the length of `sig_old` gives the old key's
form, and a form that does not fit the key is refused.

## `canonical` — what actually gets signed

Domain separators: `APPROVE_V2` *(0.12.0)* · `ROTATE_V2` · `ROTATE_ACK_V3` *(0.12.0)* ·
`PAIRSECRET_V1` · `ROTATE_HANDLED_V2` *(0.12.0)* · `KEYCHANGE_V1` *(0.12.0)*, and the earlier
forms' `APPROVE_V1`, `ROTATE_ACK_V2` and `ROTATE_HANDLED_V1` *(0.12.0)*. For the approval, the
receipt, the handled message and the key change the separator is also the context of the hybrid
signature *(0.12.0)*; the earlier forms' Ed25519 signatures have no context.

```rust
pub const APPROVE_V2: &str = "nettls-approve/v2";               // (0.12.0)
pub const ROTATE_V2: &str = "nettls-rotate/v2";
pub const ROTATE_ACK_V3: &str = "nettls-rotate-ack/v3";         // (0.12.0)
pub const ROTATE_HANDLED_V2: &str = "nettls-rotate-handled/v2"; // (0.12.0)
pub const PAIRSECRET_V1: &str = "nettls-pairsecret/v1";
pub const APPROVE_V1: &str = "nettls-approve/v1";               // the earlier form (0.12.0)
pub const ROTATE_ACK_V2: &str = "nettls-rotate-ack/v2";         // the earlier form (0.12.0)
pub const ROTATE_HANDLED_V1: &str = "nettls-rotate-handled/v1"; // the earlier form (0.12.0)
pub const KEYCHANGE_V1: &str = "nettls-keychange/v1";           // (0.12.0)

pub fn approve_v2(peer: &str, fingerprint: &str, approved_by: &str, timestamp: i64) -> Result<Vec<u8>, TlsError>;   // (0.12.0)
pub fn rotate_v2(announcer: &str, prev_fp: Option<&str>, curr_fp: &str, new_fp: &str, sent_at: i64)
    -> Result<Vec<u8>, TlsError>;
pub fn rotate_ack_v3(acker: &str, announcer: &str, new_fp: &str, sent_at: i64) -> Result<Vec<u8>, TlsError>;   // (0.12.0)
pub fn rotate_handled_v2(acker: &str, announcer: &str, new_fp: &str, sent_at: i64)
    -> Result<Vec<u8>, TlsError>;   // the receipt's fields under its own first line (0.12.0)
pub fn pairsecret_v1(a: &str, b: &str, sealed_a_sha256: &str, sealed_b_sha256: &str, sent_at: i64)
    -> Result<Vec<u8>, TlsError>;
pub fn approve_v1(peer: &str, fingerprint: &str, approved_by: &str, timestamp: i64)
    -> Result<Vec<u8>, TlsError>;   // the fields of approve_v2 under the earlier first line (0.12.0)
pub fn rotate_ack_v2(acker: &str, announcer: &str, new_fp: &str, sent_at: i64)
    -> Result<Vec<u8>, TlsError>;   // the fields of rotate_ack_v3 under the earlier first line (0.12.0)
pub fn rotate_handled_v1(acker: &str, announcer: &str, new_fp: &str, sent_at: i64)
    -> Result<Vec<u8>, TlsError>;   // the fields of rotate_handled_v2 under the earlier first line (0.12.0)
pub fn keychange_v1(owner_kind: &str, owner: &str, old_key_sha256: &str, new_key_sha256: &str,
                    sent_at: i64) -> Result<Vec<u8>, TlsError>;   // (0.12.0)

pub fn require_fingerprint(v: &str, field: &str) -> Result<(), TlsError>;
pub fn require_component_name(v: &str, field: &str) -> Result<(), TlsError>;   // strict: [a-z0-9-]{1,32}
pub fn require_name(v: &str, field: &str, max: usize) -> Result<(), TlsError>; // free text: the rule in the table below
```

Each form is its separator as the first line, then the arguments in the order the function takes
them, one per line, and the time last as a decimal integer, a negative one with a leading `-`;
`rotate_v2` writes `-` for a `prev_fp` of `None`. `canonical()` on an `Announcement`, a `Receipt`,
a `Handled`, an `Approval` or a `KeyChange` gives these bytes for that message; for a `Receipt`, a
`Handled` and an `Approval` in the form of the message's `kind()`.

> Use these if you verify outside the crate. Building the string yourself is a fine way to get a
> signature that looks right and is not.

| Rule (each refusal is `Params` when the program gives the value, `Proof` when it is read with `from_json` or `verify` *(0.12.0)*) | Fields |
|---|---|
| component name, `require_component_name`: `[a-z0-9-]{1,32}` | `peer` (`approve_v2`, `approve_v1`), `announcer`, `acker`, `a`, `b`, `component` (`algsupport_v1`), `owner` of a key change whose `owner_kind` is `component` *(0.12.0)* |
| fingerprint, `require_fingerprint`: exactly 64 lowercase hex characters, no prefix | `fingerprint`, `prev_fp` (when given), `curr_fp`, `new_fp`, `sealed_a_sha256`, `sealed_b_sha256`, `old_key_sha256`, `new_key_sha256` *(0.12.0)* |
| free-text name, `require_name`: 1 to `max` characters (characters, not bytes); each character is a Latin letter with case (`A`–`Z`, `a`–`z`, U+00C0 to U+024F and U+1E00 to U+1EFF, which leaves out the signs U+00D7 and U+00F7 and the five letters without case, U+01BB and U+01C0 to U+01C3), an ASCII digit, the space U+0020 or printable ASCII punctuation (U+0021 to U+007E); no space first or last *(0.12.0)*; more than `4 * max` bytes is refused as too long before the characters are counted, with the same text *(0.12.0)* | `approved_by` and an approval's `key_id`, both with `max` 64; `owner` of a key change whose `owner_kind` is `key-id`, with `max` 64 *(0.12.0)* |

The free-text rule lists what is allowed as ranges of code points, so it is the same with every
toolchain. Everything else is refused: letters and digits of other scripts, combining marks,
control characters, characters that turn the writing direction, zero-width characters, the line
and paragraph separators, every other space, and private-use and unassigned code points
*(0.12.0)*. A user meets it in three cases: typographic quotation marks and dashes are not taken,
as they are not ASCII; a letter written as a base letter followed by a separate accent mark is not
taken, while the same letter as one character is (`é` as U+00E9); and letters of other scripts
than the Latin are not taken. A refusal says which part of the rule was broken and does not repeat
the name or the character.

`rotate_v2` also refuses `prev_fp`, `curr_fp` and `new_fp` that are not all different, and
`algsupport_v1` an empty token list. `algsupport_v1` takes `algs` as tokens joined by commas, each
of `aegis256`, `xchacha20` and `aes256gcm` at most once and in that order, and also refuses with
`Params` an unknown token, shown escaped when it is at most 9 bytes, a token twice and a token out
of that order.
`keychange_v1` refuses an `owner_kind` that is not `component`
or `key-id` (one over 16 bytes by its length, a shorter one escaped), and an `old_key_sha256` equal
to `new_key_sha256` *(0.12.0)*. `pairsecret_v1` does not sort `a` and `b`: the bytes follow the
order the caller gives, so both parties must give the names in the same order.

`from_json` of `Announcement`, `Receipt`, `Handled` and `Approval` checks the fields by these rules
(`Proof`, with the rule's text *(0.12.0)*), and `new_cert_pem` against `MAX_CERT_PEM_LEN` (`Proof`
*(0.12.0)*). It refuses with `Proof` a
`v` that is not exactly the form's first line (a `v` over 64 bytes by its length, without showing
it; a shorter one is shown escaped, as Rust's `{:?}` shows it *(0.12.0)*), a `prev_fingerprint`
without `sig_prev` or the
reverse, and a signature that is empty or not lowercase hex. An announcement's signature longer than
6618 hex characters, the 3309 bytes of an ML-DSA-65 signature, the longer of the two kinds a
certificate's key signs with, is refused before it is decoded; its length for the kind is checked
by `verify`, against the certificate *(0.12.0)*, and so is a receipt's, a handled message's or an approval's that is not
exactly the length of its form's signature: 6746 hex characters, the 3373 bytes of an ML-DSA-65
with Ed25519 signature, or in the earlier form 128, the 64 bytes of an Ed25519 signature
*(0.12.0)*. For those three, `v` is the newest version or the earlier one, and decides the form;
another `v` is refused naming both *(0.12.0)*.
`Announcement::from_json` requires `new_cert_pem` to be exactly one CERTIFICATE block, by the rule
of `der_from_pem`, and refuses one that is not with `Pem`, the class `verify` gives for it
*(0.12.0)*. It does not check that the fingerprints differ, that the block is an X.509
certificate, or that `new_fingerprint` is its hash; `verify` does, and gives `Proof` for an announcement that names one
certificate twice *(0.12.0)*. `Announcement::canonical` on such an announcement is `Params`; only
`verify` gives it as `Proof` *(0.12.0)*.

**Time.** nettls does not judge the age of a message. `timestamp` and `sent_at` are the sender's own
clock, signed with the message, and are there for logs and for the caller. No `verify` compares them
with a clock, so a signed approval does not grow too old by itself. A caller
that wants a rule about freshness reads the field and applies its own. The approval's `timestamp`,
and the `sent_at` of an announcement and *(0.12.0)* of a key change, are Unix seconds, UTC; nettls
signs any `i64` it is given there and checks none.

An announcement and a receipt are bound to state instead: the announcement must fit the certificates
the receiver holds, and the receipt must name the fingerprint that was announced. A handled message
is bound as the receipt is *(0.12.0)*.

**Names** *(0.12.0)*. Every `verify` takes the name of the counterpart the caller expects, as its
first argument (`Recognition::verify` in `Context::peer`; `KeyChange::verify` takes the owner's
kind first and its name second), and refuses a message about another:
the approval's `peer`, the announcement's `announcer`, the receipt's and the handled message's
`acker`. A genuine message for one peer says nothing about another. The names are compared exactly
as they are, and the refusal is `TlsError::ProofInvalid`, naming both. Before it is compared, the
expected name must be a component name, by `require_component_name`, or for a key change whose
`owner_kind` is `key-id` a free-text name, by `require_name`; one outside the rule is
`Params`, and the name is not shown (the text names the one character outside `[a-z0-9-]` when
that is what broke the rule). The deprecated `SupportStatement::verify` compares no name: it
returns `Negotiation` *(0.12.0)*. `Generations::receive` and `Trust::receive` take the name after
the announcement and pass it on.
An operator key, a `key_id` of the form `op:<name>`, may sign only approvals that name
`<name>` as approver (`approved_by`); other key ids, such as `portal`, are not affected.
`Approval::verify` refuses one that names someone else with `ProofInvalid`, before the key is
looked up; `Approval::new` does not refuse to make it.

## `envelope` — seal to one recipient

```rust
pub const X25519_LEN: usize = 32;
pub const XWING_PUBLIC_LEN: usize = 1216;                     // (0.12.0)

impl RecipientKey {                       // Debug: [REDACTED]; the private key lives in a SecretBuf
    pub fn from_bytes(private: krypto::SecretBuf, public: &[u8]) -> Result<Self, TlsError>;   // X-Wing; consumes — the secret-types rule (0.12.0)
    pub fn from_bytes_with(private: krypto::SecretBuf, public: &[u8], kem: krypto::hpke::Kem) -> Result<Self, TlsError>;   // (0.12.0)
    pub fn from_private(private: krypto::SecretBuf) -> Result<Self, TlsError>;   // X-Wing; the public key computed; consumes (0.12.0)
    pub fn from_private_with(private: krypto::SecretBuf, kem: krypto::hpke::Kem) -> Result<Self, TlsError>;   // (0.12.0)
    pub fn generate() -> Result<(Self, Vec<u8>), TlsError>;   // X-Wing; (key, public)
    pub fn generate_with(kem: krypto::hpke::Kem) -> Result<(Self, Vec<u8>), TlsError>;   // (0.12.0)
    pub fn public(&self) -> &[u8];                             // the public key it was made with, or the one its private key gives (0.12.0)
}

pub fn seal(recipient_public: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, TlsError>;   // X-Wing only (0.12.0)
pub fn seal_with(recipient_public: &[u8], plaintext: &[u8], kem: krypto::hpke::Kem) -> Result<Vec<u8>, TlsError>;   // (0.12.0)
pub fn open(key: &RecipientKey, envelope: &[u8]) -> Result<krypto::SecretBuf, TlsError>;
```

*(0.12.0)* The envelope is krypto's HPKE envelope (RFC 9180, base mode, one-shot; section `hpke`
of krypto's `docs/API.md`): what `seal` returns is krypto's `FAFH` envelope as it is, with
nettls' `info` label `nettls/envelope/v2` and no associated data. Whoever seals holds no key and
cannot open.

- **The default KEM is X-Wing**, ML-KEM-768 with X25519. ML-KEM-768 is designed to stand against
  a quantum computer, so that an envelope recorded today stays closed to whoever has one later;
  X25519 still protects it against anyone without one, should ML-KEM-768 fail. `generate`,
  `from_private` *(0.12.0)* and `from_bytes` make and take X-Wing keys, and `seal` seals only to an
  X-Wing public key. A 32-byte public key given to `seal` or `from_bytes` is an X25519 key and is
  `Params`, with the way to use it by choice in the message. `generate` keeps the private key
  inside the `RecipientKey`, which gives no way to read it.
- **A key that must outlive the process** is made with krypto's `krypto::hpke::hpke_kem_keypair()`,
  which gives the 32-byte private key as a `krypto::SecretBuf` and the 1216-byte public key. The
  program stores the private key and, when it starts, hands it to `from_private`, which computes
  the public key from it with krypto's `hpke_kem_public` *(0.12.0)*; or it stores both and hands
  them to `from_bytes`, which checks that they belong together.
- **What the private key alone does not say** *(0.12.0)*: a private key is 32 bytes for both
  KEMs, and any 32 bytes are a private key of either, so `from_private_with` cannot tell which
  KEM a key was made for. Naming another KEM than the key was made for is not an error: it gives a
  valid key of that other KEM, with another public key, which opens nothing sealed to the first. A
  program that stores the private key alone stores which KEM it is for, or uses the default
  throughout. `from_bytes` and `from_bytes_with` detect it: the public key handed in has the
  length of the KEM it was made for, 32 bytes for X25519 and 1216 for X-Wing, and a public key of
  the other KEM's length is `Params`.
- **An existing X25519 key is used by choice**: `from_private_with(private, Kem::X25519)` with its
  32 private bytes *(0.12.0)*, or `from_bytes_with(private, public, Kem::X25519)` with those and
  the public key `krypto::exchange::x25519_public` gives for them, and
  `seal_with(public, plaintext, Kem::X25519)` where it is sealed to. `generate_with(Kem::X25519)`
  makes a new X25519 pair by the same choice and keeps its private key inside the `RecipientKey`.
  A new X25519 key that must be stored is made with krypto's
  `krypto::hpke::hpke_kem_keypair_with(Kem::X25519)`, which gives the 32-byte private key as a
  `krypto::SecretBuf` and the 32-byte public key *(0.12.0)*. Such an envelope has **no
  protection against a quantum computer**: one computed recipient key opens every envelope sealed
  to it.
- A key opens only envelopes of its own KEM, and nothing is negotiated. `from_bytes` and
  `from_bytes_with` check that the private and the public key belong together, by computing the
  public key from the private key and comparing it with the one given *(0.12.0)*; `public()`
  gives the public key back.
- The four constructors that take a private key take it by value *(0.12.0)*: on success it lives
  on inside the `RecipientKey`, and when one of them refuses, the key is dropped, which wipes it,
  so a program that may try again, with another KEM for instance, keeps a copy of its own.
- Sizes: for X-Wing a 32-byte private key, a 1216-byte public key and an envelope 1147 bytes
  longer than the plaintext (the 11-byte header, the 1120-byte `enc` and the 16-byte tag); for
  X25519 32, 32 and 59 bytes.
- The AEAD is AES-256-GCM. krypto's HPKE has no other, so the envelope has no AEAD choice.
- krypto states that the HPKE operations run on a thread with a stack of 96 KiB in an optimised
  build and 192 KiB in a debug build. A thread with less may overflow its stack, which ends the
  process and is not an error nettls can return.
- **An envelope in nettls' own earlier form** *(0.12.0)*, magic `NETENV\x01\x00`, is opened by
  `open` with the X25519 key it was sealed to, a `RecipientKey` made with
  `from_private_with(private, Kem::X25519)` or `from_bytes_with(private, public, Kem::X25519)`;
  `open` tells the two forms apart by the magic.
  The form is the sender's ephemeral X25519 key, then a krypto blob sealed with a key krypto's HKDF
  derives from the shared secret and both public keys; the blob's header names its AEAD,
  AEGIS-256, XChaCha20-Poly1305 or AES-256-GCM. nettls never makes one: `seal` and `seal_with`
  make krypto's HPKE envelope, to an X25519 key too, by choice. Such an envelope has the exposure of
  X25519: one computed recipient key opens it.

The envelope has **no sender** *(0.11.0)*: anyone with the recipient's public key can seal one,
and an old one can be delivered again. Who sealed it, and when, must come from the channel or
the content.

*(0.12.0)* A public key of the wrong length, one krypto refuses, or one whose X25519 part is
low-order, a private key of the wrong length, a private and a public key that do not belong
together, a KEM krypto no longer makes key pairs for or nettls does not know, and a plaintext over
`krypto::MAX_DATA_BYTES`, are `Params`. An envelope that does not start with `FAFH` or the
earlier form's magic, one over krypto's limit (`krypto::hpke::MAX_HPKE_ENVELOPE_BYTES`), and one
that names another KEM than the key's, are `Envelope`, refused before the key is used. One within
that limit but over the smaller limit for the KEM it names is `ProofInvalid`, refused before the
key is used *(0.12.0)*. An envelope in the earlier form given to a key that is
not X25519, shorter than its magic and the sender's 32-byte key, or longer than those and krypto's
largest blob, is `Envelope`, refused before the key is used, and so is one whose blob krypto
refuses as no blob; one whose sender's key would force a predictable shared secret, or whose blob
is not sealed to this key or was altered, is `ProofInvalid` *(0.12.0)*. A random source that does
not answer as a key pair is made or an envelope sealed is `Random`, a new private key or a secret
of the sealing that cannot be held in locked memory is `LockedMemory`, and any other key
generation or seal krypto cannot carry out is `Envelope`, each with krypto's text *(0.12.0)*. A
public key krypto cannot compute from a private key is `Envelope`, with krypto's text *(0.12.0)*.
A new pair whose keys do
not have the KEM's lengths, and a public key computed from a private key that does not have the
KEM's length *(0.12.0)*, are `Envelope` too. An envelope not sealed to the key, or altered, cut
short or given an unknown version or algorithm past its magic, is `ProofInvalid`. A plaintext or
a secret of an opening that cannot be held in locked memory is `LockedMemory`.

## `lockbox` — lock with a password

```rust
pub fn lock(password: &krypto::SecretString, plaintext: &[u8]) -> Result<Vec<u8>, TlsError>;      // AEGIS-256
pub fn lock_with(password: &krypto::SecretString, plaintext: &[u8], alg: krypto::Alg) -> Result<Vec<u8>, TlsError>;
pub fn unlock(password: &krypto::SecretString, file: &[u8]) -> Result<krypto::SecretBuf, TlsError>;
pub fn check_plaintext(plaintext: &[u8]) -> Result<(), TlsError>;   // (0.12.0)
pub fn check_locked_file(file: &[u8]) -> Result<(), TlsError>;      // (0.12.0)
```

argon2id + FAFN. A locked file is the 8 bytes `NETTLS\x01\x00`, a 32-byte salt drawn fresh at every
lock, and the FAFN blob. `lock_with` seals the blob with the AEAD it is given; `unlock` reads the
AEAD from the blob's header, so it opens a file made by `lock` or `lock_with`. Its key is argon2id
over the password and the salt with krypto's
`Preset::Interactive` (64 MiB of memory, 3 passes, 2 lanes, as krypto's code gives them), from
which krypto's HKDF derives the blob's key under `nettls/local-state/v1` with the salt. No
verification hash is stored — a wrong password is an AEAD authentication
failure, and an unknown format is reported as **wrong format**, not a wrong password.
Lock failures are `TlsError::Envelope` (too short: under 40 bytes, the header and the salt; wrong
format; derivation or sealing), except: a wrong password, or sealed content that was altered, is
`ProofInvalid`; a lock whose salt cannot be drawn is `Random`; plaintext that cannot be held in
locked memory is `LockedMemory`, and *(0.12.0)* so is the key `lock` or `unlock` derives from the
password, when the memory for it cannot be had; a lock whose nonce cannot be drawn is `Random`
*(0.12.0)*; and *(0.12.0)* the content `unlock` has opened, when it cannot be held, is
`LockedMemory`. *(0.12.0)* A plaintext over `krypto::MAX_DATA_BYTES`, or a password over
`krypto::password::MAX_PASSWORD_BYTES`, is `Params`, and a locked file whose blob is over krypto's
limit for a blob (`krypto::MAX_DATA_BYTES` + 86 bytes) is `Envelope`, refused before the password
is used. *(0.12.0)* An inner blob that is not a krypto blob, or content krypto refuses as too
large after opening, is `Envelope`.

*(0.12.0)* `check_plaintext` gives the `Params` that `lock` and `lock_with` give for a plaintext
over `krypto::MAX_DATA_BYTES`, and `check_locked_file` the `Envelope` that `unlock` gives, in the
same order, for a file too short for the header and the salt, without nettls's header, or too
long, both without a password: a caller can refuse such an input before it holds the password in
locked memory. `check_locked_file` then has krypto read the header of the blob after the salt,
without a key, and gives what `unlock` gives for it: `Envelope` for a content that is not a krypto
blob, `ProofInvalid` for a blob header krypto refuses otherwise. `lock`, `lock_with` and `unlock`
make the same checks themselves, after the password's length, so a content that is not a krypto
blob is refused before a key is derived from the password.

---

## `error` — `TlsError`

```rust
#[non_exhaustive]
pub enum TlsError {
    Io { path: Option<PathBuf>, detail: String },
    Pem(String),
    KeyMismatch(String),                                    // the classic upload mistake
    Certificate(String),
    Generate(String),
    Rustls(String),
    Params(String),          // invalid consumer input (empty SAN list, valid_days out of range, …); over krypto's size limit (0.12.0)
    Fingerprint(String),
    Proof(String),           // could not be PARSED — fail-closed; a value read that breaks its rule (0.12.0); also a previous-key file that cannot be parsed, lacks a field, or has a `fingerprint`, `current` or `pkcs8` that cannot be used (0.12.0), or a `cert_pem` its key does not pass the check against (0.12.0)
    ProofInvalid(String),    // read but does NOT hold (signature, wrong identity, replay); a sealed value cut short, or altered so that it no longer authenticates
    Chain(String),           // the chain does not connect — see the table; the system's best-explained error
    Sign(String),
    Negotiation(String),     // a call of the retired signed support statement; the message is the text alone (0.12.0)
    Envelope(String),        // the envelope or the password lock failed (0.11.0); too long (0.12.0); content too large after opening (0.12.0)
    LockedMemory(String),    // a secret could not be held in locked memory (0.11.0)
    Random(String),          // random numbers could not be obtained; the message says why (0.11.0)
    LockPoisoned(String),    // a thread panicked holding a lock — a bug (0.11.0)
    Encode(String),          // a value could not be encoded as hex, base64 or PEM (0.12.0); the previous key, the pending rotation or an archive record as JSON (0.12.0)
}
```

| Variant | When |
|---|---|
| `Io` | file/directory, the message reading "could not use {path}: …" *(0.12.0)*; also a file over its bound, refused before it is read *(0.12.0)*; also a file or directory of nettls' own that is a symbolic link or anything else it should not be, a file the caller points at that leads to something other than a regular file, that was replaced between being looked at and being opened, or that is missing where it must be there, a directory a write goes into that is not there (only `save_pem`, the announcer's first save, and `Announcer::prepare` for `new/`, create one), memory that could not be reserved to read a file or to build what is written to it, naming the file and the size, a path nettls cannot tell is there or not, a `key.tmp` an interrupted save cannot explain, left untouched, an archive record that would take the archive past 64 MiB, and a removal that fails, saying what is still there *(0.12.0)*; also `Announcer::prepare` while the previous key is missing and nothing is pending, for the previous-key file *(0.12.0)*; also `Announcer::new` for the previous-key file when the previous key in it has the fingerprint of the material in `dir`, or the file names another certificate than that material as current, and for a previous-key file in the other form than the password setup *(0.12.0)*; also, at a switch or at a start that finishes one, for `new/` when the certificate there is not the one that was announced, or is not valid yet or has expired by the system clock, and for `dir` when what was written does not read back as written: another certificate or previous key, or no previous-key file (a read-back that fails to load gives that load's own error) *(0.12.0)* |
| `Pem` | the PEM could not be read; also a private key that cannot be loaded, damaged or of a kind the provider does not take *(0.12.0)*; also a certificate PEM that is not exactly one CERTIFICATE block by the rule of `der_from_pem`, a `new_cert_pem` read with `Announcement::from_json` included *(0.12.0)* |
| `KeyMismatch` | the key does not belong to the certificate, and only that *(0.12.0)*; the message gives the certificate's SHA-256 fingerprint, and both file names when the pair was read from files *(0.12.0)* |
| `Certificate` | the certificate could not be parsed; also a leaf certificate rustls cannot read when it checks the key against it *(0.12.0)*; also, at a switch or at a start that finishes one, a certificate in `new/` whose validity dates cannot be read *(0.12.0)* |
| `Generate` | generation failed |
| `Rustls` | rustls rejected the config |
| `Params` | invalid parameters the program gives in; the same check on a value read with `from_json` or `verify` is `Proof` *(0.12.0)*; also an input krypto refuses as over its size limit: a password, a plaintext, or a private key to be held in locked memory *(0.12.0)*; also a time from which the next rotation (`draw_roll_time`, `rolled`, `roll_if_ready`, `roll_if_ready_gated`, `follow_newer_kind`), the next retry (`next_retry`) or the countdown (`status`) cannot be computed in an `i64`, with a message that names the time *(0.12.0)*; also an announcement to verify without a current generation *(0.12.0)*; also a public key given to `Receipt::verify`, `Handled::verify` (and so to `acked` and `acked_handled`) or by an approval's key lookup of neither 1984 bytes (ML-DSA-65 with Ed25519) nor 32 bytes (Ed25519), or one krypto refuses *(0.12.0)*; also a held key given to `KeyChange::verify` of neither length, or one krypto refuses *(0.12.0)*; also `Announcer::prepare`, with nothing pending, when `params` name an older kind of key than the current key's *(0.12.0)* |
| `Fingerprint` | the fingerprint has the wrong shape |
| `Proof` | the proof/message could not be parsed; also a value that is read, not given by the program, and breaks its rule, with the text the check gives: a field read with `from_json` (a `new_cert_pem` that is not exactly one CERTIFICATE block is `Pem`), an announcement `verify` finds naming one certificate twice, and `new_cert_pem` in the pending file *(0.12.0)*; also `Announcer::new` for a `pending-rotation.json` that cannot be parsed, not UTF-8 included, with the file's path in the text, in fixed words *(0.12.0)*; also `Announcer::new` for a previous-key file that cannot be parsed, or lacks `current`, `rolled_at` or both, or whose `fingerprint`, `current` or `pkcs8` cannot be used, with the file's path in the text *(0.12.0)*; also a previous-key file that carries `cert_pem` when it is not one X.509 certificate, its fingerprint is not `fingerprint`, or `pkcs8` is not its key, at start and when a switch reads the file back, naming the file and the field *(0.12.0)* |
| `ProofInvalid` | read but does not hold; also a message whose form does not fit the kind of the key held for its sender, and a key change not from the key held or whose new key or signatures do not hold *(0.12.0)*; also an announcement whose new certificate has a key of an older kind than the current certificate's, from `Announcement::new` and `verify` *(0.12.0)*; also a sealed value, the blob in a locked file or *(0.12.0)* the envelope, that starts with krypto's magic but was cut short, or altered so that it no longer authenticates, and an envelope within `krypto::hpke::MAX_HPKE_ENVELOPE_BYTES` but over the limit for the KEM it names *(0.12.0)*; an envelope that names another KEM than the key's, or is over `MAX_HPKE_ENVELOPE_BYTES`, is `Envelope` |
| `Chain` | the chain does not connect: fingerprints that do not fit together (an announcement for another current or previous), or an approval signed with a key not in the registry |
| `Sign` | signing failed, with krypto's reason, but for a random source that does not answer as the hybrid or ML-DSA-65 signs, which is `Random` *(0.12.0)*; also a hybrid private key given to `Receipt::new`, `Handled::new` or `Approval::new` that is not 64 bytes, with krypto's text, which gives both lengths *(0.12.0)*; also a private key given to a `new_with` or to `KeyChange::new` that is not of the length its kind takes, with krypto's text *(0.12.0)*; also a certificate key given to `Announcement::new` that is neither a usable ECDSA P-256 key nor a usable ML-DSA-65 key in the seed form, and `Announcer::prepare` with nothing pending, before anything is made or written, when the current or the previous signing key is such a key *(0.12.0)*; also `Announcer::follow_newer_kind`, with nothing pending and a peer's certificate of a kind nettls makes, when the current signing key is such a key, with nothing changed *(0.12.0)* |
| `Negotiation` | a call of the retired signed support statement *(0.12.0)*: `SupportStatement::signed`, `SupportStatement::verify` and `choose` return it, with a text that says nettls does not negotiate an algorithm between its ends and that the program chooses the algorithm in its own code; nothing else in nettls gives it; the message is that text alone, without a prefix |
| `Envelope` | the sealed envelope or the password lock failed: a locked file too short for its header and salt, wrong format, or a key, derivation or sealing step *(0.11.0)*, except memory for a key or a secret, in the password lock and as an envelope's key pair is made or an envelope sealed or opened, which is `LockedMemory`, and a random source that does not answer, for the nonce of the password lock, a new key pair or a seal, which is `Random` *(0.12.0)*; longer than krypto allows for a blob, or an envelope over `krypto::hpke::MAX_HPKE_ENVELOPE_BYTES` *(0.12.0)*, except a locked file on disk, which is `Io` before it is read *(0.12.0)*; content krypto refuses as too large after opening *(0.12.0)*; an envelope that names another KEM than the key's *(0.12.0)*; an envelope in nettls' own earlier form given to a key that is not X25519, or shorter than its magic and the sender's key, or longer than those and krypto's largest blob *(0.12.0)*; a sealed value cut short, or altered so that it no longer authenticates, and an envelope made longer than the limit for the KEM it names *(0.12.0)*, are `ProofInvalid` |
| `LockedMemory` | a secret could not be held in locked memory (`mlock`, `RLIMIT_MEMLOCK`) *(0.11.0)*, also while the pair in `new/` is loaded to restore a promised rotation at start *(0.12.0)*; a secret over krypto's size limit is `Params` *(0.12.0)* |
| `Random` | random numbers could not be obtained; the message says why *(0.11.0)* |
| `LockPoisoned` | a thread panicked while holding one of the crate's locks — a bug, not an input error *(0.11.0)* |
| `Encode` | a value could not be encoded as hex, base64 or PEM: it is over krypto's size limit, or the memory for the text could not be reserved *(0.12.0)*; also the previous key a switch cannot serialize as JSON, and the pending rotation or an archive record that cannot be serialized as JSON *(0.12.0)* |

`Display` gives a variant as a fixed text, `: ` and the message: `Io` `could not use <path>`, or
`could not use a file` without a path *(0.12.0)*; `Pem` `the PEM could not be parsed`;
`KeyMismatch` `key and certificate do not belong together`; `Certificate`
`the certificate could not be parsed`; `Generate` `could not generate self-signed certificate`;
`Rustls` `rustls rejected the configuration`; `Params` `invalid parameters`; `Fingerprint`
`invalid SHA-256 fingerprint`; `Proof` `a value could not be parsed` *(0.12.0)*; `ProofInvalid`
`a signature or sealed value does not hold`; `Sign` `could not sign`; `Envelope`
`sealing or opening failed`; `Random` `random numbers could not be obtained` *(0.12.0)*. `Encode`
reads `could not encode <message>` *(0.12.0)*, `LockedMemory`
`could not hold <message> in locked memory (mlock — check RLIMIT_MEMLOCK)` and `LockPoisoned`
`<message> is poisoned: a thread panicked while holding it, so the state it guards may be half-updated`;
`Chain`, and *(0.12.0)* `Negotiation`, are the message alone.

The `Proof` / `ProofInvalid` split is worth noting: the first is a shape error, the second is a
signature that does not hold. Only the second is a security finding. `#[non_exhaustive]` — new
variants may appear.

**Never empty error messages** — every variant carries enough context for the operator to see
*what* is wrong. **No variant ever carries key material** (a `TlsError` gets logged, and a
logged private key is a compromised private key). The `Chain` message says what failed, and
names the fingerprints where they do not fit together. When the chain is broken,
communication stands still until an operator re-approves, so it must be the system's
best-explained error.

---

## The enrollment rule — trust over an unverified connection (CONTRACT)

Before a peer is approved, or when the chain is broken (`PeerState::Broken`), three principles
apply for every consumer of this crate:

1. **Observing an identity is not trusting it.** A certificate is public — connecting
   unverified *only to read the peer's certificate/fingerprint* gives an attacker nothing new.
   The connection may be used to **look**, never to **transfer**.
2. **The order layer is protected independently of TLS.** Every request is verified with
   signatures against pinned keys — an attacker on an unverified connection loses you
   confidentiality, not integrity. Unverified mode is *uncomfortable*, not *dangerous*.
3. **The fingerprint is verified out of band.** A service logs its own fingerprint at startup
   and exposes it on its health surface; the surface asking for approval SHALL urge the
   operator to compare against the peer's own startup log. Without that comparison the
   approval is effectively TOFU.

The client for that look is `pin::unverified_client_config` *(0.11.0)*: any certificate, but the
handshake signature must hold, so a server cannot show a certificate whose key it does not have.
Do not build one of your own.

**The contract for unverified mode:**

| Allowed | **Not allowed** |
|---|---|
| fetching and showing the peer's certificate/fingerprint | credential deposits — secrets must **never** cross an unverified connection |
| health checks | any mutating operation against devices/data |
| the operator's approval of a fingerprint | anything carrying customer data or configuration |

---

## Stability

**Safe to build on:** the wire format (the frozen table
at the top — changing it is breaking regardless of semver) · the `TlsError` branches
(`#[non_exhaustive]`) · the `CertSource`/`TlsMaterial` surface · the pinning model (full
signature verification, constant-time fingerprint comparison, resumption off) · the §6
message forms and verification orders · the generation pair's two roles · the `Announcer::new`
contract (load-or-init, fail-closed) · the switch point (chain + serving together, consumer's
port) · the algorithm layers (AEGIS-256 default, AES-256-GCM as the bridge, algorithm from the
header, hard failure).

**Deliberate non-mechanisms** *(decided 2026-08-27)*: the **request-signing keys** (ML-DSA-65
with Ed25519 for the approval, the receipt and the handled message *(0.12.0)*) **do not rotate on a
schedule** — §6 rotates certificates; the signing keys are static. A signing key is replaced by a
new key that the operator hands out, or, by choice, by a key change message in which the old key
vouches for the new one (`keychange` *(0.12.0)*); nothing replaces it by itself. The
trust model leans on the gen 0/init step by design. And the crate has **no CA/issuer role**:
it offers certificate functions (self-signed issuance, pinning, §6 rotation) — it never issues
on anyone's behalf.

**In motion:**

- **AEGIS-256 in the TLS transport is a deliberate deviation, not a wait (0.8.3).** Checked
  against the source 2026-09-04: rustls 0.23 has a 12-byte nonce, 0.24.0-dev.1 *and* git-main
  cap `Iv::MAX_LEN` at 16 (PR#2737 made the IV variable-length, never 32), and nobody upstream
  is working on it. So `aegis` ships our own suite — private code point, zero-padded nonce,
  SHA-384 pairing, all written down — as a consumer choice (`TransportCipher::Aegis256`),
  never the default. The default transport is AES-256-GCM. The exit (rustls ships AEGIS or a
  32-byte IV) is caught by a test, `the_deviation_still_has_its_reason` in `aegis`, which fails
  when rustls' TLS 1.3 IV is no longer the fixed 12-byte array.
- ~~Guaranteed zeroing of PEM buffers belongs in `krypto::SecretBuf`; `pem::wipe` is a
  documented, bounded compromise under `forbid(unsafe_code)`.~~ **Done in 0.8.3:** private keys
  the crate holds are `SecretBuf`; `pem::wipe` is gone (`zeroize` covers part of the short-lived
  rest). What remains outside the fence is rustls' own copy and the short-lived buffers
  that are not wiped — see *Private keys in memory* under `TlsMaterial`.

**Breaking 0.x shifts that have happened** *(precedent)*: 0.3.0 deprecated the §5 model; 0.6.x
absorbed the recovery calls into `Announcer::new`; **0.7.0 switched the whole API surface to
English**, and the JSON names on the wire with it; the signed canonical bytes were unchanged;
**0.8.0 removed the crate's own primitives in favour of krypto** (hex/Ed25519 out of the
surface, seeds as `SecretBuf`) — still without touching the wire format; **0.8.2 removed the
retired §5 model entirely** (`chain` + `rotation`: `TrustChain`, `RotationProof`,
`PROOF_VERSION`, `ROTATION_PROOF_FILE`, the `sign_successor`/`sign_rotation`/
`verify_successor` methods and the `rotation.proof` file) — the whole app is in its build
phase, nothing to migrate (`cert_fingerprint_sha256` survived; it moved to `material`);
**0.11.0 replaced the Python twin** (`python/nettls.py`, a second implementation with its own
API) with `nettls-py`, this crate run from Python — still without touching the wire format —
and made clients refuse an expired certificate, with `Expiry` as a new last argument of the
`_with` forms and `TlsError::NotValidNow` gone.
Recorded here, and every entry above carries the version it applies from.

## Python — `nettls-py` *(0.11.0)*

The same API from Python 3.11 or newer: `pip install nettls-py`, then `import nettls_py`. Every
function, type, constant and module in this document exists there, with the same name, and does the
same thing, because it is the same Rust code. A test (`nettls-py/tests/surface.rs`) fails the build
if a name is on one side only without a written reason; `nettls_py.sslcontext` is pure Python and
outside that test. What differs is what can be guaranteed
(below). How to use it, with examples: **[Python](Python.md)**.

How the Rust forms read in Python:

| Rust | Python |
|---|---|
| `nettls::TlsMaterial`, `nettls::announcer::Announcer`, … | `nettls_py.TlsMaterial`, `nettls_py.announcer.Announcer`, … — the same modules and the same root re-exports |
| `&[u8]`, `Vec<u8>` | `bytes`. Where Rust takes `&[u8]` or a key (`SecretBuf`), and in `Stream.write`, `TlsConnection.receive` and `TlsConnection.write`, only `bytes` is taken. A `Vec<u8>` or `impl Into<Vec<u8>>` argument, an item of an ALPN list, `Announcement.verify`'s `prev_cert_der`, `Context`'s `previous_der` and `current_der`, and a key inside a tuple (`Announcement.new`, `OwnMaterial(…)`) also take a `bytearray` or a sequence of ints from 0 to 255 |
| `Vec<T>`, `&[T]`; tuples | `list` (`cert_chain()` is a `list` of `bytes`). A list argument takes any sequence except a `str`; a `str`, a set or a generator is a `TypeError`. Tuples are `tuple`s: `RecipientKey.generate()` gives `(RecipientKey, bytes)`, `read_archive` `(list, int)` |
| `i64`, `u32`, `usize`, … | `int`; one outside the Rust type's range is an `OverflowError` |
| `bool` | `bool` (PyO3 also takes NumPy's); any other value, an `int` included, is a `TypeError` |
| `&str`, `String` | `str` |
| `impl Into<PathBuf>`, `&Path` | `str` or a path object |
| `Option<T>` | `T` or `None` |
| `Result<T, TlsError>` | `T`, or an exception |
| `TlsError::Pem`, `TlsError::Params`, … | `PemError`, `ParamsError`, …, all subclasses of `TlsError`, also in `nettls_py.error`. `IoError` has no `path` or `detail` attribute; its message carries them. `TlsError` derives from `Exception`, so `IoError` is not an `OSError`. `RustlsError` is also raised when rustls refuses to start a connection (`Stream`, `TlsConnection`), and `ParamsError` when nettls returns an enum value the binding does not know |
| `Mode::Rolling`, `ChainState::Idle { attempt_at }`, … | `Mode.Rolling`, `ChainState.Idle(attempt_at=…)`, … — enums with data too |
| A plain enum: `Alg`, `BrowserSupport` *(0.12.0)*, `CertOrigin`, `Drift`, `Expiry`, `Kem` *(0.12.0)*, `KeyKind` *(0.12.0)*, `KeyOwner` *(0.12.0)*, `Level`, `Mode`, `PeerState`, `Received`, `SignatureKind` *(0.12.0)*, `TransportCipher`, `TransportGroup`, `TransportVersion` | `int()` is the variant's position from 0, and the variant equals that `int`; hashable; `repr()` is `Class.Variant`; `str(Mode.Rolling)` is `"rolling"`, and `str(KeyKind.MlDsa65)` is `"ML-DSA-65"` *(0.12.0)*. `KeyKind` alone is also ordered, as in Rust, from older to newer: `KeyKind.EcdsaP256 < KeyKind.MlDsa65` *(0.12.0)*. As an argument only a variant of the class is taken: an `int`, even one equal to a variant, is a `TypeError` |
| An enum variant with data | Read-only attributes: a named field by its name, a tuple field as `._0` or `[0]` (`ModeCheck.Agree`, `Deviation.InvalidSignature`, `Recognition.Operator`, `Recognition.Schedule`) |
| A set (`ChainState::Announced`'s `waiting_for`) | A sorted `list`. `==` compares the list as it stands: a `ChainState.Announced` a program builds itself with the names in another order, or with a name twice, is not equal to the one nettls gives |
| A struct's `pub` fields | Attributes. `SelfSignedParams::valid_days` and `SelfSignedParams::key` *(0.12.0)* are both fields and builders in Rust; in Python they are the fields. Read-only: `OwnMaterial.previous` and `.current` (`current` is `(fingerprint, bytes)`, the key a copy, and `previous` the same or `None`; both raise `ValueError` once the `OwnMaterial` has been given to an `Announcer`), `Report.version`, `Summary.version`. Reading an attribute that holds a list or an object gives a copy (`Context.keys`, a function, is given as it is): changing the copy changes nothing; assign the attribute |
| `X::new(…)` | `X.new(…)`. `X(…)` too for `AnnouncementJson`, `ReceiptJson`, `HandledJson` *(0.12.0)*, `ApprovalJson`, `KeyChangeJson` *(0.12.0)*, `Context`, `SupportStatement` (deprecated *(0.12.0)*), `Status`, `OwnMaterial`, `Schedule`, `Announcer`, `ClockDrift` and `RotatingResolver`; `SelfSignedParams()` and `TransportPolicy()` give the `Default`, and `SelfSignedParams(key=…)` the `Default` with that kind of key, `key` given by name only *(0.12.0)*. `Status(waiting_for, alarm, seconds_until_stop, previous_key_missing=False)`: the last argument is optional *(0.12.0)* |
| `&krypto::SecretBuf`, `krypto::SecretString` taken in | `bytes`, `str`, copied straight into locked memory |
| `krypto::SecretBuf` handed out (`unlock`, `open`, `anchor_pkcs8`) | `bytes` |
| `krypto::Alg` | `nettls_py.Alg`: `Aegis256`, `XChaCha20Poly1305`, `Aes256Gcm` |
| `krypto::hpke::Kem` | `nettls_py.Kem`: `XWing`, `X25519` *(0.12.0)* |
| A closure (`roll_if_ready_gated`, an approval's key lookup) | A function. An exception it raises fails the call closed, and is raised afterwards. The gate must return a `bool` (PyO3 also takes NumPy's), and a key lookup `None` or what a `Vec<u8>` argument takes; anything else fails the call closed the same way, with the `TypeError` (or `OverflowError`) the conversion gives: nothing is switched, and the key counts as unknown |
| A value taken by value (`OwnMaterial` into `Announcer::new`) | The `OwnMaterial` is taken; using it afterwards is a `ValueError`. It is taken before `Announcer::new` runs, so a constructor that then fails leaves it used up. A password the binding refuses (over `krypto::password::MAX_PASSWORD_BYTES`, `ParamsError`; memory that cannot be locked for it, `LockedMemoryError`) and a `Schedule` whose lock is poisoned are refused before the `OwnMaterial` is taken, so it stays usable *(0.12.0)*. A `Schedule` given to `Announcer.new` and `Generations` given to `Trust.from_state` are copied and stay usable. The `RotatingResolver` given to `Announcer.new` is shared, not copied, as the `Arc` is in Rust: the certificate the announcer restores or switches to is what that object, its `fingerprint_sha256()`, `certificate_der()`, `certificate_pem()` and `not_after()` *(0.12.0)* and every server config made from it give. Every other object a call takes by value is copied in |
| `serde_json` on the JSON types and the status report | `x.dumps()`, and `X.loads(s)` where Rust can read it back. What serde refuses in `loads`, the fingerprint check of `IdentityJson` included, is `ValueError("invalid JSON: …")`. A text over 1 MiB is a `ValueError` too, refused before it is parsed *(0.12.0)* |
| `Debug` | `repr()`: the Rust `Debug` text, keys `[REDACTED]` as in Rust (`TlsMaterial`, `CertSource`, `RecipientKey`). `ClientConfig`, `ServerConfig` and `Stream` give a short name of their own, a plain enum `Class.Variant`. `OwnMaterial`, `Announcer`, `TlsConnection`, `Context` and the enums with data (`ChainState`, `ModeCheck`, `Deviation`, `Recognition`) have Python's default |
| `PartialEq` | `==` by value for `Announcement`, `Receipt`, `Handled`, `Approval`, `KeyChange` *(0.12.0)*, `Recognition`, `Generation`, `Generations`, `TransportPolicy` (whether it was made by `browsers` counts *(0.12.0)*), `Status`, `ChainState`, `ModeCheck`, `Deviation`, `FallToMode1` and `OwnTrio`, which are therefore not hashable. Other classes, the plain enums aside, compare by identity |
| rustls `ClientConfig`, `ServerConfig` | Objects that `nettls_py.stream` and `nettls_py.sslcontext` take |

No Python form: `pub use rustls`, `provider()`, `aegis::suite()` and `TlsMaterial::certified_key`
give rustls values with no meaning outside rustls; the crate never hands out a `Pending`; and
`pin::classify` and `Rejection` read a Rust error, where Python has the four exceptions of
`stream` instead, `HandshakeSignatureError` among them *(0.12.0)*, and the `Display` text in the
message of each of the four and of the `OSError` for a handshake with
nothing in common *(0.12.0)*. `lockbox::check_plaintext` and `check_locked_file` have none: in
Python, `lock`, `lock_with` and `unlock` make that check themselves before they hold the password
*(0.12.0)*. The report types (`PeerReport`, `IdentityReport`,
`RotationReport`, `Report`, `Summary`), `OwnTrio` and `FallToMode1` have no constructor: they come from the calls that return
them (`Report.collect`, `PeerReport.broken`, `Announcer.own_trio`, `FallToMode1.at`, …). `Expiry`
has no `default()`. `nettls_py.stream.ClientConfig` and `ServerConfig` have no constructor and
nothing to inspect: they come from the config builders. `nettls_py.stream.MAX_READ` is importable.

### `stream` — TLS over a Python socket, or without one (Python only)

```python
Stream.connect(sock, config: ClientConfig, server_name: str) -> Stream   # the client side
Stream.accept(sock, config: ServerConfig) -> Stream                      # the server side
stream.read(n=65536) -> bytes          # b"" after the peer's close_notify, OSError at an end
                                       # without one; n above MAX_READ (16 MiB) is ValueError
stream.write(data) -> int              # all of it, flushed
stream.flush(); stream.close()         # close sends close_notify; closing twice does nothing
stream.peer_fingerprint() -> str | None
stream.peer_certificate() -> bytes | None   # the leaf as DER, for enrollment (0.11.0)
stream.alpn_protocol() -> bytes | None   # what ALPN agreed on
```

Rust consumers drive rustls themselves, with `rustls::Stream` or `tokio-rustls`; Python has nothing
that can, so this is that piece, with no nettls logic in it. Whom to trust is the client config's
decision — `Trust::client_config` accepts `current` and `next` and promotes on proof (§6.7),
`pinned_client_config` accepts one fingerprint — and the certificate shown is the server config's,
so a `RotatingResolver` server follows the rotation. Both constructors complete the handshake
before they return; an invalid `server_name` is `ParamsError`, and one over 253 bytes is refused
by its length before it is copied or handed to rustls, and is not shown *(0.12.0)*. `Stream` is a
context manager that closes on exit, and its methods raise `ValueError` after `close`. The stream
takes the socket over, and its timeout carries over. The object's own type must derive from
`socket.socket` and from `_socket.socket`; anything else is a `TypeError` that names the type with
its module *(0.12.0)*. The timeout and the descriptor are taken with `_socket.socket.gettimeout`
and `_socket.socket.detach`, the C methods, called with the object, so no method a subclass
defines is called *(0.12.0)*. `read`, `write`, `flush`,
`close` and the handshake wait without the GIL; `peer_fingerprint`, `peer_certificate`,
`alpn_protocol` and `repr()` give what the handshake settled and do not wait, also while another
thread waits in `read` *(0.12.0)*. A non-blocking socket (timeout 0) is refused
with `ValueError` and left to the caller; a closed socket is `ValueError` too. Every refusal before
the descriptor is taken over leaves the socket with the caller, open: the `TypeError` for its type,
an invalid or too long `server_name` (`ParamsError`), a config rustls will not start a connection
with (`RustlsError`), a non-blocking socket, and a timeout a `Duration` cannot hold (`ValueError`).
Once the descriptor is taken over, a failure
closes it. A failed handshake
closes the descriptor the stream took over. `close` takes a broken pipe, a reset or a socket that
is not connected as closed, and raises any other error after closing.
The stream does one thing at a time: a read that waits holds it, so `write`, `flush` and `close`
from another thread wait until that read returns, and `close` does not wake it. Serve each
connection from one thread.
Socket and TLS failures are `OSError`, as Python's `ssl` gives them, and a timeout is
`TimeoutError`. A refused server certificate is one of four `OSError` subclasses, as `classify`
names it *(0.11.0)*: `UntrustedPeerError`, `CertificateExpiredError` (with `now` and `not_after`),
`CertificateNotYetValidError` (with `now` and `not_before`), Unix seconds, and
`HandshakeSignatureError` when the server's handshake signature does not verify against the key in
the certificate it showed *(0.12.0)*. The message of each is the `Display` text of its answer
(`Untrusted`, `Expired`, `NotYetValid` or `BadHandshakeSignature`) with rustls' own text in
parentheses *(0.12.0)*. A handshake that
`classify` names as having no TLS version, key-exchange group or cipher suite in common is a plain
`OSError` whose message is the `Display` text of its answer with rustls' own text in parentheses,
such as
`no cipher suite in common: the peer offers none that this end can use with its certificate (peer is incompatible: NoCipherSuitesInCommon)`
*(0.12.0)*. `classify` names no alert but `handshake_failure` and `protocol_version`: any other
fatal alert the peer sends is a plain `OSError` whose message is rustls' text alone
(`received fatal alert: …`), on either end and whatever TLS stack the peer runs. That includes the
end whose certificate the peer refused, such as a nettls server whose certificate a nettls client
does not trust. A panic from rustls in the handshake, `read`, `write` or `flush`, the calls where
the stream opens the peer's records, is caught and raised as a plain `OSError` with the message
`the TLS library stopped on an internal check while it read a record; the connection is closed`
*(0.12.0)*. Rust still writes the panic message to the process's standard error (file descriptor
2), once per caught panic; nettls sets no panic hook *(0.12.0)*. The stream is dead after it:
`read`, `write` and `flush` raise that `OSError` again without going to rustls, nothing more is
sent, and `close` drops the connection without a TLS close message, which releases the socket,
and raises nothing *(0.12.0)*. `peer_fingerprint`
raises `EncodeError` when the fingerprint cannot be encoded as hex *(0.12.0)*. For asyncio and
other event loops there is `TlsConnection`, and `nettls_py.sslcontext` on top of it (below).

#### `TlsConnection` — the same connection without a socket *(0.12.0)*

```python
TlsConnection.client(config: ClientConfig, server_name: str, alpn: list[bytes] | None = None)
TlsConnection.server(config: ServerConfig)
conn.receive(data)                  # ciphertext from the peer
conn.receive_eof()                  # the transport has ended; ConnectionResetError while the
                                    # handshake is not finished (0.12.0)
conn.take_outgoing() -> bytes       # ciphertext to send; after a failure, the alert
conn.read(n=65536) -> bytes | None  # b"" while nothing has arrived; None after close_notify;
                                    # n above MAX_READ is ValueError
conn.write(data) -> int             # how much rustls took
conn.send_close_notify()            # does nothing once close_notify or a fatal alert is
                                    # queued (0.12.0)
conn.is_handshaking() -> bool
conn.peer_closed() -> bool          # True once the peer's close_notify has arrived and been
                                    # processed (0.12.0)
conn.pending() -> int               # plaintext held, plus ciphertext waiting for room;
                                    # can raise the connection's failure
conn.alpn_protocol() -> bytes | None;  conn.peer_certificate() -> bytes | None
conn.protocol_version() -> str | None   # "TLSv1.3" or "TLSv1.2"
conn.cipher_suite() -> str | None       # rustls' name, e.g. "TLS13_AES_256_GCM_SHA384";
                                        # nettls's AEGIS-256 suite is its code point "0xff06"
```

The caller moves the ciphertext; nothing waits, and nothing calls back into Python. `alpn`
replaces the config's protocols for that connection, and an empty list offers none; an invalid
`server_name` is `ParamsError`, one over 253 bytes refused as `Stream.connect` refuses it
*(0.12.0)*. While rustls holds plaintext, ciphertext that arrives
waits in the connection until `read` has taken that plaintext, and `pending()` counts it; that
queue holds at most 16 MiB *(0.12.0)*: a `receive` that would make more wait is `ValueError`,
saying how much waits, how much was given and the bound, and none of it is taken. `write` can take less than it is given: take the output, then write the rest. Before the handshake lets it send,
rustls holds at most 64 KiB of plaintext, its default limit, which `take_outgoing` gets only once
the handshake completes; after that, `write` takes only as much as keeps the ciphertext
`take_outgoing` has not taken out within 64 KiB, counted in plaintext bytes, so record overhead can
take that queue a little past it *(0.12.0)*. Once `send_close_notify` has been called, `write`
takes nothing, `write(b"")` included, and raises `BrokenPipeError`, saying that close_notify has
been sent, or the failure the connection keeps, which comes first *(0.12.0)*. A transport that ended
without `close_notify` is `ConnectionResetError` once the plaintext that arrived has been read.
Other failures are the stream's exceptions, a refused certificate included. A handshake or
certificate failure is raised by `receive` or `receive_eof`; a failure that arrives behind
plaintext is raised by `read` once that plaintext has been taken. A transport that ends before the
handshake has finished is raised by `receive_eof` as `ConnectionResetError`, saying that it ended
during the TLS handshake, on either side *(0.12.0)*. After a failed handshake, and after such an
end, `receive_eof`, `read`, `write` and `pending` raise the same failure again, and so does
`receive` once its 16 MiB bound is checked; `take_outgoing` still gives what is queued, after a
failure its alert. A panic from rustls where it takes in or opens the peer's bytes is caught and
raised by `receive`, `receive_eof`, `read` or `pending` as the plain `OSError` `Stream` gives for
it; a `read` that gives out plaintext before it leaves it to the next call *(0.12.0)*. rustls
panics there in a build with debug assertions when the connection is given bytes it cannot open
or read as a record after its own `close_notify`; a build without debug assertions has no such
check in rustls, so there the same bytes give rustls' own error, such as `cannot decrypt peer's
message`, rustls queues an alert, and the message above does not come *(0.12.0)*. After the panic the
connection is not asked to take in, open, write or send anything again: `receive`,
`receive_eof`, `read`, `write`, `pending`, `take_outgoing` and `send_close_notify` raise that
`OSError` again, plaintext it still holds is not given out, and nothing more is sent, no alert
either; `is_handshaking`, `peer_closed`, `alpn_protocol`, `peer_certificate`,
`protocol_version` and `cipher_suite` still answer from what it holds *(0.12.0)*.

#### `nettls_py.sslcontext.SSLContext` — for libraries that take an `ssl.SSLContext` *(0.12.0)*

```python
from nettls_py.sslcontext import SSLContext

SSLContext(config: ClientConfig | ServerConfig)   # a subclass of ssl.SSLContext
ctx.wrap_bio(incoming, outgoing, server_side=False, server_hostname=None, session=None)
ctx.wrap_socket(sock, server_side=False, do_handshake_on_connect=True,
                suppress_ragged_eofs=None, server_hostname=None, session=None)
ctx.set_alpn_protocols(alpn_protocols)   # client only, else ValueError; an iterable (else TypeError)
                                         # of at most 16 (else ValueError, 0.12.0)
                                         # str of 1 to 255 ASCII characters: another length is
                                         # ValueError, a non-ASCII str UnicodeEncodeError, an item
                                         # that is not a str (bytes too) AttributeError; a bare str
                                         # such as "h2" is itself such an iterable: "h" and "2"
ctx.suppress_ragged_eofs = False         # read and set; True or False, else TypeError; what
                                         # wrap_socket uses when given None (0.12.0)
```

The context is for libraries that take an `ssl.SSLContext`: asyncio, uvicorn
(`ssl_context_factory`), httpx (`verify=`). Each connection is a `TlsConnection`; the context
holds no TLS logic. `SSLContext` with anything but a nettls config is `TypeError`.

`wrap_bio` gives the `ssl.SSLObject` methods asyncio and anyio use, with `context`, `server_side`,
`server_hostname`, `session_reused` (`False`) and `read(len=1024, buffer=None)`, and raises
`ssl.SSLWantReadError` while it waits for the peer, except in `write` during the handshake: rustls
holds what it is given, up to 64 KiB, to send once the handshake has completed, so `write` returns
how much it took, and raises `ssl.SSLWantReadError` only when it can take nothing. During the
handshake `write` first passes what has arrived in `incoming` to the connection, as `read` does:
it can move the handshake on, and it raises the handshake's failure or the transport's end before
it takes any bytes; after the handshake it leaves `incoming` alone *(0.12.0)*. The object is not an
`ssl.SSLObject`: `isinstance(obj, ssl.SSLObject)` is `False` *(0.12.0)*. In both forms `server_hostname` may be `bytes`,
decoded as ASCII. `shared_ciphers`, `compression`, `selected_npn_protocol` and
`get_channel_binding(cb_type="tls-unique")` give `None`, and `get_channel_binding` with a `cb_type`
that is not in `ssl.CHANNEL_BINDING_TYPES` is `ValueError` *(0.12.0)*; `session` is
`None`, and `get_verified_chain`, `get_unverified_chain` and `verify_client_post_handshake` are
absent. Its `pending()` counts plaintext plus queued ciphertext, where Python's own counts
plaintext only, and its `unwrap()` drops application data that arrives while it waits for the
peer's `close_notify`. `wrap_socket` gives a blocking socket with the methods httpx's synchronous
client uses (`recv`, `send`, `sendall`, `settimeout`, `close`); it has no `makefile` or
`recv_into`, so `http.client` and the libraries built on it cannot use it. `read` on the
`wrap_bio` object and `recv` on the socket form cap the size at `MAX_READ`, and refuse a negative
size (`read` when it is given no buffer) with `ValueError`. `read` on the `wrap_bio` object
refuses a size that is not an integer, and a buffer it cannot write into, with `TypeError`
before it takes anything *(0.12.0)*.

- **ALPN.** In front of an HTTP/1.1 server, such as uvicorn, make the server config with
  `server_config_with_alpn([b"http/1.1"])`: the default server config offers `h2` first. A list
  given with `set_alpn_protocols` replaces the `ClientConfig`'s own on both forms; the config's
  list is used as it is only where `set_alpn_protocols` was never called. `wrap_socket` drops
  `h2` from that list, which httpx sets on every connection, because httpx speaks HTTP/1.1 over
  any socket that is not a real `ssl.SSLSocket`. A server's protocols are fixed in its
  `ServerConfig`, so `set_alpn_protocols` on a server context raises `ValueError`.
- **Refused configuration.** The OpenSSL context the class inherits never carries a connection.
  The following raise `ValueError`:
  `load_cert_chain`, `load_verify_locations`, `load_default_certs`, `set_default_verify_paths`,
  `set_ciphers`, `set_ecdh_curve`, `load_dh_params`, `set_servername_callback`, and assigning
  `verify_mode`, `check_hostname`, `minimum_version`, `maximum_version`, `options`,
  `verify_flags`, `sni_callback`, `post_handshake_auth`, `keylog_filename`, `num_tickets`.
  Reading them works. The members of `ssl.SSLContext` that nettls neither refuses nor replaces act on the unused OpenSSL context,
  made for the config's side (`PROTOCOL_TLS_CLIENT` or `PROTOCOL_TLS_SERVER`), and change nothing
  for connections; what is read from it is that context's state.
- **A refused certificate** is `ssl.SSLCertVerificationError` and also the nettls exception
  (`UntrustedPeerError`, `CertificateExpiredError` or `CertificateNotYetValidError`, with its
  times, or `HandshakeSignatureError` *(0.12.0)*), raised from it. httpx turns it into
  `httpx.ConnectError`, with the nettls exception in its exception chain.
- **Other failures.** Any other TLS failure is `ssl.SSLError`; for a handshake with nothing in
  common its message is the one `stream` gives *(0.12.0)*. A transport that ended during the
  handshake or without `close_notify` is `ssl.SSLEOFError`. Once the transport has ended during
  the handshake, `do_handshake`, `read`, `write` and `pending` on the `wrap_bio` object raise
  `ssl.SSLEOFError` each time, and so does `unwrap` once one of them has seen the end: during
  the handshake `unwrap` does not look at `incoming` *(0.12.0)*. The `wrap_bio` object remembers the first
  failure the connection raised to it that is final for the connection (a TLS failure, an end
  during the handshake, the `ValueError` of the 16 MiB bound below, a poisoned lock), also one
  rustls does not keep, and from then on `do_handshake`, `write` (`write(b"")` too) and `unwrap`
  raise it again, with the same class and message, without looking at `incoming`; while
  plaintext that arrived before the failure still waits, `read` gives it out and `pending`
  counts it, and once none is left both raise the failure, or one the connection finds in
  ciphertext it took in before it *(0.12.0)*. So a failed handshake is
  raised again also when nothing new has arrived, and when the transport ends after a failed
  handshake, these calls still raise the failure and the end stays unread in `incoming`. Once
  `read` or `unwrap` has raised `ssl.SSLEOFError` for an end without `close_notify` after the
  handshake, `write`, `do_handshake` and `unwrap` raise it too, without looking at `incoming`;
  `read` raises it again by itself, and `pending` gives 0 *(0.12.0)*. After such an end or a
  remembered failure, `unwrap` puts nothing into `outgoing`. A panic from rustls where the
  connection takes in or opens the peer's bytes, such as for bytes it cannot open or read as a
  record after `unwrap` has sent `close_notify`, is `ssl.SSLError` on both forms, with the
  message `stream` gives *(0.12.0)*. The `wrap_bio` object remembers it as above, except that
  `read` and `pending` raise it at once, since the plaintext rustls still holds is not given out,
  and nothing more goes into `outgoing`; on the socket form `recv`, `send`, `sendall` and
  `do_handshake` raise it, and `close` still closes the socket *(0.12.0)*.
  During a handshake that has not
  failed, `unwrap` raises `ssl.SSLError`, as Python's own does, and sends nothing; the handshake
  can go on *(0.12.0)*. Once `unwrap()` has been called after the handshake, `write` raises
  `ssl.SSLError` and takes none of the bytes, but a failure, or a reported end, wins over that
  error, also one that comes after `unwrap`; `do_handshake` still returns `None`, as Python's own
  does *(0.12.0)*. `write(b"")` raises what a non-empty `write` raises on a failed, ended or
  shut-down connection, and gives 0 otherwise *(0.12.0)*. `recv` on the socket form gives `b""`
  instead for a missing `close_notify` after the handshake when `wrap_socket` was given
  `suppress_ragged_eofs=True`, or `None` (the default) while the context's
  `suppress_ragged_eofs` was `True`; the context's is `False` until it is set, where
  `ssl.SSLContext.wrap_socket` defaults to `True` *(0.12.0)*. An end during the handshake stays
  `ssl.SSLEOFError`, and the setting has no effect in `wrap_bio`. The socket form behaves the same
  on both sides: unless `b""` was chosen as above, a server on it gets `ssl.SSLEOFError` from
  `recv` when a client ends without `close_notify`. Anything but `True` or `False`
  is `TypeError`, on the property and in `wrap_socket`, which also takes `None` and refuses
  before it uses `sock` *(0.12.0)*. On the socket form, socket errors pass through
  unchanged: a timeout is `TimeoutError`, a reset `ConnectionResetError`. The wrong side
  (`server_side=True` on a client context, or the reverse) is `ssl.SSLError`; a client without
  `server_hostname`, and any `session`, are `ValueError`. An invalid `server_hostname`, or one over
  253 bytes, is the `ParamsError` of `TlsConnection.client`, and a config rustls will not start a
  connection with is the `RustlsError` of `TlsConnection.client` or `TlsConnection.server`: both
  are raised as they are, not as `ssl` exceptions. A `bytes` name that is not ASCII is
  `UnicodeDecodeError` *(0.12.0)*. When `TlsConnection.receive` refuses
  ciphertext for its 16 MiB bound, its `ValueError` passes through on both forms *(0.12.0)*; the
  bytes already read from `incoming` or from the socket are not put back, and the `wrap_bio`
  object raises that `ValueError` again from then on, as above *(0.12.0)*.
- **The socket form.** `wrap_socket` takes a `socket.socket`, and anything else is a `TypeError`
  *(0.12.0)*; the socket `wrap_socket` returns is not one, so it cannot be wrapped again. It refuses
  a non-blocking socket with `ValueError` and leaves it to the caller. Every refusal before the
  handshake leaves `sock` with the caller, open: the `TypeError` for `suppress_ragged_eofs` or for
  `sock`, a non-blocking socket, the wrong side, a missing `server_hostname` or any `session`, the
  errors of an invalid `server_hostname`, and a config rustls will not start a connection with
  (`RustlsError`) *(0.12.0)*. With
  `do_handshake_on_connect=True` it does the handshake itself and closes `sock` when that
  handshake fails. With `do_handshake_on_connect=False` the handshake is done by `do_handshake` or
  by the first `recv` or `send`, and one that fails there leaves the socket to the caller, as
  Python's `ssl` does. One thread can
  send while another waits in `recv`, unlike `Stream`. After a failed send the connection is
  unusable, and every later `recv`, `send` and `sendall` raises `ssl.SSLError`. `close()` sends
  `close_notify` unless another thread is sending, and shuts the socket down so a blocked thread
  wakes; closing twice does nothing. After `close()` it does not refuse calls itself: they go on
  to the connection. When `close()` has sent `close_notify` after the handshake, the connection
  refuses `send` and `sendall` with data, and `send(b"")`, with `ssl.SSLError` saying that
  close_notify has been sent, and the closed socket is not reached; `sendall(b"")` returns `None`
  *(0.12.0)*. `recv` gives what the connection already holds, `b""` once the peer's close_notify
  has arrived, and otherwise goes on to the closed socket, which raises its `OSError`. When
  `close()` came before the handshake, or sent no `close_notify` because another thread was
  sending, `send` and `sendall` also go on to the connection and the closed socket. `send` takes
  at most 64 KiB per call, and a `flags`
  other than 0 to `recv`, `send` or `sendall` is `ValueError`. It also has `gettimeout`, `fileno`,
  `getsockname`, `getpeername`, `do_handshake`, `selected_alpn_protocol` and context-manager
  support; `settimeout(0)` raises `ValueError`.
- **What the connection reports.** `getpeercert()` gives `{}`, the DER with `binary_form=True`,
  and `None` when the peer showed no certificate; during the handshake it raises `ValueError`.
  `version()` and `cipher()` give `None` during the handshake. `cipher()` is the rustls suite
  name, the version and the key bits, with nettls's AEGIS-256 suite as `"0xff06"`.
  `selected_alpn_protocol()`, on both forms, gives the protocol ALPN agreed on as a `str`, or
  `None` *(0.12.0)*.

### What is guaranteed, and where Python differs

| | Rust | Python |
|---|---|---|
| Private keys the crate holds (`TlsMaterial`, `Announcer`, `RecipientKey`) | `Announcer` and `RecipientKey`: in krypto's locked memory, kept out of core dumps on Linux, wiped on drop. `TlsMaterial`: rustls' `PrivateKeyDer` in `Zeroizing`, wiped on drop, ordinary heap, not locked; rustls holds its own parsed copy for as long as a config or resolver built from it lives, the resolver an `Announcer` switches included | The same: the objects hold Rust memory |
| What goes in | `SecretBuf`, `SecretString` | Copied in. The `bytes` or `str` passed stays as Python keeps it, neither locked nor wiped. A key given inside a tuple (`Announcement.new`, `OwnMaterial(…)`) passes through an ordinary buffer made by PyO3, which is wiped as the key is taken into locked memory *(0.12.0)*. It is not wiped when the call is refused before that because an argument cannot be converted, and any other copy PyO3 makes while converting is not nettls's to wipe. `lockbox.lock`, `lock_with` and `unlock` check the password's length, then the plaintext or the file with the Rust `lockbox::check_plaintext` or `check_locked_file`, and only then take the password into locked memory: a plaintext over the bound is `ParamsError`, and a file too short for the header and the salt, without nettls's header, too long, or whose content after the salt is not a krypto blob is `EnvelopeError`, and one whose blob header krypto refuses otherwise is `ProofInvalidError`, as from Rust, also when memory cannot be locked; memory that cannot be locked for the password is `LockedMemoryError` *(0.12.0)* |
| What comes out | `SecretBuf` | `bytes`: a copy Python holds, neither locked nor wiped |
| Locked memory | Counted against `RLIMIT_MEMLOCK` of the process | The same, in the Python process |
| `fork` | The child's copies of locked pages are not locked | The same |
| TLS | rustls, with the configs above | The same rustls, through `stream` and `sslcontext`; OpenSSL never carries a connection |
| Long calls | — | These release the GIL: `TlsMaterial.load` and `save_pem`; `lockbox.lock`, `lock_with` and `unlock`; `announcement.archive` and `read_archive`; the `Announcer`'s constructor, `prepare`, `acked`, `acked_handled` *(0.12.0)*, `add_peer`, `remove_peer`, `roll_if_ready`, `roll_if_ready_gated`, which takes the GIL only while its gate runs *(0.12.0)*, `follow_newer_kind` *(0.12.0)* and `save_pending`; and `Stream`'s handshake, `read`, `write`, `flush` and `close`. Every other call holds it, `RecipientKey.generate()` included |
| A panic inside nettls | Unwinds to the caller | A panic in a call where `Stream` or `TlsConnection` lets rustls take in or open the peer's bytes is caught: the catch covers everything that runs inside that call, rustls and the nettls code rustls calls there (the AEGIS record layer, the certificate verifiers, the resolver), and such a panic is the plain `OSError` of `stream`, with no lock poisoned *(0.12.0)*. A panic anywhere else in the binding becomes `pyo3_runtime.PanicException`. An object whose lock was held when the panic came then raises `LockPoisonedError` from every call that reads or changes its state, but for a handshake with a client config from a `Trust` whose lock is poisoned: that raises a plain `OSError` whose message carries `the trust lock is poisoned`, an `ssl.SSLError` through `sslcontext` *(0.12.0)*; `close` on a `Stream` and on the socket from `wrap_socket` releases the socket first, and `repr()` does not raise *(0.12.0)*. The binding's own locks are in `Schedule`, `ClockDrift`, `Generations`, `OwnMaterial`, `Stream` and `TlsConnection`; `repr()` of `Schedule`, `ClockDrift`, `Generations` and `Stream` then shows `Schedule(<poisoned lock>)` and so on |
| `unsafe` | None in `nettls` (`forbid(unsafe_code)`) | Denied in the binding (`deny(unsafe_code)`) *(0.12.0)*, with one marked exception: taking over the socket's descriptor |

---

## Further

- **[Home](Home.md)** — what nettls is, and what it is not
- **[Usage](Usage.md)** — the order, the traps, and what you do yourself
- **[Python](Python.md)** — the same, from Python
