// SPDX-License-Identifier: MIT OR Apache-2.0
//! PEM to and from disk, and the `CertSource::auto` behaviour.

use std::fs;
use std::path::PathBuf;

use nettls::{CERT_FILE, CertOrigin, CertSource, KEY_FILE, SelfSignedParams, TlsMaterial};

/// A simple temp directory without a dependency. Removed in `Drop`.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let mut p = std::env::temp_dir();
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        p.push(format!("nettls-test-{name}-{unique}"));
        fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn params() -> SelfSignedParams {
    SelfSignedParams::new("nettls test", ["localhost", "127.0.0.1"])
}

#[test]
fn save_pem_and_load_back_from_file_gives_same_fingerprint() {
    let dir = TempDir::new("save");
    let generated = TlsMaterial::load(&CertSource::self_signed(params())).unwrap();
    generated.save_pem(dir.path()).unwrap();

    let cert_path = dir.path().join(CERT_FILE);
    let key_path = dir.path().join(KEY_FILE);
    assert!(cert_path.is_file() && key_path.is_file());

    let loaded = TlsMaterial::load(&CertSource::files(&cert_path, &key_path)).unwrap();
    assert_eq!(generated.fingerprint_sha256(), loaded.fingerprint_sha256());
    assert_eq!(loaded.origin(), CertOrigin::Files);
    assert_eq!(loaded.sans(), generated.sans());
    // The material must still be usable for an actual ServerConfig.
    loaded.server_config().unwrap();
}

#[cfg(unix)]
#[test]
fn key_file_is_0600_and_cert_file_0644() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("perm");
    TlsMaterial::load(&CertSource::self_signed(params()))
        .unwrap()
        .save_pem(dir.path())
        .unwrap();

    let key_mode = fs::metadata(dir.path().join(KEY_FILE))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let cert_mode = fs::metadata(dir.path().join(CERT_FILE))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(key_mode, 0o600, "key.pem must not be readable by others");
    assert_eq!(cert_mode, 0o644);
}

#[test]
fn load_from_pem_in_memory() {
    let dir = TempDir::new("mem");
    let generated = TlsMaterial::load(&CertSource::self_signed(params())).unwrap();
    generated.save_pem(dir.path()).unwrap();

    let cert_pem = fs::read(dir.path().join(CERT_FILE)).unwrap();
    let key_pem = fs::read(dir.path().join(KEY_FILE)).unwrap();
    let loaded = TlsMaterial::load(&CertSource::pem(cert_pem, key_pem)).unwrap();

    assert_eq!(loaded.fingerprint_sha256(), generated.fingerprint_sha256());
    assert_eq!(loaded.origin(), CertOrigin::Pem);
}

#[test]
fn auto_generates_first_time_and_reuses_thereafter() {
    let dir = TempDir::new("auto");

    let first = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    assert_eq!(first.origin(), CertOrigin::Generated);
    assert!(dir.path().join(CERT_FILE).is_file());

    let second = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    assert_eq!(second.origin(), CertOrigin::Reused);
    assert_eq!(
        first.fingerprint_sha256(),
        second.fingerprint_sha256(),
        "auto must reuse the cert — otherwise the operator gets a new browser warning at every restart"
    );
}

#[test]
fn auto_reuses_an_expired_certificate_and_says_so() {
    // Expired an hour ago. `SelfSignedParams` cannot make that, so rcgen
    // builds it, as in `tests/expiry.rs`, and it is stored where `auto` looks.
    let dir = TempDir::new("expired");
    let mut p = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let t = time::OffsetDateTime::now_utc();
    p.not_before = t - time::Duration::days(2);
    p.not_after = t - time::Duration::hours(1);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = p.self_signed(&key).unwrap();
    let expired = TlsMaterial::load(&CertSource::pem(cert.pem(), key.serialize_pem())).unwrap();
    expired.save_pem(dir.path()).unwrap();

    let m = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    assert_eq!(m.origin(), CertOrigin::ReusedExpired);
    assert!(!m.is_valid_now());
    assert_eq!(m.fingerprint_sha256(), expired.fingerprint_sha256());
}

#[test]
fn auto_reports_a_corrupt_stored_cert_and_leaves_it() {
    let dir = TempDir::new("corrupt");
    TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    fs::write(dir.path().join(CERT_FILE), b"this is not PEM\n").unwrap();
    let key_before = fs::read(dir.path().join(KEY_FILE)).unwrap();

    let e = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap_err();
    assert!(matches!(e, nettls::TlsError::Pem(_)), "{e}");
    assert!(
        e.to_string().contains(&dir.path().display().to_string()),
        "the error must say where: {e}"
    );
    assert_eq!(
        fs::read(dir.path().join(CERT_FILE)).unwrap(),
        b"this is not PEM\n"
    );
    assert_eq!(fs::read(dir.path().join(KEY_FILE)).unwrap(), key_before);
}

#[test]
fn auto_reports_a_key_that_does_not_belong_and_leaves_it() {
    let dir = TempDir::new("mismatch");
    TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    let other = TempDir::new("mismatch-source");
    TlsMaterial::load(&CertSource::self_signed(params()))
        .unwrap()
        .save_pem(other.path())
        .unwrap();
    fs::copy(other.path().join(KEY_FILE), dir.path().join(KEY_FILE)).unwrap();
    let cert_before = fs::read(dir.path().join(CERT_FILE)).unwrap();
    let key_before = fs::read(dir.path().join(KEY_FILE)).unwrap();

    let e = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap_err();
    assert!(matches!(e, nettls::TlsError::KeyMismatch(_)), "{e}");
    assert_eq!(fs::read(dir.path().join(CERT_FILE)).unwrap(), cert_before);
    assert_eq!(fs::read(dir.path().join(KEY_FILE)).unwrap(), key_before);
}

#[test]
fn auto_reports_an_incomplete_identity() {
    let dir = TempDir::new("incomplete");
    TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    fs::remove_file(dir.path().join(KEY_FILE)).unwrap();
    let cert_before = fs::read(dir.path().join(CERT_FILE)).unwrap();

    let e = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap_err();
    assert!(
        matches!(&e, nettls::TlsError::Io { path: Some(p), .. } if p.ends_with(KEY_FILE)),
        "{e}"
    );
    assert_eq!(fs::read(dir.path().join(CERT_FILE)).unwrap(), cert_before);
    assert!(!dir.path().join(KEY_FILE).exists());
}

#[cfg(unix)]
#[test]
fn auto_reports_an_unreadable_stored_file_and_leaves_it() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("unreadable");
    TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    let key = dir.path().join(KEY_FILE);
    fs::set_permissions(&key, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&key).is_ok() {
        // Root reads past mode 000, and then there is nothing to test.
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        eprintln!("skipping: the file is readable despite mode 000");
        return;
    }
    let cert_before = fs::read(dir.path().join(CERT_FILE)).unwrap();

    let e = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap_err();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(e, nettls::TlsError::Io { .. }), "{e}");
    assert_eq!(fs::read(dir.path().join(CERT_FILE)).unwrap(), cert_before);
}

#[test]
fn files_gives_understandable_error_on_mismatched_key() {
    let a = TempDir::new("pair-a");
    let b = TempDir::new("pair-b");
    let cert_owner = TlsMaterial::load(&CertSource::self_signed(params())).unwrap();
    cert_owner.save_pem(a.path()).unwrap();
    TlsMaterial::load(&CertSource::self_signed(params()))
        .unwrap()
        .save_pem(b.path())
        .unwrap();

    let e = TlsMaterial::load(&CertSource::files(
        a.path().join(CERT_FILE),
        b.path().join(KEY_FILE),
    ))
    .unwrap_err();
    let s = e.to_string();
    assert!(
        s.contains("do not belong together"),
        "the error message must say WHAT is wrong: {s}"
    );
    assert!(!s.is_empty());
    // Which certificate, and which two files (0.12.0).
    assert!(s.contains(&cert_owner.fingerprint_sha256()), "{s}");
    assert!(
        s.contains(&a.path().join(CERT_FILE).display().to_string()),
        "{s}"
    );
    assert!(
        s.contains(&b.path().join(KEY_FILE).display().to_string()),
        "{s}"
    );
}

/// The temp files a save of the pair goes through (0.12.0).
const CERT_TMP: &str = "cert.tmp";
const KEY_TMP: &str = "key.tmp";

/// A pair that is not the one stored in a test's directory, saved in its own.
fn another_pair(name: &str) -> (TempDir, TlsMaterial) {
    let dir = TempDir::new(name);
    let m = TlsMaterial::load(&CertSource::self_signed(params())).unwrap();
    m.save_pem(dir.path()).unwrap();
    (dir, m)
}

#[test]
fn a_save_that_fails_before_anything_is_in_place_leaves_the_stored_pair_whole() {
    // 0.12.0. A directory where the temp key goes: the save refuses it before
    // it writes anything.
    let dir = TempDir::new("save-fails");
    let stored = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    fs::create_dir(dir.path().join(KEY_TMP)).unwrap();

    TlsMaterial::load(&CertSource::self_signed(params()))
        .unwrap()
        .save_pem(dir.path())
        .unwrap_err();

    let m = TlsMaterial::load(&CertSource::files(
        dir.path().join(CERT_FILE),
        dir.path().join(KEY_FILE),
    ))
    .unwrap();
    assert_eq!(m.fingerprint_sha256(), stored.fingerprint_sha256());
}

#[test]
fn the_next_load_finishes_a_save_stopped_between_the_renames() {
    // 0.12.0. The new certificate in place, its key in the temp file, and the
    // old key still in place.
    let dir = TempDir::new("finish");
    TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    let (new_dir, new) = another_pair("finish-new");
    fs::copy(new_dir.path().join(CERT_FILE), dir.path().join(CERT_FILE)).unwrap();
    fs::copy(new_dir.path().join(KEY_FILE), dir.path().join(KEY_TMP)).unwrap();
    // A temp key left more open than a key may be.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path().join(KEY_TMP), fs::Permissions::from_mode(0o644)).unwrap();
    }

    let m = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    assert_eq!(m.fingerprint_sha256(), new.fingerprint_sha256());
    assert!(!dir.path().join(KEY_TMP).exists());
    // The caller can ask what was done (0.12.0).
    assert_eq!(m.repaired().len(), 1, "{:?}", m.repaired());
    assert!(
        m.repaired()[0].starts_with(&format!(
            "put {} in place as {}",
            dir.path().join(KEY_TMP).display(),
            dir.path().join(KEY_FILE).display()
        )),
        "{:?}",
        m.repaired()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.path().join(KEY_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "a key is put in place for the owner only");
    }
}

#[test]
fn leftover_temp_files_beside_a_whole_pair_are_removed() {
    // 0.12.0. What a save stopped before the first rename leaves.
    let dir = TempDir::new("leftovers");
    let stored = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    let (other, _) = another_pair("leftovers-other");
    fs::copy(other.path().join(CERT_FILE), dir.path().join(CERT_TMP)).unwrap();
    fs::copy(other.path().join(KEY_FILE), dir.path().join(KEY_TMP)).unwrap();

    let m = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    assert_eq!(m.fingerprint_sha256(), stored.fingerprint_sha256());
    assert!(!dir.path().join(CERT_TMP).exists());
    assert!(!dir.path().join(KEY_TMP).exists());
    assert_eq!(m.repaired().len(), 1, "{:?}", m.repaired());
    assert!(
        m.repaired()[0].contains("left by a save of the pair that stopped before anything"),
        "{:?}",
        m.repaired()
    );
    // Nothing left: nothing repaired.
    let m = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    assert!(m.repaired().is_empty(), "{:?}", m.repaired());
}

#[test]
fn a_temp_key_the_save_cannot_explain_is_reported_and_left() {
    // 0.12.0: it may be the only copy of a key.
    let dir = TempDir::new("stray-key");
    TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    let (other, _) = another_pair("stray-key-other");
    let key_tmp = dir.path().join(KEY_TMP);
    let stray = fs::read(other.path().join(KEY_FILE)).unwrap();
    fs::write(&key_tmp, &stray).unwrap();
    let left = |e: nettls::TlsError, found: &str, kept: &[u8]| {
        assert!(
            matches!(&e, nettls::TlsError::Io { path: Some(p), .. } if *p == key_tmp),
            "{e}"
        );
        let text = e.to_string();
        assert!(text.contains(found), "{text}");
        assert!(
            text.contains("an interrupted save cannot leave that, and it may be the only copy of a key, so nettls left it untouched; remove it to start"),
            "{text}"
        );
        assert_eq!(fs::read(&key_tmp).unwrap(), kept);
        text
    };

    // A key that does not belong to the certificate in place.
    left(
        TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap_err(),
        "it holds a key that does not belong to the certificate in",
        &stray,
    );
    // Something that is not a key is not called one.
    fs::write(&key_tmp, b"not a key").unwrap();
    let text = left(
        TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap_err(),
        "what it holds cannot be put in place beside the certificate in",
        b"not a key",
    );
    assert!(!text.contains("holds a key"), "{text}");
    // No certificate beside it: it is not read, and not called a key.
    fs::remove_file(dir.path().join(CERT_FILE)).unwrap();
    let text = left(
        TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap_err(),
        "no certificate is in place beside it at",
        b"not a key",
    );
    assert!(!text.contains("holds a key"), "{text}");
}

#[test]
fn a_damaged_key_or_certificate_is_reported_as_what_it_is_not_as_a_mismatch() {
    // 0.12.0: only a key that does not belong is `KeyMismatch`. A key cut
    // short is `Pem`, and a certificate cut short is `Certificate`; both name
    // the files.
    let dir = TempDir::new("damaged");
    let m = TlsMaterial::load(&CertSource::self_signed(params())).unwrap();
    m.save_pem(dir.path()).unwrap();
    let (cert, key) = (dir.path().join(CERT_FILE), dir.path().join(KEY_FILE));
    let files = CertSource::files(&cert, &key);
    let good_key = fs::read(&key).unwrap();
    let key_der = m.anchor_pkcs8().unwrap().expose(|k| k.to_vec());
    fs::write(
        &key,
        nettls::pem::encode("PRIVATE KEY", &key_der[..key_der.len() - 8]).unwrap(),
    )
    .unwrap();
    let e = TlsMaterial::load(&files).unwrap_err();
    assert!(matches!(e, nettls::TlsError::Pem(_)), "{e:?}");
    assert!(
        e.to_string()
            .contains("the private key could not be loaded"),
        "{e}"
    );
    assert!(e.to_string().contains(&key.display().to_string()), "{e}");

    fs::write(&key, &good_key).unwrap();
    let cert_der = m.cert_chain()[0].as_ref();
    fs::write(
        &cert,
        nettls::pem::encode("CERTIFICATE", &cert_der[..cert_der.len() - 8]).unwrap(),
    )
    .unwrap();
    let e = TlsMaterial::load(&files).unwrap_err();
    assert!(matches!(e, nettls::TlsError::Certificate(_)), "{e:?}");
    assert!(e.to_string().contains(&cert.display().to_string()), "{e}");
}

#[cfg(unix)]
#[test]
fn a_named_pipe_or_a_directory_as_the_callers_key_file_is_refused_without_being_opened() {
    // 0.12.0: a link may be followed, but what the path leads to must be a
    // regular file. The load runs in a thread, so a hang fails the test.
    let dir = TempDir::new("caller-pipe");
    TlsMaterial::load(&CertSource::self_signed(params()))
        .unwrap()
        .save_pem(dir.path())
        .unwrap();
    let cert = dir.path().join(CERT_FILE);
    let pipe = dir.path().join("pipe.pem");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    if made.is_ok_and(|s| s.success()) {
        let (tx, rx) = std::sync::mpsc::channel();
        let (c, p) = (cert.clone(), pipe.clone());
        std::thread::spawn(move || {
            let loaded = TlsMaterial::load(&CertSource::files(&c, &p)).map(|_| ());
            let _ = tx.send(loaded.map_err(|e| e.to_string()));
        });
        let loaded = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the load hung on a named pipe");
        let text = loaded.unwrap_err();
        assert!(
            text.contains("it is a named pipe, not a regular file"),
            "{text}"
        );
    } else {
        eprintln!("named pipe not checked: mkfifo did not run");
    }
    let e = TlsMaterial::load(&CertSource::files(&cert, dir.path())).unwrap_err();
    assert!(matches!(e, nettls::TlsError::Io { .. }), "{e:?}");
    assert!(
        e.to_string()
            .contains("it is a directory, not a regular file"),
        "{e}"
    );
}

#[cfg(unix)]
#[test]
fn a_link_to_nothing_as_the_callers_key_file_says_so() {
    // 0.12.0: the link is there; what it leads to is not.
    let dir = TempDir::new("caller-dangling");
    TlsMaterial::load(&CertSource::self_signed(params()))
        .unwrap()
        .save_pem(dir.path())
        .unwrap();
    let link = dir.path().join("key-link.pem");
    std::os::unix::fs::symlink(dir.path().join("gone.pem"), &link).unwrap();
    let e = TlsMaterial::load(&CertSource::files(dir.path().join(CERT_FILE), &link)).unwrap_err();
    assert!(matches!(e, nettls::TlsError::Io { .. }), "{e:?}");
    assert!(
        e.to_string()
            .contains("it is a symbolic link, and what it leads to is not there"),
        "{e}"
    );
}

#[test]
fn a_first_save_that_stopped_is_cleaned_up_and_said_truly() {
    // 0.12.0: no pair was in place before the first save of `auto`.
    let dir = TempDir::new("first-save-stopped");
    let (other, _) = another_pair("first-save-stopped-other");
    fs::copy(other.path().join(CERT_FILE), dir.path().join(CERT_TMP)).unwrap();
    fs::copy(other.path().join(KEY_FILE), dir.path().join(KEY_TMP)).unwrap();
    let m = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap();
    assert_eq!(m.origin(), CertOrigin::Generated);
    assert!(
        m.repaired()[0].ends_with("no pair was in place before that save, and none is now"),
        "{:?}",
        m.repaired()
    );
}

#[cfg(unix)]
#[test]
fn a_link_where_auto_keeps_its_pair_is_refused_and_files_follows_it() {
    // 0.12.0: the pair in an `auto` directory is nettls' own; the files a
    // caller points at may be links.
    let dir = TempDir::new("auto-link");
    let (other, m) = another_pair("auto-link-other");
    for name in [CERT_FILE, KEY_FILE] {
        std::os::unix::fs::symlink(other.path().join(name), dir.path().join(name)).unwrap();
    }
    let e = TlsMaterial::load(&CertSource::auto(dir.path(), params())).unwrap_err();
    assert!(
        matches!(&e, nettls::TlsError::Io { path: Some(p), .. } if p.ends_with(CERT_FILE)),
        "{e}"
    );
    assert!(e.to_string().contains("is a symbolic link"), "{e}");

    let files = CertSource::files(dir.path().join(CERT_FILE), dir.path().join(KEY_FILE));
    let loaded = TlsMaterial::load(&files).unwrap();
    assert_eq!(loaded.fingerprint_sha256(), m.fingerprint_sha256());
}

#[test]
fn files_gives_understandable_error_on_missing_file_and_empty_pem() {
    let dir = TempDir::new("missing");
    let e = TlsMaterial::load(&CertSource::files(
        dir.path().join("does-not-exist.pem"),
        dir.path().join("nor-this-one.pem"),
    ))
    .unwrap_err();
    assert!(e.to_string().contains("does-not-exist.pem"), "{e}");

    let e = TlsMaterial::load(&CertSource::pem(b"".to_vec(), b"".to_vec())).unwrap_err();
    assert!(e.to_string().contains("CERTIFICATE"), "{e}");
}

#[test]
fn a_damaged_pem_is_refused_without_its_content() {
    // 0.12.0
    let dir = TempDir::new("damaged-pem");
    TlsMaterial::load(&CertSource::self_signed(params()))
        .unwrap()
        .save_pem(dir.path())
        .unwrap();
    let (cert_path, key_path) = (dir.path().join(CERT_FILE), dir.path().join(KEY_FILE));
    let key = fs::read_to_string(&key_path).unwrap();
    let base64: String = key.lines().filter(|l| !l.starts_with("-----")).collect();
    // A piece of the key's first base64 line, as text and as the decimal byte
    // values the PEM reader's own text lists.
    let piece = &base64[8..40];
    let numbers = format!("{:?}", &base64.as_bytes()[8..16]);
    let numbers = &numbers[1..numbers.len() - 1];
    let shows_key = |e: &nettls::TlsError| {
        let text = e.to_string();
        text.contains(piece) || text.contains(numbers)
    };

    // The key with its line breaks removed.
    let one_line = key.replace('\n', "") + "\n";
    fs::write(&key_path, &one_line).unwrap();
    let e = TlsMaterial::load(&CertSource::files(&cert_path, &key_path)).unwrap_err();
    assert!(matches!(e, nettls::TlsError::Pem(_)), "{e}");
    assert!(!shows_key(&e), "{e}");
    let cert = fs::read(&cert_path).unwrap();
    let e = TlsMaterial::load(&CertSource::pem(cert, one_line)).unwrap_err();
    assert!(matches!(e, nettls::TlsError::Pem(_)), "{e}");
    assert!(!shows_key(&e), "{e}");

    // The key in the certificate file, its first base64 line on the BEGIN line.
    let mut lines = key.lines();
    let begin = lines.next().unwrap();
    let rest: Vec<&str> = lines.collect();
    let damaged = format!("{begin}{}\n{}\n", rest[0], rest[1..].join("\n"));
    fs::write(&cert_path, damaged).unwrap();
    fs::write(&key_path, &key).unwrap();
    let e = TlsMaterial::load(&CertSource::files(&cert_path, &key_path)).unwrap_err();
    assert!(matches!(e, nettls::TlsError::Pem(_)), "{e}");
    assert!(!shows_key(&e), "{e}");
}

#[test]
fn auto_without_writable_dir_gives_ephemeral_but_works() {
    // /proc is mounted such that create_dir_all fails; should a platform
    // allow it anyway, we skip instead of failing falsely.
    let impossible = std::path::Path::new("/proc/nettls-cannot-write-here");
    if fs::create_dir_all(impossible).is_ok() {
        let _ = fs::remove_dir_all(impossible);
        eprintln!("skipping: the directory could be created after all");
        return;
    }

    let m = TlsMaterial::load(&CertSource::auto(impossible, params())).unwrap();
    assert_eq!(
        m.origin(),
        CertOrigin::Ephemeral,
        "the service must come up with TLS, but the consumer must learn that the fingerprint \
         does not survive a restart"
    );
    m.server_config().unwrap();
}
