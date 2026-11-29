// SPDX-License-Identifier: MIT OR Apache-2.0
//! The signed AEAD support statement + the fallback rule: the best algorithm
//! is the default, fallback is an explicit AUTHENTICATED exception, and
//! falling back to nothing does not exist.

use krypto::Alg;
use nettls::capability::{SupportStatement, alg_from_token, choose};
use nettls::{CertSource, SelfSignedParams, TlsError, TlsMaterial};

fn identity(name: &str) -> TlsMaterial {
    TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::new(
        name,
        [name],
    )))
    .unwrap()
}

#[test]
fn statement_roundtrip_and_wrong_signer_rejected() {
    let bridge_side = identity("service");
    let pkcs8 = bridge_side.anchor_pkcs8().unwrap();
    let s = SupportStatement::signed("service", &[Alg::Aes256Gcm], 1_760_000_000, &pkcs8).unwrap();

    // Verified against the RIGHT pinned identity → the declared set.
    let cert = bridge_side.cert_chain()[0].as_ref().to_vec();
    assert_eq!(s.verify("service", &cert).unwrap(), vec![Alg::Aes256Gcm]);

    // An attacker cannot inject a downgrade: wrong signer → rejected.
    let attacker = identity("attacker");
    let wrong = attacker.cert_chain()[0].as_ref().to_vec();
    assert!(s.verify("service", &wrong).is_err());

    // Nor can the declared set be edited after signing.
    let mut tampered = s.clone();
    tampered.supported = vec!["aegis256".into(), "aes256gcm".into()];
    assert!(tampered.verify("service", &cert).is_err());
}

#[test]
fn a_statement_from_another_component_is_refused() {
    // 0.12.0: a genuine statement from one component says nothing about another.
    let m = identity("service");
    let s = SupportStatement::signed(
        "service",
        &[Alg::Aes256Gcm],
        1_760_000_000,
        &m.anchor_pkcs8().unwrap(),
    )
    .unwrap();
    let cert = m.cert_chain()[0].as_ref().to_vec();
    let err = s.verify("gateway", &cert).unwrap_err();
    assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
    assert!(
        err.to_string()
            .contains("from the component \"service\", but \"gateway\" was expected"),
        "{err}"
    );
    assert_eq!(s.verify("service", &cert).unwrap(), vec![Alg::Aes256Gcm]);
}

#[test]
fn a_statement_with_an_unknown_key_is_refused() {
    let m = identity("service");
    let s = SupportStatement::signed(
        "service",
        &[Alg::Aes256Gcm],
        1_760_000_000,
        &m.anchor_pkcs8().unwrap(),
    )
    .unwrap();
    let mut j = serde_json::to_value(&s).unwrap();
    j["extra"] = 1.into();
    let err = serde_json::from_str::<SupportStatement>(&j.to_string()).unwrap_err();
    assert!(err.to_string().contains("unknown field `extra`"), "{err}");
}

#[test]
fn choose_implements_the_decided_pattern() {
    // No statement → the requested algorithm stands (AEGIS default flow).
    assert_eq!(choose(Alg::Aegis256, None).unwrap(), Alg::Aegis256);
    // Verified statement without AEGIS → best declared (the AES-256-GCM bridge).
    assert_eq!(
        choose(Alg::Aegis256, Some(&[Alg::Aes256Gcm])).unwrap(),
        Alg::Aes256Gcm
    );
    // Statement WITH the requested one → no downgrade happens.
    assert_eq!(
        choose(Alg::Aegis256, Some(&[Alg::Aegis256, Alg::Aes256Gcm])).unwrap(),
        Alg::Aegis256
    );
    // Nothing acceptable → hard failure, never silently weaker.
    let err = choose(Alg::Aegis256, Some(&[])).unwrap_err();
    assert!(err.to_string().contains("never silently weaken"), "{err}");
}

#[test]
fn statement_is_fail_closed_on_form() {
    let m = identity("service");
    let pkcs8 = m.anchor_pkcs8().unwrap();
    // Empty support set is not a statement.
    assert!(SupportStatement::signed("service", &[], 1, &pkcs8).is_err());
    // A received statement with an unknown token, the supported list out of
    // order, or a token twice is refused by the form check, before the
    // signature (which would give `ProofInvalid`) is looked at.
    let signed = SupportStatement::signed(
        "service",
        &[Alg::Aegis256, Alg::Aes256Gcm],
        1_760_000_000,
        &pkcs8,
    )
    .unwrap();
    let cert = m.cert_chain()[0].as_ref().to_vec();
    for supported in [
        vec!["rot13"],
        vec!["aes256gcm", "aegis256"],
        vec!["aes256gcm", "aes256gcm"],
    ] {
        let mut s = signed.clone();
        s.supported = supported.iter().map(|t| t.to_string()).collect();
        let err = s.verify("service", &cert).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{supported:?}: {err:?}");
    }
    // Tokens are the cli's — one vocabulary.
    assert!(alg_from_token("aegis256").is_ok());
    assert!(alg_from_token("AEGIS256").is_err());
}

#[test]
fn a_component_outside_the_name_rule_is_refused_before_it_is_compared_or_shown() {
    // 0.12.0: at the bound, a name of 32 bytes is compared as before.
    let m = identity("service");
    let pkcs8 = m.anchor_pkcs8().unwrap();
    let s = SupportStatement::signed("service", &[Alg::Aes256Gcm], 1, &pkcs8).unwrap();
    let cert = m.cert_chain()[0].as_ref().to_vec();
    for (component, text) in [
        (
            format!("{}marker", "x".repeat(27)),
            "component: too long (max 32 characters for a component name)",
        ),
        (
            "service\nmarker".to_string(),
            "component: the character '\\n' is outside [a-z0-9-]",
        ),
    ] {
        let mut wrong = s.clone();
        wrong.component = component;
        let err = wrong.verify("service", &cert).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(err.to_string().contains(text), "{err}");
        assert!(!err.to_string().contains("marker"), "{err}");
    }
    let mut at_bound = s.clone();
    at_bound.component = "x".repeat(32);
    let err = at_bound.verify("service", &cert).unwrap_err();
    assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
    assert!(err.to_string().contains("was expected"), "{err}");
}

#[test]
fn a_supported_list_over_3_entries_or_an_entry_over_9_bytes_is_refused_without_being_shown() {
    // 0.12.0: three tokens of at most 9 bytes are what the format knows.
    let m = identity("service");
    let pkcs8 = m.anchor_pkcs8().unwrap();
    let all = [Alg::Aegis256, Alg::XChaCha20Poly1305, Alg::Aes256Gcm];
    let s = SupportStatement::signed("service", &all, 1, &pkcs8).unwrap();
    let cert = m.cert_chain()[0].as_ref().to_vec();
    assert_eq!(s.verify("service", &cert).unwrap(), all);

    for (supported, text) in [
        (
            vec!["aegis256", "xchacha20", "aes256gcm", "marker"],
            "supported has 4 entries, over the bound of 3",
        ),
        (
            vec!["aegis256", "markermark"],
            "supported entry 1 is 10 bytes, over the bound of 9 bytes",
        ),
    ] {
        let mut wrong = s.clone();
        wrong.supported = supported.iter().map(|t| t.to_string()).collect();
        let err = wrong.verify("service", &cert).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(err.to_string().contains(text), "{err}");
        assert!(!err.to_string().contains("marker"), "{err}");
    }
    let mut at_bound = s.clone();
    at_bound.supported = vec!["rot13rot1".to_string()];
    let err = at_bound.verify("service", &cert).unwrap_err();
    assert!(matches!(err, TlsError::Params(_)), "{err:?}");
    assert!(
        err.to_string().contains("unknown token \"rot13rot1\""),
        "{err}"
    );
}

#[test]
fn an_unknown_token_over_9_bytes_is_refused_without_being_shown() {
    // 0.12.0: a token of at most 9 bytes is shown as before.
    use nettls::canonical::algsupport_v1;
    let text = "is 10 bytes, over the bound of 9 bytes";
    for err in [
        algsupport_v1("service", "aegis256,markermark", 1).unwrap_err(),
        alg_from_token("markermark").unwrap_err(),
    ] {
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(err.to_string().contains(text), "{err}");
        assert!(!err.to_string().contains("marker"), "{err}");
    }
    let err = algsupport_v1("service", "rot13rot1", 1).unwrap_err();
    assert!(
        err.to_string().contains("unknown token \"rot13rot1\""),
        "{err}"
    );
    let err = alg_from_token("rot13rot1").unwrap_err();
    assert!(err.to_string().contains("\"rot13rot1\""), "{err}");
}
