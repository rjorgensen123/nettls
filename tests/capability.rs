// SPDX-License-Identifier: MIT OR Apache-2.0
//! The signed AEAD support statement is retired *(0.12.0)*: its three calls
//! return `TlsError::Negotiation` with one text before they look at their
//! arguments, and the helpers answer as before. The module is deprecated, so
//! each test that names it allows that.

use krypto::Alg;
use nettls::TlsError;

/// The text every call of the retired mechanism returns.
const RETIRED: &str = "nettls does not negotiate an algorithm between its ends, and the program \
                       chooses the algorithm in its own code; the signed support statement is \
                       retired, and its calls will be removed";

/// Requires `r` to be `TlsError::Negotiation` whose whole message is
/// [`RETIRED`]; `what` names the call.
fn is_retired<T: std::fmt::Debug>(what: &str, r: Result<T, TlsError>) {
    match r {
        Err(e @ TlsError::Negotiation(_)) => assert_eq!(e.to_string(), RETIRED, "{what}"),
        other => panic!("{what}: {other:?}"),
    }
}

#[test]
#[allow(deprecated)]
fn the_three_calls_return_negotiation_with_the_retirement_text() {
    use nettls::capability::{SupportStatement, choose};

    // Each input is one the call refused, or accepted, before it was retired.
    let key = krypto::SecretBuf::from_vec(vec![1; 32]).unwrap();
    is_retired(
        "SupportStatement::signed",
        SupportStatement::signed("service", &[], 1, &key),
    );
    let statement = SupportStatement {
        component: "service".into(),
        supported: vec!["aes256gcm".into()],
        timestamp: 1,
        signature: "00".into(),
    };
    is_retired(
        "SupportStatement::verify",
        statement.verify("not a name", &[]),
    );
    is_retired("choose", choose(Alg::Aegis256, None));
}

#[test]
#[allow(deprecated)]
fn the_helpers_answer_as_before() {
    use nettls::canonical::algsupport_v1;
    use nettls::capability::{alg_from_token, alg_token};

    for (alg, token) in [
        (Alg::Aegis256, "aegis256"),
        (Alg::XChaCha20Poly1305, "xchacha20"),
        (Alg::Aes256Gcm, "aes256gcm"),
    ] {
        assert_eq!(alg_token(alg), token);
        assert_eq!(alg_from_token(token).unwrap(), alg);
    }
    let err = alg_from_token("AEGIS256").unwrap_err();
    assert!(matches!(err, TlsError::Params(_)), "{err:?}");
    assert_eq!(
        algsupport_v1("service", "aegis256,aes256gcm", 1).unwrap(),
        b"nettls-algsupport/v1\nservice\naegis256,aes256gcm\n1"
    );
    let err = algsupport_v1("service", "aes256gcm,aegis256", 1).unwrap_err();
    assert!(matches!(err, TlsError::Params(_)), "{err:?}");
    let err = algsupport_v1("service", "aegis256,aegis256", 1).unwrap_err();
    assert!(matches!(err, TlsError::Params(_)), "{err:?}");
}

#[test]
#[allow(deprecated)]
fn an_unknown_token_over_9_bytes_is_refused_without_being_shown() {
    // 0.12.0: a token of at most 9 bytes is shown as before.
    use nettls::canonical::algsupport_v1;
    use nettls::capability::alg_from_token;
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
