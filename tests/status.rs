// SPDX-License-Identifier: MIT OR Apache-2.0
//! The status report — nettls' About contribution: one truth, two views
//! (Summary for every user, Report for the admin surface), levels and
//! headlines owned by the crate.

use nettls::announcer::Status;
use nettls::generations::{Generation, Generations};
use nettls::status::{Level, PeerReport, PeerState, Report};
use nettls::{CertSource, SelfSignedParams, TlsMaterial};

fn material(valid_days: u32) -> TlsMaterial {
    TlsMaterial::load(&CertSource::self_signed(
        SelfSignedParams::new("status-test", ["status-test"]).valid_days(valid_days),
    ))
    .unwrap()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn quiet_state_is_ok_and_summary_is_safe_for_users() {
    let m = material(365);
    let r = Report::collect(now(), &m, None, vec![]);
    assert_eq!(r.level, Level::Ok);
    assert_eq!(r.headline, "TLS ok");
    assert_eq!(r.version, nettls::VERSION);

    let s = r.summary();
    let json = serde_json::to_value(&s).unwrap();
    // The general view carries exactly version, level and headline — no peer
    // names, no fingerprints, no operations detail.
    let obj = json.as_object().unwrap();
    assert_eq!(obj.len(), 3);
    assert!(
        obj.contains_key("version") && obj.contains_key("level") && obj.contains_key("headline")
    );
}

#[test]
fn a_peer_that_does_not_answer_is_alert_and_named() {
    let m = material(365);
    let peers = vec![PeerReport::unreachable("gateway", "aa".repeat(32))];
    let r = Report::collect(now(), &m, None, peers);
    assert_eq!(r.level, Level::Alert);
    assert_eq!(r.headline, "no answer from gateway");
    assert_eq!(r.peers[0].state, PeerState::Unreachable);
    let json = serde_json::to_value(&r.peers[0]).unwrap();
    assert_eq!(json["state"], "unreachable");

    // A broken trust chain says more, so it is the headline when both hold.
    let peers = vec![
        PeerReport::unreachable("gateway", "aa".repeat(32)),
        PeerReport::broken("service", "bb".repeat(32)),
    ];
    let r = Report::collect(now(), &m, None, peers);
    assert!(
        r.headline.contains("trust chain broken to service"),
        "{}",
        r.headline
    );
}

#[test]
fn the_summary_names_no_peer_where_the_report_does() {
    let m = material(365);
    let alarm = Status {
        waiting_for: vec!["gateway".into()],
        alarm: true,
        seconds_until_stop: 86_400,
        previous_key_missing: false,
    };
    for (status, peers) in [
        (None, vec![PeerReport::broken("gateway", "aa".repeat(32))]),
        (
            None,
            vec![PeerReport::unreachable("gateway", "aa".repeat(32))],
        ),
        (Some(&alarm), vec![]),
    ] {
        let r = Report::collect(now(), &m, status, peers);
        assert_eq!(r.level, Level::Alert);
        assert!(r.headline.contains("gateway"), "{}", r.headline);

        let s = r.summary();
        assert_eq!(s.level, Level::Alert);
        assert!(!s.headline.contains("gateway"), "{}", s.headline);
        assert!(!s.headline.is_empty());
    }
}

#[test]
fn a_missing_previous_key_is_alert_with_its_own_headline() {
    let m = material(365);
    // With the alarm up as well, the missing key is the headline.
    let status = Status {
        waiting_for: vec!["gateway".into()],
        alarm: true,
        seconds_until_stop: 86_400,
        previous_key_missing: true,
    };
    let r = Report::collect(now(), &m, Some(&status), vec![]);
    assert_eq!(r.level, Level::Alert);
    assert_eq!(
        r.headline,
        "previous key missing — cannot rotate; an operator must restore it or start over"
    );
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["rotation"]["previous_key_missing"], true);
}

#[test]
fn broken_peer_is_alert_and_named_in_the_headline() {
    let m = material(365);
    let peers = vec![PeerReport::broken("service", "aa".repeat(32))];
    let r = Report::collect(now(), &m, None, peers);
    assert_eq!(r.level, Level::Alert);
    assert!(r.headline.contains("service"), "{}", r.headline);
    assert!(r.headline.contains("operator action required"));
}

const DAY: i64 = 86_400;

#[test]
fn expiry_warning_is_warn_once_half_the_lifetime_has_passed() {
    let m = material(30);
    let (nb, na) = (m.not_before().unwrap(), m.not_after().unwrap());
    let half = nb + (na - nb) / 2;

    let before = Report::collect(half - 60, &m, None, vec![]);
    assert_eq!(before.level, Level::Ok, "{}", before.headline);

    let r = Report::collect(half, &m, None, vec![]);
    assert_eq!(r.level, Level::Warn);
    assert!(r.headline.contains("expires in 15 days"), "{}", r.headline);
    assert!(r.identity.expiry_warning);
}

#[test]
fn the_last_day_and_after_expiry_are_alert() {
    let m = material(30);
    let na = m.not_after().unwrap();

    let r = Report::collect(na - DAY - 1, &m, None, vec![]);
    assert_eq!(r.level, Level::Warn, "{}", r.headline);

    let r = Report::collect(na - DAY, &m, None, vec![]);
    assert_eq!(r.level, Level::Alert);
    assert!(r.headline.contains("within a day"), "{}", r.headline);

    // An hour after expiry: red and a negative day count, not "0 days".
    let r = Report::collect(na + 3600, &m, None, vec![]);
    assert_eq!(r.level, Level::Alert);
    assert!(r.headline.contains("expired"), "{}", r.headline);
    assert_eq!(r.identity.days_until_expiry, -1);
}

#[test]
fn days_until_expiry_is_negative_from_the_first_second_after_expiry() {
    // Expired an hour ago. `SelfSignedParams` cannot make that, so rcgen
    // builds it and the PEM is loaded.
    let mut p = rcgen::CertificateParams::new(vec!["expired-test".to_string()]).unwrap();
    let t = time::OffsetDateTime::now_utc();
    p.not_before = t - time::Duration::days(2);
    p.not_after = t - time::Duration::hours(1);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = p.self_signed(&key).unwrap();
    let m = TlsMaterial::load(&CertSource::pem(cert.pem(), key.serialize_pem())).unwrap();
    assert_eq!(m.days_until_expiry(), -1);
}

/// A certificate valid between two Unix times. `SelfSignedParams` cannot set
/// the dates, so rcgen builds it and the PEM is loaded.
fn material_between(not_before: i64, not_after: i64) -> TlsMaterial {
    let mut p = rcgen::CertificateParams::new(vec!["dated-test".to_string()]).unwrap();
    p.not_before = time::OffsetDateTime::from_unix_timestamp(not_before).unwrap();
    p.not_after = time::OffsetDateTime::from_unix_timestamp(not_after).unwrap();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = p.self_signed(&key).unwrap();
    TlsMaterial::load(&CertSource::pem(cert.pem(), key.serialize_pem())).unwrap()
}

/// 2020-01-01 and 2040-01-01, and 1955-01-01 and 1960-01-01, as Unix times.
const Y2020: i64 = 1_577_836_800;
const Y2040: i64 = 2_208_988_800;
const Y1955: i64 = -473_385_600;
const Y1960: i64 = -315_619_200;

#[test]
fn the_expiry_rules_answer_right_for_any_now() {
    // Asked at i64::MIN, the expiry lies far ahead, so there is no expiry
    // warning; the certificate is not valid yet, which is the headline.
    let r = Report::collect(i64::MIN, &material_between(Y2020, Y2040), None, vec![]);
    assert_eq!(r.level, Level::Alert);
    assert_eq!(r.headline, "certificate not valid yet — peers refuse it");
    assert!(!r.identity.expiry_warning);
    // Asked at i64::MAX, a certificate that expired in 1960 is long expired.
    let r = Report::collect(i64::MAX, &material_between(Y1955, Y1960), None, vec![]);
    assert_eq!(r.level, Level::Alert);
    assert_eq!(r.headline, "certificate expired — communication stops");
    assert!(r.identity.expiry_warning);
}

#[test]
fn a_certificate_not_valid_yet_is_alert_and_says_peers_refuse_it() {
    let m = material_between(Y2020, Y2040);
    let r = Report::collect(Y2020 - 1, &m, None, vec![]);
    assert_eq!(r.level, Level::Alert);
    assert_eq!(r.headline, "certificate not valid yet — peers refuse it");
    assert_eq!(r.summary().headline, r.headline);
    // From its first valid second it reads as before.
    let r = Report::collect(Y2020, &m, None, vec![]);
    assert_eq!(r.level, Level::Ok, "{}", r.headline);
    assert_eq!(r.headline, "TLS ok");
}

#[test]
fn days_until_expiry_is_exact_for_any_now() {
    // (Y2040 - i64::MIN) / 86 400 and (Y1960 - i64::MAX) / 86 400, rounded down.
    let r = Report::collect(i64::MIN, &material_between(Y2020, Y2040), None, vec![]);
    assert_eq!(r.identity.days_until_expiry, 106_751_991_192_867);
    let r = Report::collect(i64::MAX, &material_between(Y1955, Y1960), None, vec![]);
    assert_eq!(r.identity.days_until_expiry, -106_751_991_170_954);
}

#[test]
fn a_rotation_alarm_is_alert_and_named_and_a_bootstrap_peer_is_ok() {
    let m = material(365);
    let status = Status {
        waiting_for: vec!["gateway".into()],
        alarm: true,
        seconds_until_stop: 86_400,
        previous_key_missing: false,
    };
    let r = Report::collect(now(), &m, Some(&status), vec![]);
    assert_eq!(r.level, Level::Alert);
    assert!(r.headline.contains("gateway"), "{}", r.headline);

    // A peer in bootstrap, with nothing announced, reads as Ok.
    let g = Generations::from_approval(
        Generation::from_der(m.cert_chain()[0].as_ref().to_vec()).unwrap(),
    );
    let p = PeerReport::from_generations("gateway", &g);
    assert!(g.is_bootstrap());
    assert_eq!(p.state, PeerState::Ok);
    assert_eq!(p.current_fingerprint, m.fingerprint_sha256());
}
