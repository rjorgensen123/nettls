// SPDX-License-Identifier: MIT OR Apache-2.0
//! The status report — nettls' About contribution: one truth, two views
//! (Summary for every user, Report for the admin surface), levels and
//! headlines owned by the crate.

use std::sync::Arc;

use nettls::announcer::{Announcer, OwnMaterial, Schedule, Status};
use nettls::generations::{Generation, Generations};
use nettls::status::{Level, PeerReport, PeerState, Report};
use nettls::{CertSource, RotatingResolver, SelfSignedParams, TlsError, TlsMaterial};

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
    let r = Report::collect(now(), &m, None, vec![]).unwrap();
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
    let r = Report::collect(now(), &m, None, peers).unwrap();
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
    let r = Report::collect(now(), &m, None, peers).unwrap();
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
        let r = Report::collect(now(), &m, status, peers).unwrap();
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
    let r = Report::collect(now(), &m, Some(&status), vec![]).unwrap();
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
    let r = Report::collect(now(), &m, None, peers).unwrap();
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

    let before = Report::collect(half - 60, &m, None, vec![]).unwrap();
    assert_eq!(before.level, Level::Ok, "{}", before.headline);

    let r = Report::collect(half, &m, None, vec![]).unwrap();
    assert_eq!(r.level, Level::Warn);
    assert!(r.headline.contains("expires in 15 days"), "{}", r.headline);
    assert!(r.identity.expiry_warning);
}

#[test]
fn the_last_day_and_after_expiry_are_alert() {
    let m = material(30);
    let na = m.not_after().unwrap();

    let r = Report::collect(na - DAY - 1, &m, None, vec![]).unwrap();
    assert_eq!(r.level, Level::Warn, "{}", r.headline);

    let r = Report::collect(na - DAY, &m, None, vec![]).unwrap();
    assert_eq!(r.level, Level::Alert);
    assert!(r.headline.contains("within a day"), "{}", r.headline);

    // An hour after expiry: red and a negative day count, not "0 days".
    let r = Report::collect(na + 3600, &m, None, vec![]).unwrap();
    assert_eq!(r.level, Level::Alert);
    assert!(r.headline.contains("expired"), "{}", r.headline);
    assert_eq!(r.identity.days_until_expiry, -1);
}

const LAST_DAY: &str = "certificate expires within a day — communication stops then";
const EXPIRED: &str = "certificate expired — communication stops";

#[test]
fn at_not_after_the_last_day_holds_and_the_second_after_it_is_expired() {
    // 0.12.0: valid up to and including `not_after`, as everywhere in the crate.
    let m = material(30);
    let na = m.not_after().unwrap();

    let r = Report::collect(na, &m, None, vec![]).unwrap();
    assert_eq!((r.level, r.headline.as_str()), (Level::Alert, LAST_DAY));
    assert_eq!(r.identity.days_until_expiry, 0);

    let r = Report::collect(na + 1, &m, None, vec![]).unwrap();
    assert_eq!((r.level, r.headline.as_str()), (Level::Alert, EXPIRED));
    assert_eq!(r.identity.days_until_expiry, -1);
}

#[test]
fn the_expiry_headline_says_1_day_and_2_days() {
    // 0.12.0
    let m = material(30);
    let na = m.not_after().unwrap();
    let r = Report::collect(na - DAY - 1, &m, None, vec![]).unwrap();
    assert_eq!(
        (r.level, r.headline.as_str()),
        (Level::Warn, "certificate expires in 1 day")
    );
    let r = Report::collect(na - 2 * DAY, &m, None, vec![]).unwrap();
    assert_eq!(
        (r.level, r.headline.as_str()),
        (Level::Warn, "certificate expires in 2 days")
    );
}

#[test]
fn the_countdown_in_the_announcer_status_does_not_change_the_expiry_answer() {
    // 0.12.0: a year left, whatever countdown the program hands in.
    let (m, t) = (material(365), now());
    let plain = Report::collect(t, &m, None, vec![]).unwrap();
    assert_eq!(
        (plain.level, plain.headline.as_str()),
        (Level::Ok, "TLS ok")
    );
    for seconds_until_stop in [0, -1, i64::MIN, i64::MAX] {
        let status = Status {
            waiting_for: vec![],
            alarm: false,
            seconds_until_stop,
            previous_key_missing: false,
        };
        let r = Report::collect(t, &m, Some(&status), vec![]).unwrap();
        assert_eq!(r.level, plain.level, "{seconds_until_stop}");
        assert_eq!(r.headline, plain.headline, "{seconds_until_stop}");
        assert_eq!(r.rotation.unwrap().seconds_until_stop, seconds_until_stop);
    }
}

#[test]
fn the_announcer_status_for_the_same_certificate_gives_the_same_answer_at_each_boundary() {
    // 0.12.0: `announcer.status(now, not_after)` adds nothing to the expiry
    // answer, which is that of the certificate and `now` alone.
    let m = material(30);
    let (nb, na) = (m.not_before().unwrap(), m.not_after().unwrap());
    let dir = std::env::temp_dir().join(format!("nettls-status-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    m.save_pem(&dir).unwrap();
    let announcer = Announcer::new(
        "gateway",
        &dir,
        SelfSignedParams::new("localhost", ["localhost"]),
        Arc::new(RotatingResolver::new(&m).unwrap()),
        OwnMaterial {
            previous: None,
            current: (m.fingerprint_sha256(), m.anchor_pkcs8().unwrap()),
        },
        Schedule::new(vec!["service".to_string()], 0).unwrap(),
        None,
    )
    .unwrap();
    for (t, level, headline) in [
        (
            nb + (na - nb) / 2,
            Level::Warn,
            "certificate expires in 15 days",
        ),
        (na - DAY, Level::Alert, LAST_DAY),
        (na, Level::Alert, LAST_DAY),
        (na + 1, Level::Alert, EXPIRED),
    ] {
        let status = announcer.status(t, na).unwrap();
        let r = Report::collect(t, &m, Some(&status), vec![]).unwrap();
        assert_eq!((r.level, r.headline.as_str()), (level, headline), "at {t}");
        let plain = Report::collect(t, &m, None, vec![]).unwrap();
        assert_eq!(
            (plain.level, plain.headline),
            (r.level, r.headline),
            "at {t}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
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
    let r = Report::collect(i64::MIN, &material_between(Y2020, Y2040), None, vec![]).unwrap();
    assert_eq!(r.level, Level::Alert);
    assert_eq!(r.headline, "certificate not valid yet — peers refuse it");
    assert!(!r.identity.expiry_warning);
    // Asked at i64::MAX, a certificate that expired in 1960 is long expired.
    let r = Report::collect(i64::MAX, &material_between(Y1955, Y1960), None, vec![]).unwrap();
    assert_eq!(r.level, Level::Alert);
    assert_eq!(r.headline, "certificate expired — communication stops");
    assert!(r.identity.expiry_warning);
}

#[test]
fn a_certificate_not_valid_yet_is_alert_and_says_peers_refuse_it() {
    let m = material_between(Y2020, Y2040);
    let r = Report::collect(Y2020 - 1, &m, None, vec![]).unwrap();
    assert_eq!(r.level, Level::Alert);
    assert_eq!(r.headline, "certificate not valid yet — peers refuse it");
    assert_eq!(r.summary().headline, r.headline);
    // From its first valid second it reads as before.
    let r = Report::collect(Y2020, &m, None, vec![]).unwrap();
    assert_eq!(r.level, Level::Ok, "{}", r.headline);
    assert_eq!(r.headline, "TLS ok");
}

#[test]
fn days_until_expiry_is_exact_for_any_now() {
    // (Y2040 - i64::MIN) / 86 400 and (Y1960 - i64::MAX) / 86 400, rounded down.
    let r = Report::collect(i64::MIN, &material_between(Y2020, Y2040), None, vec![]).unwrap();
    assert_eq!(r.identity.days_until_expiry, 106_751_991_192_867);
    let r = Report::collect(i64::MAX, &material_between(Y1955, Y1960), None, vec![]).unwrap();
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
    let r = Report::collect(now(), &m, Some(&status), vec![]).unwrap();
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

/// `collect`'s refusal: `Params`, with `text` in the message and, where a
/// refused value is given, that value not in it.
fn refused(status: Option<&Status>, peers: Vec<PeerReport>, text: &str, value: Option<&str>) {
    let err = Report::collect(now(), &material(365), status, peers).unwrap_err();
    assert!(matches!(err, TlsError::Params(_)), "{err:?}");
    assert!(err.to_string().contains(text), "{err}");
    if let Some(value) = value {
        assert!(!err.to_string().contains(value), "{err}");
    }
}

fn waiting(waiting_for: Vec<String>) -> Status {
    Status {
        waiting_for,
        alarm: false,
        seconds_until_stop: 86_400,
        previous_key_missing: false,
    }
}

fn names(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("p{i}")).collect()
}

#[test]
fn the_report_takes_1024_peers_and_refuses_1025() {
    // 0.12.0
    let peers = |n| {
        names(n)
            .into_iter()
            .map(|name| PeerReport::broken(name, "aa".repeat(32)))
            .collect::<Vec<_>>()
    };
    let r = Report::collect(now(), &material(365), None, peers(1024)).unwrap();
    assert_eq!(r.peers.len(), 1024);
    refused(
        None,
        peers(1025),
        "more than 1024 peers were given; a report holds at most 1024",
        None,
    );
}

#[test]
fn the_report_takes_1024_names_waited_for_and_refuses_1025() {
    // 0.12.0
    let r = Report::collect(now(), &material(365), Some(&waiting(names(1024))), vec![]).unwrap();
    assert_eq!(r.rotation.unwrap().waiting_for.len(), 1024);
    refused(
        Some(&waiting(names(1025))),
        vec![],
        "the announcer status waits for 1025 peers, over the bound of 1024",
        None,
    );
}

#[test]
fn a_peer_name_follows_the_free_text_rule() {
    // 0.12.0: the free-text rule, not the component-name rule; a name outside
    // it is not repeated.
    let peer = |name: &str| vec![PeerReport::unreachable(name, "aa".repeat(32))];
    let at_bound = "ø".repeat(64);
    for name in [at_bound.as_str(), "Gateway.Example"] {
        let r = Report::collect(now(), &material(365), None, peer(name)).unwrap();
        assert_eq!(r.headline, format!("no answer from {name}"));
    }
    for (name, text) in [
        ("ø".repeat(65), "peer 0: name: too long (max 64 characters)"),
        (
            "gate\nway".to_string(),
            "peer 0: name: holds a character that is not a Latin letter, an ASCII digit, the \
             space or printable ASCII punctuation",
        ),
    ] {
        refused(None, peer(name.as_str()), text, Some(name.as_str()));
    }
    // The empty name has nothing to repeat.
    refused(None, peer(""), "peer 0: name: cannot be empty", None);
}

#[test]
fn a_fingerprint_outside_its_rule_is_refused() {
    // 0.12.0
    let too_long = "aa".repeat(32) + "a";
    let upper = "AA".repeat(32);
    let mut next_upper = PeerReport::unreachable("gateway", "aa".repeat(32));
    next_upper.next_fingerprint = Some(upper.clone());
    for (p, text, value) in [
        (
            PeerReport::broken("gateway", too_long.as_str()),
            "peer 0: current_fingerprint: expected 64 hex characters without a «sha256:» \
             prefix, got 65 bytes",
            too_long.as_str(),
        ),
        (
            next_upper,
            "peer 0: next_fingerprint: fingerprints are written in lowercase",
            upper.as_str(),
        ),
    ] {
        refused(None, vec![p], text, Some(value));
    }
}

#[test]
fn a_name_waited_for_must_be_a_component_name() {
    // 0.12.0
    let at_bound = "g".repeat(32);
    let r = Report::collect(
        now(),
        &material(365),
        Some(&waiting(vec![at_bound.clone()])),
        vec![],
    )
    .unwrap();
    assert_eq!(r.rotation.unwrap().waiting_for, vec![at_bound]);
    let over = "g".repeat(33);
    refused(
        Some(&waiting(vec![over.clone()])),
        vec![],
        "waiting_for 0: too long (max 32 characters for a component name)",
        Some(over.as_str()),
    );
    refused(
        Some(&waiting(vec!["gateway".into(), "Gateway".into()])),
        vec![],
        "waiting_for 1: the character 'G' is outside [a-z0-9-]",
        Some("Gateway"),
    );
}

/// A change a program makes by hand to a collected report, with its name.
type Change = (&'static str, fn(&mut Report));

/// Two peers named `charlie` and `echo`, in `state`.
fn charlie_and_echo(state: PeerState) -> Vec<PeerReport> {
    ["charlie", "echo"]
        .map(|name| {
            let mut p = PeerReport::broken(name, "aa".repeat(32));
            p.state = state;
            p
        })
        .to_vec()
}

#[test]
fn a_report_changed_by_hand_never_puts_a_name_into_the_summary() {
    // 0.12.0: the summary judges the headline alone, so no change to the
    // peers or the waiting list after `collect` brings a name into it.
    let m = material(365);
    let alarm = Status {
        waiting_for: vec!["charlie".into(), "echo".into()],
        alarm: true,
        seconds_until_stop: 86_400,
        previous_key_missing: false,
    };
    let reports = [
        (
            Report::collect(now(), &m, None, charlie_and_echo(PeerState::Broken)).unwrap(),
            "trust chain broken — operator action required",
        ),
        (
            Report::collect(now(), &m, None, charlie_and_echo(PeerState::Unreachable)).unwrap(),
            "no answer from a peer",
        ),
        (
            Report::collect(now(), &m, Some(&alarm), charlie_and_echo(PeerState::Ok)).unwrap(),
            "rotation alarm: still waiting for a peer",
        ),
    ];
    let changes: [Change; 6] = [
        ("the peers reversed", |r| r.peers.reverse()),
        ("a peer renamed inside the rule", |r| {
            r.peers[0].name = "delta".into()
        }),
        ("a peer renamed outside the rule", |r| {
            r.peers[0].name = "x".repeat(65)
        }),
        ("a peer with an empty name added", |r| {
            r.peers.push(PeerReport::broken("", "aa".repeat(32)))
        }),
        ("the peers cleared", |r| r.peers.clear()),
        ("the waited-for names swapped", |r| {
            if let Some(rotation) = r.rotation.as_mut() {
                rotation.waiting_for.swap(0, 1)
            }
        }),
    ];
    for (report, nameless) in &reports {
        assert!(
            report.headline.contains("charlie, echo"),
            "{}",
            report.headline
        );
        assert_eq!(report.summary().headline, *nameless);
        for (what, change) in &changes {
            let mut r = report.clone();
            change(&mut r);
            let headline = r.summary().headline;
            assert_eq!(headline, *nameless, "{what}");
            for name in ["charlie", "echo", "delta"] {
                assert!(!headline.contains(name), "{what}: {headline}");
            }
        }
    }
}

#[test]
fn a_headline_of_another_kind_comes_through_the_summary_unchanged() {
    // 0.12.0: the ok headline, an expiry headline, and a headline the
    // program has set itself.
    let r = Report::collect(now(), &material(365), None, vec![]).unwrap();
    assert_eq!(r.summary().headline, "TLS ok");

    let m = material(30);
    let (nb, na) = (m.not_before().unwrap(), m.not_after().unwrap());
    let mut r = Report::collect(nb + (na - nb) / 2, &m, None, vec![]).unwrap();
    assert_eq!(r.headline, "certificate expires in 15 days");
    assert_eq!(r.summary().headline, "certificate expires in 15 days");

    r.headline = "maintenance tonight at 22:00".into();
    assert_eq!(r.summary().headline, "maintenance tonight at 22:00");
}
