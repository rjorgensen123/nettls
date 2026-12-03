// SPDX-License-Identifier: MIT OR Apache-2.0
//! The status report — nettls' contribution to a consumer's "About" page.
//!
//! Every service in a deployment shows status for its parts, and the TLS part
//! is this crate's to describe. The crate therefore owns the **vocabulary**
//! (what the states are called), the **derivation** (what counts as a
//! warning) and the **one-line headline** — so every consumer shows the same
//! truth, and the thresholds live in ONE place. The consumer owns the
//! transport: it collects a [`Report`] and serves it wherever its status
//! surface lives.
//!
//! **Two views, two audiences (the instruction to consumers):**
//!
//! - [`Report::summary`] — the **general** view, safe for every logged-in
//!   user: component version, one traffic light, one headline. Serve this on
//!   the general About surface.
//! - [`Report`] itself — the **detailed** view: identity, rotation state,
//!   per-peer trust. Peer names and waiting lists are operations data — serve
//!   this **only on the admin surface**.
//!
//! Both serialize with serde; drop them straight into your status JSON. No
//! I/O, no clock: the caller passes `now` (Unix seconds), like the rest of
//! the crate's pure logic.

use serde::Serialize;

use crate::announcer::{DAY_S, Status};
use crate::generations::Generations;
use crate::material::TlsMaterial;

/// One traffic light, derived by the crate's own rules — the consumer colours
/// the About row without interpreting anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Everything is fine.
    Ok,
    /// Something needs attention soon (expiry approaching, rotation pending).
    Warn,
    /// Something needs an operator NOW (broken trust, a peer that does not
    /// answer, alarm, a certificate in its last day or expired, or one not
    /// valid yet *(0.12.0)*, or a missing previous key *(0.12.0)*).
    Alert,
}

/// The state of one peer, in the crate's vocabulary.
///
/// [`PeerReport::from_generations`] derives what the generation pair can
/// tell; `Broken` and `Unreachable` are the consumer's to set — only it sees
/// the `Chain` error from a failed receive or verify, and only it tries to
/// connect.
///
/// **`#[non_exhaustive]` since 0.11.0**, when `Unreachable` was added: a
/// `match` on `PeerState` outside the crate needs a `_` arm, and how a state
/// it does not know is shown is the consumer's choice. Later states then
/// change nothing for anyone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PeerState {
    /// Trust is established and quiet.
    Ok,
    /// A next certificate is announced and awaiting the switch/approval.
    RotationPending,
    /// The continuity chain is broken — operator action required.
    Broken,
    /// The peer does not answer *(0.11.0)*. The consumer decides when that is
    /// so — after how many failed attempts, or how long.
    Unreachable,
}

/// One peer's row in the detailed view (admin).
#[derive(Debug, Clone, Serialize)]
pub struct PeerReport {
    /// The consumer's name for the peer.
    pub name: String,
    /// Derived or consumer-set state.
    pub state: PeerState,
    /// The fingerprint we currently trust.
    pub current_fingerprint: String,
    /// The announced next fingerprint, when a rotation is in flight.
    pub next_fingerprint: Option<String>,
}

impl PeerReport {
    /// Derive a peer row from its generation pair. Bootstrap (nothing pinned
    /// beyond the operator's first approval) reads as `Ok` — approval already
    /// happened; a pending `next` reads as `RotationPending`.
    pub fn from_generations(name: impl Into<String>, g: &Generations) -> Self {
        let next = g.next().map(|n| n.fingerprint().to_string());
        PeerReport {
            name: name.into(),
            state: if next.is_some() {
                PeerState::RotationPending
            } else {
                PeerState::Ok
            },
            current_fingerprint: g.current().fingerprint().to_string(),
            next_fingerprint: next,
        }
    }

    /// The consumer saw a `Chain` error for this peer — only it can know.
    pub fn broken(name: impl Into<String>, last_known_fingerprint: impl Into<String>) -> Self {
        PeerReport {
            name: name.into(),
            state: PeerState::Broken,
            current_fingerprint: last_known_fingerprint.into(),
            next_fingerprint: None,
        }
    }

    /// The consumer cannot reach this peer *(0.11.0)* — only it tries.
    pub fn unreachable(name: impl Into<String>, last_known_fingerprint: impl Into<String>) -> Self {
        PeerReport {
            name: name.into(),
            state: PeerState::Unreachable,
            current_fingerprint: last_known_fingerprint.into(),
            next_fingerprint: None,
        }
    }
}

/// Our own identity, as the About page needs it.
#[derive(Debug, Clone, Serialize)]
pub struct IdentityReport {
    /// SHA-256 fingerprint of the serving certificate.
    pub fingerprint_sha256: String,
    /// Where the certificate came from (self-signed, loaded, …).
    pub origin: String,
    /// Unix seconds when the certificate expires (`None` = unparsable).
    pub not_after: Option<i64>,
    /// Whole days until expiry, counted from `now` and rounded down: negative
    /// from the first second after expiry *(0.11.0)*. Exact for any `now`
    /// *(0.12.0)*.
    pub days_until_expiry: i64,
    /// The crate's own expiry warning: half the certificate's lifetime has
    /// passed, or less than a day is left *(0.11.0)*. Owned HERE, never
    /// re-derived by a consumer.
    pub expiry_warning: bool,
}

/// The rotation machinery's contribution, when the service runs an announcer.
#[derive(Debug, Clone, Serialize)]
pub struct RotationReport {
    /// Peers we are waiting for. Empty = all is well.
    pub waiting_for: Vec<String>,
    /// Has the 12-hour alarm fired?
    pub alarm: bool,
    /// Seconds until the certificate in use expires (the countdown).
    pub seconds_until_stop: i64,
    /// The announcer's previous key is missing, so it cannot rotate
    /// *(0.12.0)*. Copied from [`Status::previous_key_missing`].
    pub previous_key_missing: bool,
}

/// The detailed view — serve on the **admin** surface only.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// The crate version ([`crate::VERSION`]).
    pub version: &'static str,
    /// The derived traffic light.
    pub level: Level,
    /// The crate-authored one-liner (English, like every message the crate emits).
    pub headline: String,
    /// Our own identity.
    pub identity: IdentityReport,
    /// Rotation state, when an announcer runs.
    pub rotation: Option<RotationReport>,
    /// Per-peer trust.
    pub peers: Vec<PeerReport>,
}

/// The general view — safe for every logged-in user.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    /// The crate version.
    pub version: &'static str,
    /// The derived traffic light.
    pub level: Level,
    /// The crate-authored one-liner.
    pub headline: String,
}

/// The three headlines that name peers. [`Report::collect`] writes them, and
/// [`Report::summary`] recognises them by building the same text from the same
/// data, so the two cannot drift apart.
fn broken_headline(names: &[&str]) -> String {
    format!(
        "trust chain broken to {} — operator action required",
        names.join(", ")
    )
}

fn unreachable_headline(names: &[&str]) -> String {
    format!("no answer from {}", names.join(", "))
}

fn alarm_headline(waiting_for: &[String]) -> String {
    format!(
        "rotation alarm: still waiting for {}",
        waiting_for.join(", ")
    )
}

impl Report {
    /// Collect the report. `now` is Unix seconds (the caller owns the clock,
    /// as everywhere else in the crate); `announcer_status` is `None` for a
    /// service that runs plain pinning without the §6 announcer.
    ///
    /// The expiry rule is the same for every lifetime and counts from `now`
    /// *(0.11.0)*: amber once half the certificate's lifetime has passed, red
    /// from the last day before expiry and after it. In mode 2, which rotates
    /// after about a week, amber therefore means the rotation has failed.
    ///
    /// Any `now` is taken *(0.12.0)*: the comparisons with the thresholds
    /// saturate, which gives the right answer, and `days_until_expiry` is
    /// exact.
    ///
    /// A certificate that is not valid yet, `now` before its `not_before`, is
    /// red with the headline "certificate not valid yet — peers refuse it";
    /// only a broken trust chain takes the headline before it *(0.12.0)*. The
    /// report reads no clock, so this is judged by the `now` it is given.
    ///
    /// When the announcer's previous key is missing, the report is red with
    /// the headline "previous key missing — cannot rotate; an operator must
    /// restore it or start over"; a broken trust chain, a certificate not
    /// valid yet, expired or in its last day, and a peer that does not answer
    /// take the headline before it *(0.12.0)*.
    pub fn collect(
        now: i64,
        material: &TlsMaterial,
        announcer_status: Option<&Status>,
        peers: Vec<PeerReport>,
    ) -> Report {
        let not_after = material.not_after();
        // Both dates are always there for loaded material. Were one missing,
        // the report would warn rather than reassure.
        // The seconds left saturate: a difference beyond `i64` still lies on
        // the right side of every threshold it is compared with below.
        let left = not_after.map(|e| e.saturating_sub(now));
        // The day count is exact, computed in i128. Two i64 values differ by
        // less than 2^64, so the quotient always fits in an i64; the
        // saturating fallback is never taken.
        let days = not_after
            .map(|e| {
                let d = (i128::from(e) - i128::from(now)).div_euclid(i128::from(DAY_S));
                i64::try_from(d).unwrap_or(if d < 0 { i64::MIN } else { i64::MAX })
            })
            .unwrap_or(0);
        let expiry_warning = material
            .not_before()
            .zip(not_after)
            .map(|(nb, na)| na.saturating_sub(now) <= ((na - nb) / 2).max(DAY_S))
            .unwrap_or(true);
        let last_day = left.is_some_and(|s| s <= DAY_S);
        let expired = left.is_some_and(|s| s <= 0);
        let not_valid_yet = material.not_before().is_some_and(|nb| now < nb);
        let identity = IdentityReport {
            fingerprint_sha256: material.fingerprint_sha256(),
            origin: format!("{:?}", material.origin()),
            not_after,
            days_until_expiry: days,
            expiry_warning,
        };
        let rotation = announcer_status.map(|s| RotationReport {
            waiting_for: s.waiting_for.clone(),
            alarm: s.alarm,
            seconds_until_stop: s.seconds_until_stop,
            previous_key_missing: s.previous_key_missing,
        });

        let broken: Vec<&str> = peers
            .iter()
            .filter(|p| p.state == PeerState::Broken)
            .map(|p| p.name.as_str())
            .collect();
        let pending: Vec<&str> = peers
            .iter()
            .filter(|p| p.state == PeerState::RotationPending)
            .map(|p| p.name.as_str())
            .collect();
        let unreachable: Vec<&str> = peers
            .iter()
            .filter(|p| p.state == PeerState::Unreachable)
            .map(|p| p.name.as_str())
            .collect();
        let alarm = rotation.as_ref().map(|r| r.alarm).unwrap_or(false);
        let previous_key_missing = rotation
            .as_ref()
            .map(|r| r.previous_key_missing)
            .unwrap_or(false);
        let stopping = rotation
            .as_ref()
            .map(|r| r.seconds_until_stop <= 0)
            .unwrap_or(false);
        let waiting = rotation
            .as_ref()
            .map(|r| !r.waiting_for.is_empty())
            .unwrap_or(false);

        let (level, headline) = if !broken.is_empty() {
            (Level::Alert, broken_headline(&broken))
        } else if not_valid_yet {
            (
                Level::Alert,
                "certificate not valid yet — peers refuse it".to_string(),
            )
        } else if expired || stopping {
            (
                Level::Alert,
                "certificate expired — communication stops".to_string(),
            )
        } else if last_day {
            (
                Level::Alert,
                "certificate expires within a day — communication stops then".to_string(),
            )
        } else if !unreachable.is_empty() {
            (Level::Alert, unreachable_headline(&unreachable))
        } else if previous_key_missing {
            (
                Level::Alert,
                "previous key missing — cannot rotate; an operator must restore it or start over"
                    .to_string(),
            )
        } else if alarm {
            (
                Level::Alert,
                alarm_headline(
                    rotation
                        .as_ref()
                        .map(|r| r.waiting_for.as_slice())
                        .unwrap_or(&[]),
                ),
            )
        } else if expiry_warning {
            (Level::Warn, format!("certificate expires in {days} days"))
        } else if waiting || !pending.is_empty() {
            (Level::Warn, "rotation pending".to_string())
        } else {
            (Level::Ok, "TLS ok".to_string())
        };

        Report {
            version: crate::VERSION,
            level,
            headline,
            identity,
            rotation,
            peers,
        }
    }

    /// The general view — what every logged-in user may see.
    ///
    /// The headline is the report's own, except where that one names peers: a
    /// broken trust chain, a peer that does not answer and a rotation alarm
    /// get a headline without the names *(0.12.0)*.
    pub fn summary(&self) -> Summary {
        let named = |state: PeerState| -> Vec<&str> {
            self.peers
                .iter()
                .filter(|p| p.state == state)
                .map(|p| p.name.as_str())
                .collect()
        };
        let waiting_for = self
            .rotation
            .as_ref()
            .map(|r| r.waiting_for.as_slice())
            .unwrap_or(&[]);
        let headline = if self.headline == broken_headline(&named(PeerState::Broken)) {
            "trust chain broken — operator action required".to_string()
        } else if self.headline == unreachable_headline(&named(PeerState::Unreachable)) {
            "no answer from a peer".to_string()
        } else if self.headline == alarm_headline(waiting_for) {
            "rotation alarm: still waiting for a peer".to_string()
        } else {
            self.headline.clone()
        };
        Summary {
            version: self.version,
            level: self.level,
            headline,
        }
    }
}
