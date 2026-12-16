// SPDX-License-Identifier: MIT OR Apache-2.0
//! The rotation — asynchronous, with the acknowledgement as the only gate unless
//! the program chooses to switch 14 days after the announcement (SPEC-nettls §6.7).
//!
//! ```text
//! 1.  Create a new certificate, persist it
//! 2.  Publish the announcement
//! 3.  The peer stores it and acknowledges
//! 4.  Roll — AT ANY TIME after EVERYONE has acked
//!     (or, when the program has turned that on, 14 days after step 2)
//! ```
//!
//! **There is no agreed point in time.** The peer accepts both `current` and
//! `next` from the moment the announcement is stored, so when the switch
//! happens is of no interest to it. That is what makes it impossible for a
//! stalled clock to topple a connection.
//!
//! ## The acknowledgement is not a courtesy
//!
//! If we roll before a peer has stored the new certificate, **its** handshake
//! fails in that very moment — exactly the breakage §6 exists to avoid. Hence:
//! no rotation until **every** registered peer has acked (§6.3b), unless the
//! program has turned on [`Schedule::set_roll_without_acks`]: then the switch
//! also goes through 14 days after the announcement was first published, and a
//! peer that has not stored the new certificate must be approved anew by an
//! operator *(0.12.0)*.
//!
//! The consequence is a coupling worth being honest about: if one peer is down,
//! we cannot rotate against anyone, or, with that rule on, not for 14 days
//! *(0.12.0)*. That is accepted, because everything runs
//! on one machine in the same compose — one module down while the others run
//! **is** an error, and the coupling makes sure it becomes visible instead of
//! being left standing.
//!
//! ## The plan reads no clock
//!
//! Every function takes `now` as a parameter. That is not just for
//! testability's sake: a state machine that reads the clock itself is a state
//! machine you cannot fast-forward, and then "what happens after 12 hours?"
//! becomes something you have to wait for instead of demonstrate.
//!
//! One check reads the system clock: the switch checks the new certificate's
//! dates against it, the clock the dates come from *(0.12.0)*. The plan's
//! timing follows `now` alone.

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

use crate::announcement::{Announcement, Handled, Receipt};
use crate::error::{TlsError, to_hex};
use crate::files::{self, Whose};
use crate::fingerprint::same_fingerprint;

/// Seconds in a day.
pub const DAY_S: i64 = 86_400;

/// Nominal age at rotation: 7 days (§6.7c).
/// A certificate is rotated every week.
pub const NOMINAL_AGE_DAYS: i64 = 7;
/// Spread around the nominal age: ± 2 days.
/// The spread gives each nettls in use its own time to rotate, so that they do
/// not all rotate at once.
pub const SPREAD_DAYS: i64 = 2;
/// Never more than one rotation per peer per 24 hours, regardless of trigger.
pub const MIN_BETWEEN_ROLLS_S: i64 = DAY_S;
/// How long after the pending announcement was first published a schedule
/// with [`Schedule::set_roll_without_acks`] turned on switches without every
/// acknowledgement: 14 days *(0.12.0)*.
pub const ROLL_WITHOUT_ACKS_AFTER_S: i64 = 14 * DAY_S;

/// Draws the time of the next rotation: `issued + 7 days ± 2 days`.
///
/// **Second resolution, not days.** Two modules provisioned in the same second
/// must not be able to land on the same day — and with day resolution they
/// would have had 5 possible values to collide on.
///
/// **CSPRNG**, not because the draw is secret, but because a *predictable*
/// rotation schedule is a schedule an attacker can plan against.
///
/// The spread is **symmetric**: it keeps the stated cadence honest — "roughly
/// every 7 days" is then true — and gives a better worst case, since an
/// *earlier* rotation gives **more** margin, not less.
///
/// Any `issued` is taken. When the drawn time does not fit in an `i64`, it is
/// [`TlsError::Params`], and only then: the 7 days and the offset are added
/// together before they are added to `issued` *(0.12.0)*.
pub fn draw_roll_time(issued: i64) -> Result<i64, TlsError> {
    let span = 2 * SPREAD_DAYS * DAY_S; // ±2 days = 4 days total
    let offset = random_below(span as u64)? as i64 - SPREAD_DAYS * DAY_S;
    roll_time(issued, NOMINAL_AGE_DAYS * DAY_S + offset)
}

/// The most seconds [`draw_roll_time`] puts the next rotation after `issued`:
/// 9 days less a second *(0.12.0)*.
const LATEST_ROLL_AFTER_S: i64 = (NOMINAL_AGE_DAYS + SPREAD_DAYS) * DAY_S - 1;

/// The most seconds [`Announcer::follow_newer_kind`] puts the next attempt
/// after `now`: five minutes. Temporary *(0.12.0)*, and removed with that
/// call.
const FOLLOW_WITHIN_S: i64 = 300;

/// `issued` plus `after` seconds, the time of the next rotation. A sum that
/// does not fit in an `i64` is [`TlsError::Params`] *(0.12.0)*.
fn roll_time(issued: i64, after: i64) -> Result<i64, TlsError> {
    issued.checked_add(after).ok_or_else(|| {
        TlsError::Params(format!(
            "the time {issued} cannot be used to schedule the next rotation: {after} seconds \
             later does not fit in an i64"
        ))
    })
}

/// A uniformly random number in `[0, bound)` from the OS CSPRNG.
///
/// Uses rejection instead of modulo: `x % bound` is biased when `bound` does not
/// divide `u64::MAX`, and even though the bias is negligible here, it is the
/// kind of detail that gets copied onward to a place where it is not.
fn random_below(bound: u64) -> Result<u64, TlsError> {
    if bound == 0 {
        return Ok(0);
    }
    let limit = u64::MAX - (u64::MAX % bound);
    for _ in 0..64 {
        let b = krypto::random_bytes(8).map_err(|e| TlsError::Random(e.to_string()))?;
        let got = b.len();
        let b: [u8; 8] = b.try_into().map_err(|_| {
            TlsError::Random(format!("the generator gave {got} bytes where 8 were asked"))
        })?;
        let x = u64::from_le_bytes(b);
        if x < limit {
            return Ok(x % bound);
        }
    }
    Err(TlsError::Random(
        "64 values in a row were rejected — something is wrong with the generator".into(),
    ))
}

/// Where the rotation stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainState {
    /// Nothing in progress. The next attempt is scheduled for `attempt_at`.
    Idle {
        /// The time we are to start announcing.
        attempt_at: i64,
    },
    /// Announced. Waiting for acknowledgement from those who remain.
    Announced {
        /// Peers that have not yet acked.
        waiting_for: BTreeSet<String>,
        /// When the first announcement was published.
        first_announced: i64,
    },
}

/// The announcer's state machine for **one** instance.
#[derive(Debug, Clone)]
pub struct Schedule {
    state: ChainState,
    peers: BTreeSet<String>,
    /// When we last actually switched certificates. Enforces the rate limit.
    last_rolled: Option<i64>,
    /// Whether the switch also goes through [`ROLL_WITHOUT_ACKS_AFTER_S`]
    /// after the first announcement with peers still waiting *(0.12.0)*.
    roll_without_acks: bool,
}

/// The most peers a [`Schedule`] holds, and the most a status report takes
/// *(0.12.0)*.
pub(crate) const MAX_PEERS: usize = 1024;

impl Schedule {
    /// New state machine. `attempt_at` is drawn with
    /// [`draw_roll_time`] from the certificate's issuance.
    ///
    /// Each peer name must be a component name, by
    /// [`canonical::require_component_name`](crate::canonical::require_component_name),
    /// and there are at most 1024 different peers. A name outside the rule, or
    /// a list that goes over the bound, is [`TlsError::Params`], refused as soon
    /// as it is met *(0.12.0)*.
    pub fn new(peers: impl IntoIterator<Item = String>, attempt_at: i64) -> Result<Self, TlsError> {
        let mut set = BTreeSet::new();
        for (i, name) in peers.into_iter().enumerate() {
            crate::canonical::require_component_name(&name, &format!("peer {i}"))?;
            if set.len() == MAX_PEERS && !set.contains(&name) {
                return Err(TlsError::Params(format!(
                    "more than {MAX_PEERS} peers were given; a schedule holds at most {MAX_PEERS}"
                )));
            }
            set.insert(name);
        }
        Ok(Self {
            state: ChainState::Idle { attempt_at },
            peers: set,
            last_rolled: None,
            roll_without_acks: false,
        })
    }

    /// Register a peer. From now on its acknowledgement, too, is waited for
    /// before we roll.
    ///
    /// A peer that is already registered is left as it is: one that has
    /// acknowledged the pending announcement stays acknowledged *(0.12.0)*.
    ///
    /// The name must be a component name, and a schedule holds at most 1024
    /// peers; a name outside the rule, or a new peer beyond the bound, is
    /// [`TlsError::Params`], and nothing is changed *(0.12.0)*.
    pub fn add_peer(&mut self, name: impl Into<String>) -> Result<(), TlsError> {
        let name = name.into();
        crate::canonical::require_component_name(&name, "peer")?;
        if self.peers.len() >= MAX_PEERS && !self.peers.contains(&name) {
            return Err(TlsError::Params(format!(
                "the schedule already holds {} peers, the bound is {MAX_PEERS}; the peer was not \
                 added",
                self.peers.len()
            )));
        }
        if self.peers.contains(&name) {
            return Ok(());
        }
        if let ChainState::Announced { waiting_for, .. } = &mut self.state {
            waiting_for.insert(name.clone());
        }
        self.peers.insert(name);
        Ok(())
    }

    /// Remove a peer.
    ///
    /// **Not an exceptional case.** If a module is decommissioned but stays in
    /// the registry, we wait forever for an acknowledgement from something that
    /// does not exist — and then the instance can never rotate again (§6.3b, M-34),
    /// or, with [`Schedule::set_roll_without_acks`] on, waits 14 days at every
    /// rotation *(0.12.0)*.
    ///
    /// It takes no proof: it is the operator's named way out, not an
    /// acknowledgement *(0.12.0)*.
    pub fn remove_peer(&mut self, name: &str) {
        self.peers.remove(name);
        if let ChainState::Announced { waiting_for, .. } = &mut self.state {
            waiting_for.remove(name);
        }
    }

    /// Is it time to announce?
    pub fn should_announce(&self, now: i64) -> bool {
        matches!(self.state, ChainState::Idle { attempt_at } if now >= attempt_at)
    }

    /// Move to the announced state. The call site has built the announcement itself.
    pub fn announced(&mut self, now: i64) {
        if let ChainState::Idle { .. } = self.state {
            self.state = ChainState::Announced {
                waiting_for: self.peers.clone(),
                first_announced: now,
            };
        }
    }

    /// A peer has acknowledged with a receipt. The receipt is verified before
    /// anything is struck from the waiting list *(0.12.0)*.
    ///
    /// Something must be announced, `peer` must be one of the peers, and the
    /// receipt must verify with [`Receipt::verify`]: from `peer`, against
    /// `pinned_pubkey`, the key pinned for `peer`, and `expected_new_fp`. The
    /// state machine does not know the announcement, so the caller gives the
    /// fingerprint it announced.
    ///
    /// A peer that has already acknowledged and acknowledges again with a valid
    /// message gets `Ok`, and nothing changes: a receipt and a handled message
    /// can arrive one after the other. On an error nothing changes.
    ///
    /// Before anything else, `peer` must be a component name, by
    /// [`canonical::require_component_name`](crate::canonical::require_component_name),
    /// and `expected_new_fp` 64 lowercase hex characters, by
    /// [`canonical::require_fingerprint`](crate::canonical::require_fingerprint);
    /// a value outside its rule is [`TlsError::Params`], and is not repeated
    /// *(0.12.0)*.
    pub fn acked(
        &mut self,
        peer: &str,
        receipt: &Receipt,
        pinned_pubkey: &[u8],
        expected_new_fp: &str,
    ) -> Result<(), TlsError> {
        self.check_acknowledgement(peer, "receipt", expected_new_fp)?;
        receipt.verify(peer, pinned_pubkey, expected_new_fp)?;
        self.strike(peer);
        Ok(())
    }

    /// A peer has acknowledged with a handled message: it had handled the
    /// announcement before, and its first receipt may have been lost. Checked
    /// and verified as [`Schedule::acked`] does a receipt, with
    /// [`Handled::verify`] *(0.12.0)*.
    pub fn acked_handled(
        &mut self,
        peer: &str,
        handled: &Handled,
        pinned_pubkey: &[u8],
        expected_new_fp: &str,
    ) -> Result<(), TlsError> {
        self.check_acknowledgement(peer, "handled message", expected_new_fp)?;
        handled.verify(peer, pinned_pubkey, expected_new_fp)?;
        self.strike(peer);
        Ok(())
    }

    /// Refuses an acknowledgement (`what`) when `peer` is not a component name
    /// or `expected_new_fp` not 64 lowercase hex characters, with
    /// [`TlsError::Params`] *(0.12.0)*; then when nothing is announced, or
    /// when `peer` is not one of the peers.
    fn check_acknowledgement(
        &self,
        peer: &str,
        what: &str,
        expected_new_fp: &str,
    ) -> Result<(), TlsError> {
        crate::canonical::require_component_name(peer, "peer")?;
        crate::canonical::require_fingerprint(expected_new_fp, "expected_new_fp")?;
        if !matches!(self.state, ChainState::Announced { .. }) {
            return Err(TlsError::ProofInvalid(format!(
                "a {what} from {peer:?} arrived, but nothing is announced — it came late or \
                 without cause; nothing was changed"
            )));
        }
        if !self.peers.contains(peer) {
            return Err(TlsError::ProofInvalid(format!(
                "a {what} from {peer:?} arrived, but {peer:?} is not one of the peers that must \
                 acknowledge; nothing was changed"
            )));
        }
        Ok(())
    }

    /// Strikes `peer` from the waiting list. Private: only a verified
    /// acknowledgement leads here.
    fn strike(&mut self, peer: &str) {
        if let ChainState::Announced { waiting_for, .. } = &mut self.state {
            waiting_for.remove(peer);
        }
    }

    /// Peers we are still waiting for. An empty list means ready to roll.
    ///
    /// This exists so the alarm can **name** who is blocking. "The rotation
    /// failed" is useless when the cause is one specific peer — the operator
    /// then looks in the wrong place, and the coupling between two connections
    /// stays invisible (§6.3b, M-33).
    pub fn waiting_for(&self) -> Vec<&str> {
        match &self.state {
            ChainState::Announced { waiting_for, .. } => {
                waiting_for.iter().map(String::as_str).collect()
            }
            ChainState::Idle { .. } => Vec::new(),
        }
    }

    /// Turns on, or off, the switch without every acknowledgement: with it on,
    /// [`Schedule::can_roll`] also says yes once [`ROLL_WITHOUT_ACKS_AFTER_S`]
    /// have passed since the pending announcement was first published, with
    /// peers still waiting, and the rate limit applies as before *(0.12.0)*.
    ///
    /// It is off unless set, and it is not saved: the program gives it at
    /// every start, as it gives the peer list. Off, a rotation that never gets
    /// every acknowledgement never switches, and the certificate in use runs
    /// on to its expiry; on, a peer that did not store the announcement no
    /// longer trusts the new certificate after the switch, and must be
    /// approved anew by an operator, as at generation 0.
    pub fn set_roll_without_acks(&mut self, on: bool) {
        self.roll_without_acks = on;
    }

    /// Can we switch certificates now?
    ///
    /// Requires **both** that everyone has acked — or, with
    /// [`Schedule::set_roll_without_acks`] on, that [`ROLL_WITHOUT_ACKS_AFTER_S`]
    /// have passed since the pending announcement was first published
    /// *(0.12.0)* — **and** that the rate limit is respected. The time since
    /// the announcement saturates, as in [`Schedule::alarm`]. The rate limit
    /// stands regardless of what triggered the rotation: it caps any vector
    /// that amounts to forcing rotations (§6.7c, M-22).
    pub fn can_roll(&self, now: i64) -> bool {
        let ready = match &self.state {
            ChainState::Announced {
                waiting_for,
                first_announced,
            } => {
                waiting_for.is_empty()
                    || (self.roll_without_acks
                        && now.saturating_sub(*first_announced) >= ROLL_WITHOUT_ACKS_AFTER_S)
            }
            ChainState::Idle { .. } => false,
        };
        ready && self.rate_limit_ok(now)
    }

    /// Has enough time passed since the previous actual rotation?
    ///
    /// The answer is right for any `now` and any stored time: the difference
    /// saturates, and a saturated difference lies on the right side of the
    /// 24 hours *(0.12.0)*.
    pub fn rate_limit_ok(&self, now: i64) -> bool {
        match self.last_rolled {
            None => true,
            Some(t) => now.saturating_sub(t) >= MIN_BETWEEN_ROLLS_S,
        }
    }

    /// We have switched certificates. Schedules the next round.
    ///
    /// A next rotation time that does not fit in an `i64` is
    /// [`TlsError::Params`] from [`draw_roll_time`], and nothing changes
    /// *(0.12.0)*.
    pub fn rolled(&mut self, now: i64) -> Result<(), TlsError> {
        // Drawn first: if the draw fails, nothing has changed.
        let attempt_at = draw_roll_time(now)?;
        self.last_rolled = Some(now);
        self.state = ChainState::Idle { attempt_at };
        Ok(())
    }

    /// Puts the time of the last switch back after a restart, so the 24-hour
    /// cap holds across it (§6.7c, 0.10.0).
    pub(crate) fn restore_last_rolled(&mut self, at: i64) {
        self.last_rolled = Some(at);
    }

    /// The state, for logging and status.
    pub fn state(&self) -> &ChainState {
        &self.state
    }

    /// When the pending announcement was first published, if we are waiting.
    pub fn first_announced(&self) -> Option<i64> {
        match self.state {
            ChainState::Announced {
                first_announced, ..
            } => Some(first_announced),
            ChainState::Idle { .. } => None,
        }
    }
}

/// The directory in the announcer's directory that holds the announced pair
/// from announcement to switch.
const NEW_DIR: &str = "new";

impl Announcer {
    /// The file name the locked material is stored under.
    const LOCKED_FILE: &'static str = "material.locked";

    /// The previous generation's key, locked — when the announcer has a password.
    const PREVIOUS_LOCKED_FILE: &'static str = "previous-key.locked";
    /// The previous generation's key in cleartext — without a password, the
    /// same choice [`Announcer::save`] makes for the material itself.
    const PREVIOUS_CLEARTEXT_FILE: &'static str = "previous-key.json";

    /// Write the material — **locked if we have a password**.
    ///
    /// Without a password we fall back to `save_pem`, i.e. cleartext. That is
    /// not a shortcut: it is the mode 1 path, where the operator owns the file.
    /// But the choice is made in one place, not spread across the call sites.
    ///
    /// `dir` must be there: a directory that vanished while it was in use is
    /// [`TlsError::Io`] naming it, and nothing is created *(0.12.0)*.
    fn save(&self, m: &TlsMaterial, dir: &std::path::Path) -> Result<(), TlsError> {
        let Some(pw) = &self.password else {
            return m.save_pair(dir, crate::material::Setup::DirMustExist);
        };
        // Built and locked in memory, then written once *(0.11.0)*. The key is
        // never on disk in cleartext — up to 0.10 it went through a staging
        // directory, `.tmp-material`, where a crash could leave it.
        let (cert, key) = m.pem_pair()?;
        // The key PEM and the combined cleartext stay in locked memory until
        // `lock` has produced the blob: the cleartext is built in place there,
        // straight from the key where it lies *(0.12.0)*. The layout is the
        // one `load` splits: the chain, a newline, the key.
        let path = dir.join(Self::LOCKED_FILE);
        let combined =
            key.expose(|k| crate::secret::joined("a private key", &[&cert, b"\n", k]))?;
        let locked = crate::lockbox::lock_secret(pw, &combined)?;
        files::write(
            &path,
            "the locked file",
            crate::lockbox::MAX_FILE_LEN,
            &locked,
            0o600,
        )
    }

    /// Removes a staging directory up to 0.10 could leave behind with a
    /// cleartext key in it, if a crash came between writing and deleting it
    /// *(0.11.0)*, and adds what was done to `repaired`. "Not there" is fine;
    /// anything else is an error, because a key we could not remove is one the
    /// operator must know about.
    fn remove_old_staging(
        dir: &std::path::Path,
        repaired: &mut Vec<String>,
    ) -> Result<(), TlsError> {
        let staging = dir.join(".tmp-material");
        if files::remove_dir(
            &staging,
            "it may hold a private key in cleartext, and an operator must remove it",
        )? {
            repaired.push(format!(
                "removed {}, a staging directory nettls does not use, which may hold a private \
                 key in cleartext: nothing depends on it",
                staging.display()
            ));
        }
        Ok(())
    }

    /// Settles at start what an interrupted write left in the directory and
    /// in `new/` *(0.12.0)*, and adds what was done to
    /// [`Announcer::repaired`]: the old staging directory is removed, the temp
    /// file of each single file is removed, and the pair `cert.pem` + `key.pem`
    /// is settled by the rule of [`CertSource::auto`], with or without a
    /// password. A `new/` that is not a real directory is an error, found
    /// before anything in it is touched.
    fn settle_at_start(&mut self) -> Result<(), TlsError> {
        let repaired = &mut self.repaired;
        // A cleartext key a crash under 0.10 or earlier left behind goes
        // first, before anything is read (0.11.0).
        Self::remove_old_staging(&self.dir, repaired)?;
        let new_dir = self.dir.join(NEW_DIR);
        let has_new = files::exists_dir(&new_dir)?;
        if has_new {
            Self::remove_old_staging(&new_dir, repaired)?;
        }
        // `previous-key.locked` and `previous-key.json` share the temp file;
        // the one this setup writes is named.
        let previous = self.dir.join(if self.password.is_some() {
            Self::PREVIOUS_LOCKED_FILE
        } else {
            Self::PREVIOUS_CLEARTEXT_FILE
        });
        for target in [
            self.dir.join(Self::LOCKED_FILE),
            previous,
            self.dir.join(PENDING_FILE),
        ] {
            files::settle_temp(&target, repaired)?;
        }
        crate::material::settle_interrupted_save(&self.dir, repaired)?;
        if has_new {
            files::settle_temp(&new_dir.join(Self::LOCKED_FILE), repaired)?;
            crate::material::settle_interrupted_save(&new_dir, repaired)?;
        }
        Ok(())
    }

    /// Read the material back, locked or not.
    ///
    /// What an interrupted save left was settled at start, by
    /// [`Announcer::settle_at_start`], and is settled before every save. With
    /// a password, a `material.locked` longer than
    /// [`lockbox::unlock`](crate::lockbox::unlock)
    /// takes is refused with [`TlsError::Io`] before it is read *(0.12.0)*.
    /// Each file must be a regular file of nettls' own; one that is missing is
    /// [`TlsError::Io`] naming it, and an error about the content names the
    /// file it was read from *(0.12.0)*.
    fn load(&self, dir: &std::path::Path) -> Result<TlsMaterial, TlsError> {
        let Some(pw) = &self.password else {
            return crate::material::load_own_pair(dir)?
                .ok_or_else(|| files::missing(&dir.join(crate::material::CERT_FILE)));
        };
        let path = dir.join(Self::LOCKED_FILE);
        let file = files::read(
            &path,
            "the locked file",
            crate::lockbox::MAX_FILE_LEN,
            Whose::Own,
        )?
        .ok_or_else(|| files::missing(&path))?;
        let out = crate::lockbox::unlock(pw, &file).map_err(|e| files::in_file(e, &path))?;
        out.expose(|b| {
            // Split on the raw bytes where they lie in locked memory, so the
            // PEM is not copied to be split *(0.12.0)*. The PEM reader that
            // parses the key copies its base64 into ordinary memory, as
            // `secret.rs` says. The origin is the one `TlsMaterial::load`
            // gives PEM from memory.
            const MARKER: &[u8] = b"-----BEGIN PRIVATE KEY-----";
            let key_start = b
                .windows(MARKER.len())
                .position(|w| w == MARKER)
                .ok_or_else(|| {
                    TlsError::Pem("no private key found in the locked material".into())
                })?;
            TlsMaterial::from_pem(
                &b[..key_start],
                &b[key_start..],
                crate::material::CertOrigin::Pem,
            )
        })
        .map_err(|e| files::in_file(e, &path))
    }

    /// The path the `previous` key is stored under. The name follows from whether we lock.
    ///
    /// Two names and not one, because cleartext content in a file called
    /// `.locked` is a lie — and because a name that does not match the setup
    /// then becomes a **visible** error instead of an attempt to guess the format.
    fn previous_path(&self) -> std::path::PathBuf {
        self.dir.join(if self.password.is_some() {
            Self::PREVIOUS_LOCKED_FILE
        } else {
            Self::PREVIOUS_CLEARTEXT_FILE
        })
    }

    /// Persist the **previous generation's key** — the one announcements are
    /// signed with — and its certificate.
    ///
    /// Only `previous`'s key is stored here; `current`'s lives in the material
    /// (`material.locked` / `cert.pem`+`key.pem`). The file also names the
    /// `current` it belongs to and when the pair came about, so a start can
    /// check the two files against each other (§6.11 N-4) and keep the 24-hour
    /// cap (§6.7c) *(0.10.0)*.
    ///
    /// It is called at a switch, so there is always a previous key: the branch
    /// for "none yet" that removed the file and ignored a failure is gone
    /// *(0.11.0)*.
    ///
    /// `previous` is the current generation, the one the switch retires. The
    /// file carries its certificate too, as `cert_pem`, one CERTIFICATE block
    /// *(0.12.0)*: the certificate the announcer holds beside the key, when it
    /// loaded or made that pair itself. When the current generation is the
    /// anchor as the program handed it in, the certificate the resolver serves
    /// is taken by [`Announcer::anchor_certificate`] when it passes the check
    /// a start makes of the file, and otherwise the file is written without
    /// `cert_pem`; the next switch writes it with the certificate.
    fn save_previous(
        &self,
        previous: &(String, krypto::SecretBuf),
        current: &str,
        rolled_at: i64,
    ) -> Result<(), TlsError> {
        let path = self.previous_path();
        let (fp, pkcs8) = previous;
        let held = self
            .current_cert_pem
            .read()
            .map_err(|_| TlsError::poisoned("the certificate lock"))?
            .clone();
        let cert_pem = match held {
            Some(pem) => Some(pem),
            None => self.anchor_certificate(fp, pkcs8)?,
        };
        // The key is serialized from where it lies in locked memory, straight
        // into a locked buffer of the length of the JSON, counted first
        // *(0.12.0)*.
        let secret = pkcs8.expose(|key| {
            json_in_locked_memory(
                "the previous key",
                &PreviousToDisk {
                    fingerprint: fp,
                    pkcs8: key,
                    current: Some(current),
                    rolled_at: Some(rolled_at),
                    cert_pem: cert_pem.as_deref(),
                },
            )
        })?;

        const WHAT: &str = "the previous-key file";
        match &self.password {
            Some(pw) => {
                let out = crate::lockbox::lock_secret(pw, &secret)?;
                files::write(&path, WHAT, crate::lockbox::MAX_FILE_LEN, &out, 0o600)
            }
            // Written straight from locked memory, with no copy beside it.
            None => secret.expose(|b| files::write(&path, WHAT, MAX_STATE_FILE_LEN, b, 0o600)),
        }
    }

    /// For the anchor as the program handed it in, whose certificate the
    /// announcer does not hold: the certificate the resolver serves, as PEM,
    /// when it is the certificate of the generation `fingerprint` whose key is
    /// `pkcs8`, by [`check_previous_certificate`]; `None` when it is not
    /// *(0.12.0)*. An error that is not about the certificate or the key, such
    /// as memory that cannot be had, is returned as it is.
    fn anchor_certificate(
        &self,
        fingerprint: &str,
        pkcs8: &krypto::SecretBuf,
    ) -> Result<Option<String>, TlsError> {
        let der = self.resolver.certificate_der()?;
        let pem = String::from_utf8(crate::pem::encode("CERTIFICATE", &der)?)
            .map_err(|e| TlsError::Pem(e.to_string()))?;
        match check_previous_certificate(&pem, fingerprint, pkcs8) {
            Ok(()) => Ok(Some(pem)),
            Err(TlsError::Proof(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Restore the chain `(previous, current)` after a restart. Called by
    /// [`Announcer::new`].
    ///
    /// `Announcer::new` receives the material the caller *has* — and after a
    /// rotation that is only generation 0, because the keys from generation 1
    /// onwards are created and owned by the crate. Without this the instance
    /// is left with `previous = None`, and the next double-signed announcement
    /// can be neither signed nor verified.
    ///
    /// The restored certificate is also put into the resolver *(0.12.0)*: the
    /// caller could only build the resolver from the anchor, and the server
    /// must present what the chain says is current.
    ///
    /// A switch that stopped after it wrote the previous-key file and before
    /// it wrote the material is finished here by
    /// [`Announcer::finish_switch`] *(0.12.0)*. It is recognised when the
    /// previous-key file names as previous the material in the directory, or
    /// the anchor when the directory holds no material, and the promise
    /// announces the certificate the file names as current, another one than
    /// the previous. When the rest fits and the promise cannot be read, the
    /// error of that read is returned, naming the promise file *(0.12.0)*. A
    /// state that is not recognised is treated as before.
    ///
    /// Without a password, a `material.locked` in the directory refuses the
    /// start before the material is loaded, by
    /// [`Announcer::refuse_locked_without_password`] *(0.12.0)*.
    ///
    /// Returns `true` if a chain was restored, `false` if there is no
    /// previous-key file: we have never rolled, or the file is missing, and
    /// [`Announcer::restore_without_previous`] then reads the directory
    /// *(0.12.0)*.
    ///
    /// # Fail-closed
    ///
    /// A chain that **exists but cannot be opened or parsed** is an error —
    /// not an absence. The two must not be treated alike: that would give a
    /// corrupt or tampered file exactly the silent state this call exists to
    /// prevent.
    ///
    /// The `fingerprint` and `current` in the previous-key file must each be
    /// 64 lowercase hex characters, by
    /// [`canonical::require_fingerprint`](crate::canonical::require_fingerprint),
    /// and its `pkcs8` a private key krypto can sign with, of either kind: an
    /// ECDSA P-256 key, or an ML-DSA-65 key in the seed form. The file has no
    /// field for the kind; it is read from the key itself *(0.12.0)*. When the
    /// file carries `cert_pem`, the certificate of the previous generation,
    /// the key is then checked against it by [`check_previous_certificate`],
    /// the same check for every kind; a file without it is read without that
    /// check *(0.12.0)*. Any of these faults is
    /// [`TlsError::Proof`], with the file's path in the text, refused before
    /// the material in the directory is loaded or written; only what
    /// [`Announcer::settle_at_start`] settled may have changed before, and the
    /// error says what that was *(0.12.0)*.
    fn restore_material(&mut self) -> Result<bool, TlsError> {
        let Some(mut read_back) = self.read_previous()? else {
            return Ok(false);
        };
        let path = self.previous_path();
        let (Some(c), Some(at)) = (read_back.current.as_deref(), read_back.rolled_at) else {
            let missing = match (read_back.current.is_some(), read_back.rolled_at.is_some()) {
                (false, true) => "does not say which certificate it belongs to",
                (true, false) => "does not say when the pair came about",
                _ => "says neither which certificate it belongs to nor when the pair came about",
            };
            return Err(TlsError::Proof(format!(
                "the previous key in {} {missing}. Both are required; files written before \
                 0.10.0 have neither. The chain cannot be checked, and it cannot be used",
                path.display()
            )));
        };
        // The previous key signs the next announcement, so its fingerprint
        // and its key are checked here, before the material in the directory
        // is loaded or written *(0.12.0)*. So is `current`, which
        // the errors below show *(0.12.0)*.
        crate::canonical::require_fingerprint(&read_back.fingerprint, "`fingerprint`").map_err(
            |e| match e {
                TlsError::Params(reason) => previous_unusable(&path, &reason),
                other => other,
            },
        )?;
        crate::canonical::require_fingerprint(c, "`current`").map_err(|e| match e {
            TlsError::Params(reason) => previous_unusable(&path, &reason),
            other => other,
        })?;
        // `hold` zeroizes the deserialized Vec as it moves it into the lock.
        let previous_key = crate::secret::hold(std::mem::take(&mut *read_back.pkcs8))?;
        require_signing_key(&previous_key, "`pkcs8`").map_err(|r| previous_unusable(&path, &r))?;
        // The same check of the key against its certificate for every kind,
        // when the file carries the certificate (0.12.0).
        if let Some(cert_pem) = read_back.cert_pem.as_deref() {
            check_previous_certificate(cert_pem, &read_back.fingerprint, &previous_key).map_err(
                |e| match e {
                    TlsError::Proof(reason) => previous_unusable(&path, &reason),
                    other => other,
                },
            )?;
        }

        // `current` is derived from the material actually on disk — that is
        // the single truth about what we are running now. A switch that
        // stopped before it wrote the material is finished first, and what it
        // wrote is checked below as any material is.
        self.refuse_locked_without_password()?;
        let (material, current_fp) = match self.load(&self.dir) {
            Ok(m) => {
                let fp = to_hex(
                    "the certificate fingerprint",
                    &krypto::sha256(m.leaf_der()?),
                )?;
                if self.switch_stopped(&read_back.fingerprint, &fp, c)? {
                    let finished = self.finish_switch(&read_back.fingerprint, c)?;
                    self.repaired.push(self.finished_text(c));
                    finished
                } else {
                    (m, fp)
                }
            }
            // Before the first switch there is no material, and the anchor is
            // what a stopped switch would have left in its place.
            Err(e) => {
                let anchor = self
                    .material
                    .read()
                    .map_err(|_| TlsError::poisoned("the material lock"))?
                    .current
                    .0
                    .clone();
                if !(self.no_material()?
                    && self.switch_stopped(&read_back.fingerprint, &anchor, c)?)
                {
                    return Err(e);
                }
                let finished = self.finish_switch(&read_back.fingerprint, c)?;
                self.repaired.push(self.finished_text(c));
                finished
            }
        };
        let der = material.leaf_der()?.to_vec();
        let current_pkcs8 = crate::pkcs8::pkcs8_p256(material.key_der(), &der)?;
        let current_cert_pem = certificate_pem(&material)?;

        if same_fingerprint(&read_back.fingerprint, &current_fp) {
            return Err(TlsError::Io {
                path: Some(path.clone()),
                detail: format!(
                    "previous and current have the same fingerprint ({current_fp}). The state on \
                     disk is inconsistent, and the chain cannot be used"
                ),
            });
        }
        // §6.11 N-4. The previous key must belong to the `current` on disk.
        if !same_fingerprint(c, &current_fp) {
            return Err(TlsError::Io {
                path: Some(path.clone()),
                detail: format!(
                    "the previous key in {} belongs to {c}, but the material in {} is \
                     {current_fp}. The two do not match, and the chain cannot be used",
                    path.display(),
                    self.dir.display()
                ),
            });
        }
        // The server must present what the chain says is current. At a
        // rotation the switch does this; after a restart the resolver holds
        // what the caller built it from, which is the anchor.
        self.resolver.swap(&material)?;
        self.schedule
            .write()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?
            .restore_last_rolled(at);

        *self
            .material
            .write()
            .map_err(|_| TlsError::poisoned("the material lock"))? = OwnMaterial {
            previous: Some((std::mem::take(&mut read_back.fingerprint), previous_key)),
            current: (current_fp, current_pkcs8),
        };
        *self
            .current_cert_pem
            .get_mut()
            .map_err(|_| TlsError::poisoned("the certificate lock"))? = Some(current_cert_pem);
        Ok(true)
    }

    /// The start when there is no previous-key file *(0.12.0)*. Called by
    /// [`Announcer::new`] when [`Announcer::restore_material`] found none.
    ///
    /// With no material in the directory, or the anchor's own, the anchor
    /// stays current, and the answer is `false`. Material of another
    /// certificate is the one in use: it becomes current, with no previous,
    /// and is put into the resolver, and the answer is `true`. The 24-hour cap
    /// is not restored, since the time of the last switch stood in the file
    /// that is missing. Material that cannot be loaded is the load's own
    /// error. Without a password, a `material.locked` in the directory
    /// refuses the start first, by
    /// [`Announcer::refuse_locked_without_password`] *(0.12.0)*.
    fn restore_without_previous(&self) -> Result<bool, TlsError> {
        self.refuse_locked_without_password()?;
        if self.no_material()? {
            return Ok(false);
        }
        let material = self.load(&self.dir)?;
        let der = material.leaf_der()?.to_vec();
        let fp = to_hex("the certificate fingerprint", &krypto::sha256(&der))?;
        let anchor = self
            .material
            .read()
            .map_err(|_| TlsError::poisoned("the material lock"))?
            .current
            .0
            .clone();
        if same_fingerprint(&fp, &anchor) {
            return Ok(false);
        }
        let pkcs8 = crate::pkcs8::pkcs8_p256(material.key_der(), &der)?;
        let cert_pem = certificate_pem(&material)?;
        self.resolver.swap(&material)?;
        *self
            .material
            .write()
            .map_err(|_| TlsError::poisoned("the material lock"))? = OwnMaterial {
            previous: None,
            current: (fp, pkcs8),
        };
        *self
            .current_cert_pem
            .write()
            .map_err(|_| TlsError::poisoned("the certificate lock"))? = Some(cert_pem);
        Ok(true)
    }

    /// Whether the previous key is missing and the announcer cannot rotate
    /// *(0.12.0)*: the start took the material in the directory as current
    /// without a previous, no switch has given the announcer one since, and
    /// no rotation is pending. A pending rotation was announced with the
    /// previous key, and its switch gives the announcer a previous again.
    fn previous_key_missing(&self) -> Result<bool, TlsError> {
        if !self.adopted_without_previous || self.pending()?.is_some() {
            return Ok(false);
        }
        Ok(self
            .material
            .read()
            .map_err(|_| TlsError::poisoned("the material lock"))?
            .previous
            .is_none())
    }

    /// Reads the previous-key file. `None` when there is none.
    ///
    /// The file is checked against its bound before it is read, with
    /// [`TlsError::Io`] *(0.12.0)*: `previous-key.locked` against the longest
    /// file [`lockbox::unlock`](crate::lockbox::unlock) takes, and
    /// `previous-key.json` against [`MAX_STATE_FILE_LEN`]. `previous-key.json`
    /// is read into locked memory *(0.12.0)*.
    fn read_previous(&self) -> Result<Option<PreviousOnDisk>, TlsError> {
        let path = self.previous_path();
        let cleartext = match &self.password {
            Some(pw) => files::read(
                &path,
                "the previous-key file",
                crate::lockbox::MAX_FILE_LEN,
                Whose::Own,
            )?
            .map(|raw| crate::lockbox::unlock(pw, &raw).map_err(|e| files::in_file(e, &path)))
            .transpose()?,
            None => files::read_secret(
                &path,
                "the previous-key file",
                MAX_STATE_FILE_LEN,
                Whose::Own,
            )?,
        };
        let cleartext = match cleartext {
            Some(c) => c,
            None => {
                // If the OTHER form is there, the setup has changed under our
                // feet — a password added or removed. Then the chain is
                // unreadable, and that must be said out loud.
                let other_form = self.dir.join(if self.password.is_some() {
                    Self::PREVIOUS_CLEARTEXT_FILE
                } else {
                    Self::PREVIOUS_LOCKED_FILE
                });
                if files::exists(&other_form)? {
                    return Err(TlsError::Io {
                        path: Some(other_form.clone()),
                        detail: format!(
                            "the previous key is stored as {} but the announcer is configured \
                             {}. The password setup has changed since it was saved, and it cannot \
                             be read. An operator must set the password setup back to what it \
                             was, or start the announcer over with an empty directory and a new \
                             anchor",
                            other_form.display(),
                            if self.password.is_some() {
                                "WITH a password"
                            } else {
                                "WITHOUT a password"
                            }
                        ),
                    });
                }
                return Ok(None);
            }
        };
        let read_back: PreviousOnDisk =
            cleartext
                .expose(|b| serde_json::from_slice(b))
                .map_err(|e| {
                    if e.to_string().starts_with(PKCS8_NO_MEMORY) {
                        return TlsError::Io {
                            path: Some(path.clone()),
                            detail: format!(
                                "the memory for the key in it, {MAX_STATE_FILE_LEN} bytes, could \
                                 not be reserved; the key was not taken from it"
                            ),
                        };
                    }
                    TlsError::Proof(format!(
                        "the previous key in {} could not be parsed: {}. It cannot be used. An \
                         operator must put a good copy of the file back, or start the announcer \
                         over with an empty directory and a new anchor",
                        path.display(),
                        json_fault(&e)
                    ))
                })?;
        Ok(Some(read_back))
    }

    /// Loads the pair in `new/` and checks it before it is installed: its
    /// certificate must be `announced_fp`, the one that was announced, and
    /// valid by the system clock, by [`require_valid_at`]. Returns the pair and
    /// its fingerprint. A switch uses it, and so does a start that finishes a
    /// stopped switch *(0.12.0)*.
    ///
    /// `phase` says whether a running announcer or a start asks, for the text
    /// a certificate outside its dates gives *(0.12.0)*.
    fn load_announced(
        &self,
        announced_fp: &str,
        phase: Phase,
    ) -> Result<(TlsMaterial, String), TlsError> {
        let new_dir = self.dir.join(NEW_DIR);
        let fresh = self.load(&new_dir)?;
        let new_fp = to_hex(
            "the certificate fingerprint",
            &krypto::sha256(fresh.leaf_der()?),
        )?;
        // What is installed must be what was announced. The
        // material in `new/` is our own, but it is read back from disk: a
        // second `prepare`, another process on the same directory or a changed
        // file puts something else there.
        if !same_fingerprint(&new_fp, announced_fp) {
            return Err(TlsError::Io {
                path: Some(new_dir.clone()),
                detail: format!(
                    "the certificate in {} is {new_fp}, but {announced_fp} was announced. The \
                     switch is refused, and the current certificate stays; this must be cleaned \
                     up by an operator",
                    new_dir.display()
                ),
            });
        }
        // Peers check the dates against their own clocks, so a certificate
        // outside them is refused here, before anything is written. The system
        // clock is used, not the `now` a switch is given, which may be
        // simulated time.
        require_valid_at(&fresh, &new_dir, crate::material::now_unix(), phase)?;
        Ok((fresh, new_fp))
    }

    /// Whether a switch from `previous` to `current` stopped after it wrote
    /// the previous-key file and before it wrote the material: `on_disk`, the
    /// material in the directory or the anchor when there is none, is still
    /// `previous`, `current` is another certificate, and the promise announces
    /// `current`. When the first two hold, a promise that cannot
    /// be read is the error of that read, naming the promise file: the start
    /// cannot go on without it either way *(0.12.0)*.
    fn switch_stopped(
        &self,
        previous: &str,
        on_disk: &str,
        current: &str,
    ) -> Result<bool, TlsError> {
        if !same_fingerprint(previous, on_disk) || same_fingerprint(previous, current) {
            return Ok(false);
        }
        Ok(self
            .read_promise()?
            .is_some_and(|(_, k)| same_fingerprint(k.new_fingerprint(), current)))
    }

    /// Finishes a switch from `previous` to `current` that stopped after the
    /// previous-key file was written: the pair in `new/` is loaded and checked
    /// by [`Announcer::load_announced`], written as the material, and read
    /// back by [`Announcer::verify_switch`]. Each step's error is returned as
    /// the step gives it. The gate is not asked, and the previous-key file is
    /// not written again *(0.12.0)*.
    fn finish_switch(
        &self,
        previous: &str,
        current: &str,
    ) -> Result<(TlsMaterial, String), TlsError> {
        let (fresh, new_fp) = self.load_announced(current, Phase::Start)?;
        self.save(&fresh, &self.dir)?;
        self.verify_switch(&new_fp, previous)?;
        Ok((fresh, new_fp))
    }

    /// What [`Announcer::repaired`] says after a start finished the switch to
    /// `current`.
    fn finished_text(&self, current: &str) -> String {
        format!(
            "finished the switch to {current}, which stopped after {} was written and before the \
             material was: the promise in {} announces that certificate, and the pair in {} is \
             it, so the switch could only be completed",
            self.previous_path().display(),
            self.dir.join(PENDING_FILE).display(),
            self.dir.join(NEW_DIR).display()
        )
    }

    /// Whether every file [`Announcer::load`] reads the pair in `dir` from is
    /// there *(0.12.0)*. A path that is not a regular file, or cannot be looked
    /// at, is an error.
    fn pair_files_there(&self, dir: &std::path::Path) -> Result<bool, TlsError> {
        let names: &[&str] = match self.password {
            Some(_) => &[Self::LOCKED_FILE],
            None => &[crate::material::CERT_FILE, crate::material::KEY_FILE],
        };
        for name in names {
            if !files::exists(&dir.join(name))? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Refuses the start when the pair in `new/` is there in the other form
    /// than this password setup reads: `material.locked` for an announcer
    /// without a password, `cert.pem` + `key.pem` for one with a password
    /// *(0.12.0)*. The password setup has changed since it was saved; the
    /// promise stands, and nothing is changed.
    fn refuse_other_form_in_new(&self, new_dir: &std::path::Path) -> Result<(), TlsError> {
        let other: &[&str] = match self.password {
            Some(_) => &[crate::material::CERT_FILE, crate::material::KEY_FILE],
            None => &[Self::LOCKED_FILE],
        };
        for name in other {
            let path = new_dir.join(name);
            if files::exists(&path)? {
                return Err(TlsError::Io {
                    path: Some(path.clone()),
                    detail: format!(
                        "the pair the pending rotation announced is stored as {} but the \
                         announcer is configured {}. The password setup has changed since it was \
                         saved; the promise stands, and nothing was changed. An operator must set \
                         the password setup back to what it was",
                        path.display(),
                        if self.password.is_some() {
                            "WITH a password"
                        } else {
                            "WITHOUT a password"
                        }
                    ),
                });
            }
        }
        Ok(())
    }

    /// Refuses the start of an announcer without a password when
    /// `material.locked` is in its directory *(0.12.0)*. Only an announcer
    /// with a password writes that file, so the password setup has changed
    /// since it was saved; the error is [`TlsError::Io`] naming the file, and
    /// nothing is changed. A `material.locked` that is not a regular file, or
    /// cannot be looked at, is the error `files::exists` gives. An announcer
    /// with a password is not refused here.
    fn refuse_locked_without_password(&self) -> Result<(), TlsError> {
        if self.password.is_some() {
            return Ok(());
        }
        let path = self.dir.join(Self::LOCKED_FILE);
        if files::exists(&path)? {
            return Err(TlsError::Io {
                path: Some(path.clone()),
                detail: format!(
                    "the announcer's material is stored as {} but the announcer is configured \
                     WITHOUT a password. The password setup has changed since it was saved; \
                     nothing was changed. An operator must set the password setup back to what \
                     it was",
                    path.display()
                ),
            });
        }
        Ok(())
    }

    /// Whether the announcer has no material in its directory: none of the
    /// files [`Announcer::save`] writes it to is there. Until the first switch
    /// it has written none, and the anchor stands for it *(0.12.0)*. A path
    /// that is not a regular file, or cannot be looked at, is an error.
    fn no_material(&self) -> Result<bool, TlsError> {
        let names: &[&str] = match self.password {
            Some(_) => &[Self::LOCKED_FILE],
            None => &[crate::material::CERT_FILE, crate::material::KEY_FILE],
        };
        for name in names {
            if files::exists(&self.dir.join(name))? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Reads back what a switch wrote and checks it (0.10.0).
    ///
    /// When the previous-key file carries `cert_pem`, its key is checked
    /// against it by [`check_previous_certificate`], as at start; a check that
    /// does not hold is [`TlsError::Proof`] naming the file and the field
    /// *(0.12.0)*.
    fn verify_switch(&self, current: &str, previous: &str) -> Result<(), TlsError> {
        let m = self.load(&self.dir)?;
        let on_disk = to_hex(
            "the certificate fingerprint",
            &krypto::sha256(m.leaf_der()?),
        )?;
        let read_back = self.read_previous()?;
        let chain_ok = read_back.as_ref().is_some_and(|p| {
            same_fingerprint(&p.fingerprint, previous)
                && p.current
                    .as_deref()
                    .is_some_and(|c| same_fingerprint(c, current))
        });
        if let Some(mut p) = read_back
            && let Some(cert_pem) = p.cert_pem.as_deref()
        {
            let path = self.previous_path();
            // `hold` zeroizes the deserialized Vec as it moves it into the lock.
            let key = crate::secret::hold(std::mem::take(&mut *p.pkcs8))?;
            check_previous_certificate(cert_pem, &p.fingerprint, &key).map_err(|e| match e {
                TlsError::Proof(reason) => TlsError::Proof(format!(
                    "the previous-key file {} does not read back as written: {reason}; nothing \
                     has been switched",
                    path.display()
                )),
                other => other,
            })?;
        }
        if same_fingerprint(&on_disk, current) && chain_ok {
            return Ok(());
        }
        Err(TlsError::Io {
            path: Some(self.dir.clone()),
            detail: format!(
                "what was written to {} does not read back as written; nothing has been switched",
                self.dir.display()
            ),
        })
    }

    /// Removes `new/` and then the promise once the switch to `current` is
    /// done *(0.12.0)*. In that order a start always finds what is left: while
    /// the promise is there and names the current certificate, a start removes
    /// both.
    ///
    /// Returns the paths it removed, `new/` first.
    fn clean_up_switch(&self, current: &str) -> Result<Vec<std::path::PathBuf>, TlsError> {
        let promise = self.dir.join(PENDING_FILE);
        let new_dir = self.dir.join(NEW_DIR);
        let mut removed = Vec::new();
        if files::remove_dir(
            &new_dir,
            &format!(
                "the switch to {current} is done, and the next start removes it, together with {}",
                promise.display()
            ),
        )? {
            removed.push(new_dir);
        }
        if files::remove(
            &promise,
            &format!("the switch to {current} is done, and the next start removes it"),
        )? {
            removed.push(promise);
        }
        Ok(removed)
    }
}

/// The longest cleartext state file the announcer reads, `previous-key.json`
/// and `pending-rotation.json`, in bytes *(0.12.0)*.
const MAX_STATE_FILE_LEN: usize = 1024 * 1024;

/// Checks that `pkcs8` is a certificate private key krypto can sign with: an
/// ECDSA P-256 key, or an ML-DSA-65 key in the seed form, read from the key
/// itself by [`signing_key_kind`](crate::signature::signing_key_kind). When it
/// is neither, the error names `field`, says which reader was asked, and gives
/// krypto's reason, for the caller to put in its own error *(0.12.0)*.
fn require_signing_key(pkcs8: &krypto::SecretBuf, field: &str) -> Result<(), String> {
    crate::signature::signing_key_kind(pkcs8, field).map(|_| ())
}

/// The leaf certificate of `material` as PEM, one CERTIFICATE block, for the
/// announcer to hold beside the key of that pair *(0.12.0)*.
fn certificate_pem(material: &TlsMaterial) -> Result<String, TlsError> {
    String::from_utf8(crate::pem::encode("CERTIFICATE", material.leaf_der()?)?)
        .map_err(|e| TlsError::Pem(e.to_string()))
}

/// Checks `cert_pem`, the certificate of the previous generation in the
/// previous-key file, against the file's `fingerprint` and its key `pkcs8`,
/// the same way for every kind of key *(0.12.0)*, in this order: `cert_pem` is
/// one X.509 certificate, one CERTIFICATE block within
/// [`MAX_CERT_PEM_LEN`](crate::announcement::MAX_CERT_PEM_LEN) as
/// [`der_from_pem`](crate::announcement::der_from_pem) reads it, holding one
/// certificate and nothing after it; its SHA-256 fingerprint is
/// `fingerprint`; and `pkcs8` is its key, by the check every pair nettls loads
/// passes, [`TlsMaterial::require_key_of_certificate`].
///
/// A check that does not hold is [`TlsError::Proof`] whose text names the
/// field and says what did not hold, with no part of the key or of the file,
/// for the caller to put in its own error. Any other error, such as memory
/// that cannot be had, is returned as it is.
fn check_previous_certificate(
    cert_pem: &str,
    fingerprint: &str,
    pkcs8: &krypto::SecretBuf,
) -> Result<(), TlsError> {
    let der = crate::announcement::der_from_pem(cert_pem)
        .and_then(|der| {
            crate::material::read_certificate(&der)?;
            Ok(der)
        })
        .map_err(|e| match e {
            TlsError::Params(s) | TlsError::Pem(s) | TlsError::Certificate(s) => {
                TlsError::Proof(format!(
                    "`cert_pem` is not one X.509 certificate within the bounds nettls reads one \
                     in: {s}"
                ))
            }
            other => other,
        })?;
    let actual = to_hex("the certificate fingerprint", &krypto::sha256(&der))?;
    if !same_fingerprint(&actual, fingerprint) {
        return Err(TlsError::Proof(
            "the SHA-256 fingerprint of the certificate in `cert_pem` is not `fingerprint`".into(),
        ));
    }
    TlsMaterial::require_key_of_certificate(&der, pkcs8).map_err(|e| match e {
        TlsError::KeyMismatch(_) => {
            TlsError::Proof("`pkcs8` is not the key of the certificate in `cert_pem`".into())
        }
        TlsError::Certificate(_) => TlsError::Proof(
            "the certificate in `cert_pem` cannot be used as the certificate of a key pair".into(),
        ),
        TlsError::Pem(_) => {
            TlsError::Proof("`pkcs8` cannot be loaded as the key of a certificate".into())
        }
        other => other,
    })
}

/// The kind of fault in `e`, an error from reading JSON, and where it was
/// found, in fixed words *(0.12.0)*. The reader's own text quotes the value it
/// could not read, and in the previous-key file that can be key material, so
/// it is never used.
fn json_fault(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let kind = match e.classify() {
        Category::Syntax => "a syntax error",
        Category::Data => "a value of the wrong type, or an unknown or missing field",
        Category::Eof => "the content ends too early",
        Category::Io => "an I/O fault",
    };
    match (e.line(), e.column()) {
        (0, _) => kind.to_string(),
        (line, column) => format!("{kind}, at line {line} column {column}"),
    }
}

/// The [`TlsError::Proof`] for the previous-key file at `path` when a field in
/// it cannot be used, with `path` in the text; `reason` names the field and
/// what is wrong with it *(0.12.0)*.
fn previous_unusable(path: &std::path::Path, reason: &str) -> TlsError {
    TlsError::Proof(format!(
        "the previous-key file {} cannot be used: {reason}. The material was not loaded or \
         written. An operator must put a good copy of the file back, or start the announcer \
         over with an empty directory and a new anchor",
        path.display()
    ))
}

/// Who checks a certificate in `new/` against its dates: a running announcer
/// at a switch, or a start that finishes a switch which had begun
/// *(0.12.0)*. Each gets the text that is true for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// A running announcer: the switch is refused, and the next call checks
    /// again.
    Running,
    /// A start: there is no next call; the start can be tried again.
    Start,
}

/// Refuses to install `material`, the certificate read from `dir`, unless
/// `not_before <= clock <= not_after`. A certificate not valid yet and one that
/// has expired are each [`TlsError::Io`] for `dir`, with its own text, and
/// dates that cannot be read are [`TlsError::Certificate`] *(0.12.0)*. A
/// switch gives the system clock, the clock the certificate's dates come from.
/// The dates and the clock are given by [`readable_time`]. At start the text
/// says that the switch had begun, its previous-key file written, that it
/// cannot be finished now and this start changed nothing of it, and that the
/// start can be tried again when the clock is right *(0.12.0)*.
fn require_valid_at(
    material: &TlsMaterial,
    dir: &std::path::Path,
    clock: i64,
    phase: Phase,
) -> Result<(), TlsError> {
    const CAUSE: &str = "A clock that was set wrong when the certificate was made, or since, is \
                         a possible cause. The switch is refused, and the current certificate \
                         stays";
    const AT_START: &str = "The switch had begun, and its previous-key file is written; it \
                            cannot be finished now, and this start changed nothing of it. A \
                            clock that was set wrong is a possible cause; the start can be tried \
                            again when the clock is right";
    const START_OVER: &str = "start over with a new generation 0 and have an operator approve \
                              the identity anew with the peers";
    let (Some(not_before), Some(not_after)) = (material.not_before(), material.not_after()) else {
        return Err(TlsError::Certificate(format!(
            "the validity dates of the certificate in {} cannot be read. The switch is refused, \
             and the current certificate stays",
            dir.display()
        )));
    };
    if clock < not_before {
        let way_on = match phase {
            Phase::Running => format!(
                "{CAUSE}; the next call checks again. If it will not become valid in time, \
                 {START_OVER}"
            ),
            Phase::Start => {
                format!("{AT_START}. If it will not become valid in time, {START_OVER}")
            }
        };
        return Err(TlsError::Io {
            path: Some(dir.to_path_buf()),
            detail: format!(
                "the certificate in {} is not valid yet: it is valid from {}, and the system \
                 clock says {}. {way_on}",
                dir.display(),
                readable_time(not_before),
                readable_time(clock)
            ),
        });
    }
    if clock > not_after {
        let way_on = match phase {
            Phase::Running => format!("{CAUSE}. To go on, {START_OVER}"),
            Phase::Start => format!("{AT_START}. If the clock is right, {START_OVER}"),
        };
        return Err(TlsError::Io {
            path: Some(dir.to_path_buf()),
            detail: format!(
                "the certificate in {} has expired: it was valid until {}, and the system clock \
                 says {}. {way_on}",
                dir.display(),
                readable_time(not_after),
                readable_time(clock)
            ),
        });
    }
    Ok(())
}

/// The Unix time `t` as a date in UTC, with the seconds beside it:
/// `2026-12-29 14:05:09 UTC (Unix 1798553109)`. A time the `time` crate
/// cannot hold is given as `Unix <t>` alone *(0.12.0)*.
fn readable_time(t: i64) -> String {
    match time::OffsetDateTime::from_unix_timestamp(t) {
        Ok(d) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC (Unix {t})",
            d.year(),
            d.month() as u8,
            d.day(),
            d.hour(),
            d.minute(),
            d.second()
        ),
        Err(_) => format!("Unix {t}"),
    }
}

/// The previous generation's key, as it is read from disk. A JSON key the
/// type does not know is refused when the file is read *(0.12.0)*.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviousOnDisk {
    fingerprint: String,
    /// Read into one buffer, reserved once and never reallocated, and wiped
    /// when it is dropped *(0.12.0)*.
    #[serde(deserialize_with = "pkcs8_reserved_once")]
    pkcs8: Zeroizing<Vec<u8>>,
    /// The fingerprint of the `current` this `previous` belongs to. Files
    /// written before 0.10.0 do not have it, and such a file is refused at
    /// start *(0.12.0)*.
    #[serde(default)]
    current: Option<String>,
    /// When the pair came about. Files written before 0.10.0 do not have it,
    /// and such a file is refused at start *(0.12.0)*.
    #[serde(default)]
    rolled_at: Option<i64>,
    /// The certificate of the previous generation, one CERTIFICATE block,
    /// which `pkcs8` is the key of *(0.12.0)*. When it is there, every read
    /// of the file checks it by [`check_previous_certificate`]. A file
    /// without it is read without that check: one an earlier nettls wrote,
    /// and one written at the first switch away from an anchor whose
    /// certificate [`Announcer::anchor_certificate`] did not give.
    #[serde(default)]
    cert_pem: Option<String>,
}

/// The previous generation's key, as it is written to disk: the fields of
/// [`PreviousOnDisk`] in the same order, borrowed, so the key is serialized
/// from where it lies *(0.12.0)*. A `&[u8]` is written as a `Vec<u8>` is, as a
/// list of numbers. A `cert_pem` of `None` is left out *(0.12.0)*.
#[derive(serde::Serialize)]
struct PreviousToDisk<'a> {
    fingerprint: &'a str,
    pkcs8: &'a [u8],
    current: Option<&'a str>,
    rolled_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cert_pem: Option<&'a str>,
}

/// Counts the bytes written to it and keeps none: the length a serialization
/// will have.
struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `value` as JSON, written in place in locked memory *(0.12.0)*: its length
/// is counted first, with [`ByteCount`], and the JSON is then written straight
/// into a locked buffer of that length, which it must fill exactly. JSON that
/// cannot be made, or that comes out shorter or longer than counted, is
/// [`TlsError::Encode`], and what was written is wiped. A length over
/// `krypto::MAX_DATA_BYTES` is [`TlsError::Params`], and memory that cannot be
/// locked [`TlsError::LockedMemory`]. Every error names `what`.
fn json_in_locked_memory<T: serde::Serialize>(
    what: &str,
    value: &T,
) -> Result<krypto::SecretBuf, TlsError> {
    let encode = |e: serde_json::Error| TlsError::Encode(format!("{what} as JSON: {e}"));
    let mut count = ByteCount(0);
    serde_json::to_writer(&mut count, value).map_err(encode)?;
    let len = count.0;
    crate::secret::build(what, len, |out| {
        let mut rest: &mut [u8] = out;
        // A slice that is full refuses the next write, and serde gives that
        // as an I/O error: the JSON is longer than counted.
        serde_json::to_writer(&mut rest, value).map_err(|e| {
            if e.is_io() {
                TlsError::Encode(format!(
                    "{what} as JSON came out longer than the {len} bytes counted for it"
                ))
            } else {
                encode(e)
            }
        })?;
        if !rest.is_empty() {
            return Err(TlsError::Encode(format!(
                "{what} as JSON came out at {} bytes, shorter than the {len} counted for it",
                len.saturating_sub(rest.len())
            )));
        }
        Ok(())
    })
}

/// The message [`pkcs8_reserved_once`] gives serde when the memory for the key
/// cannot be reserved; `read_previous` turns it into [`TlsError::Io`] for the
/// file.
const PKCS8_NO_MEMORY: &str = "the memory for `pkcs8` could not be reserved";

/// Reads `pkcs8` of the previous-key file into one buffer reserved once at
/// [`MAX_STATE_FILE_LEN`] bytes, the bound of the file, so it never grows and
/// leaves no copy behind *(0.12.0)*. A longer list is refused.
fn pkcs8_reserved_once<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Zeroizing<Vec<u8>>, D::Error> {
    struct Bytes;
    impl<'de> serde::de::Visitor<'de> for Bytes {
        type Value = Zeroizing<Vec<u8>>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "a list of at most {MAX_STATE_FILE_LEN} bytes")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            use serde::de::Error;
            let mut out = Zeroizing::new(Vec::new());
            out.try_reserve_exact(MAX_STATE_FILE_LEN)
                .map_err(|_| A::Error::custom(PKCS8_NO_MEMORY))?;
            while let Some(b) = seq.next_element::<u8>()? {
                if out.len() == MAX_STATE_FILE_LEN {
                    return Err(A::Error::invalid_length(out.len().saturating_add(1), &self));
                }
                out.push(b);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Bytes)
}

/// An announcement we have published and are awaiting acknowledgement for.
///
/// Not `Clone` since 0.8.3: it carries a private key (`SecretBuf`), and a key
/// is copied only deliberately, never by a derive. `Debug` redacts it.
#[derive(Debug)]
pub struct Pending {
    /// The announcement itself, republished until everyone has acked or the
    /// switch is made.
    pub announcement: Announcement,
    /// The new certificate as PEM.
    pub new_cert_pem: String,
    /// The new private key, PKCS#8.
    ///
    /// **Persisted together with the announcement, before it is published**
    /// (§6.9c): the announcement contains the new certificate, so the material
    /// *must* exist when it is created — and then it should live on disk, not
    /// in the memory of a process that has just promised something binding.
    ///
    /// In locked memory (0.8.3).
    #[deprecated(note = "nettls does not use this field, and it will be removed")]
    pub new_pkcs8: krypto::SecretBuf,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peers() -> Vec<String> {
        vec!["service".into(), "portal".into()]
    }

    /// The fingerprint the tests announce.
    pub(super) const FP: &str = "aa00112233445566778899aabbccddeeff00112233445566778899aabbccddee";

    /// A receipt from `peer` to "gateway" for [`FP`], and the key pinned for
    /// `peer` that it verifies against.
    pub(super) fn receipt(peer: &str) -> (Receipt, Vec<u8>) {
        let signing_key = krypto::SecretBuf::from_vec(vec![3u8; 64]).unwrap();
        let key = krypto::sign::mldsa65_ed25519_public(&signing_key).unwrap();
        (
            Receipt::new(peer, "gateway", FP, 100, &signing_key).unwrap(),
            key,
        )
    }

    // --- the draw ------------------------------------------------------------ //

    #[test]
    fn time_lies_within_the_window() {
        for _ in 0..200 {
            let t = draw_roll_time(0).unwrap();
            assert!(
                (5 * DAY_S..=9 * DAY_S).contains(&t),
                "outside 5–9 days: {t}"
            );
        }
    }

    #[test]
    fn two_instances_provisioned_same_second_get_different_times() {
        // M-19. This is the whole reason the spread exists: `docker compose
        // up` provisions everything in the same second, and with a fixed
        // interval they would have been in lockstep forever.
        let mut distinct = std::collections::BTreeSet::new();
        for _ in 0..50 {
            distinct.insert(draw_roll_time(1_700_000_000).unwrap());
        }
        assert!(
            distinct.len() > 40,
            "the spread is too narrow — only {} distinct out of 50",
            distinct.len()
        );
    }

    #[test]
    fn a_roll_time_beyond_i64_is_a_params_error_and_rolled_changes_nothing() {
        // From here on even the earliest draw, 5 days later, is past i64::MAX.
        for issued in [i64::MAX - 5 * DAY_S + 1, i64::MAX] {
            let err = draw_roll_time(issued).unwrap_err();
            assert!(matches!(err, TlsError::Params(_)), "{err:?}");
            let text = err.to_string();
            assert!(
                text.contains(&format!(
                    "the time {issued} cannot be used to schedule the next rotation: "
                )),
                "{text}"
            );
            assert!(
                text.ends_with(" seconds later does not fit in an i64"),
                "{text}"
            );
        }
        let mut r = Schedule::new(vec!["service".to_string()], 0).unwrap();
        let err = r.rolled(i64::MAX).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert_eq!(r.state(), &ChainState::Idle { attempt_at: 0 });
        assert!(r.rate_limit_ok(0), "the time of the last switch was set");
    }

    #[test]
    fn a_roll_time_that_fits_is_given_even_at_the_edge_of_i64() {
        // Every draw from here fits: the latest lands on i64::MAX itself.
        let issued = i64::MAX - LATEST_ROLL_AFTER_S;
        for _ in 0..64 {
            let t = draw_roll_time(issued).unwrap();
            assert!(t >= issued + 5 * DAY_S, "{t}");
        }
        // From here a draw fits when it lands before the nominal 7 days, as
        // about half do; those are given, not refused.
        let issued = i64::MAX - NOMINAL_AGE_DAYS * DAY_S + 1;
        let given = (0..64).filter_map(|_| draw_roll_time(issued).ok()).count();
        assert!(given > 0, "none of 64 draws that could fit was given");
    }

    // --- the gate: everyone must ack ------------------------------------------ //

    #[test]
    fn does_not_roll_until_everyone_has_acked() {
        let mut r = Schedule::new(peers(), 100).unwrap();
        assert!(r.should_announce(100));
        r.announced(100);

        assert!(!r.can_roll(200));
        assert_eq!(r.waiting_for(), vec!["portal", "service"]);

        let (rc, key) = receipt("service");
        r.acked("service", &rc, &key, FP).unwrap();
        assert!(!r.can_roll(200), "one left");
        assert_eq!(r.waiting_for(), vec!["portal"]);

        let (rc, key) = receipt("portal");
        r.acked("portal", &rc, &key, FP).unwrap();
        assert!(r.can_roll(200));
        assert!(r.waiting_for().is_empty());
    }

    #[test]
    fn a_valid_receipt_strikes_the_name_and_an_invalid_one_does_not() {
        // 0.12.0: the state machine verifies the receipt before it strikes.
        let mut r = Schedule::new(peers(), 0).unwrap();
        let (rc, key) = receipt("service");
        // Before anything is announced a receipt has nothing to acknowledge.
        assert!(r.acked("service", &rc, &key, FP).is_err());
        r.announced(0);
        let other_key = krypto::sign::mldsa65_ed25519_public(
            &krypto::SecretBuf::from_vec(vec![9u8; 64]).unwrap(),
        )
        .unwrap();

        let err = r.acked("service", &rc, &other_key, FP).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        // A handled message is verified the same way.
        let signing_key = krypto::SecretBuf::from_vec(vec![3u8; 64]).unwrap();
        let handled = Handled::new("service", "gateway", FP, 100, &signing_key).unwrap();
        assert!(
            r.acked_handled("service", &handled, &other_key, FP)
                .is_err()
        );
        assert_eq!(r.waiting_for(), vec!["portal", "service"]);

        r.acked("service", &rc, &key, FP).unwrap();
        assert_eq!(r.waiting_for(), vec!["portal"]);
    }

    #[test]
    fn an_earlier_form_acknowledgement_strikes_a_peer_whose_key_is_held_as_ed25519() {
        // 0.12.0: the receipt and the handled message in the earlier form,
        // signed with Ed25519 alone, strike the peer whose pinned key is that
        // 32-byte key; against a 1984-byte pinned key the peer stays waiting.
        use crate::signature::{SignatureKind, ed25519_public};
        let seed = krypto::SecretBuf::from_vec(vec![3u8; 32]).unwrap();
        let ed25519_key = ed25519_public(&seed).unwrap();
        let hybrid_key = krypto::sign::mldsa65_ed25519_public(
            &krypto::SecretBuf::from_vec(vec![3u8; 64]).unwrap(),
        )
        .unwrap();
        let ed25519 = SignatureKind::Ed25519;
        let rc = Receipt::new_with("service", "gateway", FP, 100, &seed, ed25519).unwrap();
        let handled = Handled::new_with("portal", "gateway", FP, 100, &seed, ed25519).unwrap();

        let mut r = Schedule::new(peers(), 0).unwrap();
        r.announced(0);
        let err = r.acked("service", &rc, &hybrid_key, FP).unwrap_err();
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("a message weaker than the key held is not accepted"),
            "{err}"
        );
        assert_eq!(r.waiting_for(), vec!["portal", "service"]);

        r.acked("service", &rc, &ed25519_key, FP).unwrap();
        assert_eq!(r.waiting_for(), vec!["portal"]);
        r.acked_handled("portal", &handled, &ed25519_key, FP)
            .unwrap();
        assert!(r.waiting_for().is_empty());
    }

    // --- rate limit ------------------------------------------------------------ //

    #[test]
    fn at_most_one_rotation_per_day() {
        // M-22. Caps the vector that amounts to forcing rotations.
        let mut r = Schedule::new(vec!["service".to_string()], 0).unwrap();
        r.announced(0);
        let (rc, key) = receipt("service");
        r.acked("service", &rc, &key, FP).unwrap();
        assert!(r.can_roll(0));
        r.rolled(0).unwrap();

        // Even with everything else in order, the rate limit blocks.
        r.state = ChainState::Announced {
            waiting_for: BTreeSet::new(),
            first_announced: 1,
        };
        assert!(!r.can_roll(DAY_S - 1));
        assert!(r.can_roll(DAY_S));
    }

    #[test]
    fn the_rate_limit_answers_right_for_times_far_apart() {
        let mut r = Schedule::new(vec!["service".to_string()], 0).unwrap();
        r.restore_last_rolled(i64::MIN);
        assert!(r.rate_limit_ok(i64::MAX));
        r.restore_last_rolled(i64::MAX);
        assert!(!r.rate_limit_ok(i64::MIN));
    }

    // --- the cycle -------------------------------------------------------------- //

    #[test]
    fn rolling_schedules_the_next_round() {
        let mut r = Schedule::new(vec!["service".to_string()], 0).unwrap();
        r.announced(0);
        let (rc, key) = receipt("service");
        r.acked("service", &rc, &key, FP).unwrap();
        r.rolled(1_000).unwrap();

        match r.state() {
            ChainState::Idle { attempt_at } => {
                assert!((1_000 + 5 * DAY_S..=1_000 + 9 * DAY_S).contains(attempt_at));
            }
            other => panic!("expected Idle, got {other:?}"),
        }
        assert!(!r.should_announce(1_001));
    }

    #[test]
    fn announced_is_idempotent() {
        // The announcement is republished until everyone has acked (§6.8a) —
        // and that must not reset who has already answered.
        let mut r = Schedule::new(peers(), 0).unwrap();
        r.announced(0);
        let (rc, key) = receipt("service");
        r.acked("service", &rc, &key, FP).unwrap();
        r.announced(500);
        assert_eq!(
            r.waiting_for(),
            vec!["portal"],
            "the service's answer must stand"
        );
        assert_eq!(r.first_announced(), Some(0), "the time must not move");
    }

    #[test]
    fn adding_a_peer_that_has_acknowledged_leaves_it_acknowledged() {
        // 0.12.0
        let mut r = Schedule::new(peers(), 0).unwrap();
        r.announced(0);
        let (rc, key) = receipt("service");
        r.acked("service", &rc, &key, FP).unwrap();
        r.add_peer("service").unwrap();
        assert_eq!(r.waiting_for(), vec!["portal"]);
    }
}

// --------------------------------------------------------------------------- //
// Retries, alarm and countdown (§6.8a)
// --------------------------------------------------------------------------- //

/// The alarm fires when a receipt is still missing 12 hours after the pending
/// announcement was first published. Twelve hours later is likely to be within
/// a working day, so the alarm is likely to come when someone is at work or
/// soon will be.
pub const ALARM_AFTER_S: i64 = 12 * 3600;

/// The retry cadence (§6.8a): tight at first, sparser afterwards.
///
/// Tight because the most common cause is trivial — the peer restarted, the
/// network flickered — and it should cost nothing. Sparser afterwards because a
/// problem that lasts for hours is not solved by more attempts.
pub fn interval_after(elapsed_s: i64) -> i64 {
    match elapsed_s {
        s if s < 15 * 60 => 60,
        s if s < 3600 => 5 * 60,
        _ => 3600,
    }
}

/// What the operator should see about a pending rotation, or about a
/// missing previous key *(0.12.0)*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Peers we are waiting for. Empty = all is well.
    pub waiting_for: Vec<String>,
    /// Has the alarm fired? (12 hours since the announcement was first published.)
    pub alarm: bool,
    /// `expires - now` for the `expires` and `now` given to
    /// [`Schedule::status`] or [`Announcer::status`], with `expires` the
    /// running certificate's `not_after`: the seconds until the last second
    /// the certificate is accepted. The second after, internal communication
    /// actually **stops**.
    ///
    /// This is the number the countdown shows. **Not** time until the next
    /// attempt, not time until the alarm: time until the app stops working.
    /// Anything else would give a smaller number than the one that matters,
    /// and a smaller number than the one that matters is worse than none (§6.8a).
    ///
    /// With [`Schedule::set_roll_without_acks`] on, the switch comes
    /// [`ROLL_WITHOUT_ACKS_AFTER_S`] after the announcement, and a waiting peer
    /// that has not stored the new certificate stops trusting ours then, which
    /// can be before this count ends *(0.12.0)*.
    pub seconds_until_stop: i64,
    /// The previous key is missing *(0.12.0)*: the start found no previous-key
    /// file and took the certificate in its directory, another one than the
    /// anchor, as current, with no previous, no switch has given it one since,
    /// and no rotation is pending. The announcer serves it, but cannot rotate,
    /// since a new announcement needs the previous key's signature. An operator
    /// must put the previous-key file back, or start it over with an empty
    /// directory and a new anchor, before the certificate expires.
    /// [`Schedule::status`] always gives `false`.
    pub previous_key_missing: bool,
}

impl Status {
    /// The countdown as `d days hh:mm:ss`.
    pub fn countdown(&self) -> String {
        let s = self.seconds_until_stop.max(0);
        let (d, r) = (s / DAY_S, s % DAY_S);
        format!(
            "{d} days {:02}:{:02}:{:02}",
            r / 3600,
            (r % 3600) / 60,
            r % 60
        )
    }

    /// The message the operator gets. A message about a pending rotation
    /// says **who** is blocking, each peer waited for by its name as far as
    /// the rule below allows. While
    /// [`previous_key_missing`](Self::previous_key_missing) is set, the message
    /// says that instead, also with peers waiting, and begins with `ERROR:`
    /// *(0.12.0)*.
    ///
    /// `own_name` and the names in `waiting_for` are shown as they are when
    /// they are free-text names of 1 to 64 characters, by
    /// [`canonical::require_name`](crate::canonical::require_name); any other
    /// is shown by its length, as `(a name of N bytes, not shown)`. A
    /// `waiting_for` of more than 1024 names is shown by its count and names
    /// no one *(0.12.0)*.
    pub fn message(&self, own_name: &str) -> Option<String> {
        let own_name = shown_name(own_name);
        if self.previous_key_missing {
            return Some(format!(
                "ERROR: the previous key of {own_name} is missing. {own_name} serves its current \
                 certificate, but cannot rotate: a new announcement needs the signature of the \
                 previous key. An operator must put the previous-key file back, or start \
                 {own_name} over with an empty directory and a new anchor, before the \
                 certificate expires. {} until internal communication stops.",
                self.countdown()
            ));
        }
        if self.waiting_for.is_empty() {
            return None;
        }
        Some(format!(
            "{}: rotation of {own_name} is blocked — waiting for acknowledgement from {}. \
             {} until internal communication stops.",
            if self.alarm { "ERROR" } else { "Waiting" },
            shown_names(&self.waiting_for),
            self.countdown()
        ))
    }
}

/// A name as an operator message shows it: as it is when it is a free-text
/// name of 1 to 64 characters, by
/// [`canonical::require_name`](crate::canonical::require_name), the rule
/// [`Report::collect`](crate::status::Report::collect) holds a peer's name
/// to; by its length otherwise, so a long or malformed name is not repeated
/// *(0.12.0)*. The rule looks at the length in bytes before it counts
/// characters, so the cost is bounded.
fn shown_name(name: &str) -> String {
    if crate::canonical::require_name(name, "name", 64).is_ok() {
        name.to_string()
    } else {
        let unit = if name.len() == 1 { "byte" } else { "bytes" };
        format!("(a name of {} {unit}, not shown)", name.len())
    }
}

/// The names of a waiting list as a message shows them, each by
/// [`shown_name`]; more than [`MAX_PEERS`] are given by their count and not
/// named *(0.12.0)*.
fn shown_names(names: &[String]) -> String {
    if names.len() > MAX_PEERS {
        return format!(
            "{} peers, more than the {MAX_PEERS} a schedule holds, not named",
            names.len()
        );
    }
    names
        .iter()
        .map(|n| shown_name(n))
        .collect::<Vec<_>>()
        .join(", ")
}

impl Schedule {
    /// When should the announcement be republished?
    ///
    /// `None` when we are not waiting for anyone. The retries **continue after
    /// the alarm** — the alarm notifies a human, it does not end the attempt.
    /// If the peer comes back on its own, the rotation goes through without
    /// anyone having done anything (§6.8a, M-7e).
    ///
    /// The time since the first announcement saturates, which picks the right
    /// interval for any `now`. When `now` plus the interval does not fit in an
    /// `i64`, it is [`TlsError::Params`] *(0.12.0)*.
    pub fn next_retry(&self, now: i64) -> Result<Option<i64>, TlsError> {
        let ChainState::Announced {
            waiting_for,
            first_announced,
        } = &self.state
        else {
            return Ok(None);
        };
        if waiting_for.is_empty() {
            return Ok(None);
        }
        let elapsed = now.saturating_sub(*first_announced);
        let interval = interval_after(elapsed.max(0));
        match now.checked_add(interval) {
            Some(at) => Ok(Some(at)),
            None => Err(TlsError::Params(format!(
                "the time {now} cannot be used to schedule the next retry: {interval} seconds \
                 later does not fit in an i64"
            ))),
        }
    }

    /// Has the alarm fired?
    ///
    /// The answer is right for any `now` and any time of the first
    /// announcement: the difference saturates, and a saturated difference lies
    /// on the right side of the 12 hours *(0.12.0)*.
    pub fn alarm(&self, now: i64) -> bool {
        match &self.state {
            ChainState::Announced {
                waiting_for,
                first_announced,
            } => !waiting_for.is_empty() && now.saturating_sub(*first_announced) >= ALARM_AFTER_S,
            ChainState::Idle { .. } => false,
        }
    }

    /// The status the operator sees. `expires` is the running certificate's expiry.
    ///
    /// When `expires - now` does not fit in an `i64`, it is
    /// [`TlsError::Params`] *(0.12.0)*.
    ///
    /// `previous_key_missing` is always `false` here: a schedule does not know
    /// the material. [`Announcer::status`] gives the real value *(0.12.0)*.
    pub fn status(&self, now: i64, expires: i64) -> Result<Status, TlsError> {
        let seconds_until_stop = expires.checked_sub(now).ok_or_else(|| {
            TlsError::Params(format!(
                "the time {now} cannot be used for the countdown to the expiry {expires}: the \
                 seconds between them do not fit in an i64"
            ))
        })?;
        Ok(Status {
            waiting_for: self.waiting_for().into_iter().map(str::to_string).collect(),
            alarm: self.alarm(now),
            seconds_until_stop,
            previous_key_missing: false,
        })
    }
}

#[cfg(test)]
mod retry_tests {
    use super::tests::{FP, receipt};
    use super::*;

    fn r() -> Schedule {
        let mut r = Schedule::new(vec!["service".to_string(), "portal".to_string()], 0).unwrap();
        r.announced(0);
        r
    }

    #[test]
    fn cadence_is_tight_at_first_and_sparser_afterwards() {
        assert_eq!(interval_after(0), 60);
        assert_eq!(interval_after(14 * 60), 60);
        assert_eq!(interval_after(15 * 60), 5 * 60);
        assert_eq!(interval_after(59 * 60), 5 * 60);
        assert_eq!(interval_after(3600), 3600);
        assert_eq!(interval_after(50 * 3600), 3600);
    }

    #[test]
    fn alarm_fires_after_twelve_hours_not_before() {
        let r = r();
        assert!(!r.alarm(0));
        assert!(!r.alarm(ALARM_AFTER_S - 1));
        assert!(r.alarm(ALARM_AFTER_S));
    }

    #[test]
    fn retries_continue_after_the_alarm() {
        // M-7e: the alarm notifies a human, it does not end the attempt.
        let r = r();
        let after_alarm = ALARM_AFTER_S + 5 * 3600;
        assert!(r.alarm(after_alarm));
        assert_eq!(
            r.next_retry(after_alarm).unwrap(),
            Some(after_alarm + 3600),
            "the attempts must continue at hourly cadence"
        );
    }

    #[test]
    fn a_peer_that_comes_back_resolves_it_without_an_operator() {
        // M-7e, second half.
        let mut r = r();
        assert!(r.alarm(ALARM_AFTER_S));
        let (rc, key) = receipt("service");
        r.acked("service", &rc, &key, FP).unwrap();
        let (rc, key) = receipt("portal");
        r.acked("portal", &rc, &key, FP).unwrap();
        assert!(!r.alarm(ALARM_AFTER_S), "the alarm must clear on its own");
        assert!(r.next_retry(ALARM_AFTER_S).unwrap().is_none());
        assert!(r.can_roll(ALARM_AFTER_S));
    }

    #[test]
    fn countdown_runs_to_stop_not_to_next_attempt() {
        // M-7f: the number must be the time until the app stops working. A
        // smaller number than the one that matters is worse than none.
        let r = r();
        let expires = 30 * DAY_S;
        let now = 7 * DAY_S + ALARM_AFTER_S;
        let s = r.status(now, expires).unwrap();
        assert_eq!(s.seconds_until_stop, expires - now);
        assert!(s.alarm);
        // 30 - 7 days - 12 hours = 22 days and 12 hours (§6.7c).
        assert_eq!(s.countdown(), "22 days 12:00:00");
    }

    #[test]
    fn message_always_names_who_is_blocking() {
        // M-33.
        let mut r = r();
        let (rc, key) = receipt("service");
        r.acked("service", &rc, &key, FP).unwrap();
        let m = r
            .status(ALARM_AFTER_S, 30 * DAY_S)
            .unwrap()
            .message("gateway")
            .unwrap();
        assert!(m.contains("portal"), "{m}");
        assert!(m.contains("gateway"), "{m}");
        assert!(m.starts_with("ERROR"), "{m}");

        let (rc, key) = receipt("portal");
        r.acked("portal", &rc, &key, FP).unwrap();
        assert!(
            r.status(ALARM_AFTER_S, 30 * DAY_S)
                .unwrap()
                .message("gateway")
                .is_none()
        );
    }

    fn status(waiting_for: Vec<String>, previous_key_missing: bool) -> Status {
        Status {
            waiting_for,
            alarm: false,
            seconds_until_stop: DAY_S,
            previous_key_missing,
        }
    }

    #[test]
    fn the_status_message_shows_a_name_outside_the_rule_by_its_length() {
        // 0.12.0: the own name and each name waited for.
        let at_bound = "g".repeat(64);
        let m = status(vec!["Portal".into(), "por\ntal".into()], false)
            .message(&at_bound)
            .unwrap();
        assert!(
            m.starts_with(&format!(
                "Waiting: rotation of {at_bound} is blocked — waiting for acknowledgement from \
                 Portal, (a name of 7 bytes, not shown). "
            )),
            "{m}"
        );

        let shown = "(a name of 65 bytes, not shown)";
        let m = status(vec![], true).message(&"g".repeat(65)).unwrap();
        assert!(
            m.starts_with(&format!(
                "ERROR: the previous key of {shown} is missing. {shown} serves"
            )),
            "{m}"
        );
    }

    #[test]
    fn a_waiting_list_over_1024_names_is_shown_by_its_count() {
        // 0.12.0
        let names = |n: usize| (0..n).map(|i| format!("p{i}")).collect::<Vec<_>>();
        let m = status(names(MAX_PEERS), false).message("gateway").unwrap();
        assert!(m.contains("acknowledgement from p0, p1, "), "{m}");
        assert!(m.contains(", p1023. "), "{m}");

        let m = status(names(MAX_PEERS + 1), false)
            .message("gateway")
            .unwrap();
        assert!(
            m.contains(
                "acknowledgement from 1025 peers, more than the 1024 a schedule holds, not \
                 named. "
            ),
            "{m}"
        );
        assert!(!m.contains("p0"), "{m}");
    }

    #[test]
    fn a_retry_time_beyond_i64_is_a_params_error_and_not_a_panic() {
        // More than an hour since the announcement: the interval is an hour,
        // and `now` plus it is one past i64::MAX.
        let now = i64::MAX - 3599;
        let err = r().next_retry(now).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string().contains(&format!(
                "the time {now} cannot be used to schedule the next retry: 3600 seconds later \
                 does not fit in an i64"
            )),
            "{err}"
        );
    }

    #[test]
    fn the_retry_interval_is_right_when_the_time_since_the_announcement_does_not_fit() {
        let mut r = r();
        // Announced at i64::MAX, asked at i64::MIN: the time since is
        // negative, and the first interval, a minute, applies.
        r.restore_announced(vec!["service".to_string()], i64::MAX);
        assert_eq!(r.next_retry(i64::MIN).unwrap(), Some(i64::MIN + 60));
        // Announced at i64::MIN: far more than an hour has passed.
        r.restore_announced(vec!["service".to_string()], i64::MIN);
        assert_eq!(r.next_retry(i64::MAX - 3600).unwrap(), Some(i64::MAX));
    }

    #[test]
    fn the_alarm_answers_right_for_times_far_apart() {
        let mut r = r();
        r.restore_announced(vec!["service".to_string()], i64::MIN);
        assert!(r.alarm(i64::MAX));
        r.restore_announced(vec!["service".to_string()], i64::MAX);
        assert!(!r.alarm(i64::MIN));
    }
}

// --------------------------------------------------------------------------- //
// Mode (§6.2, §6.9b)
// --------------------------------------------------------------------------- //

/// Which trust mode a connection runs in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// **Pinning.** No rotation. The lifetime is the certificate's, and any
    /// change of trust requires a deliberate operator action.
    ///
    /// A fully valid choice internally too: an uploaded certificate with a
    /// 365-day lifetime gives 365 days without moving parts that can stall.
    Pinning,
    /// **Active rotation.** The app controls the lifetime — 30 days, rotation
    /// around day 7 — and switches on its own after advance notice.
    Rolling,
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Mode::Pinning => "pinning",
            Mode::Rolling => "rolling",
        })
    }
}

/// Warning threshold when a mode 1 certificate approaches expiry.
pub const MODE1_WARN_DAYS: i64 = 30;

/// Should the operator be warned that a mode 1 certificate needs handling?
///
/// **At 30 days remaining** — not at 5, and not the moment the certificate
/// falls. 30 days is enough to obtain a new one without it being urgent (§6.2, M-12).
///
/// The answer is right for any `now` and `expires`: the difference saturates,
/// and a saturated difference lies on the right side of the 30 days
/// *(0.12.0)*.
pub fn mode1_should_warn(now: i64, expires: i64) -> bool {
    expires.saturating_sub(now) <= MODE1_WARN_DAYS * DAY_S
}

/// The result of comparing our mode with the peer's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModeCheck {
    /// Both agree.
    Agree(Mode),
    /// Disagreement — an **active error** that names both sides.
    ///
    /// Traffic continues: the identity is fine, and it is only the rotation
    /// that cannot happen. But rotation is not attempted, and the operator is notified.
    Disagree {
        /// The mode we are configured with.
        ours: Mode,
        /// The mode the peer announces.
        theirs: Mode,
    },
}

/// Compare our configured mode with the one the peer **announces**.
///
/// Mode is **never negotiated** (§6.9b). A party that can *ask* for a mode can
/// ask for the weakest one — and then we have built a downgrade attack into
/// the protocol as a feature. We verify that the two agree. We never let them
/// agree on something weaker.
pub fn check_mode(ours: Mode, theirs: Mode) -> ModeCheck {
    if ours == theirs {
        ModeCheck::Agree(ours)
    } else {
        ModeCheck::Disagree { ours, theirs }
    }
}

impl ModeCheck {
    /// The message the operator gets on disagreement. Names **both** sides.
    ///
    /// `peer` is shown as it is when it is a free-text name of 1 to 64
    /// characters, by [`canonical::require_name`](crate::canonical::require_name),
    /// and by its length otherwise, as `(a name of N bytes, not shown)`
    /// *(0.12.0)*.
    pub fn message(&self, peer: &str) -> Option<String> {
        match self {
            ModeCheck::Agree(_) => None,
            ModeCheck::Disagree { ours, theirs } => {
                let peer = shown_name(peer);
                Some(format!(
                    "mode disagreement with {peer}: we stand in «{ours}», {peer} runs «{theirs}». \
                     Traffic continues, but rotation will not be attempted until both sides are set alike."
                ))
            }
        }
    }

    /// Should rotation be attempted?
    pub fn can_roll(&self) -> bool {
        matches!(self, ModeCheck::Agree(Mode::Rolling))
    }
}

#[cfg(test)]
mod mode_tests {
    use super::*;

    #[test]
    fn agreement_on_rolling_allows_rotation() {
        let s = check_mode(Mode::Rolling, Mode::Rolling);
        assert!(s.can_roll());
        assert!(s.message("gateway").is_none());
    }

    #[test]
    fn agreement_on_pinning_gives_no_rotation_and_no_error() {
        let s = check_mode(Mode::Pinning, Mode::Pinning);
        assert!(!s.can_roll());
        assert!(s.message("gateway").is_none(), "agreement is not an error");
    }

    #[test]
    fn disagreement_names_both_sides() {
        // M-24. "Mode disagreement" without saying which ones is useless.
        let s = check_mode(Mode::Rolling, Mode::Pinning);
        assert!(!s.can_roll());
        let m = s.message("gateway").unwrap();
        assert!(m.contains("rolling"), "{m}");
        assert!(m.contains("pinning"), "{m}");
        assert!(m.contains("gateway"), "{m}");
        assert!(m.contains("Traffic continues"), "{m}");
    }

    #[test]
    fn mode_cannot_be_negotiated() {
        // M-25: the function does not accept a WISH, only two configured
        // values, and it never returns a third. There is no path to agreeing
        // on something weaker than what both sides are configured with.
        for (a, b) in [
            (Mode::Rolling, Mode::Pinning),
            (Mode::Pinning, Mode::Rolling),
        ] {
            match check_mode(a, b) {
                ModeCheck::Disagree { ours, theirs } => {
                    assert_eq!(ours, a);
                    assert_eq!(theirs, b);
                }
                ModeCheck::Agree(_) => panic!("should not have agreed"),
            }
        }
    }

    #[test]
    fn mode1_warns_at_thirty_days_not_before() {
        let expires = 365 * DAY_S;
        assert!(!mode1_should_warn(expires - 31 * DAY_S, expires));
        assert!(mode1_should_warn(expires - 30 * DAY_S, expires));
        assert!(
            mode1_should_warn(expires - 1, expires),
            "and still afterwards"
        );
    }

    #[test]
    fn mode1_warning_answers_right_for_times_far_apart() {
        assert!(
            !mode1_should_warn(i64::MIN, i64::MAX),
            "the expiry is far ahead"
        );
        assert!(
            mode1_should_warn(i64::MAX, i64::MIN),
            "the expiry is long past"
        );
    }

    #[test]
    fn mode_serializes_as_agreed() {
        // The value goes on the wire in /v1/tls/identity (§6.9b) and is part
        // of the contract — it must not be able to change through a Rust rename.
        // (0.7.0 switched the wire value rullerende→rolling BEFORE first
        // adoption — a deliberate wire change, 2026-08-15.)
        assert_eq!(
            serde_json::to_string(&Mode::Rolling).unwrap(),
            "\"rolling\""
        );
        assert_eq!(
            serde_json::to_string(&Mode::Pinning).unwrap(),
            "\"pinning\""
        );
    }
}

// --------------------------------------------------------------------------- //
// The announcer: from state machine to actual rotation (§6.7, §6.9c)
// --------------------------------------------------------------------------- //

use std::sync::{Arc, RwLock};

use crate::material::TlsMaterial;
use crate::resolver::RotatingResolver;
use crate::{CertSource, SelfSignedParams};

/// The material an instance holds about **itself** during a rotation.
///
/// Up to three keys are in circulation at the same time (SPEC-nettls §6.3):
///
/// | | Why it exists |
/// |---|---|
/// | `current` | terminates TLS now |
/// | `previous` | **signs the next announcement** — without it we are back to one signature |
/// | `fresh` | announced, not yet taken into use |
///
/// **Exactly two are kept after a switch.** When `(previous, current)` becomes
/// `(current, new)`, the old `previous` is dropped: generation N-2 signs
/// nothing, and a key without a job is pure liability.
///
/// # Who owns the storage
///
/// **The crate.** Unlike the peer's state — which the consumer remembers
/// and puts back with [`Generations::restore`](crate::generations::Generations::restore)
/// — these are **your own private keys**, and they never leave the crate
/// (`SPEC-nettls` §6.11b: *"Do not store private keys. You do not get
/// them, and you are not supposed to have them"*). The consumer therefore
/// *cannot* preserve this chain, and must not be able to.
///
/// In practice this means:
///
/// - `current` lives on disk as material (`material.locked`, or
///   `cert.pem` + `key.pem` without a password).
/// - `previous` is stored by [`Announcer`] on every switch.
/// - [`Announcer::new`] restores both at startup, fail-closed (SPEC-nettls §6.11b). The
///   value given to `new` is only the **anchor** — the identity the consumer
///   shared at first boot. If a persisted chain exists, it overrides the
///   anchor; if it exists but cannot be read, construction fails loudly.
///
/// **0.8.3:** the keys are `krypto::SecretBuf` — locked memory, wiped on drop,
/// redacted in `Debug`. Build the anchor from
/// [`TlsMaterial::anchor_pkcs8`](crate::material::TlsMaterial::anchor_pkcs8),
/// which returns exactly this type.
pub struct OwnMaterial {
    /// The previous generation, kept until the first switch. `None` when the
    /// service has none, and after a start that found the previous-key file
    /// missing and served another certificate from `dir`, until the next
    /// switch *(0.12.0)*. [`Announcer::new`] checks the form of its fingerprint as it
    /// checks `current`'s, and the fingerprint and the key in the
    /// previous-key file it restores, the key against the certificate the
    /// file carries *(0.12.0)*; [`Announcer::prepare`] checks the key before
    /// it signs with it *(0.12.0)*.
    pub previous: Option<(String, krypto::SecretBuf)>,
    /// Current: fingerprint (bare hex) and PKCS#8. [`Announcer::new`] refuses a
    /// fingerprint that is not 64 lowercase hex characters *(0.12.0)*.
    /// [`Announcer::prepare`] refuses to sign with a key that is neither an
    /// ECDSA P-256 private key nor an ML-DSA-65 private key in the seed form
    /// krypto can sign with *(0.12.0)*.
    pub current: (String, krypto::SecretBuf),
}

/// The announcer: binds [`Schedule`] to [`RotatingResolver`].
///
/// This layer is the reason `schedule.rs` alone was not enough. It was a
/// correct state machine with nothing to steer — it could say "we should roll
/// now", but nothing happened.
///
/// The calls that change it, in memory or on disk ([`prepare`](Self::prepare),
/// [`acked`](Self::acked), [`acked_handled`](Self::acked_handled),
/// [`add_peer`](Self::add_peer), [`remove_peer`](Self::remove_peer),
/// [`save_pending`](Self::save_pending), [`roll_if_ready`](Self::roll_if_ready),
/// [`roll_if_ready_gated`](Self::roll_if_ready_gated) and
/// [`follow_newer_kind`](Self::follow_newer_kind)), run one at a time, so one
/// `Announcer` may be shared between threads *(0.12.0)*.
///
/// One announcer per directory *(0.12.0)*: an `Announcer` holds its directory,
/// with a lock on the directory itself, for as long as it lives, and a second
/// one on the same directory, in this process or another, is refused. The
/// hold ends when the `Announcer` is dropped, or when the process ends.
pub struct Announcer {
    name: String,
    dir: std::path::PathBuf,
    /// The password the key material is locked with at rest (§8.4).
    ///
    /// `None` means **cleartext on disk**. That is legitimate — mode 1 with an
    /// operator-uploaded certificate is a normal way of running, and there the
    /// operator owns the file — but it is a **choice**, and it must be visible as one.
    ///
    /// With §6 the stakes are higher than before: the rotation has up to three
    /// keys in circulation, and the `new/` directory holds an **unused** key
    /// from announcement to switch. It sits there waiting.
    password: Option<krypto::SecretString>,
    params: SelfSignedParams,
    resolver: Arc<RotatingResolver>,
    material: Arc<RwLock<OwnMaterial>>,
    /// The certificate of the current generation, as PEM, when the announcer
    /// loaded or made that pair itself: the pair in `dir` at start, or the
    /// new pair at a switch *(0.12.0)*. `None` while the current generation is
    /// the anchor as the program handed it in. The next switch writes it into
    /// the previous-key file beside the key.
    current_cert_pem: RwLock<Option<String>>,
    schedule: Arc<RwLock<Schedule>>,
    /// The announcement awaiting acknowledgement, with its key material.
    pending: Arc<RwLock<Option<Pending>>>,
    /// What the start repaired in the directory, one sentence each
    /// *(0.12.0)*. Read through [`Announcer::repaired`].
    repaired: Vec<String>,
    /// Whether the start found no previous-key file and took the material in
    /// `dir`, another certificate than the anchor, as current *(0.12.0)*.
    /// Read through [`Announcer::previous_key_missing`].
    adopted_without_previous: bool,
    /// Whether the announcer's directory has been there for it: at start,
    /// when a later call found it and took the hold, or since its first save
    /// made it *(0.12.0)*. Only that first save creates the directory.
    dir_set_up: AtomicBool,
    /// Held for the whole of every call that reads and then changes the
    /// announcer's state, in memory or on disk, so that such calls run one at
    /// a time *(0.12.0)*. Taken once, at the public entry, through
    /// [`Announcer::one_at_a_time`]; nothing called under it takes it again.
    operation: Mutex<()>,
    /// The hold on `dir`, so that no other announcer, in this process or
    /// another, uses it while this one lives *(0.12.0)*. `None` until it has
    /// been tried: at start when `dir` is there, otherwise by the first call
    /// that finds `dir` there, or when the first save sets `dir` up.
    /// `Some(None)` when locking is not supported. It is tried once, never
    /// again.
    hold: Mutex<Option<Option<files::DirHold>>>,
    /// The process the announcer was made in. A forked copy of the process
    /// shares the hold, and must not use the announcer *(0.12.0)*.
    pid: u32,
}

impl Announcer {
    /// Build the announcer — **load-or-init, fail-closed** (SPEC-nettls §6.11b).
    ///
    /// `anchor` is the identity the consumer *shares with* the crate at first
    /// boot: generation 0, the operator-approved material. It is only ever
    /// used as the starting point. From generation 1 onwards the keys are
    /// created and owned by the crate and never leave it — so if a persisted
    /// chain exists on disk, it **overrides** the anchor, and the anchor is
    /// just the identity from the first boot.
    ///
    /// Four outcomes, in order:
    ///
    /// 1. A chain exists on disk → it is loaded, validated and used, and its
    ///    current certificate is put into the resolver *(0.12.0)*, so the
    ///    resolver can be built from the anchor at every start.
    /// 2. A chain exists but cannot be opened or parsed → **error** (N-2): a
    ///    chain that exists but cannot be read is a fault, not an absence. A
    ///    previous-key file whose fingerprint, `current` field or key cannot
    ///    be used is refused too, with [`TlsError::Proof`] naming the file,
    ///    before the material in `dir` is loaded or written; what the start
    ///    settled before, it says in the error *(0.12.0)*. So is one that
    ///    carries the certificate of the previous generation, `cert_pem`, when
    ///    the certificate is not one X.509 certificate, its fingerprint is not
    ///    the file's `fingerprint`, or the key is not its key: one check for
    ///    every kind of key *(0.12.0)*.
    /// 3. The previous-key file is missing, and `dir` holds the material of
    ///    another certificate than the anchor → that certificate becomes
    ///    current, with no previous, and is put into the resolver; material
    ///    that cannot be loaded is the load's own error *(0.12.0)*. The
    ///    announcer serves it. Unless a rotation is pending, it cannot
    ///    rotate, and says so: [`Status::previous_key_missing`] is `true` and
    ///    [`prepare`](Self::prepare) refuses. The 24-hour cap is not restored.
    /// 4. Nothing on disk, or only the anchor's own material → taken as a
    ///    first boot; `anchor` becomes generation 0.
    ///
    /// A pending, announced-but-not-switched rotation (M-26) is restored the
    /// same way. It waits for every peer `schedule` holds that does not count
    /// as answered, a peer added to the list after the announcement included;
    /// a promise file that does not name who counts as answered is read by
    /// its waiting list *(0.12.0)*. So you get a correct `Announcer`, one that
    /// serves its current certificate and, when it cannot rotate, says so in its status
    /// (outcome 3), or an error you must handle. (This used to be two
    /// separate calls the consumer had to remember — the trap SPEC-nettls
    /// §6.11b exists to remove.) What cannot be told from a first boot says
    /// nothing: an emptied directory, and a lost previous-key file when the
    /// anchor you pass is the pair the announcer itself wrote in `dir`, as
    /// when a program loads its anchor from those files. Keep the anchor
    /// apart from the announcer's directory *(0.12.0)*.
    ///
    /// A switch that stopped after it wrote the previous-key file and before
    /// it wrote the material is finished *(0.12.0)*: when that file names as
    /// previous the material in `dir`, or the anchor when `dir` holds none,
    /// and the promise announces the certificate the file names as current,
    /// `new/` is checked as the switch checks it, written and read back. The
    /// gate is not asked. When the rest of this fits, the file names as
    /// current another certificate than the previous, and the promise cannot
    /// be read, the start fails with the error of that read, naming the
    /// promise file *(0.12.0)*.
    ///
    /// An announcer without a password that finds `material.locked` in `dir`
    /// is refused with [`TlsError::Io`] naming that file, and nothing is
    /// changed *(0.12.0)*: only an announcer with a password writes it, so the
    /// password setup has changed since it was saved.
    ///
    /// Before anything is read, what an interrupted write left in `dir` and
    /// `new/` is settled *(0.12.0)*: temp files are removed, and `cert.tmp`
    /// and `key.tmp` are settled by the rule of [`CertSource::auto`]. The
    /// files the announcer keeps are nettls' own: `material.locked`,
    /// `cert.pem` and `key.pem`, the previous-key file and
    /// `pending-rotation.json` in `dir`, the pair in `new/`, and their temp
    /// files; and `new/` itself. A symbolic link, or anything else that is not
    /// a regular file, or for `new/` a real directory, is [`TlsError::Io`]
    /// naming it. What the start repaired is listed by
    /// [`repaired`](Self::repaired); when the start fails after repairing
    /// something, the error says what *(0.12.0)*. At the end of a start that
    /// succeeds, what nettls writes in a `new/` that no promise names is
    /// removed, with `new/` itself when nothing else is in it, and listed: it
    /// was never announced, or its switch is already done. A removal that
    /// fails is listed too, and does not stop the start *(0.12.0)*.
    ///
    /// The announcer holds `dir` for as long as it lives: an exclusive lock on
    /// the directory, taken here before anything in it is settled or read,
    /// or, when `dir` is not there yet, by the first [`prepare`](Self::prepare)
    /// when it sets `dir` up, before anything is written into it *(0.12.0)*. A
    /// `dir` another announcer holds, in this process or another, is
    /// [`TlsError::Io`] naming it, and nothing is read or changed. An announcer
    /// that started before `dir` was there takes the hold with the first call
    /// that finds it there, and such a call is refused, changing nothing, when
    /// another announcer holds `dir` *(0.12.0)*. A start that does not find
    /// `dir` reads and changes nothing in it, also when it comes into being
    /// while the start runs *(0.12.0)*. The hold ends when the
    /// announcer is dropped, or when the process ends. A child started as a
    /// new program does not keep it; a forked copy of the process shares it for
    /// as long as that copy lives, and must not use the announcer: every call
    /// that changes it, and [`own_trio`](Self::own_trio),
    /// [`should_announce`](Self::should_announce), [`status`](Self::status)
    /// and [`pending`](Self::pending), refuses there with [`TlsError::Io`]
    /// *(0.12.0)*. Where
    /// the file system does not support locking, and on non-unix, there is no
    /// hold. Any other error from the lock call refuses the announcer: the
    /// start, or the call that would take the hold, is [`TlsError::Io`] naming
    /// `dir` *(0.12.0)*.
    ///
    /// `name` must be a component name, by
    /// [`canonical::require_component_name`](crate::canonical::require_component_name),
    /// and each fingerprint in `anchor` 64 lowercase hex characters, by
    /// [`canonical::require_fingerprint`](crate::canonical::require_fingerprint).
    /// A value outside its rule is [`TlsError::Params`], refused first, before
    /// anything on disk is read or written, and is not repeated *(0.12.0)*.
    ///
    /// A password over `krypto::password::MAX_PASSWORD_BYTES` is
    /// [`TlsError::Params`], refused before anything on disk is read or
    /// written *(0.12.0)*.
    ///
    /// Without a password the announcer stores its private keys in cleartext.
    /// That is right for mode 1, where the operator owns the certificate;
    /// for mode 2 the material must be locked. nettls prints and logs nothing
    /// about it *(0.12.0)*: [`keys_locked`](Self::keys_locked) gives the
    /// fact, for the consumer to show in its own log or status.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        dir: impl Into<std::path::PathBuf>,
        params: SelfSignedParams,
        resolver: Arc<RotatingResolver>,
        anchor: OwnMaterial,
        schedule: Schedule,
        password: Option<krypto::SecretString>,
    ) -> Result<Self, TlsError> {
        let name = name.into();
        crate::canonical::require_component_name(&name, "name")?;
        crate::canonical::require_fingerprint(&anchor.current.0, "anchor.current")?;
        if let Some((fp, _)) = &anchor.previous {
            crate::canonical::require_fingerprint(fp, "anchor.previous")?;
        }
        if let Some(pw) = &password {
            crate::lockbox::check_password_len(pw)?;
        }
        let mut s = Self {
            name,
            dir: dir.into(),
            password,
            params,
            resolver,
            material: Arc::new(RwLock::new(anchor)),
            current_cert_pem: RwLock::new(None),
            schedule: Arc::new(RwLock::new(schedule)),
            pending: Arc::new(RwLock::new(None)),
            repaired: Vec::new(),
            adopted_without_previous: false,
            dir_set_up: AtomicBool::new(false),
            operation: Mutex::new(()),
            hold: Mutex::new(None),
            pid: std::process::id(),
        };
        // What the start repaired before it failed is said in the error
        // (0.12.0).
        match s.start() {
            Ok(()) => Ok(s),
            Err(e) => Err(files::after_repairs(e, &s.repaired)),
        }
    }

    /// The part of [`Announcer::new`] that reads and settles the directory.
    fn start(&mut self) -> Result<(), TlsError> {
        let there = files::dir_is_there(&self.dir)?;
        self.start_after_first_look(there)
    }

    /// The start after its first look at `dir`, which found it there or not
    /// *(0.12.0)*. A `dir` that was there is held before anything in it is
    /// settled or read. One that was not there holds nothing to settle or
    /// read, and if it comes into being while the start runs, another
    /// announcer may already hold it, so the start reads and changes nothing
    /// in it; the first call that finds it there takes the hold.
    fn start_after_first_look(&mut self, there: bool) -> Result<(), TlsError> {
        *self.dir_set_up.get_mut() = there;
        if !there {
            return Ok(());
        }
        self.hold_dir()?;
        self.settle_at_start()?;
        if !self.restore_material()? {
            self.adopted_without_previous = self.restore_without_previous()?;
        }
        self.restore_pending()?;
        self.remove_unpromised_new()?;
        Ok(())
    }

    /// Removes `new/` at the end of a start when no promise names it
    /// *(0.12.0)*: a `prepare` stopped before its promise was written, or a
    /// cleanup stopped after it. It runs only once the material is restored
    /// and found consistent and the promise is handled, so a start that fails,
    /// such as one that finds a stopped switch without its promise, leaves
    /// `new/` as it is. What was done is listed by [`Announcer::repaired`]. A
    /// removal that fails stops neither the start nor the removals after it:
    /// every file and directory is tried, each failure is listed, saying why,
    /// and what was removed is listed too.
    fn remove_unpromised_new(&mut self) -> Result<(), TlsError> {
        if self
            .pending
            .read()
            .map_err(|_| TlsError::poisoned("the pending lock"))?
            .is_some()
        {
            return Ok(());
        }
        let new_dir = self.dir.join(NEW_DIR);
        if !files::exists_dir(&new_dir)? {
            return Ok(());
        }
        // Only what nettls itself puts in `new/` is removed; a removal that
        // fails does not stop the start or the removals after it, and is said.
        const STILL_THERE: &str = "no promise names it, so the start goes on";
        let mut removed = Vec::new();
        let mut failed = false;
        for name in [
            crate::material::CERT_FILE,
            crate::material::KEY_FILE,
            Self::LOCKED_FILE,
            "cert.tmp",
            "key.tmp",
            "material.tmp",
        ] {
            let path = new_dir.join(name);
            match files::remove(&path, STILL_THERE) {
                Ok(true) => removed.push(path.display().to_string()),
                Ok(false) => {}
                Err(e) => {
                    failed = true;
                    self.repaired.push(e.to_string());
                }
            }
        }
        let staging = new_dir.join(".tmp-material");
        match files::remove_dir(&staging, STILL_THERE) {
            Ok(true) => removed.push(staging.display().to_string()),
            Ok(false) => {}
            Err(e) => {
                failed = true;
                self.repaired.push(e.to_string());
            }
        }
        match files::remove_dir_if_empty(&new_dir, STILL_THERE) {
            Ok(true) => self.repaired.push(format!(
                "removed {}, which no promise names: it was never announced, or its switch is \
                 already done, and the next prepare would replace it",
                new_dir.display()
            )),
            // What could not be removed is listed above, saying why.
            Ok(false) if removed.is_empty() && failed => {}
            Ok(false) if removed.is_empty() => self.repaired.push(format!(
                "left {}, which no promise names, since nettls did not write what is in it",
                new_dir.display()
            )),
            Ok(false) if failed => self.repaired.push(format!(
                "removed {} from {}, which no promise names: it was never announced, or its \
                 switch is already done",
                removed.join(" and "),
                new_dir.display()
            )),
            Ok(false) => self.repaired.push(format!(
                "removed {} from {}, which no promise names: it was never announced, or its \
                 switch is already done; {} and the rest in it were left, since nettls did not \
                 write them",
                removed.join(" and "),
                new_dir.display(),
                new_dir.display()
            )),
            Err(e) => self.repaired.push(e.to_string()),
        }
        Ok(())
    }

    /// Whether the private keys the announcer stores in its directory are
    /// locked with a password *(0.12.0)*: `true` when it was given one,
    /// `false` when it stores them in cleartext. It says nothing about the
    /// anchor the consumer keeps itself.
    pub fn keys_locked(&self) -> bool {
        self.password.is_some()
    }

    /// Takes the hold on `dir` once, for as long as the announcer lives
    /// *(0.12.0)*; when it has been tried already, nothing is done. Another
    /// announcer that holds `dir` is [`TlsError::Io`] naming it.
    fn hold_dir(&self) -> Result<(), TlsError> {
        let mut hold = self
            .hold
            .lock()
            .map_err(|_| TlsError::poisoned("the directory hold"))?;
        if hold.is_none() {
            *hold = Some(files::hold_dir(&self.dir)?);
        }
        Ok(())
    }

    /// Refuses in another process than the one the announcer was made in,
    /// such as a forked copy, which shares the hold, with [`TlsError::Io`]
    /// naming `dir` *(0.12.0)*. Every call that changes the announcer, and
    /// [`own_trio`](Self::own_trio), [`should_announce`](Self::should_announce),
    /// [`status`](Self::status) and [`pending`](Self::pending), checks this
    /// first, before it takes any lock: in a forked copy a lock may be held by
    /// a thread that does not exist there.
    fn same_process(&self) -> Result<(), TlsError> {
        if std::process::id() != self.pid {
            return Err(TlsError::Io {
                path: Some(self.dir.clone()),
                detail: "this announcer was made in another process, and a forked copy must not \
                         use it, so nothing was read or changed; make a new announcer in the \
                         process that is to run it"
                    .to_string(),
            });
        }
        Ok(())
    }

    /// The guard every call that changes the announcer, in memory or on disk,
    /// takes first, before it changes anything *(0.12.0)*. It makes such calls
    /// run one at a time. It refuses in another process than the one the
    /// announcer was made in, such as a forked copy, which shares the hold, by
    /// [`same_process`](Self::same_process), as the calls that read the
    /// announcer do, before it takes the lock.
    /// And it makes sure this announcer holds `dir` before anything in it is
    /// written or removed: when `dir` is there and nothing is held yet, the
    /// hold is taken now, and `dir` counts as set up from then on. Another
    /// announcer that holds `dir` is
    /// [`TlsError::Io`] naming it, and nothing has been changed. A poisoned
    /// lock is [`TlsError::LockPoisoned`].
    fn one_at_a_time(&self) -> Result<std::sync::MutexGuard<'_, ()>, TlsError> {
        self.same_process()?;
        let one = self
            .operation
            .lock()
            .map_err(|_| TlsError::poisoned("the operation lock"))?;
        if files::dir_is_there(&self.dir)? {
            self.hold_dir()?;
            self.dir_set_up.store(true, Ordering::SeqCst);
        }
        Ok(one)
    }

    /// What the start repaired in the announcer's directory, one plain
    /// sentence each with the path: what was done, and why it was the only
    /// right answer *(0.12.0)*. Listed: temp files an interrupted write left,
    /// removed; a symbolic link where a temp file goes, removed; an
    /// interrupted save of `cert.pem` + `key.pem` settled, by the rule of
    /// [`CertSource::auto`]; a staging directory nettls does not use,
    /// removed; a switch that stopped after the previous-key file was written,
    /// finished; the promise and `new/` removed when the promise names the
    /// certificate already in use; and the files nettls writes in a `new/` that
    /// no promise names, removed, with `new/` itself when nothing else is in
    /// it. A removal that fails there is listed too, and does not stop the
    /// start. Empty when the start repaired nothing.
    pub fn repaired(&self) -> &[String] {
        &self.repaired
    }

    /// A read-only view of our own generation triple — fingerprints, never
    /// keys (SPEC-nettls §6.11b, decided 2026-08-13).
    ///
    /// `previous` is the retired generation we still sign announcements with;
    /// `current` is what we serve; `next` is an announced successor awaiting
    /// acknowledgement, if any. The crate tells what it knows — it never hands
    /// out private material.
    ///
    /// Like the calls that change the announcer, it refuses in another process
    /// than the one the announcer was made in, such as a forked copy, with
    /// [`TlsError::Io`] naming `dir`, before it reads anything *(0.12.0)*.
    pub fn own_trio(&self) -> Result<OwnTrio, TlsError> {
        self.same_process()?;
        let m = self
            .material
            .read()
            .map_err(|_| TlsError::poisoned("the material lock"))?;
        let p = self
            .pending
            .read()
            .map_err(|_| TlsError::poisoned("the pending lock"))?;
        Ok(OwnTrio {
            previous_fingerprint: m.previous.as_ref().map(|(fp, _)| fp.clone()),
            current_fingerprint: m.current.0.clone(),
            next_fingerprint: p
                .as_ref()
                .map(|v| v.announcement.new_fingerprint().to_string()),
        })
    }

    /// Prepare a rotation: create a new certificate, **persist it**, and build
    /// the announcement.
    ///
    /// The order is normative (§6.9c): the material is written to disk
    /// **before** the announcement exists. The announcement contains the new
    /// certificate, so the material *must* exist when it is created — and then
    /// it should live on disk, not in the memory of a process that has just
    /// promised something binding.
    ///
    /// Idempotent: if an announcement is already out, the same one is returned.
    /// That is exactly the one that is republished until everyone has acked or
    /// the switch is made (§6.8a).
    ///
    /// The promise is saved before the announcement is returned, so a restart
    /// resumes it (§6.9c). It is saved before the announcement is put in
    /// memory, too, so [`pending`](Self::pending) and
    /// [`own_trio`](Self::own_trio) cannot give it to another thread before
    /// the promise is on disk *(0.12.0)*. If saving fails, the error is
    /// returned and memory is as it was before the call: nothing is pending
    /// and the schedule has not moved, so the announcement has not been handed
    /// out; the pair already written to `new/` is replaced by the next call,
    /// or removed by the next start, unless only the directory sync after the
    /// write failed: then the promise is in place, and that start restores it
    /// as pending *(0.12.0)*.
    ///
    /// While the previous key is missing, see [`Status::previous_key_missing`],
    /// and nothing is pending, the call is [`TlsError::Io`] for the
    /// previous-key file, before anything is made or written: the next
    /// announcement cannot carry the previous key's signature, and peers that
    /// hold a previous certificate refuse one without it. A pending
    /// announcement is returned as before *(0.12.0)*.
    ///
    /// With nothing pending, the current signing key, and the previous one
    /// when there is one, must each be a private key krypto can sign with,
    /// ECDSA P-256 or ML-DSA-65 in the seed form, wherever they came from: the
    /// anchor, the directory or a switch. Each signs the announcement in its
    /// own kind, read from the key itself. One of neither kind is
    /// [`TlsError::Sign`], naming the key, before anything is made or written.
    /// An announcer that signs with an anchor key of another kind starts and
    /// serves, but cannot rotate *(0.12.0)*.
    ///
    /// The new certificate has a key of the kind `params` names,
    /// [`SelfSignedParams::key`]: a chain on ECDSA P-256 whose `params` name
    /// ML-DSA-65 moves to it at its next rotation, the ECDSA P-256 keys
    /// signing for the first ML-DSA-65 certificate *(0.12.0)*. A chain only
    /// moves forward: with nothing pending, `params` that name an older kind,
    /// in the order of [`KeyKind`](crate::KeyKind), than the current key's,
    /// read from the key itself, are [`TlsError::Params`], before anything is
    /// made or written; the previous key plays no part in it *(0.12.0)*.
    ///
    /// The announcer's first save of its material, here, creates `dir` when
    /// it is not there, and `new/` in it. When the announcer does not hold
    /// `dir` yet, it takes the hold here, before anything is written; a `dir`
    /// another announcer holds is [`TlsError::Io`] naming it, and nothing is
    /// written *(0.12.0)*. A `dir` that was there at start, that a later call
    /// found there, or that was made by that first save, and is gone now is
    /// [`TlsError::Io`] naming it, and nothing is created *(0.12.0)*.
    pub fn prepare(&self, now: i64) -> Result<Announcement, TlsError> {
        let _one = self.one_at_a_time()?;
        // A poisoned lock is an error here, before anything is written
        // (0.12.0). Read as "nothing is out", it would put a new certificate
        // over the announced one in `new/`.
        if let Some(k) = self.pending()? {
            self.write_pending()?;
            return Ok(k);
        }
        if self.previous_key_missing()? {
            return Err(TlsError::Io {
                path: Some(self.previous_path()),
                detail: "the previous-key file is missing, so the next announcement cannot carry \
                         the signature of the previous key, and peers that hold a previous \
                         certificate refuse it; nothing was announced. An operator must put the \
                         file back, or start the announcer over with an empty directory and a \
                         new anchor, before the certificate expires"
                    .to_string(),
            });
        }
        // The announcement is signed by the current key, and by the previous
        // one when there is one, wherever they came from. A key that cannot
        // sign is refused here, before anything is made or written *(0.12.0)*.
        {
            let unusable = |reason: String| {
                TlsError::Sign(format!(
                    "{reason}. An announcement is signed with the certificates' keys, ECDSA \
                     P-256 or ML-DSA-65; nothing was made or written"
                ))
            };
            let m = self
                .material
                .read()
                .map_err(|_| TlsError::poisoned("the material lock"))?;
            let current_kind =
                crate::signature::signing_key_kind(&m.current.1, "the current signing key")
                    .map_err(unusable)?;
            if let Some((_, key)) = &m.previous {
                require_signing_key(key, "the previous signing key").map_err(unusable)?;
            }
            // A chain only moves forward: the kind `params` names for the new
            // certificate is not older than the current key's (0.12.0).
            crate::signature::require_not_older(self.params.key, current_kind).map_err(
                |reason| {
                    TlsError::Params(format!(
                        "the parameters name an older kind of key than the chain is on: \
                         {reason}; nothing was made or written"
                    ))
                },
            )?;
        }

        let fresh = TlsMaterial::load(&CertSource::self_signed(self.params.clone()))?;
        // The announcer's first save of its material sets its directory up; a
        // directory that vanished after that is found, not made again
        // (0.12.0).
        if !files::dir_is_there(&self.dir)? {
            if self.dir_set_up.load(Ordering::SeqCst) {
                return Err(files::dir_missing(&self.dir));
            }
            files::make_dir(&self.dir, Whose::Caller)?;
        }
        // Held before anything is written into it (0.12.0).
        self.hold_dir()?;
        self.dir_set_up.store(true, Ordering::SeqCst);
        let new_dir = self.dir.join(NEW_DIR);
        files::make_dir(&new_dir, Whose::Own)?;
        self.save(&fresh, &new_dir)?;

        let der = fresh.leaf_der()?.to_vec();
        let pem = String::from_utf8(crate::pem::encode("CERTIFICATE", &der)?)
            .map_err(|e| TlsError::Pem(e.to_string()))?;
        let new_pkcs8 = crate::pkcs8::pkcs8_p256(fresh.key_der(), &der)?;

        let m = self
            .material
            .read()
            .map_err(|_| TlsError::poisoned("the material lock"))?;
        let k = Announcement::new(
            &self.name,
            m.previous.as_ref().map(|(fp, pk)| (fp.as_str(), pk)),
            (m.current.0.as_str(), &m.current.1),
            &pem,
            now,
        )?;
        drop(m);

        // The promise is on disk before the announcement is put in memory,
        // where `pending` and `own_trio` hand it out: if it cannot be written,
        // nothing in memory has changed (0.12.0).
        let mut schedule = self
            .schedule
            .read()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?
            .clone();
        schedule.announced(now);
        self.write_promise(&k, &pem, &schedule)?;
        #[allow(deprecated)]
        let pending = Pending {
            announcement: k.clone(),
            new_cert_pem: pem,
            new_pkcs8,
        };
        *self
            .pending
            .write()
            .map_err(|_| TlsError::poisoned("the pending lock"))? = Some(pending);
        *self
            .schedule
            .write()
            .map_err(|_| TlsError::poisoned("the rotation lock"))? = schedule;
        Ok(k)
    }

    /// A peer has acknowledged the pending announcement with a receipt. The
    /// call verifies it before anything is struck from the waiting list
    /// *(0.12.0)*.
    ///
    /// An announcement must be pending, the receipt must be to this announcer,
    /// `peer` must be one of the peers, and the receipt must verify with
    /// [`Receipt::verify`]: from `peer`, against `pinned_pubkey`, the key
    /// pinned for `peer`, and the fingerprint announced. The promise is then
    /// saved again with the shorter waiting list *(0.10.0)*.
    ///
    /// A peer that has already acknowledged and acknowledges again with a valid
    /// message gets `Ok`, and nothing changes. When the call refuses, neither
    /// the waiting list nor the saved promise changes.
    ///
    /// Before anything else, `peer` must be a component name, by
    /// [`canonical::require_component_name`](crate::canonical::require_component_name);
    /// one outside the rule is [`TlsError::Params`], and is not repeated
    /// *(0.12.0)*.
    pub fn acked(
        &self,
        peer: &str,
        receipt: &Receipt,
        pinned_pubkey: &[u8],
    ) -> Result<(), TlsError> {
        let _one = self.one_at_a_time()?;
        self.acknowledge(peer, "receipt", receipt.announcer(), |s, announced| {
            s.acked(peer, receipt, pinned_pubkey, announced)
        })
    }

    /// A peer has acknowledged the pending announcement with a handled
    /// message: it had handled the announcement before, and its first receipt
    /// may have been lost. Checked, verified with [`Handled::verify`] and saved
    /// as [`Announcer::acked`] does a receipt *(0.12.0)*.
    pub fn acked_handled(
        &self,
        peer: &str,
        handled: &Handled,
        pinned_pubkey: &[u8],
    ) -> Result<(), TlsError> {
        let _one = self.one_at_a_time()?;
        self.acknowledge(
            peer,
            "handled message",
            handled.announcer(),
            |s, announced| s.acked_handled(peer, handled, pinned_pubkey, announced),
        )
    }

    /// What [`Announcer::acked`] and [`Announcer::acked_handled`] share. A
    /// `peer` that is not a component name is refused first *(0.12.0)*. An
    /// acknowledgement (`what`) addressed to `addressee` is refused unless an
    /// announcement is pending and `addressee` is this announcer; `ack` then
    /// checks and verifies it against the announced fingerprint in the
    /// schedule, and only after that is the promise saved.
    ///
    /// The pending lock is held until the schedule has answered, so the
    /// announcement cannot change between reading its fingerprint and
    /// striking the name. It is taken before the rotation lock, in the order
    /// [`Announcer::save_pending`] takes the two.
    fn acknowledge(
        &self,
        peer: &str,
        what: &str,
        addressee: &str,
        ack: impl FnOnce(&mut Schedule, &str) -> Result<(), TlsError>,
    ) -> Result<(), TlsError> {
        crate::canonical::require_component_name(peer, "peer")?;
        let schedule_before = self
            .schedule
            .read()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?
            .clone();
        {
            let pending = self
                .pending
                .read()
                .map_err(|_| TlsError::poisoned("the pending lock"))?;
            let Some(p) = pending.as_ref() else {
                return Err(TlsError::ProofInvalid(format!(
                    "a {what} from {peer:?} arrived, but no announcement is pending — it came \
                     late or without cause; nothing was changed"
                )));
            };
            if addressee != self.name {
                return Err(TlsError::ProofInvalid(format!(
                    "the {what} from {peer:?} is to the announcer {addressee:?}, but this \
                     announcer is {:?} — this is a {what} for another announcer; nothing was \
                     changed",
                    self.name
                )));
            }
            let mut schedule = self
                .schedule
                .write()
                .map_err(|_| TlsError::poisoned("the rotation lock"))?;
            ack(&mut schedule, p.announcement.new_fingerprint())?;
        }
        self.write_pending_or_set_back(schedule_before)
    }

    /// Writes the promise after the schedule was changed; if it cannot be
    /// written, the schedule is set back to `before`, so memory agrees with
    /// the disk *(0.12.0)*.
    fn write_pending_or_set_back(&self, before: Schedule) -> Result<(), TlsError> {
        let written = self.write_pending();
        if written.is_err() {
            *self
                .schedule
                .write()
                .map_err(|_| TlsError::poisoned("the rotation lock"))? = before;
        }
        written
    }

    /// Register a peer while running *(0.11.0)*. From now on its
    /// acknowledgement, too, is waited for before we roll; a rotation already
    /// announced waits for it as well. The promise is saved at once, so the
    /// change survives a restart.
    ///
    /// Nothing is announced again for it: [`pending`](Self::pending) and
    /// [`prepare`](Self::prepare) give the same pending announcement, with the
    /// same certificate and the same time of the first announcement, for the
    /// program to send it. A peer that is already registered is left as it
    /// is: one that has acknowledged stays acknowledged *(0.12.0)*.
    ///
    /// nettls keeps no register of its own: the consumer's list, which goes
    /// into [`Schedule::new`] at start, must change too.
    ///
    /// The name is checked as [`Schedule::add_peer`] checks it: a name that is
    /// not a component name, or a new peer beyond 1024, is
    /// [`TlsError::Params`], and neither the schedule nor the saved promise
    /// changes *(0.12.0)*.
    pub fn add_peer(&self, name: impl Into<String>) -> Result<(), TlsError> {
        // The caller's conversion runs before the lock is taken, so it cannot
        // block on it (0.12.0).
        let name: String = name.into();
        let _one = self.one_at_a_time()?;
        let before = self
            .schedule
            .read()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?
            .clone();
        self.schedule
            .write()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?
            .add_peer(name)?;
        self.write_pending_or_set_back(before)
    }

    /// Remove a peer while running *(0.11.0)* — a decommissioned module that
    /// stays in the list would block every rotation for good (§6.3b, M-34), or
    /// for 14 days each time with [`Schedule::set_roll_without_acks`] on
    /// *(0.12.0)*. A rotation already announced stops waiting for it, and the
    /// promise is saved at once. As with [`Announcer::add_peer`], the
    /// consumer's own list must change too.
    ///
    /// Removing a peer drops its answer to the pending announcement. The
    /// removal holds across a restart only when the program's list no longer
    /// names the peer: one still on that list at the next start is waited for
    /// again *(0.12.0)*.
    ///
    /// It takes no proof: it is the operator's named way out, not an
    /// acknowledgement *(0.12.0)*.
    pub fn remove_peer(&self, name: &str) -> Result<(), TlsError> {
        let _one = self.one_at_a_time()?;
        let before = self
            .schedule
            .read()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?
            .clone();
        self.schedule
            .write()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?
            .remove_peer(name);
        self.write_pending_or_set_back(before)
    }

    /// Switch certificates — **only** if everyone has acked, or 14 days have
    /// passed since the announcement with [`Schedule::set_roll_without_acks`]
    /// on *(0.12.0)*, and the rate limit allows it.
    ///
    /// Returns the old fingerprint on a switch, `None` when we are not ready.
    /// Asking for a switch too early is not an error: it is the normal state
    /// while we are waiting.
    pub fn roll_if_ready(&self, now: i64) -> Result<Option<String>, TlsError> {
        self.roll_if_ready_gated(now, || true)
    }

    /// Like [`Announcer::roll_if_ready`], but asks the consumer at the last
    /// moment: *"is it safe for me to switch now?"* (SPEC-nettls §6.7e /
    /// §6.7e — the A4/A5 switch point, decided 2026-08-13).
    ///
    /// The receipt answers for the peer; `safe_now` answers for **us**. A
    /// party can have work that does not tolerate a swap right then — a gateway
    /// can hold a management session open under a lease, and a certificate switch
    /// mid-configuration is a self-inflicted interruption. The crate cannot
    /// know what such work is; it can ask.
    ///
    /// The gate is consulted **only** once everyone has acknowledged (or the
    /// 14 days of [`Schedule::set_roll_without_acks`] have passed *(0.12.0)*),
    /// the rate limit allows a switch, an announcement is pending and the next rotation
    /// time can be computed, and **before** anything moves. A `false` postpones
    /// the switch with no side effects — ask again later. After a yes, the pair
    /// in `new/` is read and checked: it must be the certificate that was
    /// announced, and valid by the system clock, or the switch is still refused
    /// *(0.12.0)*. The chain and the serving still switch
    /// **together**, inside this call: there is no way to roll the chain
    /// without the resolver following.
    ///
    /// When everyone has acknowledged (or the 14 days have passed with that
    /// rule on *(0.12.0)*), the rate limit allows a switch and an
    /// announcement is pending, and `now` plus the most [`draw_roll_time`]
    /// can add, 9 days less a second, does not fit in an `i64`, the call is
    /// [`TlsError::Params`] before the gate is asked or anything is read from
    /// `new/`, and nothing has been switched; within
    /// those 9 days of the edge this refuses even where a single draw would
    /// have fitted. Where no switch is due the answer stays `None`
    /// *(0.12.0)*.
    ///
    /// Everything new is written to disk and read back before anything in
    /// memory moves. If that fails, nothing has been switched, the error is
    /// returned, and the next call tries again. Once the disk holds the new
    /// pair, handing it to the resolver can still fail, and so can a lock that
    /// is poisoned: that error is returned as it is, without a note that the
    /// disk is switched. An error from removing `new/` or the promise, which
    /// comes after memory has moved, says that the switch is done
    /// *(0.12.0)*.
    ///
    /// What is read back from `new/` must be the certificate that was
    /// announced. If it is not, the switch is refused with
    /// [`TlsError::Io`] for `new/` and nothing moves *(0.12.0)*; the error
    /// says that an operator must clean it up *(0.12.0)*.
    ///
    /// That certificate must also be valid by the system clock, the clock
    /// [`TlsMaterial::is_valid_now`] reads, and not by `now`. One that is not
    /// valid yet, or has expired, is refused with [`TlsError::Io`] for `new/`
    /// before anything is written: nothing moves, and the pending announcement
    /// and `new/` stay, so the next call checks again. The error gives each
    /// date in UTC with its Unix seconds *(0.12.0)*.
    pub fn roll_if_ready_gated(
        &self,
        now: i64,
        safe_now: impl FnOnce() -> bool,
    ) -> Result<Option<String>, TlsError> {
        let announced_fp = {
            let _one = self.one_at_a_time()?;
            match self.due_switch(now)? {
                Some(fp) => fp,
                None => return Ok(None),
            }
        };

        // The consumer's gate — last word before anything moves (SPEC-nettls §6.7e).
        // It is asked without the operation lock, so a gate that calls the
        // announcer cannot block on it; what it answered for is checked again
        // under the lock (0.12.0).
        if !safe_now() {
            return Ok(None);
        }
        let _one = self.one_at_a_time()?;
        match self.due_switch(now)? {
            Some(fp) if same_fingerprint(&fp, &announced_fp) => {}
            // Another call switched, or the state moved, while the gate was
            // asked: there is nothing to do.
            _ => return Ok(None),
        }

        // Write and check everything first; nothing in memory moves until the
        // disk holds the new pair (0.10.0).
        let (fresh, new_fp) = self.load_announced(&announced_fp, Phase::Running)?;
        let mut next = self
            .schedule
            .read()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?
            .clone();
        next.rolled(now)?;
        let previous = {
            let m = self
                .material
                .read()
                .map_err(|_| TlsError::poisoned("the material lock"))?;
            (m.current.0.clone(), crate::secret::copy(&m.current.1)?)
        };
        // The key signed with from now on is that of the pair just read and
        // checked, built before anything is written (0.12.0).
        let der = fresh.leaf_der()?.to_vec();
        let new_pkcs8 = crate::pkcs8::pkcs8_p256(fresh.key_der(), &der)?;
        // Held beside that key, for the previous-key file of the next switch
        // (0.12.0).
        let new_cert_pem = certificate_pem(&fresh)?;
        self.save_previous(&previous, &new_fp, now)?;
        // From here the previous-key file names the new certificate as
        // current; a failure says what is in place and what comes next
        // (0.12.0).
        self.save(&fresh, &self.dir)
            .and_then(|()| self.verify_switch(&new_fp, &previous.0))
            .map_err(|e| {
                files::with_note(
                    e,
                    &format!(
                        "; {} is written, and the certificate in use is unchanged; once the \
                         cause is gone, the next call, or the next start, finishes the switch",
                        self.previous_path().display()
                    ),
                )
            })?;

        let old = self.resolver.swap(&fresh)?;
        // Exactly two are kept: the old `previous` is dropped here.
        *self
            .material
            .write()
            .map_err(|_| TlsError::poisoned("the material lock"))? = OwnMaterial {
            previous: Some(previous),
            current: (new_fp.clone(), new_pkcs8),
        };
        *self
            .current_cert_pem
            .write()
            .map_err(|_| TlsError::poisoned("the certificate lock"))? = Some(new_cert_pem);
        *self
            .pending
            .write()
            .map_err(|_| TlsError::poisoned("the pending lock"))? = None;
        *self
            .schedule
            .write()
            .map_err(|_| TlsError::poisoned("the rotation lock"))? = next;
        self.clean_up_switch(&new_fp)?;
        Ok(Some(old))
    }

    /// The fingerprint of the pending announcement when a switch to it is due:
    /// everyone has acknowledged (or the 14 days of
    /// [`Schedule::set_roll_without_acks`] have passed), the rate limit allows
    /// it, and an announcement is pending. `None` when no switch is due. The
    /// next rotation time must be computable, or it is [`TlsError::Params`].
    fn due_switch(&self, now: i64) -> Result<Option<String>, TlsError> {
        {
            let r = self
                .schedule
                .read()
                .map_err(|_| TlsError::poisoned("the rotation lock"))?;
            if !r.can_roll(now) {
                return Ok(None);
            }
        }
        // The announced fingerprint is taken from `Pending`. The key is not:
        // it is built from the pair read from `new/` (0.12.0).
        let g = self
            .pending
            .read()
            .map_err(|_| TlsError::poisoned("the pending lock"))?;
        let Some(p) = g.as_ref() else {
            return Ok(None);
        };
        // Something is pending, so the next rotation time must be computable
        // before the gate is asked or `new/` is read. The latest time a draw
        // can give is checked here, so the draw cannot fail on it.
        roll_time(now, LATEST_ROLL_AFTER_S)?;
        Ok(Some(p.announcement.new_fingerprint().to_string()))
    }

    /// Temporary *(0.12.0)*: help for the change from ECDSA P-256 to ML-DSA-65;
    /// it will be removed in a later version. When a peer is on a newer kind of
    /// key than this end, it brings this end's next rotation attempt forward.
    ///
    /// `peer` is a certificate of another party as this end's receiving side
    /// holds it, its [`next`](crate::generations::Generations::next) or its
    /// [`current`](crate::generations::Generations::current): something
    /// already verified and stored. The program calls it where it takes in an
    /// announcement, after [`Trust::receive`](crate::generations::Trust::receive)
    /// has answered, or in each round of its loop, as often as it likes.
    ///
    /// It acts only when all of these hold; otherwise it changes nothing and
    /// answers `Ok(None)`:
    ///
    /// 1. the kind of key in `peer`, by
    ///    [`KeyKind::of_certificate`](crate::KeyKind::of_certificate), is newer,
    ///    in the order of [`KeyKind`](crate::KeyKind), than the kind of this
    ///    end's current key, read from the key itself as
    ///    [`prepare`](Self::prepare) reads it; a certificate of a kind nettls
    ///    does not make is not newer;
    /// 2. the kind the parameters name, [`SelfSignedParams::key`], is newer
    ///    than the kind this end is on;
    /// 3. no rotation of this end's own is under way: nothing is pending, and
    ///    the schedule is idle.
    ///
    /// When it acts, the next attempt, the time from which
    /// [`should_announce`](Self::should_announce) is true, is set to a time
    /// drawn uniformly from `now` to `now + 300` seconds, unless it already
    /// lies at or before `now + 300`: then it stays. The answer is
    /// `Ok(Some(t))`, `t` the next attempt as it stands after the call. A call
    /// changes the next attempt only when it lies later than five minutes
    /// after that call's `now`, and never to a later time. The call keeps no
    /// record of its own: after a restart the next call acts again. The
    /// rotation itself is made by the program's ordinary loop,
    /// `should_announce`, `prepare`, the receipts and `roll_if_ready`, with
    /// the bounds those calls hold.
    ///
    /// It runs one at a time with the other calls that change the announcer,
    /// and refuses where they refuse: [`TlsError::Io`] in a forked copy or
    /// when another announcer holds `dir`, [`TlsError::LockPoisoned`] for a
    /// poisoned lock. With nothing pending and a certificate in `peer` of a
    /// kind nettls makes, a current key of neither kind is
    /// [`TlsError::Sign`], as at `prepare`; otherwise the answer is
    /// `Ok(None)` before the key is read. When it acts and `now + 300` does
    /// not fit in an `i64`, it is [`TlsError::Params`], and a random source
    /// that does not answer is [`TlsError::Random`]; nothing changes on
    /// either.
    pub fn follow_newer_kind(
        &self,
        peer: &crate::generations::Generation,
        now: i64,
    ) -> Result<Option<i64>, TlsError> {
        // Temporary (0.12.0): help for the change from ECDSA P-256 to
        // ML-DSA-65. This call and FOLLOW_WITHIN_S will be removed in a later
        // version.
        let _one = self.one_at_a_time()?;
        if self
            .pending
            .read()
            .map_err(|_| TlsError::poisoned("the pending lock"))?
            .is_some()
        {
            return Ok(None);
        }
        let Some(peer_kind) = crate::KeyKind::of_certificate(peer.der())? else {
            return Ok(None);
        };
        let own_kind = {
            let m = self
                .material
                .read()
                .map_err(|_| TlsError::poisoned("the material lock"))?;
            crate::signature::signing_key_kind(&m.current.1, "the current signing key").map_err(
                |reason| {
                    TlsError::Sign(format!(
                        "{reason}; the kind of key this end is on cannot be told, so the next \
                         attempt was not moved"
                    ))
                },
            )?
        };
        if peer_kind <= own_kind || self.params.key <= own_kind {
            return Ok(None);
        }
        let mut schedule = self
            .schedule
            .write()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?;
        let ChainState::Idle { attempt_at } = &mut schedule.state else {
            return Ok(None);
        };
        let latest = roll_time(now, FOLLOW_WITHIN_S)?;
        if *attempt_at > latest {
            let offset = random_below(FOLLOW_WITHIN_S as u64 + 1)? as i64;
            *attempt_at = roll_time(now, offset)?;
        }
        Ok(Some(*attempt_at))
    }

    /// Is it time to announce? A poisoned lock is [`TlsError::LockPoisoned`]
    /// *(0.12.0)*, so that a fault is not read as "not yet". Like the calls
    /// that change the announcer, it refuses in another process than the one
    /// the announcer was made in, such as a forked copy, with [`TlsError::Io`]
    /// naming `dir`, before it reads anything *(0.12.0)*.
    pub fn should_announce(&self, now: i64) -> Result<bool, TlsError> {
        self.same_process()?;
        Ok(self
            .schedule
            .read()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?
            .should_announce(now))
    }

    /// The status the operator sees.
    ///
    /// When `expires - now` does not fit in an `i64`, it is
    /// [`TlsError::Params`], as from [`Schedule::status`] *(0.12.0)*.
    ///
    /// [`Status::previous_key_missing`] is `true` while the previous key is
    /// missing and nothing is pending: after a start that took the certificate
    /// in `dir` as current without a previous, until a switch gives the
    /// announcer one *(0.12.0)*.
    ///
    /// Like the calls that change the announcer, it refuses in another process
    /// than the one the announcer was made in, such as a forked copy, with
    /// [`TlsError::Io`] naming `dir`, before it reads anything *(0.12.0)*.
    pub fn status(&self, now: i64, expires: i64) -> Result<Status, TlsError> {
        self.same_process()?;
        let mut status = self
            .schedule
            .read()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?
            .status(now, expires)?;
        status.previous_key_missing = self.previous_key_missing()?;
        Ok(status)
    }

    /// The pending announcement, if one exists. A poisoned lock is
    /// [`TlsError::LockPoisoned`] *(0.12.0)*. Like the calls that change the
    /// announcer, it refuses in another process than the one the announcer
    /// was made in, such as a forked copy, with [`TlsError::Io`] naming `dir`,
    /// before it reads anything *(0.12.0)*.
    pub fn pending(&self) -> Result<Option<Announcement>, TlsError> {
        self.same_process()?;
        Ok(self
            .pending
            .read()
            .map_err(|_| TlsError::poisoned("the pending lock"))?
            .as_ref()
            .map(|p| p.announcement.clone()))
    }
}

// --------------------------------------------------------------------------- //
// Clock exchange and time drift (§6.7b)
// --------------------------------------------------------------------------- //

/// Below this the deviation is normal and is not logged.
/// The value is a choice.
pub const DRIFT_NORMAL_S: i64 = 5;
/// Above this the operator is warned.
/// The value is a choice.
pub const DRIFT_WARNING_S: i64 = 30;
/// A jump larger than this warns even when the absolute value is within bounds.
/// The value is a choice.
pub const DRIFT_JUMP_S: i64 = 10;

/// How a clock deviation is to be handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drift {
    /// Below 5 s. Nothing.
    Normal,
    /// 5–30 s. Logged, visible in status, no alarm.
    Log,
    /// Above 30 s, or an abrupt jump. The operator is warned.
    Warning,
}

/// Tracks the clock deviation against **one** peer.
///
/// With asynchronous rotation the clock is no longer load-bearing (§6.7b) — it
/// cannot topple a connection. But it still matters: certificate validity is
/// absolute time, and a party with a wrong clock can reject a valid
/// certificate as "not yet valid".
///
/// **The deviation is tracked as a series, not as a single measurement.** An
/// NTP correction that moves the clock backwards can give a small momentary
/// deviation even though time has been skipped over — and an abrupt jump is
/// its own warning, regardless of whether the absolute value is within the
/// threshold.
#[derive(Debug, Clone, Default)]
pub struct ClockDrift {
    last: Option<i64>,
    /// The largest absolute deviation we have seen. For status.
    max: i64,
    /// The jump of the last observation from the deviation before it, 0 at
    /// the first *(0.12.0)*. For the message.
    jump: i64,
}

impl ClockDrift {
    /// New tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an observation: the peer's `sent_at` against our own clock.
    ///
    /// Internal transport time is milliseconds on a docker network, so we do
    /// not correct for it — the thresholds are far above it.
    ///
    /// Any two times are taken. The arithmetic saturates *(0.12.0)*: a
    /// deviation beyond `i64` is kept as `i64::MAX` or `i64::MIN`, and a size
    /// or a jump beyond it counts as `i64::MAX`. Either is above every
    /// threshold, so it gives [`Drift::Warning`].
    pub fn observe(&mut self, their_sent_at: i64, our_now: i64) -> Drift {
        let deviation = their_sent_at.saturating_sub(our_now);
        let size = deviation.saturating_abs();
        let jump = self
            .last
            .map(|f| deviation.saturating_sub(f).saturating_abs())
            .unwrap_or(0);
        self.last = Some(deviation);
        self.max = self.max.max(size);
        self.jump = jump;

        if size > DRIFT_WARNING_S || jump > DRIFT_JUMP_S {
            Drift::Warning
        } else if size >= DRIFT_NORMAL_S {
            Drift::Log
        } else {
            Drift::Normal
        }
    }

    /// The last measured deviation in seconds (positive = the peer is ahead of us).
    ///
    /// At the edge of `i64` the true deviation may lie beyond it *(0.12.0)*:
    /// `i64::MAX` means that many seconds or more, `i64::MIN` that many
    /// seconds or less.
    pub fn last(&self) -> Option<i64> {
        self.last
    }

    /// The largest absolute deviation seen.
    ///
    /// At `i64::MAX` the true deviation may lie beyond it *(0.12.0)*: it means
    /// that many seconds or more.
    pub fn max(&self) -> i64 {
        self.max
    }

    /// The message the operator gets, when there is something to say.
    ///
    /// When the last deviation is at the edge of `i64`, the true deviation may
    /// lie beyond it *(0.12.0)*: the text then says "seconds or more" after
    /// `i64::MAX` and "seconds or less" after `i64::MIN`, which is true whether
    /// the value is exact or not.
    ///
    /// When the last observation gave [`Drift::Warning`] for its jump alone,
    /// the size of the deviation at most [`DRIFT_WARNING_S`] and the jump over
    /// [`DRIFT_JUMP_S`], the message says the jump *(0.12.0)*: "clock jump
    /// against {peer}: the deviation moved {jump} seconds since the previous
    /// observation and is now {s} seconds.", then the same last sentences,
    /// with " or more" after the jump when it is `i64::MAX`. A deviation over
    /// [`DRIFT_WARNING_S`] gives the drift message, whatever the jump.
    ///
    /// `peer` is shown as it is when it is a free-text name of 1 to 64
    /// characters, by [`canonical::require_name`](crate::canonical::require_name),
    /// and by its length otherwise, as `(a name of N bytes, not shown)`
    /// *(0.12.0)*.
    pub fn message(&self, peer: &str) -> Option<String> {
        let s = self.last?;
        if s.saturating_abs() <= DRIFT_WARNING_S {
            if self.jump <= DRIFT_JUMP_S {
                return None;
            }
            let peer = shown_name(peer);
            let jump = self.jump;
            let bound = if jump == i64::MAX { " or more" } else { "" };
            return Some(format!(
                "clock jump against {peer}: the deviation moved {jump} seconds{bound} since the \
                 previous observation and is now {s} seconds. Traffic continues as normal — the \
                 clock is not load-bearing for the rotation (§6.7b) — but drift is rarely the \
                 only thing that is wrong."
            ));
        }
        let peer = shown_name(peer);
        let bound = match s {
            i64::MAX => " or more",
            i64::MIN => " or less",
            _ => "",
        };
        Some(format!(
            "clock drift against {peer}: {s} seconds{bound}. Traffic continues as normal — \
             the clock is not load-bearing for the rotation (§6.7b) — but drift is rarely \
             the only thing that is wrong."
        ))
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;

    #[test]
    fn small_deviations_are_normal() {
        let mut k = ClockDrift::new();
        assert_eq!(k.observe(1000, 1000), Drift::Normal);
        assert_eq!(k.observe(1002, 1000), Drift::Normal);
    }

    #[test]
    fn medium_deviations_are_logged_without_alarm() {
        let mut k = ClockDrift::new();
        assert_eq!(k.observe(1005, 1000), Drift::Log);
        assert!(k.message("gateway").is_none(), "no warning below 30 s");
    }

    #[test]
    fn large_deviations_warn_and_name() {
        // M-15.
        let mut k = ClockDrift::new();
        assert_eq!(k.observe(1031, 1000), Drift::Warning);
        let m = k.message("gateway").unwrap();
        assert!(m.contains("gateway"), "{m}");
        assert!(m.contains("clock drift"), "{m}");
        assert!(m.contains("Traffic continues"), "{m}");
    }

    #[test]
    fn an_abrupt_jump_warns_even_within_the_threshold() {
        // M-18: this is the whole reason the deviation is tracked as a SERIES.
        // Both measurements are well below 30 s, but the clock has jumped.
        let mut k = ClockDrift::new();
        assert_eq!(k.observe(1000, 1000), Drift::Normal);
        assert_eq!(
            k.observe(1020, 1000),
            Drift::Warning,
            "a jump of 20 s must warn even though 20 < 30"
        );
    }

    #[test]
    fn a_jump_alone_is_said_in_the_message() {
        // 0.12.0: a jump within the threshold has a message of its own.
        let mut k = ClockDrift::new();
        k.observe(0, 0);
        assert_eq!(k.observe(100, 120), Drift::Warning);
        assert_eq!(
            k.message("gateway").as_deref(),
            Some(
                "clock jump against gateway: the deviation moved 20 seconds since the previous \
                 observation and is now -20 seconds. Traffic continues as normal — the clock is \
                 not load-bearing for the rotation (§6.7b) — but drift is rarely the only thing \
                 that is wrong."
            )
        );
    }

    #[test]
    fn max_is_remembered() {
        let mut k = ClockDrift::new();
        k.observe(1040, 1000);
        k.observe(1001, 1000);
        assert_eq!(k.max(), 40);
        assert_eq!(k.last(), Some(1));
    }

    #[test]
    fn a_deviation_beyond_i64_warns_and_is_kept_at_the_edge() {
        let mut k = ClockDrift::new();
        assert_eq!(k.observe(i64::MAX, i64::MIN), Drift::Warning);
        assert_eq!(k.last(), Some(i64::MAX));
        assert_eq!(k.max(), i64::MAX);
    }

    #[test]
    fn a_jump_beyond_i64_warns() {
        let mut k = ClockDrift::new();
        k.observe(i64::MAX, 0);
        // -2 alone is a normal deviation; the jump to it from i64::MAX is
        // beyond i64.
        assert_eq!(k.observe(-2, 0), Drift::Warning);
    }

    #[test]
    fn the_deviation_i64_min_warns_and_max_holds_its_size() {
        let mut k = ClockDrift::new();
        assert_eq!(k.observe(i64::MIN, 0), Drift::Warning);
        assert_eq!(k.last(), Some(i64::MIN));
        assert_eq!(k.max(), i64::MAX);
    }

    #[test]
    fn a_deviation_at_the_edge_of_i64_reads_as_a_bound_in_the_message() {
        for (their_sent_at, shown) in [
            (i64::MAX, "9223372036854775807 seconds or more."),
            (i64::MIN, "-9223372036854775808 seconds or less."),
            (i64::MAX - 1, "9223372036854775806 seconds."),
        ] {
            let mut k = ClockDrift::new();
            k.observe(their_sent_at, 0);
            let m = k.message("gateway").unwrap();
            assert!(
                m.starts_with(&format!(
                    "clock drift against gateway: {shown} Traffic continues as normal"
                )),
                "{m}"
            );
        }
    }
}

// --------------------------------------------------------------------------- //
// The lifetime regimes (§6.2, §4)
// --------------------------------------------------------------------------- //

/// Lifetime of a certificate in **mode 2**: always 30 days.
///
/// Not adjustable. The rotation is the security mechanism, and a
/// lifetime the operator can tune would have made it a setting instead of a
/// guarantee.
pub const MODE2_LIFETIME_DAYS: u32 = 30;

/// Lower bound for a **user-facing** certificate: 47 days.
///
/// A public hard limit from around 2029. We adopt it today, and the floor
/// exists because frequent replacements give frequent browser warnings — and
/// warnings people have learned to click away do not work the day there is a
/// real MITM.
pub const MODE1_MIN_DAYS: u32 = 47;
/// Default for a user-facing certificate.
pub const MODE1_DEFAULT_DAYS: u32 = 90;
/// Absolute max for a user-facing certificate.
pub const MODE1_MAX_DAYS: u32 = 365;

/// Parameters for an **internal** certificate (mode 2): always 30 days, an
/// ML-DSA-65 key as [`SelfSignedParams::new`] gives *(0.12.0)*.
pub fn mode2_params(
    common_name: impl Into<String>,
    sans: impl IntoIterator<Item = impl Into<String>>,
) -> SelfSignedParams {
    SelfSignedParams::new(common_name, sans).valid_days(MODE2_LIFETIME_DAYS)
}

/// Parameters for a **user-facing** certificate (mode 1), with validation.
///
/// `days = None` gives the default of 90. The key is ECDSA P-256
/// *(0.12.0)*: ML-DSA-65 is served in TLS 1.3 only, and only to a peer that
/// offers it.
pub fn mode1_params(
    common_name: impl Into<String>,
    sans: impl IntoIterator<Item = impl Into<String>>,
    days: Option<u32>,
) -> Result<SelfSignedParams, TlsError> {
    let d = days.unwrap_or(MODE1_DEFAULT_DAYS);
    if d < MODE1_MIN_DAYS {
        return Err(TlsError::Params(format!(
            "lifetime of {d} days is below the floor of {MODE1_MIN_DAYS} — frequent replacements \
             give frequent browser warnings, and warnings people have learned to click away do \
             not work the day there is a real MITM"
        )));
    }
    if d > MODE1_MAX_DAYS {
        return Err(TlsError::Params(format!(
            "lifetime of {d} days is above the ceiling of {MODE1_MAX_DAYS}"
        )));
    }
    Ok(SelfSignedParams::new(common_name, sans)
        .valid_days(d)
        .key(crate::KeyKind::EcdsaP256))
}

#[cfg(test)]
mod lifetime_tests {
    use super::*;

    #[test]
    fn mode2_is_always_thirty_days() {
        // M-21. Not adjustable — the rotation IS the security mechanism, and a
        // lifetime the operator can tune would have made it a setting.
        assert_eq!(mode2_params("gateway", ["gateway"]).valid_days, 30);
    }

    #[test]
    fn mode1_default_is_ninety() {
        assert_eq!(
            mode1_params("portal", ["portal"], None).unwrap().valid_days,
            90
        );
    }

    #[test]
    fn mode1_names_ecdsa_p256_and_mode2_ml_dsa_65() {
        // 0.12.0: the certificate users see is served to peers without ML-DSA-65.
        let mode1 = mode1_params("portal", ["portal"], None).unwrap();
        assert_eq!(mode1.key, crate::KeyKind::EcdsaP256);
        assert_eq!(
            mode2_params("gateway", ["gateway"]).key,
            crate::KeyKind::MlDsa65
        );
    }

    #[test]
    fn mode1_floor_is_47() {
        assert!(mode1_params("portal", ["portal"], Some(46)).is_err());
        assert!(mode1_params("portal", ["portal"], Some(47)).is_ok());
    }

    #[test]
    fn mode1_ceiling_is_365() {
        assert!(mode1_params("portal", ["portal"], Some(365)).is_ok());
        assert!(mode1_params("portal", ["portal"], Some(366)).is_err());
    }

    #[test]
    fn error_message_explains_why_the_floor_exists() {
        // A limit without a rationale gets bypassed by the next person who meets it.
        let err = mode1_params("portal", ["portal"], Some(10)).unwrap_err();
        let t = format!("{err}");
        assert!(t.contains("click away"), "{t}");
    }
}

// --------------------------------------------------------------------------- //
// The promise must survive a restart (§6.9c, M-26)
// --------------------------------------------------------------------------- //

/// The file the pending announcement is persisted in.
///
/// **A known hole, left open** (2026-12-02). The file is cleartext and is not
/// authenticated, also when a password locks the keys beside it, and a start
/// trusts what it reads from it about which peers have answered, and the time
/// of the first announcement. Someone who can write in the announcer's
/// directory can therefore make it say that every peer has answered, and
/// after the next start a switch goes through without the peers' receipts.
/// No key is read or changed that way, and whoever can write
/// there can already stop the node by removing a file. Closing it takes an
/// authenticated store for the announcer's state, which is a good deal of
/// complexity for a limited problem. This is followed up in issue #57 and
/// under the internal case number FS-0229.
pub const PENDING_FILE: &str = "pending-rotation.json";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingOnDisk {
    announcement: crate::announcement::AnnouncementJson,
    new_cert_pem: String,
    /// Peers that have not yet acked.
    waiting_for: Vec<String>,
    /// Peers counted as answered *(0.12.0)*. Always written. When it is there,
    /// a start waits for every peer its schedule holds that is not named here,
    /// so a peer added to the list after the announcement is waited for too; a
    /// file without it is read by `waiting_for`. `null` is refused.
    #[serde(default, deserialize_with = "answered_list")]
    answered: Option<Vec<String>>,
    first_announced: i64,
}

/// Reads `answered` in the promise when it is there: a list of names, not
/// `null` *(0.12.0)*. When it is not there, it is `None`.
fn answered_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    <Vec<String> as serde::Deserialize>::deserialize(d).map(Some)
}

impl Announcer {
    /// Write the pending announcement to disk.
    ///
    /// `prepare` and `acked` call this themselves *(0.10.0)*, and so does
    /// `acked_handled` *(0.12.0)*; calling it again does no harm. **The
    /// private key is not included.** It already lives in `new/` from
    /// `prepare`, and writing it a second time would have given us two places
    /// to protect and one to forget.
    pub fn save_pending(&self) -> Result<(), TlsError> {
        let _one = self.one_at_a_time()?;
        self.write_pending()
    }

    /// [`Announcer::save_pending`], for a caller that holds the operation
    /// lock.
    fn write_pending(&self) -> Result<(), TlsError> {
        let path = self.dir.join(PENDING_FILE);
        let v = self
            .pending
            .read()
            .map_err(|_| TlsError::poisoned("the pending lock"))?;
        let Some(v) = v.as_ref() else {
            // Nothing to store: remove any old file so a restart does not
            // think a promise is lying there. "Not there" is fine; a failure
            // is said, with what it means *(0.11.0)* — it used to be ignored.
            return files::remove(
                &path,
                "nothing is pending, but the next start would read this file as a promised \
                 rotation — remove it",
            )
            .map(|_| ());
        };
        let r = self
            .schedule
            .read()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?;
        self.write_promise(&v.announcement, &v.new_cert_pem, &r)
    }

    /// Writes the promise of `announcement`, whose certificate is
    /// `new_cert_pem`, with who is waited for, who has answered and when it
    /// was first announced by `schedule` *(0.12.0)*.
    fn write_promise(
        &self,
        announcement: &Announcement,
        new_cert_pem: &str,
        schedule: &Schedule,
    ) -> Result<(), TlsError> {
        let path = self.dir.join(PENDING_FILE);
        let on_disk = PendingOnDisk {
            announcement: announcement.to_json()?,
            new_cert_pem: new_cert_pem.to_string(),
            waiting_for: schedule
                .waiting_for()
                .into_iter()
                .map(str::to_string)
                .collect(),
            answered: Some(schedule.answered()),
            first_announced: schedule.first_announced().unwrap_or(0),
        };
        let text = serde_json::to_string_pretty(&on_disk)
            .map_err(|e| TlsError::Encode(format!("the pending rotation as JSON: {e}")))?;
        files::write(
            &path,
            "the pending file",
            MAX_STATE_FILE_LEN,
            text.as_bytes(),
            0o600,
        )
    }

    /// Read a promise back after a restart.
    ///
    /// Without this, a restart between announcement and switch would forget
    /// that we had promised something binding — and the peer, which has acked
    /// and awaits the new certificate, would be left holding a promise nobody keeps.
    ///
    /// **The material is read from `new/`, not from the file.** The file
    /// carries only the announcement, who we are waiting for and who counts as
    /// answered; the private key lies where it was written in `prepare`. When
    /// the file names who counts as answered, every peer the schedule given
    /// to [`Announcer::new`] holds that is not among them is waited for, one
    /// added to the list after the announcement included; a file that does
    /// not name them is read by its waiting list, through
    /// [`Schedule::restore_announced`] *(0.12.0)*. A promise whose certificate
    /// is already the current one was switched before the restart; only its
    /// cleanup is left, and that is done here *(0.10.0)*. That holds too for a
    /// switch [`Announcer::restore_material`] has just finished *(0.12.0)*.
    ///
    /// A file over [`MAX_STATE_FILE_LEN`] is [`TlsError::Io`], refused before
    /// it is read, and a `new_cert_pem` in it over
    /// [`MAX_CERT_PEM_LEN`](crate::announcement::MAX_CERT_PEM_LEN) bytes is
    /// [`TlsError::Proof`] *(0.12.0)*. Content that is not JSON of the right
    /// form, not UTF-8 included, is [`TlsError::Proof`] naming the file, in
    /// fixed words that do not show the content *(0.12.0)*. A pair in `new/`
    /// that cannot be loaded gives the class and text of what failed, with a
    /// note that it was met while loading the pair the pending rotation
    /// announced. Only when a file of the pair is not there, or its content
    /// is damaged (`Pem`, `Certificate`, `KeyMismatch`, `Envelope`), does the
    /// note say that the promise cannot be kept and an operator must clean up;
    /// for anything else, such as a failure of the system or a wrong password,
    /// it says that the promise stands and nothing was changed *(0.12.0)*.
    fn restore_pending(&mut self) -> Result<bool, TlsError> {
        let Some((on_disk, k)) = self.read_promise()? else {
            return Ok(false);
        };
        let current = self
            .material
            .read()
            .map_err(|_| TlsError::poisoned("the material lock"))?
            .current
            .0
            .clone();
        if same_fingerprint(k.new_fingerprint(), &current) {
            let removed = self.clean_up_switch(&current)?;
            if !removed.is_empty() {
                let removed: Vec<String> =
                    removed.iter().map(|p| p.display().to_string()).collect();
                self.repaired.push(format!(
                    "removed {}: the promise announces {current}, the certificate already in use, \
                     so the switch was done and only its cleanup was left",
                    removed.join(" and ")
                ));
            }
            return Ok(false);
        }
        let new_dir = self.dir.join(NEW_DIR);
        // What failed keeps its class and text; the note says where, and the
        // advice to clean up is given only for a pair that is not there or is
        // damaged. A failure of the system, or a wrong password, leaves the
        // promise standing (0.12.0).
        let met = format!(
            "; this was met while loading the pair in {} that the pending rotation announced",
            new_dir.display()
        );
        let stands = format!("{met}; the promise stands, and nothing was changed");
        let present = self
            .pair_files_there(&new_dir)
            .map_err(|e| files::with_note(e, &stands))?;
        if !present {
            self.refuse_other_form_in_new(&new_dir)?;
        }
        let m = self.load(&new_dir).map_err(|e| {
            let damaged = !present
                || matches!(
                    e,
                    TlsError::Pem(_)
                        | TlsError::Certificate(_)
                        | TlsError::KeyMismatch(_)
                        | TlsError::Envelope(_)
                );
            if damaged {
                files::with_note(
                    e,
                    &format!(
                        "{met}, so the promise cannot be kept — this must be cleaned up by an \
                         operator"
                    ),
                )
            } else {
                files::with_note(e, &stands)
            }
        })?;
        let der = m.leaf_der()?.to_vec();
        let new_pkcs8 = crate::pkcs8::pkcs8_p256(m.key_der(), &der)?;

        #[allow(deprecated)]
        let pending = Pending {
            announcement: k,
            new_cert_pem: on_disk.new_cert_pem,
            new_pkcs8,
        };
        *self
            .pending
            .write()
            .map_err(|_| TlsError::poisoned("the pending lock"))? = Some(pending);

        let mut r = self
            .schedule
            .write()
            .map_err(|_| TlsError::poisoned("the rotation lock"))?;
        match on_disk.answered {
            Some(answered) => r.restore_answered(&answered, on_disk.first_announced),
            None => r.restore_announced(on_disk.waiting_for, on_disk.first_announced),
        }
        Ok(true)
    }

    /// Reads the promise in [`PENDING_FILE`] and the announcement it holds,
    /// with the checks [`Announcer::restore_pending`] describes. `None` when
    /// there is none *(0.12.0)*.
    fn read_promise(&self) -> Result<Option<(PendingOnDisk, Announcement)>, TlsError> {
        let path = self.dir.join(PENDING_FILE);
        let Some(bytes) = files::read(&path, "the pending file", MAX_STATE_FILE_LEN, Whose::Own)?
        else {
            return Ok(None);
        };
        let on_disk: PendingOnDisk = serde_json::from_slice(&bytes).map_err(|e| {
            TlsError::Proof(format!(
                "the pending file {} could not be parsed: {}",
                path.display(),
                json_fault(&e)
            ))
        })?;
        crate::announcement::check_cert_pem_len(
            "new_cert_pem in the pending file",
            &on_disk.new_cert_pem,
        )
        .map_err(|e| files::in_file(e.params_as_proof(), &path))?;

        let k =
            Announcement::from_json(&on_disk.announcement).map_err(|e| files::in_file(e, &path))?;
        Ok(Some((on_disk, k)))
    }
}

impl Schedule {
    /// Set the state back to "announced" after a restart (§6.9c).
    ///
    /// Preserves **who we have already heard back from** and **when we first
    /// announced** — otherwise a restart would reset the 12-hour clock, and
    /// the alarm would never fire in a service that restarts often.
    ///
    /// Only peers the schedule holds, those given to [`Schedule::new`] with
    /// any added or removed since, are waited for *(0.11.0)*: a peer the
    /// consumer has taken out of its list is not,
    /// or a decommissioned module would block the rotation. A peer
    /// left out by mistake gets a certificate it has not acked, and the trust
    /// failure that follows is visible and stops the traffic to it.
    pub fn restore_announced(&mut self, waiting_for: Vec<String>, first_announced: i64) {
        self.state = ChainState::Announced {
            waiting_for: waiting_for
                .into_iter()
                .filter(|p| self.peers.contains(p))
                .collect(),
            first_announced,
        };
    }

    /// Sets the state back to "announced" after a restart from the peers
    /// counted as answered *(0.12.0)*: every peer the schedule holds that is
    /// not among `answered` is waited for, one added to the list after the
    /// announcement included. `first_announced` is kept as
    /// [`Schedule::restore_announced`] keeps it.
    fn restore_answered(&mut self, answered: &[String], first_announced: i64) {
        let answered: BTreeSet<&str> = answered.iter().map(String::as_str).collect();
        self.state = ChainState::Announced {
            waiting_for: self
                .peers
                .iter()
                .filter(|p| !answered.contains(p.as_str()))
                .cloned()
                .collect(),
            first_announced,
        };
    }

    /// The peers counted as answered to the pending announcement: every peer
    /// that is not waited for. Empty when nothing is announced *(0.12.0)*.
    fn answered(&self) -> Vec<String> {
        match &self.state {
            ChainState::Announced { waiting_for, .. } => self
                .peers
                .iter()
                .filter(|p| !waiting_for.contains(*p))
                .cloned()
                .collect(),
            ChainState::Idle { .. } => Vec::new(),
        }
    }
}

// --------------------------------------------------------------------------- //
// Falling to mode 1 on an identity deviation (§6.8b, M-8/M-27)
// --------------------------------------------------------------------------- //

/// Why a connection must fall back to mode 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Deviation {
    /// The peer presented something that is neither `current` nor a stored `next`.
    UnknownCertificate {
        /// What we saw.
        observed: String,
    },
    /// A signature on an announcement did not hold.
    InvalidSignature(String),
    /// The peer presented a certificate it has **abandoned**.
    AbandonedCertificate {
        /// What we saw.
        observed: String,
    },
}

/// The longest detail of [`Deviation::InvalidSignature`] its message shows, in
/// characters; a longer one is cut there, and the message says so *(0.12.0)*.
const MAX_DETAIL_SHOWN: usize = 1024;

/// What a [`Deviation`] observed, as its message shows it: the first 16
/// characters and `…` when it is a fingerprint, by its length otherwise
/// *(0.12.0)*.
fn shown_observed(observed: &str) -> String {
    if crate::canonical::require_fingerprint(observed, "observed").is_ok() {
        format!("({}…)", observed.chars().take(16).collect::<String>())
    } else {
        format!("(a value of {} bytes, not a fingerprint)", observed.len())
    }
}

/// The detail of [`Deviation::InvalidSignature`] as its message shows it: at
/// most [`MAX_DETAIL_SHOWN`] characters, with a note when it was cut, by its
/// length when what would be shown holds a control character, and as
/// `(no detail)` when it is empty *(0.12.0)*. No more than the shown
/// characters are read, so the cost is bounded.
fn shown_detail(detail: &str) -> String {
    if detail.is_empty() {
        return "(no detail)".to_string();
    }
    let shown: String = detail.chars().take(MAX_DETAIL_SHOWN).collect();
    if shown.chars().any(char::is_control) {
        return format!(
            "(a text of {} bytes with a control character, not shown)",
            detail.len()
        );
    }
    if shown.len() < detail.len() {
        format!(
            "{shown}… (cut after {MAX_DETAIL_SHOWN} characters; {} bytes in all)",
            detail.len()
        )
    } else {
        shown
    }
}

impl Deviation {
    /// The message the operator gets. Says what happened and what must be done.
    ///
    /// It never fails, whatever the deviation holds *(0.11.0)*. An `observed`
    /// that is a fingerprint, 64 lowercase hex characters, is shown by its
    /// first 16 characters and `…`; anything else by its length, as
    /// `(a value of N bytes, not a fingerprint)` *(0.12.0)*. `peer` is shown as
    /// it is when it is a free-text name of 1 to 64 characters, by
    /// [`canonical::require_name`](crate::canonical::require_name), and as
    /// `(a name of N bytes, not shown)` otherwise *(0.12.0)*.
    ///
    /// The detail of `InvalidSignature` is shown up to 1024 characters. A
    /// longer one is cut there and followed by
    /// `… (cut after 1024 characters; N bytes in all)`; one with a control
    /// character among the characters shown is given as
    /// `(a text of N bytes with a control character, not shown)`, and an
    /// empty one as `(no detail)` *(0.12.0)*.
    pub fn message(&self, peer: &str) -> String {
        let peer = shown_name(peer);
        let what = match self {
            Deviation::UnknownCertificate { observed } => format!(
                "presented a certificate we do not know {}",
                shown_observed(observed)
            ),
            Deviation::InvalidSignature(d) => {
                format!(
                    "sent an announcement that did not hold: {}",
                    shown_detail(d)
                )
            }
            Deviation::AbandonedCertificate { observed } => format!(
                "presented a certificate it has abandoned {} — a rollback, or a replay",
                shown_observed(observed)
            ),
        };
        format!(
            "TRUST FAILURE against {peer}: the peer {what}. Traffic to {peer} must stop, \
             and the connection must go back to mode 1 (pinning). An operator must approve the \
             identity anew before it can be used. This is NOT retried automatically — a retry \
             against an identity we cannot verify is just one more chance for whoever stands in \
             the middle."
        )
    }
}

/// The outcome of an identity deviation: **always** mode 1, never a retry.
///
/// The return type exists so the call site cannot choose anything else — the
/// newtype move: enforce the rule with the construction, not with someone
/// remembering it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallToMode1 {
    /// What triggered the fall.
    pub deviation: Deviation,
}

impl FallToMode1 {
    /// Register a deviation. There is no other constructor, and no way back to
    /// mode 2 without an operator action.
    pub fn at(deviation: Deviation) -> Self {
        Self { deviation }
    }

    /// The mode the connection must be put in afterwards — by the consumer;
    /// nettls switches no mode itself *(0.11.0)*. Always the same.
    pub fn mode(&self) -> Mode {
        Mode::Pinning
    }

    /// Should this be retried? Never.
    pub fn can_retry(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod restart_and_deviation_tests {
    use super::*;

    #[test]
    fn restore_preserves_who_has_acked() {
        // Without this a restart would reset who has answered, and a peer
        // would have to ack again for no reason.
        let mut r = Schedule::new(vec!["service".to_string(), "portal".to_string()], 0).unwrap();
        r.restore_announced(vec!["portal".to_string()], 500);
        assert_eq!(r.waiting_for(), vec!["portal"]);
        assert_eq!(r.first_announced(), Some(500));
    }

    #[test]
    fn restore_preserves_the_alarm_clock() {
        // M-26, and the part that is easy to get wrong: restart often enough,
        // with the clock reset every time, and the alarm NEVER fires.
        let mut r = Schedule::new(vec!["service".to_string()], 0).unwrap();
        r.restore_announced(vec!["service".to_string()], 0);
        assert!(
            r.alarm(ALARM_AFTER_S),
            "the alarm must fire based on the ORIGINAL time"
        );
    }

    #[test]
    fn deviation_always_gives_mode1_and_never_a_retry() {
        for a in [
            Deviation::UnknownCertificate {
                observed: "aa".repeat(32),
            },
            Deviation::InvalidSignature("prev did not hold".into()),
            Deviation::AbandonedCertificate {
                observed: "bb".repeat(32),
            },
        ] {
            let f = FallToMode1::at(a);
            assert_eq!(f.mode(), Mode::Pinning);
            assert!(!f.can_retry());
        }
    }

    #[test]
    fn message_says_what_happened_and_what_must_be_done() {
        let m = FallToMode1::at(Deviation::AbandonedCertificate {
            observed: "cc".repeat(32),
        })
        .deviation
        .message("gateway");
        assert!(m.contains("TRUST FAILURE"), "{m}");
        assert!(m.contains("gateway"), "{m}");
        assert!(m.contains("abandoned"), "{m}");
        assert!(m.contains("approve the identity anew"), "{m}");
        assert!(m.contains("NOT retried automatically"), "{m}");
        // The crate tells what must happen; it does not claim to have switched.
        assert!(m.contains("must go back to mode 1"), "{m}");
        assert!(!m.contains("now stands in"), "{m}");
    }

    #[test]
    fn observed_is_shown_by_its_head_as_a_fingerprint_and_by_its_length_otherwise() {
        // 0.12.0: a fingerprint keeps its 16-character head; anything else,
        // multi-byte characters and the empty string included, is shown by
        // its length.
        let fp = "ab".repeat(32);
        for (observed, shown) in [
            (fp.clone(), "(abababababababab…)".to_string()),
            (
                format!("{fp}a"),
                "(a value of 65 bytes, not a fingerprint)".to_string(),
            ),
            (
                fp.to_uppercase(),
                "(a value of 64 bytes, not a fingerprint)".to_string(),
            ),
            (
                "æøå".repeat(10),
                "(a value of 60 bytes, not a fingerprint)".to_string(),
            ),
            (
                format!("{}ø", "a".repeat(15)),
                "(a value of 17 bytes, not a fingerprint)".to_string(),
            ),
            (
                String::new(),
                "(a value of 0 bytes, not a fingerprint)".to_string(),
            ),
        ] {
            for d in [
                Deviation::UnknownCertificate {
                    observed: observed.clone(),
                },
                Deviation::AbandonedCertificate {
                    observed: observed.clone(),
                },
            ] {
                let m = d.message("gateway");
                assert!(m.contains(&format!(" {shown}")), "{m}");
            }
        }
    }

    #[test]
    fn a_peer_is_shown_by_its_name_within_the_free_text_rule_and_by_its_length_otherwise() {
        // 0.12.0: the rule `Report::collect` holds a peer's name to, in the
        // three messages about a peer.
        let disagreement = check_mode(Mode::Rolling, Mode::Pinning);
        let mut drift = ClockDrift::new();
        drift.observe(1040, 1000);
        let failure = Deviation::InvalidSignature("prev did not hold".into());
        let at_bound = "p".repeat(64);
        for (peer, shown) in [
            ("Gateway.Example".to_string(), "Gateway.Example".to_string()),
            (at_bound.clone(), at_bound.clone()),
            (
                "p".repeat(65),
                "(a name of 65 bytes, not shown)".to_string(),
            ),
            (
                "Gate\nway".to_string(),
                "(a name of 8 bytes, not shown)".to_string(),
            ),
            (String::new(), "(a name of 0 bytes, not shown)".to_string()),
            (" ".to_string(), "(a name of 1 byte, not shown)".to_string()),
        ] {
            let m = disagreement.message(&peer).unwrap();
            assert!(
                m.starts_with(&format!(
                    "mode disagreement with {shown}: we stand in «rolling», {shown} runs"
                )),
                "{m}"
            );
            let m = drift.message(&peer).unwrap();
            assert!(
                m.starts_with(&format!("clock drift against {shown}: 40 seconds.")),
                "{m}"
            );
            let m = failure.message(&peer);
            assert!(
                m.starts_with(&format!("TRUST FAILURE against {shown}: ")),
                "{m}"
            );
            assert!(m.contains(&format!("Traffic to {shown} must stop")), "{m}");
        }
    }

    #[test]
    fn a_detail_over_1024_characters_is_cut_and_says_so() {
        // 0.12.0: two-byte characters, so the cut falls between characters
        // and not bytes.
        let at_bound = "ø".repeat(MAX_DETAIL_SHOWN);
        let m = Deviation::InvalidSignature(at_bound.clone()).message("gateway");
        assert!(
            m.contains(&format!("did not hold: {at_bound}. Traffic to gateway")),
            "{m}"
        );

        let over = "ø".repeat(MAX_DETAIL_SHOWN + 1);
        let m = Deviation::InvalidSignature(over).message("gateway");
        assert!(
            m.contains(&format!(
                "did not hold: {at_bound}… (cut after 1024 characters; 2050 bytes in all). \
                 Traffic to gateway"
            )),
            "{m}"
        );
    }

    #[test]
    fn a_detail_with_a_control_character_is_shown_by_its_length() {
        // 0.12.0
        let m = Deviation::InvalidSignature("prev did\nnot hold".into()).message("gateway");
        assert!(
            m.contains(
                "did not hold: (a text of 17 bytes with a control character, not shown). \
                 Traffic to gateway"
            ),
            "{m}"
        );
    }

    #[test]
    fn an_empty_detail_is_shown_as_no_detail() {
        // 0.12.0
        let m = Deviation::InvalidSignature(String::new()).message("gateway");
        assert!(
            m.contains("did not hold: (no detail). Traffic to gateway"),
            "{m}"
        );
    }
}

/// Our own generation triple, as a readable value — fingerprints only.
///
/// The consumer needs insight into what we hold (status, logging, operator
/// display); it never needs — and never gets — the private keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnTrio {
    /// The retired generation still used for signing: the anchor's previous
    /// until the first switch. `None` when the anchor has none, and after a
    /// start that found the previous-key file missing and served another
    /// certificate from `dir`, until the next switch *(0.12.0)*.
    pub previous_fingerprint: Option<String>,
    /// What we serve right now.
    pub current_fingerprint: String,
    /// An announced successor awaiting acknowledgement, if any.
    pub next_fingerprint: Option<String>,
}

#[cfg(test)]
mod poisoned_tests {
    use super::*;

    /// A thread that panics while holding a lock leaves it poisoned.
    fn poison<T: Send + Sync + 'static>(lock: &Arc<RwLock<T>>) {
        let lock = Arc::clone(lock);
        let _ = std::thread::spawn(move || {
            let _held = lock.write().unwrap();
            panic!("poison the lock");
        })
        .join();
    }

    /// With a poisoned lock the calls that read under it give the error, and
    /// not "not yet" or "nothing is out"; `prepare` stops before it writes
    /// anything (0.12.0).
    #[test]
    fn a_poisoned_lock_gives_an_error_and_not_an_ordinary_answer() {
        let dir = std::env::temp_dir().join(format!("nettls-poisoned-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let params = SelfSignedParams::new("localhost", ["localhost"]);
        let material = TlsMaterial::load(&CertSource::self_signed(params.clone())).unwrap();
        let announcer = Announcer::new(
            "gateway",
            &dir,
            params,
            Arc::new(RotatingResolver::new(&material).unwrap()),
            OwnMaterial {
                previous: None,
                current: (
                    material.fingerprint_sha256(),
                    material.anchor_pkcs8().unwrap(),
                ),
            },
            Schedule::new(vec!["service".to_string()], 0).unwrap(),
            None,
        )
        .unwrap();
        assert!(announcer.should_announce(100).unwrap());
        assert!(announcer.pending().unwrap().is_none());

        poison(&announcer.schedule);
        let err = announcer.should_announce(100).unwrap_err();
        assert!(matches!(err, TlsError::LockPoisoned(_)), "{err:?}");

        poison(&announcer.pending);
        let err = announcer.pending().unwrap_err();
        assert!(matches!(err, TlsError::LockPoisoned(_)), "{err:?}");
        let err = announcer.prepare(100).unwrap_err();
        assert!(matches!(err, TlsError::LockPoisoned(_)), "{err:?}");
        assert!(
            !dir.join("new").exists(),
            "prepare wrote a new certificate before it met the poisoned lock"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod another_process_tests {
    use super::*;

    /// In another process than the one the announcer was made in, the calls
    /// that read it give the error the calls that change it give (0.12.0).
    #[test]
    fn the_read_calls_refuse_in_another_process_as_the_changing_calls_do() {
        let dir = std::env::temp_dir().join(format!("nettls-another-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let params = SelfSignedParams::new("localhost", ["localhost"]);
        let material = TlsMaterial::load(&CertSource::self_signed(params.clone())).unwrap();
        let mut announcer = Announcer::new(
            "gateway",
            &dir,
            params,
            Arc::new(RotatingResolver::new(&material).unwrap()),
            OwnMaterial {
                previous: None,
                current: (
                    material.fingerprint_sha256(),
                    material.anchor_pkcs8().unwrap(),
                ),
            },
            Schedule::new(vec!["service".to_string()], 0).unwrap(),
            None,
        )
        .unwrap();
        announcer.pid = std::process::id().wrapping_add(1);

        let changing = announcer.save_pending().unwrap_err();
        assert!(matches!(changing, TlsError::Io { .. }), "{changing:?}");
        let expected = changing.to_string();
        assert!(expected.contains("made in another process"), "{expected}");

        let errors = [
            announcer.own_trio().map(|_| ()).unwrap_err(),
            announcer.should_announce(100).map(|_| ()).unwrap_err(),
            announcer.status(100, 200).map(|_| ()).unwrap_err(),
            announcer.pending().map(|_| ()).unwrap_err(),
        ];
        for err in errors {
            assert!(matches!(err, TlsError::Io { .. }), "{err:?}");
            assert_eq!(err.to_string(), expected);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod bound_tests {
    use super::*;
    use crate::announcement::MAX_CERT_PEM_LEN;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("nettls-announcer-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Makes the file at `path` `len` bytes long without writing data: the
    /// file is created if missing and extended with a hole of zero bytes.
    fn set_len(path: &std::path::Path, len: usize) {
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap()
            .set_len(len as u64)
            .unwrap();
    }

    fn anchor() -> TlsMaterial {
        TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::new(
            "localhost",
            ["localhost"],
        )))
        .unwrap()
    }

    /// An announcer named "gateway" over `dir`, anchored in `anchor` and
    /// waiting for "service".
    fn announcer(
        dir: &std::path::Path,
        anchor: &TlsMaterial,
        password: Option<&str>,
    ) -> Result<Announcer, TlsError> {
        Announcer::new(
            "gateway",
            dir,
            SelfSignedParams::new("localhost", ["localhost"]),
            Arc::new(RotatingResolver::new(anchor).unwrap()),
            OwnMaterial {
                previous: None,
                current: (anchor.fingerprint_sha256(), anchor.anchor_pkcs8().unwrap()),
            },
            Schedule::new(vec!["service".to_string()], 0).unwrap(),
            password.map(|p| krypto::SecretString::from_string(p.to_string()).unwrap()),
        )
    }

    fn refused(made: Result<Announcer, TlsError>) -> TlsError {
        match made {
            Ok(_) => panic!("the announcer was made"),
            Err(e) => e,
        }
    }

    #[test]
    fn a_locked_file_over_the_bound_is_refused_before_it_is_read() {
        // 0.12.0: `lockbox::unlock` refuses such a file too, but only once it
        // has been read whole; this refusal says it was not read. A file over
        // its bound is `Io`, as every file of nettls' own is.
        let d = scratch("locked");
        let anchor = anchor();
        let max = crate::lockbox::MAX_FILE_LEN;
        let text = |what: &str| {
            format!(
                "{what} is {} bytes, over the bound of {max} bytes; it was not read",
                max + 1
            )
        };

        let previous = d.join(Announcer::PREVIOUS_LOCKED_FILE);
        set_len(&previous, max + 1);
        let err = refused(announcer(&d, &anchor, Some("secret")));
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(previous.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(
            err.to_string().contains(&text("the previous-key file")),
            "{err}"
        );
        std::fs::remove_file(&previous).unwrap();

        // The locked pair in `new/` is read when a promised rotation is
        // restored.
        announcer(&d, &anchor, Some("secret"))
            .unwrap()
            .prepare(100)
            .unwrap();
        let locked_in_new = d.join(NEW_DIR).join(Announcer::LOCKED_FILE);
        set_len(&locked_in_new, max + 1);
        let err = refused(announcer(&d, &anchor, Some("secret")));
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(locked_in_new.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(
            err.to_string()
                .contains("the promise stands, and nothing was changed"),
            "{err}"
        );
        assert!(err.to_string().contains(&text("the locked file")), "{err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_cleartext_state_file_over_1_mib_is_refused_before_it_is_read() {
        // 0.12.0
        let d = scratch("cleartext");
        let anchor = anchor();
        let over = MAX_STATE_FILE_LEN + 1;

        // At the bound the file is not refused for its size: it is read into
        // locked memory, and refused there when that much cannot be locked, or
        // as JSON it cannot parse.
        let previous = d.join(Announcer::PREVIOUS_CLEARTEXT_FILE);
        set_len(&previous, MAX_STATE_FILE_LEN);
        let err = refused(announcer(&d, &anchor, None));
        assert!(
            matches!(err, TlsError::Proof(_) | TlsError::LockedMemory(_)),
            "{err:?}"
        );
        set_len(&previous, over);
        let err = refused(announcer(&d, &anchor, None));
        assert!(matches!(err, TlsError::Io { .. }), "{err:?}");
        assert!(
            err.to_string().contains(
                "the previous-key file is 1048577 bytes, over the bound of 1048576 bytes"
            ),
            "{err}"
        );
        std::fs::remove_file(&previous).unwrap();

        set_len(&d.join(PENDING_FILE), over);
        let err = refused(announcer(&d, &anchor, None));
        assert!(matches!(err, TlsError::Io { .. }), "{err:?}");
        assert!(
            err.to_string()
                .contains("the pending file is 1048577 bytes, over the bound of 1048576 bytes"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_of_the_announcer_that_is_a_link_is_refused_at_start() {
        // 0.12.0: nettls' own files are never links.
        let d = scratch("link");
        let anchor = anchor();
        let elsewhere = d.join("elsewhere");
        std::fs::write(&elsewhere, b"not ours").unwrap();
        let locked = d.join(Announcer::LOCKED_FILE);
        std::os::unix::fs::symlink(&elsewhere, &locked).unwrap();
        let err = refused(announcer(&d, &anchor, Some("secret")));
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(locked.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(err.to_string().contains("is a symbolic link"), "{err}");

        // `new/` is a directory of nettls' own.
        std::fs::remove_file(&locked).unwrap();
        std::fs::create_dir(d.join("elsewhere-dir")).unwrap();
        std::os::unix::fs::symlink(d.join("elsewhere-dir"), d.join(NEW_DIR)).unwrap();
        let err = refused(announcer(&d, &anchor, Some("secret")));
        match &err {
            TlsError::Io { path, .. } => {
                assert_eq!(path.as_deref(), Some(d.join(NEW_DIR).as_path()))
            }
            other => panic!("expected Io, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_start_removes_what_interrupted_writes_left_and_says_so() {
        // 0.12.0: every temp file, in the directory and in `new/`.
        let d = scratch("settle-at-start");
        std::fs::create_dir(d.join(NEW_DIR)).unwrap();
        let left = [
            d.join("material.tmp"),
            d.join("previous-key.tmp"),
            d.join("pending-rotation.tmp"),
            d.join(NEW_DIR).join("material.tmp"),
            d.join(NEW_DIR).join("cert.tmp"),
        ];
        for path in &left {
            std::fs::write(path, b"half").unwrap();
        }
        let a = announcer(&d, &anchor(), None).unwrap();
        for path in &left {
            assert!(!path.exists(), "{} is left", path.display());
        }
        // And then `new/`, which no promise names (0.12.0).
        assert_eq!(a.repaired().len(), left.len() + 1, "{:?}", a.repaired());
        assert!(!d.join(NEW_DIR).exists());
        assert!(
            a.repaired()[left.len()].contains("which no promise names"),
            "{:?}",
            a.repaired()
        );
        for (said, path) in a.repaired().iter().zip(&left) {
            assert!(
                said.starts_with(&format!("removed {}", path.display())),
                "{said}"
            );
        }
        // Without a password the previous key is in `previous-key.json`.
        assert!(
            a.repaired()[1].contains(&format!(
                "an interrupted write of {}",
                d.join(Announcer::PREVIOUS_CLEARTEXT_FILE).display()
            )),
            "{:?}",
            a.repaired()
        );
        // Nothing left: nothing repaired.
        // A restart lets go of the running announcer first (0.12.0).
        drop(a);
        assert!(
            announcer(&d, &anchor(), None)
                .unwrap()
                .repaired()
                .is_empty()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_directory_where_a_temp_file_goes_stops_the_start_and_is_named() {
        // 0.12.0: not a temp file nettls wrote, so it is left as it is.
        let d = scratch("temp-dir-at-start");
        let tmp = d.join("pending-rotation.tmp");
        std::fs::create_dir(&tmp).unwrap();
        let err = refused(announcer(&d, &anchor(), None));
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(tmp.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(tmp.is_dir());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_clean_up_stopped_between_new_and_the_promise_is_finished_by_the_next_start() {
        // 0.12.0: `new/` is removed first; a switch that stops before the
        // promise is removed leaves the promise, naming the certificate in
        // use, and no `new/`.
        let d = scratch("clean-up-order");
        let anchor = anchor();
        let a = announcer(&d, &anchor, None).unwrap();
        let announced = a.prepare(100).unwrap();
        let signing_key = krypto::SecretBuf::from_vec(vec![3u8; 64]).unwrap();
        let key = krypto::sign::mldsa65_ed25519_public(&signing_key).unwrap();
        let rc = Receipt::new(
            "service",
            "gateway",
            announced.new_fingerprint(),
            100,
            &signing_key,
        )
        .unwrap();
        a.acked("service", &rc, &key).unwrap();
        let promise = std::fs::read(d.join(PENDING_FILE)).unwrap();
        a.roll_if_ready(200).unwrap().expect("the switch");
        assert!(!d.join(NEW_DIR).exists() && !d.join(PENDING_FILE).exists());
        std::fs::write(d.join(PENDING_FILE), promise).unwrap();

        // A restart lets go of the running announcer first (0.12.0).
        drop(a);
        let b = announcer(&d, &anchor, None).unwrap();
        assert!(!d.join(PENDING_FILE).exists(), "the promise is left");
        assert_eq!(
            b.own_trio().unwrap().current_fingerprint,
            announced.new_fingerprint()
        );
        assert_eq!(b.repaired().len(), 1, "{:?}", b.repaired());
        assert!(
            b.repaired()[0].contains("so the switch was done and only its cleanup was left"),
            "{:?}",
            b.repaired()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_previous_key_file_written_in_place_is_the_json_of_its_fields() {
        // 0.12.0: the key is serialized from locked memory straight into a
        // locked buffer, and the bytes on disk are those `serde_json::to_vec`
        // gives for the owned struct with a `Vec<u8>`; the certificate is the
        // one the resolver serves, the anchor's.
        #[derive(serde::Serialize)]
        struct AsBefore {
            fingerprint: String,
            pkcs8: Vec<u8>,
            current: Option<String>,
            rolled_at: Option<i64>,
            cert_pem: Option<String>,
        }
        let d = scratch("previous-bytes");
        let anchor = anchor();
        let a = announcer(&d, &anchor, None).unwrap();
        let key = anchor.anchor_pkcs8().unwrap();
        let (fp, current) = (anchor.fingerprint_sha256(), "ab".repeat(32));
        a.save_previous(
            &(fp.clone(), crate::secret::copy(&key).unwrap()),
            &current,
            200,
        )
        .unwrap();
        let cert_pem = String::from_utf8(
            crate::pem::encode("CERTIFICATE", anchor.leaf_der().unwrap()).unwrap(),
        )
        .unwrap();
        let before = AsBefore {
            fingerprint: fp,
            pkcs8: key.expose(|b| b.to_vec()),
            current: Some(current.clone()),
            rolled_at: Some(200),
            cert_pem: Some(cert_pem),
        };
        assert_eq!(
            std::fs::read(d.join(Announcer::PREVIOUS_CLEARTEXT_FILE)).unwrap(),
            serde_json::to_vec(&before).unwrap()
        );
        let back = a.read_previous().unwrap().unwrap();
        assert_eq!(&back.pkcs8[..], &before.pkcs8[..]);
        assert_eq!(back.current.as_deref(), Some(current.as_str()));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_locked_material_is_the_chain_a_newline_and_the_key() {
        // 0.12.0: the cleartext built in place in locked memory is the
        // concatenation `load` splits.
        let d = scratch("locked-material-bytes");
        let anchor = anchor();
        announcer(&d, &anchor, Some("secret"))
            .unwrap()
            .save(&anchor, &d)
            .unwrap();
        let (cert, key) = anchor.pem_pair().unwrap();
        let concatenated = key.expose(|k| [&cert[..], b"\n", k].concat());
        let file = std::fs::read(d.join(Announcer::LOCKED_FILE)).unwrap();
        let password = krypto::SecretString::from_string("secret".to_string()).unwrap();
        crate::lockbox::unlock(&password, &file)
            .unwrap()
            .expose(|b| assert_eq!(b, &concatenated[..]));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_ml_dsa_65_pair_is_locked_and_loaded_again() {
        // 0.12.0
        let d = scratch("locked-ml-dsa");
        let anchor = TlsMaterial::load(&CertSource::self_signed(
            SelfSignedParams::new("localhost", ["localhost"])
                .key(crate::material::KeyKind::MlDsa65),
        ))
        .unwrap();
        let a = announcer(&d, &anchor, Some("secret")).unwrap();
        a.save(&anchor, &d).unwrap();
        let back = a.load(&d).unwrap();
        assert_eq!(back.fingerprint_sha256(), anchor.fingerprint_sha256());
        assert_eq!(
            back.key_kind().unwrap(),
            Some(crate::material::KeyKind::MlDsa65)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A value whose JSON is a string of `first` letters the first time it is
    /// serialized and of `second` letters after; `None` fails instead.
    struct Changing {
        first: Option<usize>,
        second: Option<usize>,
        calls: std::cell::Cell<u32>,
    }

    impl serde::Serialize for Changing {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let call = self.calls.get();
            self.calls.set(call + 1);
            match if call == 0 { self.first } else { self.second } {
                Some(n) => s.serialize_str(&"a".repeat(n)),
                None => Err(serde::ser::Error::custom("the test value refuses")),
            }
        }
    }

    fn changing(first: Option<usize>, second: Option<usize>) -> Changing {
        Changing {
            first,
            second,
            calls: std::cell::Cell::new(0),
        }
    }

    #[test]
    fn json_longer_or_shorter_than_counted_is_encode() {
        // 0.12.0: `"aaa"` is counted as 5 bytes; the JSON written in place is
        // then 6 or 4.
        for (second, text) in [
            (
                4,
                "a test value as JSON came out longer than the 5 bytes counted for it",
            ),
            (
                2,
                "a test value as JSON came out at 4 bytes, shorter than the 5 counted for it",
            ),
        ] {
            let err = json_in_locked_memory("a test value", &changing(Some(3), Some(second)))
                .unwrap_err();
            assert!(matches!(&err, TlsError::Encode(s) if s == text), "{err:?}");
        }
    }

    #[test]
    fn an_error_while_the_json_is_written_in_place_comes_back_as_encode() {
        // 0.12.0: the error is raised inside krypto's fill and keeps its class.
        let err = json_in_locked_memory("a test value", &changing(Some(3), None)).unwrap_err();
        assert!(matches!(&err, TlsError::Encode(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("a test value as JSON: the test value refuses"),
            "{err}"
        );
    }

    #[test]
    fn json_over_kryptos_limit_is_params() {
        // 0.12.0: refused by krypto before any memory is locked.
        let large = "a".repeat(krypto::MAX_DATA_BYTES);
        let err = json_in_locked_memory("a test value", &large).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string().contains("a test value was not accepted"),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_removal_of_new_after_a_switch_keeps_the_promise_for_the_next_start() {
        // 0.12.0: `new/` is removed before the promise, so a failure there
        // leaves the promise, and the next start finishes the cleanup.
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("clean-up-fails");
        let anchor = anchor();
        let a = announcer(&d, &anchor, None).unwrap();
        let announced = a.prepare(100).unwrap();
        let signing_key = krypto::SecretBuf::from_vec(vec![3u8; 64]).unwrap();
        let key = krypto::sign::mldsa65_ed25519_public(&signing_key).unwrap();
        let rc = Receipt::new(
            "service",
            "gateway",
            announced.new_fingerprint(),
            100,
            &signing_key,
        )
        .unwrap();
        a.acked("service", &rc, &key).unwrap();
        let new_dir = d.join(NEW_DIR);
        // What is in `new/` can be read, but not removed.
        std::fs::set_permissions(&new_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let rolled = a.roll_if_ready(200);
        // Root removes past the mode: then `new/` is gone, and there is no mode to set back.
        if new_dir.exists() {
            std::fs::set_permissions(&new_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let err = match rolled {
            Err(e) => e,
            // Root removes past the mode, and then there is nothing to test.
            Ok(_) => {
                eprintln!("skipped: new/ could be removed despite its mode");
                let _ = std::fs::remove_dir_all(&d);
                return;
            }
        };
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(new_dir.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(
            err.to_string().contains(&format!(
                "the switch to {} is done",
                announced.new_fingerprint()
            )),
            "{err}"
        );
        assert!(d.join(PENDING_FILE).exists(), "the promise is gone");

        // A restart lets go of the running announcer first (0.12.0).
        drop(a);
        let b = announcer(&d, &anchor, None).unwrap();
        assert!(!new_dir.exists() && !d.join(PENDING_FILE).exists());
        assert_eq!(b.repaired().len(), 1, "{:?}", b.repaired());
        assert!(
            b.repaired()[0].starts_with(&format!(
                "removed {} and {}",
                new_dir.display(),
                d.join(PENDING_FILE).display()
            )),
            "{:?}",
            b.repaired()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_temp_key_the_save_cannot_explain_stops_the_start_and_says_what_was_repaired_before() {
        // 0.12.0: without a password, a lone `key.tmp` that does not belong is
        // reported and left; what the start repaired before is in the error.
        let d = scratch("stray-key-at-start");
        let anchor = anchor();
        announcer(&d, &anchor, None)
            .unwrap()
            .save(&anchor, &d)
            .unwrap();
        let other = scratch("stray-key-at-start-other");
        TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::default()))
            .unwrap()
            .save_pem(&other)
            .unwrap();
        let stray = std::fs::read(other.join(crate::material::KEY_FILE)).unwrap();
        let key_tmp = d.join("key.tmp");
        std::fs::write(&key_tmp, &stray).unwrap();
        let pending_tmp = d.join("pending-rotation.tmp");
        std::fs::write(&pending_tmp, b"half").unwrap();

        let err = refused(announcer(&d, &anchor, None));
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(key_tmp.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        let text = err.to_string();
        assert!(
            text.contains(&format!(
                "could not use {}: it holds a key that does not belong to the certificate in {}; \
                 an interrupted save cannot leave that, and it may be the only copy of a key, so \
                 nettls left it untouched; remove it to start",
                key_tmp.display(),
                d.join(crate::material::CERT_FILE).display()
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!("; before this, removed {}", pending_tmp.display())),
            "{text}"
        );
        assert_eq!(std::fs::read(&key_tmp).unwrap(), stray);
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&other);
    }

    /// Acknowledges `announced` for "service", the one peer of [`announcer`].
    fn ack(a: &Announcer, announced: &Announcement) {
        let signing_key = krypto::SecretBuf::from_vec(vec![3u8; 64]).unwrap();
        let key = krypto::sign::mldsa65_ed25519_public(&signing_key).unwrap();
        let rc = Receipt::new(
            "service",
            "gateway",
            announced.new_fingerprint(),
            100,
            &signing_key,
        )
        .unwrap();
        a.acked("service", &rc, &key).unwrap();
    }

    #[test]
    fn a_directory_that_vanished_while_in_use_is_found_and_not_made_again() {
        // 0.12.0: the announcer's first save sets its directory up; after
        // that, a write into it finds it gone and creates nothing.
        let root = scratch("vanished");
        let d = root.join("announcer");
        let a = announcer(&d, &anchor(), None).unwrap();
        a.prepare(100).unwrap();
        assert!(d.join(NEW_DIR).is_dir());
        std::fs::remove_dir_all(&d).unwrap();
        for err in [a.save_pending().unwrap_err(), a.prepare(101).unwrap_err()] {
            match &err {
                TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(d.as_path())),
                other => panic!("expected Io, got {other:?}"),
            }
            assert!(
                err.to_string()
                    .contains("it is not there; nothing was written"),
                "{err}"
            );
        }
        assert!(!d.exists());

        // With nothing pending, `prepare` makes a new certificate, and still
        // finds the directory gone.
        std::fs::create_dir(&d).unwrap();
        let b = announcer(&d, &anchor(), None).unwrap();
        assert!(b.pending().unwrap().is_none());
        std::fs::remove_dir(&d).unwrap();
        let err = b.prepare(100).unwrap_err();
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(d.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(
            err.to_string()
                .contains("it is not there; nothing was written"),
            "{err}"
        );
        assert!(!d.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_directory_a_later_call_found_and_that_vanished_is_found_and_not_made_again() {
        // 0.12.0: the announcer started before its directory was there; the
        // call that found it took the hold, so `prepare` finds it gone.
        let root = scratch("vanished-after-found");
        let d = root.join("announcer");
        let a = announcer(&d, &anchor(), None).unwrap();
        std::fs::create_dir(&d).unwrap();
        a.save_pending().unwrap();
        std::fs::remove_dir(&d).unwrap();
        let err = a.prepare(100).unwrap_err();
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(d.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(
            err.to_string()
                .contains("it is not there; nothing was written"),
            "{err}"
        );
        assert!(!d.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_switch_that_fails_after_the_previous_key_file_says_what_is_in_place() {
        // 0.12.0: the material cannot be saved; the next call finishes.
        let d = scratch("switch-fails");
        let anchor = anchor();
        let a = announcer(&d, &anchor, None).unwrap();
        let announced = a.prepare(100).unwrap();
        ack(&a, &announced);
        std::fs::create_dir(d.join("cert.tmp")).unwrap();
        let err = a.roll_if_ready(200).unwrap_err();
        assert!(
            err.to_string().ends_with(&format!(
                "; {} is written, and the certificate in use is unchanged; once the cause is \
                 gone, the next call, or the next start, finishes the switch",
                d.join(Announcer::PREVIOUS_CLEARTEXT_FILE).display()
            )),
            "{err}"
        );
        assert_eq!(
            a.own_trio().unwrap().current_fingerprint,
            anchor.fingerprint_sha256()
        );
        std::fs::remove_dir(d.join("cert.tmp")).unwrap();
        assert!(a.roll_if_ready(201).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn concurrent_switches_on_one_announcer_give_one_switch_and_a_whole_directory() {
        // 0.12.0: four threads released together, over four rounds.
        let d = scratch("concurrent-roll");
        let anchor = anchor();
        let mut a = announcer(&d, &anchor, None).unwrap();
        for round in 0..4i64 {
            let now = 100 + round * 3 * DAY_S;
            let announced = a.prepare(now).unwrap();
            ack(&a, &announced);
            let barrier = std::sync::Barrier::new(4);
            let switched: Vec<bool> = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            a.roll_if_ready(now + DAY_S).unwrap().is_some()
                        })
                    })
                    .collect();
                threads.into_iter().map(|t| t.join().unwrap()).collect()
            });
            assert_eq!(switched.iter().filter(|s| **s).count(), 1, "round {round}");
            let trio = a.own_trio().unwrap();
            assert_eq!(trio.current_fingerprint, announced.new_fingerprint());
            // The directory is whole: a start reads the same chain from it,
            // which checks that previous and current differ and that the key
            // belongs to the certificate.
            // A restart lets go of the running announcer first (0.12.0); the
            // new one runs the next round.
            drop(a);
            let b = announcer(&d, &anchor, None).unwrap();
            assert_eq!(b.own_trio().unwrap(), trio, "round {round}");
            a = b;
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn concurrent_prepares_give_every_caller_the_same_announcement() {
        // 0.12.0
        let d = scratch("concurrent-prepare");
        let anchor = anchor();
        let a = announcer(&d, &anchor, None).unwrap();
        let barrier = std::sync::Barrier::new(4);
        let announced: Vec<String> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        a.prepare(100).unwrap().new_fingerprint().to_string()
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert!(
            announced.iter().all(|fp| *fp == announced[0]),
            "{announced:?}"
        );
        // A restart lets go of the running announcer first (0.12.0).
        drop(a);
        let b = announcer(&d, &anchor, None).unwrap();
        assert_eq!(
            b.pending().unwrap().unwrap().new_fingerprint(),
            announced[0]
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A key PEM whose DER is cut short: a key that cannot be loaded.
    fn damaged_key_pem() -> Vec<u8> {
        let der = anchor().anchor_pkcs8().unwrap().expose(|k| k.to_vec());
        crate::pem::encode("PRIVATE KEY", &der[..der.len() - 8]).unwrap()
    }

    #[test]
    fn a_damaged_key_gives_the_same_class_at_start_at_a_switch_and_in_the_directory() {
        // 0.12.0: `Pem` in each place; at start with the advice to clean up.
        let d = scratch("damaged-key-in-new");
        let anchor = anchor();
        let a = announcer(&d, &anchor, None).unwrap();
        let announced = a.prepare(100).unwrap();
        ack(&a, &announced);
        let new_dir = d.join(NEW_DIR);
        std::fs::write(new_dir.join(crate::material::KEY_FILE), damaged_key_pem()).unwrap();

        let err = a.roll_if_ready(200).unwrap_err();
        assert!(matches!(err, TlsError::Pem(_)), "at a switch: {err:?}");
        // A restart lets go of the running announcer first (0.12.0).
        drop(a);
        let err = refused(announcer(&d, &anchor, None));
        assert!(matches!(err, TlsError::Pem(_)), "at start: {err:?}");
        assert!(
            err.to_string().contains(&format!(
                "; this was met while loading the pair in {} that the pending rotation \
                 announced, so the promise cannot be kept — this must be cleaned up by an \
                 operator",
                new_dir.display()
            )),
            "{err}"
        );

        let own = scratch("damaged-key-in-dir");
        TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::default()))
            .unwrap()
            .save_pem(&own)
            .unwrap();
        std::fs::write(own.join(crate::material::KEY_FILE), damaged_key_pem()).unwrap();
        let err = refused(announcer(&own, &anchor, None));
        assert!(matches!(err, TlsError::Pem(_)), "in the directory: {err:?}");
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&own);
    }

    #[test]
    fn a_wrong_password_at_start_leaves_the_promise_standing() {
        // 0.12.0: not "missing or damaged"; nothing is changed, and with the
        // right password the start goes on.
        let d = scratch("wrong-password");
        let anchor = anchor();
        announcer(&d, &anchor, Some("secret"))
            .unwrap()
            .prepare(100)
            .unwrap();
        let before = files(&d);
        let err = refused(announcer(&d, &anchor, Some("another")));
        assert!(matches!(err, TlsError::ProofInvalid(_)), "{err:?}");
        assert!(
            err.to_string().contains(&format!(
                "; this was met while loading the pair in {} that the pending rotation \
                 announced; the promise stands, and nothing was changed",
                d.join(NEW_DIR).display()
            )),
            "{err}"
        );
        assert_eq!(files(&d), before, "something on disk changed");
        let b = announcer(&d, &anchor, Some("secret")).unwrap();
        assert!(b.pending().unwrap().is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn at_start_a_certificate_outside_its_dates_says_the_start_can_be_tried_again() {
        // 0.12.0: there is no next call at start.
        let m = anchor();
        let (nb, na) = (m.not_before().unwrap(), m.not_after().unwrap());
        let dir = std::path::Path::new("rotation/new");
        for (clock, what, way_on) in [
            (
                nb - 1,
                "is not valid yet",
                "If it will not become valid in time, start over",
            ),
            (na + 1, "has expired", "If the clock is right, start over"),
        ] {
            let text = require_valid_at(&m, dir, clock, Phase::Start)
                .unwrap_err()
                .to_string();
            for part in [
                what,
                "The switch had begun, and its previous-key file is written; it cannot be \
                 finished now, and this start changed nothing of it",
                "the start can be tried again when the clock is right",
                way_on,
            ] {
                assert!(text.contains(part), "{part:?} is missing: {text}");
            }
            assert!(!text.contains("the next call"), "{text}");
            assert!(!text.contains("The switch is refused"), "{text}");
        }
    }

    #[test]
    fn a_new_directory_no_promise_names_is_removed_at_start_and_listed() {
        // 0.12.0: a `prepare` stopped before its promise was written.
        let d = scratch("unpromised-new");
        let anchor = anchor();
        announcer(&d, &anchor, None).unwrap().prepare(100).unwrap();
        std::fs::remove_file(d.join(PENDING_FILE)).unwrap();
        let b = announcer(&d, &anchor, None).unwrap();
        assert!(!d.join(NEW_DIR).exists());
        assert_eq!(b.repaired().len(), 1, "{:?}", b.repaired());
        assert!(
            b.repaired()[0].starts_with(&format!(
                "removed {}, which no promise names",
                d.join(NEW_DIR).display()
            )),
            "{:?}",
            b.repaired()
        );

        // A cleanup that stopped after the promise was removed.
        // A restart lets go of the running announcer first (0.12.0).
        drop(b);
        let a = announcer(&d, &anchor, None).unwrap();
        let announced = a.prepare(200).unwrap();
        ack(&a, &announced);
        a.roll_if_ready(300).unwrap().expect("the switch");
        anchor.save_pem(&d.join(NEW_DIR)).unwrap();
        // A restart lets go of the running announcer first (0.12.0).
        drop(a);
        let c = announcer(&d, &anchor, None).unwrap();
        assert!(!d.join(NEW_DIR).exists());
        assert!(
            c.repaired()
                .iter()
                .any(|r| r.contains("which no promise names")),
            "{:?}",
            c.repaired()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_start_without_the_previous_key_file_and_with_damaged_material_gives_the_loads_class() {
        // 0.12.0: the load's own class, naming the file.
        let d = scratch("missing-previous-damaged");
        let anchor = anchor();
        TlsMaterial::load(&CertSource::self_signed(SelfSignedParams::default()))
            .unwrap()
            .save_pem(&d)
            .unwrap();
        let key = d.join(crate::material::KEY_FILE);
        std::fs::write(&key, damaged_key_pem()).unwrap();
        let err = refused(announcer(&d, &anchor, None));
        assert!(matches!(err, TlsError::Pem(_)), "{err:?}");
        assert!(
            err.to_string().contains(&key.display().to_string()),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_changed_password_setup_with_a_rotation_pending_leaves_the_promise_standing() {
        // 0.12.0: the pair is there, in the other form; no advice to clean up.
        for (first, then, other) in [
            (Some("secret"), None, Announcer::LOCKED_FILE),
            (None, Some("secret"), crate::material::CERT_FILE),
        ] {
            let d = scratch("changed-setup");
            let anchor = anchor();
            announcer(&d, &anchor, first).unwrap().prepare(100).unwrap();
            let before = files(&d);
            let err = refused(announcer(&d, &anchor, then));
            let path = d.join(NEW_DIR).join(other);
            match &err {
                TlsError::Io { path: p, .. } => assert_eq!(p.as_deref(), Some(path.as_path())),
                other => panic!("expected Io, got {other:?}"),
            }
            let text = err.to_string();
            assert!(
                text.contains(
                    "The password setup has changed since it was saved; the promise stands, and \
                     nothing was changed"
                ),
                "{text}"
            );
            assert!(!text.contains("cleaned up"), "{text}");
            assert_eq!(files(&d), before, "something on disk changed");
            let b = announcer(&d, &anchor, first).unwrap();
            assert!(b.pending().unwrap().is_some());
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn a_prepare_whose_promise_cannot_be_written_leaves_nothing_pending() {
        // 0.12.0: the promise is on disk before the announcement exists. A
        // directory where the promise goes stops its write.
        let d = scratch("promise-not-written");
        let anchor = anchor();
        let a = announcer(&d, &anchor, None).unwrap();
        std::fs::create_dir(d.join(PENDING_FILE)).unwrap();
        a.prepare(100).unwrap_err();
        assert!(a.pending().unwrap().is_none());
        assert!(a.own_trio().unwrap().next_fingerprint.is_none());
        assert!(a.status(100, 200).unwrap().waiting_for.is_empty());
        std::fs::remove_dir(d.join(PENDING_FILE)).unwrap();
        let k = a.prepare(101).unwrap();
        assert_eq!(a.pending().unwrap(), Some(k));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_new_directory_no_promise_names_keeps_what_nettls_did_not_write() {
        // 0.12.0: only nettls' own files go; `new/` stays with the rest.
        let d = scratch("unpromised-new-foreign");
        let anchor = anchor();
        announcer(&d, &anchor, None).unwrap().prepare(100).unwrap();
        std::fs::remove_file(d.join(PENDING_FILE)).unwrap();
        let foreign = d.join(NEW_DIR).join("notes.txt");
        std::fs::write(&foreign, b"not nettls'").unwrap();
        let b = announcer(&d, &anchor, None).unwrap();
        assert!(foreign.exists());
        for name in [crate::material::CERT_FILE, crate::material::KEY_FILE] {
            assert!(!d.join(NEW_DIR).join(name).exists(), "{name} is left");
        }
        assert_eq!(b.repaired().len(), 1, "{:?}", b.repaired());
        assert!(
            b.repaired()[0]
                .ends_with("and the rest in it were left, since nettls did not write them"),
            "{:?}",
            b.repaired()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_removal_in_a_new_directory_no_promise_names_that_fails_lets_the_rest_go_on() {
        // 0.12.0: a directory where `cert.pem` goes cannot be removed as a
        // file; the key after it is removed all the same, and both are listed.
        let d = scratch("unpromised-new-fails");
        let anchor = anchor();
        announcer(&d, &anchor, None).unwrap().prepare(100).unwrap();
        std::fs::remove_file(d.join(PENDING_FILE)).unwrap();
        let new_dir = d.join(NEW_DIR);
        let cert = new_dir.join(crate::material::CERT_FILE);
        let key = new_dir.join(crate::material::KEY_FILE);
        std::fs::remove_file(&cert).unwrap();
        std::fs::create_dir(&cert).unwrap();
        let b = announcer(&d, &anchor, None).unwrap();
        assert!(cert.is_dir());
        assert!(!key.exists());
        assert_eq!(b.repaired().len(), 2, "{:?}", b.repaired());
        assert!(
            b.repaired()[0].contains(&cert.display().to_string())
                && b.repaired()[0].ends_with("no promise names it, so the start goes on"),
            "{:?}",
            b.repaired()
        );
        assert_eq!(
            b.repaired()[1],
            format!(
                "removed {} from {}, which no promise names: it was never announced, or its \
                 switch is already done",
                key.display(),
                new_dir.display()
            )
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The text of the refusal a second announcer on a held directory gets.
    const HELD: &str = "another announcer, in this process or another, is using this directory; \
                        there can be one announcer per directory, so nothing was read or changed";

    #[test]
    fn a_second_announcer_on_a_held_directory_is_refused_and_a_new_one_starts_after_the_first() {
        // 0.12.0: one announcer per directory.
        let d = scratch("held");
        let anchor = anchor();
        let a = announcer(&d, &anchor, None).unwrap();
        a.prepare(100).unwrap();
        let before = files(&d);
        let err = refused(announcer(&d, &anchor, None));
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(d.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(err.to_string().contains(HELD), "{err}");
        assert_eq!(files(&d), before, "something on disk changed");
        drop(a);
        let b = announcer(&d, &anchor, None).unwrap();
        assert!(b.pending().unwrap().is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn of_two_announcers_on_a_new_directory_the_first_prepare_takes_it() {
        // 0.12.0: nothing to hold before the directory is there; the first
        // save sets it up and holds it.
        let root = scratch("held-new");
        let d = root.join("announcer");
        let anchor = anchor();
        let a = announcer(&d, &anchor, None).unwrap();
        let b = announcer(&d, &anchor, None).unwrap();
        a.prepare(100).unwrap();
        let before = files(&d);
        let err = b.prepare(100).unwrap_err();
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(d.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(err.to_string().contains(HELD), "{err}");
        assert_eq!(files(&d), before, "something on disk changed");
        assert!(b.pending().unwrap().is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_announcer_that_started_before_its_directory_was_there_cannot_touch_another_ones() {
        // 0.12.0: every call that changes an announcer holds the directory
        // first, or is refused and changes nothing.
        let anchor = anchor();
        let refused_held = |err: TlsError, d: &std::path::Path| {
            match &err {
                TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(d)),
                other => panic!("expected Io, got {other:?}"),
            }
            assert!(err.to_string().contains(HELD), "{err}");
        };

        // Both start before the directory is there; the first to prepare
        // holds it, and the other cannot remove its promise.
        let root = scratch("held-late");
        let d = root.join("announcer");
        let a = announcer(&d, &anchor, None).unwrap();
        let b = announcer(&d, &anchor, None).unwrap();
        a.prepare(100).unwrap();
        let before = files(&d);
        refused_held(b.add_peer("other").unwrap_err(), &d);
        refused_held(b.remove_peer("service").unwrap_err(), &d);
        refused_held(b.save_pending().unwrap_err(), &d);
        assert_eq!(files(&d), before, "something on disk changed");
        assert!(d.join(PENDING_FILE).exists());
        drop((a, b));

        // The other order: one starts before the directory is there, another
        // later on the directory that is there now.
        let root2 = scratch("held-late-other-order");
        let d2 = root2.join("announcer");
        let late = announcer(&d2, &anchor, None).unwrap();
        announcer(&d2, &anchor, None).unwrap().prepare(100).unwrap();
        let holder = announcer(&d2, &anchor, None).unwrap();
        let before = files(&d2);
        refused_held(late.remove_peer("service").unwrap_err(), &d2);
        refused_held(late.save_pending().unwrap_err(), &d2);
        assert_eq!(files(&d2), before, "something on disk changed");
        assert!(holder.pending().unwrap().is_some());
        drop((late, holder));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&root2);
    }

    #[test]
    fn a_start_that_found_no_directory_leaves_one_made_after_its_first_look() {
        // 0.12.0: the steps in order, by hand. The start's first look finds
        // no directory; another announcer's first prepare then sets it up;
        // the rest of the start runs after that.
        let root = scratch("held-during-start");
        let d = root.join("announcer");
        let anchor = anchor();
        let mut b = announcer(&d, &anchor, None).unwrap();
        let a = announcer(&d, &anchor, None).unwrap();
        a.prepare(100).unwrap();

        // No promise names `new/` yet, as before the other's promise is
        // written: the pair in it is left.
        std::fs::remove_file(d.join(PENDING_FILE)).unwrap();
        let before = files(&d);
        b.start_after_first_look(false).unwrap();
        assert_eq!(files(&d), before, "something on disk changed");
        assert!(d.join(NEW_DIR).join(crate::material::KEY_FILE).exists());

        // With the promise written, the start reads nothing of it either.
        a.prepare(100).unwrap();
        assert!(d.join(PENDING_FILE).exists());
        let before = files(&d);
        b.start_after_first_look(false).unwrap();
        assert_eq!(files(&d), before, "something on disk changed");
        assert!(b.pending().unwrap().is_none(), "the start read the promise");
        assert!(b.hold.lock().unwrap().is_none(), "the start took a hold");
        drop((a, b));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The directory the child run of
    /// `a_directory_held_in_one_process_is_refused_in_another` starts on.
    const HELD_DIR_ENV: &str = "NETTLS_TEST_HELD_DIR";

    #[cfg(unix)]
    #[test]
    fn a_directory_held_in_one_process_is_refused_in_another() {
        // 0.12.0: the test runs its own binary again, which starts an
        // announcer on the directory this process holds.
        let d = scratch("held-process");
        let a = announcer(&d, &anchor(), None).unwrap();
        a.prepare(100).unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("announcer::bound_tests::start_on_a_directory_another_process_holds")
            .arg("--exact")
            .arg("--ignored")
            .env(HELD_DIR_ENV, &d)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        drop(a);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    #[ignore = "run by a_directory_held_in_one_process_is_refused_in_another"]
    fn start_on_a_directory_another_process_holds() {
        let d = std::path::PathBuf::from(
            std::env::var_os(HELD_DIR_ENV)
                .expect("started by a_directory_held_in_one_process_is_refused_in_another"),
        );
        let err = refused(announcer(&d, &anchor(), None));
        assert!(err.to_string().contains(HELD), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_child_process_does_not_keep_the_hold() {
        // 0.12.0: the directory is opened with close-on-exec, so a process
        // started while the announcer runs does not hold the directory after
        // the announcer is dropped.
        let d = scratch("held-child");
        let anchor = anchor();
        let a = announcer(&d, &anchor, None).unwrap();
        a.prepare(100).unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        drop(a);
        let started = announcer(&d, &anchor, None);
        let _ = child.kill();
        let _ = child.wait();
        assert!(started.is_ok(), "{:?}", started.err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_pending_file_that_is_not_utf8_is_proof_naming_it() {
        // 0.12.0: content that cannot be parsed, in fixed words.
        let d = scratch("pending-not-utf8");
        let anchor = anchor();
        let path = d.join(PENDING_FILE);
        std::fs::write(&path, b"{\"announcement\": \"\xff\"}").unwrap();
        let err = refused(announcer(&d, &anchor, None));
        assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
        assert!(
            err.to_string().contains(&format!(
                "the pending file {} could not be parsed",
                path.display()
            )),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_pending_file_whose_answered_is_null_is_proof_naming_it() {
        // 0.12.0: `null` is not read as a file without `answered`.
        let d = scratch("pending-answered-null");
        let anchor = anchor();
        announcer(&d, &anchor, None).unwrap().prepare(100).unwrap();
        let path = d.join(PENDING_FILE);
        let mut on_disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        on_disk["answered"] = serde_json::Value::Null;
        std::fs::write(&path, on_disk.to_string()).unwrap();
        let err = refused(announcer(&d, &anchor, None));
        assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
        assert!(
            err.to_string().contains(&format!(
                "the pending file {} could not be parsed",
                path.display()
            )),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_pending_file_whose_new_cert_pem_is_over_the_bound_is_refused() {
        // 0.12.0: the announcement in the file is left as it was written.
        let d = scratch("pending-pem");
        let anchor = anchor();
        announcer(&d, &anchor, None).unwrap().prepare(100).unwrap();
        let path = d.join(PENDING_FILE);
        let mut on_disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let pem = on_disk["new_cert_pem"].as_str().unwrap().to_string();
        on_disk["new_cert_pem"] =
            format!("{pem}{}", "\n".repeat(MAX_CERT_PEM_LEN + 1 - pem.len())).into();
        std::fs::write(&path, on_disk.to_string()).unwrap();

        let err = refused(announcer(&d, &anchor, None));
        assert!(matches!(err, TlsError::Proof(_)), "{err:?}");
        assert!(
            err.to_string().contains(
                "new_cert_pem in the pending file is 16385 bytes, over the bound of 16384 bytes"
            ),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_peer_outside_the_name_rule_or_beyond_1024_is_refused_and_nothing_changes() {
        // 0.12.0
        let err = Schedule::new(vec!["service".to_string(), "Portal".to_string()], 0).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("peer 1: the character 'P' is outside [a-z0-9-]"),
            "{err}"
        );

        let names = |n: usize| (0..n).map(|i| format!("p{i}")).collect::<Vec<_>>();
        let err = Schedule::new(names(MAX_PEERS + 1), 0).unwrap_err();
        assert!(
            err.to_string()
                .contains("more than 1024 peers were given; a schedule holds at most 1024"),
            "{err}"
        );
        let mut full = Schedule::new(names(MAX_PEERS), 0).unwrap();
        full.announced(0);
        let before = full.state().clone();
        let err = full.add_peer("p-new").unwrap_err();
        assert!(
            err.to_string()
                .contains("the schedule already holds 1024 peers, the bound is 1024"),
            "{err}"
        );
        assert!(full.add_peer("Portal").is_err());
        assert_eq!(full.state(), &before);

        // The announcer refuses the same, and the saved promise is left as it was.
        let d = scratch("peers");
        let a = announcer(&d, &anchor(), None).unwrap();
        a.prepare(100).unwrap();
        let saved = std::fs::read(d.join(PENDING_FILE)).unwrap();
        let err = a.add_peer("Portal").unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert_eq!(std::fs::read(d.join(PENDING_FILE)).unwrap(), saved);
        assert_eq!(a.status(0, 0).unwrap().waiting_for, vec!["service"]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Every file in `dir` and in the directories directly in it, with its
    /// bytes, sorted by path.
    fn files(dir: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                for inner in std::fs::read_dir(&path).unwrap() {
                    let p = inner.unwrap().path();
                    out.push((p.clone(), std::fs::read(&p).unwrap()));
                }
            } else {
                out.push((path.clone(), std::fs::read(&path).unwrap()));
            }
        }
        out.sort();
        out
    }

    #[test]
    fn a_next_rotation_time_beyond_i64_is_refused_before_the_gate_and_before_new_is_read() {
        let d = scratch("gate-order");
        let a = announcer(&d, &anchor(), None).unwrap();
        let announced = a.prepare(100).unwrap();
        let signing_key = krypto::SecretBuf::from_vec(vec![3u8; 64]).unwrap();
        let key = krypto::sign::mldsa65_ed25519_public(&signing_key).unwrap();
        let rc = Receipt::new(
            "service",
            "gateway",
            announced.new_fingerprint(),
            100,
            &signing_key,
        )
        .unwrap();
        a.acked("service", &rc, &key).unwrap();
        // Were `new/` read before the time is checked, this would be the error.
        std::fs::write(
            d.join("new").join(crate::material::CERT_FILE),
            "not a certificate",
        )
        .unwrap();
        let before = files(&d);
        let trio = a.own_trio().unwrap();

        let asked = std::cell::Cell::new(false);
        let err = a
            .roll_if_ready_gated(i64::MAX, || {
                asked.set(true);
                true
            })
            .unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string().contains(&format!(
                "the time {} cannot be used to schedule the next rotation: 777599 seconds later \
                 does not fit in an i64",
                i64::MAX
            )),
            "{err}"
        );
        assert!(!asked.get(), "the gate was asked");
        assert_eq!(files(&d), before, "something on disk changed");
        assert_eq!(a.own_trio().unwrap(), trio);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn with_nothing_pending_an_extreme_now_is_no_switch_and_no_error() {
        // Announced to no peers, so every peer has acknowledged, but nothing
        // is pending: there is nothing to switch and no time to compute.
        let d = scratch("nothing-pending");
        let anchor = anchor();
        let mut schedule = Schedule::new(Vec::<String>::new(), 0).unwrap();
        schedule.announced(0);
        let a = Announcer::new(
            "gateway",
            &d,
            SelfSignedParams::new("localhost", ["localhost"]),
            Arc::new(RotatingResolver::new(&anchor).unwrap()),
            OwnMaterial {
                previous: None,
                current: (anchor.fingerprint_sha256(), anchor.anchor_pkcs8().unwrap()),
            },
            schedule,
            None,
        )
        .unwrap();
        assert!(a.pending().unwrap().is_none());
        assert_eq!(a.roll_if_ready_gated(i64::MAX, || true).unwrap(), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_countdown_beyond_i64_is_a_params_error_from_the_schedule_and_the_announcer() {
        let text = |now: i64, expires: i64| {
            format!(
                "the time {now} cannot be used for the countdown to the expiry {expires}: the \
                 seconds between them do not fit in an i64"
            )
        };
        let s = Schedule::new(vec!["service".to_string()], 0).unwrap();
        for (now, expires) in [(i64::MIN, i64::MAX), (i64::MAX, i64::MIN)] {
            let err = s.status(now, expires).unwrap_err();
            assert!(matches!(err, TlsError::Params(_)), "{err:?}");
            assert!(err.to_string().contains(&text(now, expires)), "{err}");
        }
        let d = scratch("countdown");
        let err = announcer(&d, &anchor(), None)
            .unwrap()
            .status(i64::MIN, i64::MAX)
            .unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(err.to_string().contains(&text(i64::MIN, i64::MAX)), "{err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_certificate_is_installable_only_inside_its_validity_window() {
        let m = anchor();
        let (nb, na) = (m.not_before().unwrap(), m.not_after().unwrap());
        let dir = std::path::Path::new("rotation/new");
        for clock in [nb, nb + 1, na] {
            require_valid_at(&m, dir, clock, Phase::Running).unwrap();
        }
        for (clock, what, way_on) in [
            (
                nb - 1,
                format!(
                    "the certificate in rotation/new is not valid yet: it is valid from {}, and \
                     the system clock says {}.",
                    readable_time(nb),
                    readable_time(nb - 1)
                ),
                "The switch is refused, and the current certificate stays; the next call checks \
                 again. If it will not become valid in time, start over with a new generation 0",
            ),
            (
                na + 1,
                format!(
                    "the certificate in rotation/new has expired: it was valid until {}, and the \
                     system clock says {}.",
                    readable_time(na),
                    readable_time(na + 1)
                ),
                "The switch is refused, and the current certificate stays. To go on, start over \
                 with a new generation 0",
            ),
        ] {
            let err = require_valid_at(&m, dir, clock, Phase::Running).unwrap_err();
            match &err {
                TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(dir)),
                other => panic!("expected Io, got {other:?}"),
            }
            let text = err.to_string();
            for part in [
                what.as_str(),
                "A clock that was set wrong when the certificate was made, or since",
                way_on,
                "approve the identity anew with the peers",
            ] {
                assert!(text.contains(part), "{part:?} is missing: {text}");
            }
        }
    }

    #[test]
    fn a_time_reads_as_a_date_with_its_unix_seconds() {
        assert_eq!(
            readable_time(1_798_553_109),
            "2026-12-29 14:05:09 UTC (Unix 1798553109)"
        );
        // Beyond what the `time` crate holds, the seconds alone.
        assert_eq!(readable_time(i64::MAX), "Unix 9223372036854775807");
    }

    #[test]
    fn a_switch_to_a_certificate_not_valid_yet_is_refused_and_nothing_changes() {
        // `prepare` makes certificates valid from the system clock, so rcgen
        // builds one valid from 30 days ahead. It is put in `new/` and
        // promised in the pending file, and a start restores the promise.
        let d = scratch("not-valid-yet");
        let anchor = anchor();
        let ahead = time::OffsetDateTime::now_utc() + time::Duration::days(30);
        let mut p = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        p.not_before = ahead;
        p.not_after = ahead + time::Duration::days(30);
        // The anchor's kind, ML-DSA-65, since a chain only moves forward.
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let cert = p.self_signed(&key).unwrap();
        let future = TlsMaterial::load(&CertSource::pem(cert.pem(), key.serialize_pem())).unwrap();
        future.save_pem(&d.join("new")).unwrap();
        let announced = Announcement::new(
            "gateway",
            None,
            (
                &anchor.fingerprint_sha256(),
                &anchor.anchor_pkcs8().unwrap(),
            ),
            &cert.pem(),
            100,
        )
        .unwrap();
        let promise = PendingOnDisk {
            announcement: announced.to_json().unwrap(),
            new_cert_pem: cert.pem(),
            waiting_for: vec!["service".to_string()],
            answered: Some(Vec::new()),
            first_announced: 100,
        };
        std::fs::write(d.join(PENDING_FILE), serde_json::to_vec(&promise).unwrap()).unwrap();

        let a = announcer(&d, &anchor, None).unwrap();
        let signing_key = krypto::SecretBuf::from_vec(vec![3u8; 64]).unwrap();
        let pinned = krypto::sign::mldsa65_ed25519_public(&signing_key).unwrap();
        let rc = Receipt::new(
            "service",
            "gateway",
            announced.new_fingerprint(),
            100,
            &signing_key,
        )
        .unwrap();
        a.acked("service", &rc, &pinned).unwrap();
        let before = files(&d);
        let trio = a.own_trio().unwrap();
        assert_eq!(
            trio.next_fingerprint.as_deref(),
            Some(announced.new_fingerprint())
        );

        let err = a.roll_if_ready(200).unwrap_err();
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(d.join("new").as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(err.to_string().contains("is not valid yet"), "{err}");
        assert_eq!(files(&d), before, "something on disk changed");
        assert_eq!(a.own_trio().unwrap(), trio);
        // The schedule did not move either: the next call is not held back
        // by the daily cap, and meets the same refusal.
        let err = a.roll_if_ready(201).unwrap_err();
        assert!(err.to_string().contains("is not valid yet"), "{err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Leaves `d` as a switch leaves it when it stops right after writing the
    /// previous-key file: the promise and `new/` hold a new certificate, the
    /// previous-key file names it as current, and the material is not written.
    /// Returns the new certificate's fingerprint.
    fn stop_switch_after_previous_key(
        d: &std::path::Path,
        anchor: &TlsMaterial,
        password: Option<&str>,
    ) -> String {
        let a = announcer(d, anchor, password).unwrap();
        let new_fp = a.prepare(100).unwrap().new_fingerprint().to_string();
        let previous = {
            let m = a.material.read().unwrap();
            (
                m.current.0.clone(),
                crate::secret::copy(&m.current.1).unwrap(),
            )
        };
        a.save_previous(&previous, &new_fp, 200).unwrap();
        new_fp
    }

    /// Asserts that `b`, started on `d`, has finished the switch from `anchor`
    /// to `new_fp`, and cleaned up after it.
    fn assert_switched(b: &Announcer, d: &std::path::Path, anchor: &TlsMaterial, new_fp: &str) {
        let trio = b.own_trio().unwrap();
        assert_eq!(trio.current_fingerprint, new_fp);
        assert_eq!(trio.previous_fingerprint, Some(anchor.fingerprint_sha256()));
        assert_eq!(trio.next_fingerprint, None);
        assert_eq!(b.load(d).unwrap().fingerprint_sha256(), new_fp);
        assert_eq!(b.resolver.fingerprint_sha256().unwrap(), new_fp);
        assert!(!d.join(PENDING_FILE).exists(), "the promise is left");
        assert!(!d.join("new").exists(), "new/ is left");
    }

    #[test]
    fn a_start_finishes_a_switch_that_stopped_after_the_previous_key_file() {
        for password in [None, Some("secret")] {
            let d = scratch("stopped-switch");
            let anchor = anchor();
            // The anchor is the material in the directory, the certificate in use.
            announcer(&d, &anchor, password)
                .unwrap()
                .save(&anchor, &d)
                .unwrap();
            let new_fp = stop_switch_after_previous_key(&d, &anchor, password);

            let b = announcer(&d, &anchor, password).unwrap();
            assert_switched(&b, &d, &anchor, &new_fp);
            // The caller can ask what was done (0.12.0).
            assert!(
                b.repaired()
                    .iter()
                    .any(|r| r.starts_with(&format!("finished the switch to {new_fp}"))),
                "{:?}",
                b.repaired()
            );
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn a_start_finishes_a_first_switch_that_stopped_before_any_material_was_written() {
        for password in [None, Some("secret")] {
            // Nothing but the switch writes material, so before the first one
            // the directory holds none.
            let d = scratch("stopped-first-switch");
            let anchor = anchor();
            let new_fp = stop_switch_after_previous_key(&d, &anchor, password);

            let b = announcer(&d, &anchor, password).unwrap();
            assert_switched(&b, &d, &anchor, &new_fp);
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn a_stopped_switch_without_its_promise_is_refused_at_start() {
        let d = scratch("stopped-switch-no-promise");
        let anchor = anchor();
        announcer(&d, &anchor, None)
            .unwrap()
            .save(&anchor, &d)
            .unwrap();
        stop_switch_after_previous_key(&d, &anchor, None);
        std::fs::remove_file(d.join(PENDING_FILE)).unwrap();
        let before = files(&d);

        let err = refused(announcer(&d, &anchor, None));
        // The start fails, and `new/` is left with the pair it needs (0.12.0).
        assert_eq!(files(&d), before, "something on disk changed");
        assert!(d.join(NEW_DIR).join(crate::material::KEY_FILE).exists());
        match &err {
            TlsError::Io { path, .. } => assert_eq!(
                path.as_deref(),
                Some(d.join(Announcer::PREVIOUS_CLEARTEXT_FILE).as_path())
            ),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(
            err.to_string()
                .contains("previous and current have the same fingerprint"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_stopped_switch_whose_promise_cannot_be_read_is_the_error_for_the_promise() {
        // 0.12.0: with the material in `dir`, and at a first switch, with
        // none. The promise is a link, which the file layer refuses.
        let anchor = anchor();
        for material_there in [true, false] {
            let d = scratch("stopped-switch-promise-link");
            if material_there {
                announcer(&d, &anchor, None)
                    .unwrap()
                    .save(&anchor, &d)
                    .unwrap();
            }
            stop_switch_after_previous_key(&d, &anchor, None);
            let promise = d.join(PENDING_FILE);
            let kept = d.join("promise-kept.json");
            std::fs::rename(&promise, &kept).unwrap();
            std::os::unix::fs::symlink(&kept, &promise).unwrap();

            let err = refused(announcer(&d, &anchor, None));
            match &err {
                TlsError::Io { path, .. } => {
                    assert_eq!(path.as_deref(), Some(promise.as_path()), "{err}")
                }
                other => panic!("expected Io, got {other:?}"),
            }
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn a_previous_key_in_the_other_form_is_io_for_it_and_read_with_the_setup_set_back() {
        let d = scratch("other-form");
        let anchor = anchor();
        let new_fp = stop_switch_after_previous_key(&d, &anchor, Some("secret"));
        let locked = d.join(Announcer::PREVIOUS_LOCKED_FILE);

        let err = refused(announcer(&d, &anchor, None));
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(locked.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(
            err.to_string().contains(
                "The password setup has changed since it was saved, and it cannot be read. An \
                 operator must set the password setup back to what it was, or start the \
                 announcer over with an empty directory and a new anchor"
            ),
            "{err}"
        );
        // With the password setup set back, the file is read and the start goes on.
        let b = announcer(&d, &anchor, Some("secret")).unwrap();
        assert_switched(&b, &d, &anchor, &new_fp);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn locked_material_without_a_password_is_io_for_it_and_changes_nothing() {
        // 0.12.0: with the previous-key file gone, the start does not fall
        // back on the anchor.
        let d = scratch("locked-material-without-password");
        let anchor = anchor();
        stop_switch_after_previous_key(&d, &anchor, Some("secret"));
        drop(announcer(&d, &anchor, Some("secret")).unwrap());
        let locked = d.join(Announcer::LOCKED_FILE);
        assert!(locked.exists(), "the switch wrote no material.locked");
        std::fs::remove_file(d.join(Announcer::PREVIOUS_LOCKED_FILE)).unwrap();
        let before = files(&d);

        let err = refused(announcer(&d, &anchor, None));
        match &err {
            TlsError::Io { path, .. } => assert_eq!(path.as_deref(), Some(locked.as_path())),
            other => panic!("expected Io, got {other:?}"),
        }
        assert!(
            err.to_string().contains(
                "is configured WITHOUT a password. The password setup has changed since it was \
                 saved; nothing was changed"
            ),
            "{err}"
        );
        assert_eq!(files(&d), before, "something on disk changed");
        let _ = std::fs::remove_dir_all(&d);
    }
}
