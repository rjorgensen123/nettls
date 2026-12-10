# SPEC-rotation (nettls) — how a certificate is replaced and the identity kept

**Spec version:** 0.5 (2026-12-10) · **Applies from:** nettls 0.12.0
**Status:** the goal and the frame for certificate rotation in nettls: who takes part, what each
message proves, and what must hold. How it is built is the code's business; this document is the
frame the code is held against. It is exact only where it has to be: the form of the messages
and what is signed.
Changes in 0.2: how a format or a key kind changes (§9); the earlier forms of the approval, the
receipt and the handled message, and the key change message (§4).
Changes in 0.3: the announcement is signed with each certificate's key in the kind of that key,
ECDSA P-256 or ML-DSA-65; a new certificate is ML-DSA-65 unless the program names ECDSA P-256,
and a chain moves from one kind to the other by ordinary rotations (§1, §4, §8, §9, §10).
Changes in 0.4: a chain only moves forward, to a newer kind of key and never back to an older one
(§8, §9); the previous-key file carries the certificate of the previous generation, and a start
checks the key against it, one check for every kind of key (§9).
Changes in 0.5: an end that sees a peer on a newer kind of key can bring its own rotation
forward, by a temporary call (§9).

## 1. Why this exists

nettls designates a peer by the fingerprint of its certificate. There is no certificate
authority and no name to fall back on, so a new certificate is, by itself, a stranger. Rotation
is what ties a new certificate to the one a peer already trusts, so that keys can be replaced
regularly and the identity stays the same.

The two ends are not expected to be reachable at the same moment. The one who rotates says in
advance which certificate comes next, each peer stores that and answers, and the switch happens
when the answers are in. Nothing in it is negotiated: each message has one version, and a
version has one form. Its algorithm is the version's, or, for the announcement, the kind of the
certificate the receiver holds for each key.

## 2. Who takes part, and what each holds

| Party | What it does | What it holds |
|---|---|---|
| The one who rotates | makes the next certificate, announces it, collects the answers and switches | its own files: the current certificate and key, the previous key, the promise of a rotation in progress, and the next certificate until the switch (`SPEC-files.md`) |
| The receiver | verifies an announcement against what it already trusts, stores the next certificate, answers | for each peer, up to three generations: the previous, the current and the next certificate |
| The operator | approves the first certificate of a peer | a signing key the program has registered |
| The program that uses nettls | carries every message, gives the time, keeps the list of peers and their pinned keys, stores the receiver's state between runs | everything nettls does not: nettls stores nothing for the receiver between runs and carries no message |

The three generations at the receiver have different standing. The **previous** certificate
verifies announcements and is not accepted in a handshake. The **current** one does both. The
**next** one is accepted in a handshake and verifies nothing. The receiver holds one next
certificate for the previous and current certificates it holds: a later announcement for the
same ones that verifies replaces it. The receiver moves forward when it
meets the next certificate in a handshake whose signature holds. While it runs, nettls holds
these generations in memory and moves them forward itself; storing them between runs is the
program's.

## 3. Generation 0: the deliberate start

A chain has to begin somewhere. Generation 0 is that beginning, and it is chosen, not inherited:
at the start the operator has control of the system, can check the values there and then, and
decides to trust them. The first step away from generation 0 rests on one signature: the first
announcement is signed with the generation-0 key alone, because there is no earlier key. The
operator's approval of generation 0 is the second: one deliberate act by someone who is in a
position to check. nettls offers the verification of an approval; calling it, and holding the
approval's fingerprint against the certificate before the trust is built, is the program's
step. A program that has an external source of trust can add that as well.

From generation 0 on, every step is tied to the one before it by the rule in §5. If the start
fails, it is started again: a new generation 0 with a new approval.

## 4. The messages

Every signed message has a canonical form: UTF-8 lines with a line feed between them and none
after the last, the first line being the message's version. The names of peers, announcers and
ackers are lowercase letters, digits and hyphens, 1 to 32 characters. The approver's name and
the key id of an approval, and the owner of a key change given by key id, are free text: 1 to 64
characters; each character is a Latin letter with case (`A`–`Z`, `a`–`z`, U+00C0 to U+024F and
U+1E00 to U+1EFF, which leaves out the signs U+00D7 and U+00F7 and the five letters without
case, U+01BB and U+01C0 to U+01C3), an ASCII digit, the space U+0020 or printable ASCII
punctuation (U+0021 to U+007E); no space first or last. Anything else is refused, when such a
message is made and when it is read. A fingerprint is the SHA-256 of the certificate, 64
lowercase hex characters. A time field is carried and signed. Nothing is accepted or refused on
it: nettls holds a peer's time against the program's clock only to warn about drift.

| Message | First line | Signed lines after it | Signed with | What a verification that holds proves |
|---|---|---|---|---|
| Approval | `nettls-approve/v2` | peer, fingerprint, approved by, time | the hybrid signature (ML-DSA-65 with Ed25519), by the key the program's registry gives for the approval's key id | the registered key signed that this approver approved this fingerprint for this peer |
| Announcement | `nettls-rotate/v2` | announcer, previous fingerprint or `-`, current fingerprint, new fingerprint, time | the keys of the certificates themselves, each in its own kind, ECDSA P-256 or ML-DSA-65 (pure, with the empty context): always the current one, and the previous one when the announcer has one | the holders of the keys the receiver already trusts signed the binding to the new certificate. The new key signs nothing here: holding it is shown in the handshake |
| Receipt | `nettls-rotate-ack/v3` | acker, announcer, new fingerprint, time | the hybrid signature, by the acker's key, which the one who rotates has pinned | the pinned key says it has stored that fingerprint |
| Handled | `nettls-rotate-handled/v2` | the same lines as the receipt | the hybrid signature, by the acker's key | the same, for an announcement the acker had already handled; the version line keeps the two signatures from standing in for each other |
| Key change | `nettls-keychange/v1` | owner kind (`component` or `key-id`), owner, SHA-256 of the old public key, SHA-256 of the new public key, time | twice: by the old key, which the program holds for that owner, and by the new key, which is always a hybrid key | the holder of the held key vouches for the new key, and the holder of the new key signed too. A verification that holds gives the new public key back, for the program to store |

For the hybrid signature the context is the message's version line, so a signature made for one
kind of message never verifies as another. The announcement is signed with the certificate keys
because those are the keys the receiver already holds. Each of its signatures is verified in the
kind of the certificate the receiver holds for that key: nothing in the message names the kind,
and nothing is tried in the other kind. The new certificate it carries has a key of one of the
two kinds. What that means against a quantum computer is in `THREAT-MODEL.md`.

The approval, the receipt and the handled message each have an earlier form too, which nettls
reads, and writes only where the program names it (§9):

| Message | Newest | Earlier |
|---|---|---|
| Approval | `nettls-approve/v2` | `nettls-approve/v1` |
| Receipt | `nettls-rotate-ack/v3` | `nettls-rotate-ack/v2` |
| Handled | `nettls-rotate-handled/v2` | `nettls-rotate-handled/v1` |

The earlier form has the same lines after the first and is signed with Ed25519 alone, over the
canonical bytes and with no context: there the version line inside the signed bytes is what
keeps one kind of message from standing in for another. A key change may have an Ed25519 key or
a hybrid key as its old key; its new key is never an Ed25519 key.

## 5. What must hold

- **Two signatures move the identity forward.** An announcement carries the signature of the
  current key, and of the previous key when the announcer has one. A receiver that holds a
  previous certificate requires both, so one stolen key cannot move the identity. A single
  signature holds only as long as the receiver holds no previous certificate, which is the
  first step after generation 0, where the operator's approval is the second signature.
- **The receiver verifies against its own state.** The signatures are checked against the
  certificates the receiver holds, not against anything the announcement brings, and the
  announcement must be made for the current certificate the receiver holds. Where the receiver
  holds a previous certificate too, the announcement must be made for that one as well. Where
  it holds only a current one, the signature of the current key decides: the previous
  fingerprint the announcement names is not held against anything the receiver has, and the
  previous key's signature is not verified.
- **A promise is written before it is announced, and kept.** The one who rotates makes the next
  certificate, signs the announcement and stores the promise, in that order, before anything
  leaves. The promise holds the announcement, the time it was first published, the peers still
  waited for and the peers counted as answered. A switch goes to the certificate that was
  announced and to nothing else.
- **The switch waits for the answers.** It happens when every peer on the list has answered. A
  peer that comes onto the list after the announcement, also across a restart, is waited for
  too, and is given the same announcement: nothing is announced again. The one exception is a
  start that reads a promise which does not name the peers counted as answered: there every
  peer on the list that the promise does not name as waited for counts as answered, one that
  came onto the list across that start included. A program may allow a switch without all
  answers, as a stated choice, and then only after a long wait.
- **An announcement met again is not an error.** As long as the receiver holds that certificate
  as the next one, the announcement is recognised and answered again, so a lost answer costs a
  repetition and nothing else. A copy that arrives after the receiver has moved forward no
  longer fits its state and is refused.
- **No time in a message is trusted as a clock.** The program gives the time, and at a start
  also the time the next rotation is due. From the time it is given, nettls says when to
  announce, when to repeat and when to raise an alarm, and after a switch it draws the time of
  the next rotation itself.
- **Broken trust is one thing: a certificate or an identity that is not known.** A date, a
  damaged file, memory that cannot be had and a fault in nettls' own state are faults of their
  own, each reported for what it is.
- **Nothing is negotiated.** A message in a version nettls does not know is refused as an
  unknown version. Which form is accepted from a peer follows the key the program holds for
  that peer (§9); the two ends never settle a form by talking.

## 6. The course of a rotation

| Step | Who | What happens |
|---|---|---|
| 1 | the one who rotates | makes the next certificate and key, signs the announcement, stores the promise |
| 2 | the program | carries the announcement to each peer |
| 3 | the receiver | verifies it against the generations it holds, stores the new certificate as the next one, and answers with a receipt; an announcement it has already handled is answered with a receipt and a handled message |
| 4 | the program | carries the answers back |
| 5 | the one who rotates | verifies each answer against the peer's pinned key and takes that peer off the waiting list; a receipt and a handled message count the same, in either order, and a second answer from a peer changes nothing |
| 6 | the one who rotates | when the list is empty and a switch is allowed, switches: the current key becomes the previous, the announced certificate becomes the current, and the promise is removed |
| 7 | the receiver | meets the new certificate in a handshake and moves its generations forward |

Whether an announcement is sent to a peer or fetched by it is the program's choice; nettls
carries nothing either way.

## 7. Time

| What | Value |
|---|---|
| A rotation is due | after a switch: 7 days later, give or take 2 days, drawn by nettls. At a start: when the program says; nettls does not store that time. Either can be brought forward by the temporary call of §9 |
| Switches | at most one in 24 hours. The time of the last switch is read back from the previous-key file at a start, so the limit holds across a restart as long as that file is there |
| Alarm for missing answers | 12 hours after the first announcement |
| Repetition of an announcement | every 60 seconds for the first 15 minutes after the first announcement, every 300 seconds until one hour has passed, then every 3600 seconds |
| A switch without all answers, where the program has allowed it | 14 days after the first announcement |
| Peers on the list | at most 1024 |

## 8. What stops, and how it is said

| What is met | Answer |
|---|---|
| An announcement from another announcer than expected, with a fingerprint that does not match its certificate, with a signature that does not hold in the kind of the certificate the receiver holds for its key (the other kind, or the wrong length for the kind, included), or with one signature where the receiver holds a previous certificate | refused as a proof that does not hold |
| An announcement made for another current certificate than the one the receiver holds, or, where the receiver holds a previous certificate, for another previous one | refused as a break in the chain |
| A new certificate whose key is neither ECDSA P-256 nor ML-DSA-65 | refused as a proof that does not hold; a new certificate whose text is not exactly one certificate block, with nothing but white space around it, or that cannot be read as one certificate, is refused for that, as an encoding or a certificate fault. The one who rotates refuses the same certificate in the same words before it signs the announcement |
| A new certificate whose key is of an older kind than the current certificate's, such as ECDSA P-256 after ML-DSA-65 | refused as a proof that does not hold; the previous certificate plays no part in it. The one who rotates refuses parameters that name such a kind before it makes anything, and refuses to sign such an announcement in the words a receiver gives |
| A message in a version nettls does not know | refused before any signature is verified |
| A signature or a key whose length does not fit its kind | the approval, the receipt, the handled message and the key change: a signature, and the new key a key change carries, that is not exactly the length of its kind is refused when the message is read, and a key the program holds of neither length before any signature is verified. The announcement: `sig_prev` or `sig_curr` longer than an ML-DSA-65 signature, the longer kind, is refused when it is read; one whose length is not that of the kind of the certificate held for its key is refused when it is verified, as a signature that does not hold |
| A message whose form does not fit the kind of key held for its sender: the earlier form against a hybrid key, or the newest against an Ed25519 key | refused as a proof that does not hold, before any signature is verified |
| A switch to anything but what was announced | refused; nothing is moved |
| An answer signed by another key than the pinned one | refused as a proof that does not hold |

A refusal changes nothing in the state of the one who refuses.

## 9. How a format or a key kind changes

Formats and kinds of key do not last for ever, and changing one must not break a relation that
works. A change follows one frame. The table after it says where each thing stands, and what
does not follow the frame is named there:

- **It reads what is its own and old, and writes the newest.** The form before the newest is
  read. What nettls writes is the newest form, with the strongest kind of key it has, unless
  the program says otherwise.
- **Staying on the old is a stated choice.** A program that must go on writing an earlier form
  says so through a function of its own that names the kind. Nothing falls back by itself.
- **What is accepted follows what is held.** Nothing is negotiated with the other end, and
  nothing is asked of it. Which form and which kind of key nettls accepts from a peer is
  decided by what the program holds for that peer: the key it has pinned, the certificates in
  its chain. A key is trusted while it is held; when it has been replaced, it is gone.
- **What is trusted carries the change.** A new kind enters the way a new certificate does:
  what is already trusted signs for what comes next. During the change a party may hold both
  the old and the new. It writes the newest by default, and the other end accepts that once it
  holds the new key; until then the program either brings the new key to it, with the old key
  vouching for it or by the operator's hand, or states that it stays on the old. When the
  change is through, only the new is used. That the old is the weaker one is a weakness of the
  change itself, and it ends with it. A kind of key a chain has entered is not left again for an
  older one: a rotation only moves forward in the order of the kinds, ECDSA P-256 before
  ML-DSA-65, so staying on the old is stated from the start. An end that sees a peer on a newer
  kind than its own, and whose parameters name a newer kind, can bring its own rotation forward,
  by a temporary call for the change from ECDSA P-256 to ML-DSA-65 that will be removed in a
  later version.
- **A fresh start is always possible.** A program that would rather begin again with the new
  kind does so at generation 0, with a new approval.

Where each thing stands:

| What | Read | Written by default | The earlier by choice |
|---|---|---|---|
| The approval, the receipt and the handled message | the newest form and the one before it | the newest, with the hybrid signature | the earlier form, by a constructor that names Ed25519 |
| The sealed envelope | krypto's HPKE envelope, and nettls' own earlier form with the X25519 key it was sealed to | krypto's HPKE envelope with X-Wing | an X25519 recipient key, in the newest form |
| The announcement and the certificates | one form; certificates with an ECDSA P-256 or an ML-DSA-65 key, each signature in the kind of the certificate held for its key | the announcement's one form; a new certificate with an ML-DSA-65 key, signed for by the keys already trusted, each in its own kind, so a chain on ECDSA P-256 moves to ML-DSA-65 by ordinary rotations, with no new generation 0 | an ECDSA P-256 certificate, by parameters that name that kind; a chain stays on ECDSA P-256 through its rotations that way when it names it from the start: a chain that has reached ML-DSA-65 does not go back |
| The announcer's own files | the form nettls writes, with a certificate and a key of either kind, the kind of the previous key read from the key itself; the previous-key file carries the certificate of the previous generation, and every start checks that the certificate is the one the file names and that the key is its key, one check for every kind of key; it is without that certificate only when an earlier nettls wrote it, or when it was written at the first switch away from an anchor whose certificate the announcer could not take from what the program gave it; such a file is read without that check, and the next switch writes it with the certificate; a previous-key file that lacks what a start needs is refused; a promise that does not name the peers counted as answered is read by the peers it names as waited for, and every other peer on the list counts as answered | the same | none |

A signing key is replaced by the operator handing out the new one, or, by choice, by a key
change message in which the old key vouches for the new one.

## 10. What it does not do

- It carries no message and opens no connection for the rotation. The program does.
- It keeps no state for the receiver between runs, and no record of what was there last time.
  The program stores the generations and hands them back.
- It does not judge whether a peer has been abandoned, and it does not approve anything on the
  operator's behalf. A relation that is broken is started again at generation 0.
- It does not protect an announcement against a quantum computer where every signature the
  receiver requires is made with an ECDSA P-256 key, as in a chain still on ECDSA P-256 and at the
  first step of a change; where one of them is made with an ML-DSA-65 key, it does
  (`THREAT-MODEL.md`).

## 11. Whose is what

- **nettls':** making and verifying the messages, the rules in §5, the times in §7, and its own
  files.
- **The program's:** carrying the messages, the time it gives, the list of peers and their
  pinned keys, the registry of operators' keys, storing the receiver's state, acting on an
  alarm, and the operator's approval at generation 0.
