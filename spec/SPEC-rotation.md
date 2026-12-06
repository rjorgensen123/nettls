# SPEC-rotation (nettls) — how a certificate is replaced and the identity kept

**Spec version:** 0.1 (2026-12-06) · **Applies from:** nettls 0.12.0
**Status:** the goal and the frame for certificate rotation in nettls: who takes part, what each
message proves, and what must hold. How it is built is the code's business; this document is the
frame the code is held against. It is exact only where it has to be: the form of the messages
and what is signed.

## 1. Why this exists

nettls designates a peer by the fingerprint of its certificate. There is no certificate
authority and no name to fall back on, so a new certificate is, by itself, a stranger. Rotation
is what ties a new certificate to the one a peer already trusts, so that keys can be replaced
regularly and the identity stays the same.

The two ends are not expected to be reachable at the same moment. The one who rotates says in
advance which certificate comes next, each peer stores that and answers, and the switch happens
when the answers are in. Nothing in it is negotiated: each message has one version, and a
version has one form and one algorithm.

## 2. Who takes part, and what each holds

| Party | What it does | What it holds |
|---|---|---|
| The one who rotates | makes the next certificate, announces it, collects the answers and switches | its own files: the current certificate and key, the previous key, the promise of a rotation in progress, and the next certificate until the switch (`SPEC-files.md`) |
| The receiver | verifies an announcement against what it already trusts, stores the next certificate, answers | for each peer, up to three generations: the previous, the current and the next certificate |
| The operator | approves the first certificate of a peer | a signing key the program has registered |
| The program that uses nettls | carries every message, gives the time, keeps the list of peers and their pinned keys, stores the receiver's state between runs | everything nettls does not: nettls stores nothing for the receiver between runs and carries no message |

The three generations at the receiver have different standing. The **previous** certificate
verifies announcements and is not accepted in a handshake. The **current** one does both. The
**next** one is accepted in a handshake and verifies nothing. The receiver moves forward when it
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
ackers are lowercase letters, digits and hyphens, 1 to 32 characters; the approver's name in an
approval is free text of 1 to 64 characters without control characters. A fingerprint is the
SHA-256 of the certificate, 64 lowercase hex characters. A time field is carried and signed.
Nothing is accepted or refused on it: nettls holds a peer's time against the program's clock
only to warn about drift.

| Message | First line | Signed lines after it | Signed with | What a verification that holds proves |
|---|---|---|---|---|
| Approval | `nettls-approve/v2` | peer, fingerprint, approved by, time | the hybrid signature (ML-DSA-65 with Ed25519), by the key the program's registry gives for the approval's key id | the registered key signed that this approver approved this fingerprint for this peer |
| Announcement | `nettls-rotate/v2` | announcer, previous fingerprint or `-`, current fingerprint, new fingerprint, time | ECDSA P-256 with the keys of the certificates themselves: always the current one, and the previous one when the announcer has one | the holders of the keys the receiver already trusts signed the binding to the new certificate. The new key signs nothing here: holding it is shown in the handshake |
| Receipt | `nettls-rotate-ack/v3` | acker, announcer, new fingerprint, time | the hybrid signature, by the acker's key, which the one who rotates has pinned | the pinned key says it has stored that fingerprint |
| Handled | `nettls-rotate-handled/v2` | the same lines as the receipt | the hybrid signature, by the acker's key | the same, for an announcement the acker had already handled; the version line keeps the two signatures from standing in for each other |

For the hybrid signature the context is the message's version line, so a signature made for one
kind of message never verifies as another. The announcement is signed with the certificate keys
because those are the keys the receiver already holds; what that means against a quantum
computer is in `THREAT-MODEL.md`.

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
  leaves. A switch goes to the certificate that was announced and to nothing else.
- **The switch waits for the answers.** It happens when every peer on the list has answered. A
  program may allow a switch without all answers, as a stated choice, and then only after a
  long wait.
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
- **Nothing is negotiated.** A message in a version nettls does not use is refused as an unknown
  version. All ends of a relation run the same form.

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
| A rotation is due | after a switch: 7 days later, give or take 2 days, drawn by nettls. At a start: when the program says; nettls does not store that time |
| Switches | at most one in 24 hours. The time of the last switch is read back from the previous-key file at a start, so the limit holds across a restart as long as that file is there |
| Alarm for missing answers | 12 hours after the first announcement |
| Repetition of an announcement | every 60 seconds for the first 15 minutes after the first announcement, every 300 seconds until one hour has passed, then every 3600 seconds |
| A switch without all answers, where the program has allowed it | 14 days after the first announcement |
| Peers on the list | at most 1024 |

## 8. What stops, and how it is said

| What is met | Answer |
|---|---|
| An announcement from another announcer than expected, with a fingerprint that does not match its certificate, with a signature that does not hold, or with one signature where the receiver holds a previous certificate | refused as a proof that does not hold |
| An announcement made for another current certificate than the one the receiver holds, or, where the receiver holds a previous certificate, for another previous one | refused as a break in the chain |
| A new certificate whose key is not ECDSA P-256 | refused as a proof that does not hold; a new certificate that cannot be read as one certificate is refused for that, as an encoding or a certificate fault |
| A message in another version, or a hybrid signature or key of the wrong length | refused before any signature is verified |
| A switch to anything but what was announced | refused; nothing is moved |
| An answer signed by another key than the pinned one | refused as a proof that does not hold |

A refusal changes nothing in the state of the one who refuses.

## 9. What it does not do

- It carries no message and opens no connection for the rotation. The program does.
- It keeps no state for the receiver between runs, and no record of what was there last time.
  The program stores the generations and hands them back.
- It does not judge whether a peer has been abandoned, and it does not approve anything on the
  operator's behalf. A relation that is broken is started again at generation 0.
- It does not protect the announcement against a quantum computer: the announcement is signed
  with the certificates' ECDSA P-256 keys (`THREAT-MODEL.md`).

## 10. Whose is what

- **nettls':** making and verifying the messages, the rules in §5, the times in §7, and its own
  files.
- **The program's:** carrying the messages, the time it gives, the list of peers and their
  pinned keys, the registry of operators' keys, storing the receiver's state, acting on an
  alarm, and the operator's approval at generation 0.
