# SPEC-files (nettls) — how nettls handles its own files

**Spec version:** 0.1 (2026-12-05) · **Applies from:** nettls 0.12.0
**Status:** the goal for file handling in nettls: what it shall achieve and why. How it is built
is the code's business; this document is the frame the code is held against.

## 1. Why this exists

nettls keeps a small number of files of its own: a certificate and its key, the previous key,
what a rotation in progress has promised, and a log of announcements. Handling them is where a
library like this fails in practice: a save that was interrupted, a leftover from last time, a
file that is not what it should be, content that was cut short, a disk that is full. Each of
these
needs the same care wherever a file is handled, and care that is written out in many places does
not stay the same in all of them.

The aim is one place that handles files well, used for every file nettls owns. A fault is then
fixed once, and a new file gets everything without anyone having to remember it.

## 2. Which files

| Files | Whose | What this document says about them |
|---|---|---|
| The files nettls writes in a directory it is given: the certificate and key, the locked material, the previous-key file, the pending-rotation file, the directory for the next certificate, the archive of announcements, and the temporary files that belong to them | nettls' own | Everything in §3 |
| A certificate file and a key file the caller points at | the caller's | They are read with a size limit, and their content is checked like any other. Where they live and who wrote them is the caller's. They may be links, but what a link leads to must be a regular file: anything else is refused |

## 3. What the file layer guarantees

- **One way.** All access to nettls' own files goes through one module. No other code touches
  the file system for them, and a test in the crate holds that fence.
- **One operation at a time.** The operations of one announcer that change its files run one
  after the other, also when several threads call them at once.
- **One announcer per directory.** An announcer holds its directory from the moment it meets
  it, at start or at the first operation that finds it or sets it up, and for as long as it
  lives. A second one, in the same process or in another, is refused before it reads or
  changes anything. The hold ends when the announcer is let go or the process ends, so a crash
  leaves nothing behind. A copy of the process made by forking shares the hold while that copy
  lives, and the announcer refuses to run in it.
- **A write is whole or absent.** A file is written beside its target, made durable, given its
  mode and then put in place in one step, and the directory is made durable after it. A reader
  never meets a half-written file. The archive of announcements is the one file that grows: a
  record is appended whole and made durable, and a record that was cut short is passed over by
  the reader and never joined to the next one.
- **Files that belong together are written in a stated order,** and the next start settles a
  save that was interrupted: it completes it when what is there fits together, removes what
  the save left when nothing had been put in place, and otherwise reports what it found and
  changes nothing. It never guesses.
- **Leftovers do not pile up.** What an interrupted write left behind is settled at the next
  start, for every file, so no secret stays in a temporary file. A program that only saves and
  never starts from the directory has it settled at its next save. A leftover that an interrupted
  save cannot explain is not removed: it is reported and left as it is, because it may be the
  only copy of a key. The directory for the next certificate is another matter when no promise
  names it: a start that has found everything else in order removes what nettls wrote in it,
  and the directory when nothing else is there, since the certificate in it was never announced
  or is already in use.
- **A file must be what it is expected to be.** nettls' own files are regular files: not a link,
  a directory or a device, and the file that was examined is the file that is read. Anything
  else is refused. A link lying where a temporary file goes is removed and never followed.
- **Reads are bounded.** The size is limited before reading and while reading.
- **Modes are set, not inherited.** A file with a secret is readable by its owner only, and so
  is the directory nettls creates for them; the mode is given explicitly and does not depend on
  the process' umask.
- **A secret is not left behind in memory.** On its way to the disk and back it lies in locked
  memory, or in one buffer that is reserved once, never grows and is wiped when its content is
  moved there; never in a buffer that grows and leaves copies. What the TLS library does is
  outside this: it decodes a key and keeps it in memory of its own, which nettls does not wipe.
- **A failure leaves things no worse.** The files in place are untouched, and the temporary
  file made for the attempt is removed; if that removal fails too, the error says so. Some
  failures come after something is in place: the directory or an appended record cannot be made
  durable after it was written, or the second file of a pair fails after the first is in place.
  The error then says what is in place, and the next start settles a pair.
- **It never crashes.** No fault in a file or a directory ends the process. Whatever is wrong
  comes back as an error the caller can act on.
- **It finds what is wrong.** A file or a directory that is missing, was removed, is not what it
  should be, is damaged, or does not agree with the files it belongs with is found when it is
  used, not passed over.
- **It repairs what has one right answer, and reports the rest.** An interrupted save is
  completed or cleaned up, and a leftover is removed. Where there is more than one possible
  answer nothing is changed, and the error says
  what was found. What a start or a load repaired is not kept silent: the caller can ask what
  was done.
- **An error says what actually happened.** Every failure the layer knows of is reported for
  what it is, naming the file, or the directory where several files are read as one: the cause
  decides the class, and the same failure gives the same class and the same kind of text
  wherever it happens. A failure that is not about a file, such as memory that cannot be
  locked, says what it was for. A file that is absent is not an error where absence is a valid
  state, and «absent» is kept apart from «could not tell».

## 4. The failures it handles

Every failure nettls knows of and is able to handle is handled. The list grows when a new one is
met; a failure that is known but cannot be handled is written down as that.

| Failure | What the layer does |
|---|---|
| The operating system refuses to open, read, write, rename, remove or make durable | Reported with the path and the system's own reason; what is in place is as it was, or the error says what was put in place |
| The disk is full, or a write is cut short | The write fails as a whole; the target is untouched and the temporary file is removed. In the archive a record that was cut short stays where it is and is passed over |
| The file is larger than its limit | Refused before it is read |
| The file is not a regular file, or is not the file that was examined | Refused |
| A temporary file is left from an interrupted write | Settled at the next start, or at the next save |
| A save of files that belong together was interrupted | Completed or cleaned up at the next start, by the stated rule |
| A file that should be there is missing or was removed | Reported as missing, with the path; where absence is a valid state it is that state, not an error |
| The directory is missing | Created where nettls is asked to set a directory up. Where a file is to be written into a directory nettls already uses, one that was there at start, that a later call found there, or that nettls set up, the directory is reported as missing and nothing is created. Where something is to be read it is the same as the files being absent |
| The content is cut short, damaged or not what the file should hold | Found by the check that belongs to the content, and reported with the path |
| The content was changed by someone else | Found where nettls has something to hold it against: a locked file is authenticated, a key must belong to its certificate, and files that belong together must agree. Reported with the path; never repaired by guessing |
| A removal fails | Reported with the path and what is still there. Where a start removes what nettls wrote in a `new/` no promise names, the start goes on, every removal is still tried, and each failure is listed with what was removed |

Known, and not handled:

| Failure | Why |
|---|---|
| Two programs saving a certificate pair into the same directory at once, without an announcer | They would use the same temporary names. That is the caller's to avoid |
| A file system, or a system, that cannot lock a directory | Where the system answers that locking is not supported, and on systems other than unix, the announcer goes on without the hold, and one announcer per directory is then the caller's to ensure. Any other error from the lock call refuses the announcer: the start, or the call that would take the hold, fails with an error naming the directory |
| A file replaced by something that blocks when opened, in the instant between being examined and being opened | Only someone who can write in the directory can do it (§5) |
| A system without file modes and file identity | The checks that rest on them are not made there |
| Memory running out while content is being parsed | The process ends, as for any other allocation |
| An announcer that started when its directory was not there, and another announcer that has made the directory since and let it go | The first does not read what the other put there: its first call that finds the directory takes the hold and works from its own state, so it can put its own next certificate and promise in place of the other's, or remove the other's promise. While the other announcer holds the directory, that call is refused |
| Two records appended to the archive of announcements at once, when it is close to its bound | The bound is checked against the length found before the record is written, with no lock, so both can pass the check and together take the archive past its bound. The archive is then refused when it is read, and so is every later append |

## 5. What it does not do

- It finds manipulation only where there is something to hold the file against (§4). Someone
  who can write freely in the directory can replace a file that is not locked with another
  valid one that agrees with the rest, and that cannot be seen; see `THREAT-MODEL.md` (N5). The
  layer makes file handling robust and makes faults visible; it does not make the directory
  trustworthy.
- It keeps no state of its own to compare the files against: no record of what was there last
  time. So a directory that was emptied looks like one that was never used, and a file that was
  removed where its absence is a valid state leaves nothing to see. nettls reports what it
  finds, and the program that uses nettls, which has state and can
  store it, holds that against what it expects and decides.
- It does not change what the files hold, what they are called or where they lie.
- It cannot promise more than the file system does: «durable» means the file system was asked
  to make it so.

## 6. Whose is what

- **nettls':** everything in §3 and §4 for its own files.
- **The caller's:** choosing the directory, where it lies and who can reach it; the passwords;
  backups; the files the caller points at; and keeping what it must remember from one run to the
  next, such as which certificate it expects.
