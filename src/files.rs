// SPDX-License-Identifier: MIT OR Apache-2.0
//! nettls' own files: the one module that touches the file system for them,
//! by the rules in `spec/SPEC-files.md` *(0.12.0)*.
//!
//! nettls' own files are the ones it writes in a directory it is given: the
//! certificate and key, the locked material, the previous-key file, the
//! pending-rotation file, the directory `new/`, the archive of announcements,
//! and the temp files beside them. Each is a regular file: a link, a directory
//! or a device where one should be is refused, and the file that was looked at
//! is the file that is read. A write goes through a temp file beside its target
//! and is put in place in one step. A certificate file and a key file the caller
//! points at are read here too, with the same bound; they may be links.
//!
//! «Absent» is only `NotFound`, which a missing directory gives too. Any other
//! failure to look at a path is an error that says nettls could not tell.

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::error::TlsError;

/// Whose a file or a directory is, which decides what is checked about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Whose {
    /// nettls' own: a regular file or a real directory, never a link.
    Own,
    /// The caller's: a link is followed, and what it leads to must be a
    /// regular file; then only the bound applies *(0.12.0)*.
    Caller,
}

/// One file of a pair [`write_pair`] writes.
pub(crate) struct Target<'a> {
    /// Where the file goes.
    pub(crate) path: &'a Path,
    /// The file, as an error names it, such as "the certificate chain as PEM".
    pub(crate) what: &'a str,
    /// The content.
    pub(crate) bytes: &'a [u8],
    /// The mode the file is given; ignored on non-unix.
    pub(crate) mode: u32,
}

/// What is at a path, without following a link.
enum Entry {
    Absent,
    File(fs::Metadata),
    Dir,
    Link,
    Other(&'static str),
}

/// What is at `path`, without following a link. `NotFound` is
/// [`Entry::Absent`]; any other failure to look is an error.
fn look(path: &Path) -> Result<Entry, TlsError> {
    entry(path, fs::symlink_metadata(path))
}

/// What `path` leads to, following links. `NotFound` is [`Entry::Absent`];
/// any other failure to look is an error.
fn look_through(path: &Path) -> Result<Entry, TlsError> {
    entry(path, fs::metadata(path))
}

/// The [`Entry`] for `path` from what looking at it gave.
fn entry(path: &Path, looked: std::io::Result<fs::Metadata>) -> Result<Entry, TlsError> {
    let meta = match looked {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Entry::Absent),
        Err(e) => return Err(could_not_tell(path, e)),
    };
    let t = meta.file_type();
    Ok(if t.is_symlink() {
        Entry::Link
    } else if t.is_file() {
        Entry::File(meta)
    } else if t.is_dir() {
        Entry::Dir
    } else {
        Entry::Other(other_kind(&t))
    })
}

/// The name of a file type that is neither a regular file, a directory nor a link.
#[cfg(unix)]
fn other_kind(t: &fs::FileType) -> &'static str {
    use std::os::unix::fs::FileTypeExt;
    if t.is_fifo() {
        "named pipe"
    } else if t.is_socket() {
        "socket"
    } else if t.is_block_device() {
        "block device"
    } else if t.is_char_device() {
        "character device"
    } else {
        "file of another kind"
    }
}

/// The name of a file type that is neither a regular file, a directory nor a link.
#[cfg(not(unix))]
fn other_kind(_: &fs::FileType) -> &'static str {
    "file of another kind"
}

/// The [`TlsError::Io`] for `path` when `found` is there and a `expected`
/// should be: "regular file" or "directory".
fn refused(path: &Path, found: &Entry, expected: &str) -> TlsError {
    let detail = match found {
        Entry::Absent => "it is not there".to_string(),
        Entry::Link => {
            "it is a symbolic link; nettls never puts a link there, so it was not followed"
                .to_string()
        }
        Entry::File(_) => format!("it is a regular file, not a {expected}; it was left as it is"),
        Entry::Dir => format!("it is a directory, not a {expected}; it was left as it is"),
        Entry::Other(kind) => format!("it is a {kind}, not a {expected}; it was left as it is"),
    };
    TlsError::Io {
        path: Some(path.to_path_buf()),
        detail,
    }
}

/// The [`TlsError::Io`] for `path` when looking at it failed for another reason
/// than that nothing is there.
fn could_not_tell(path: &Path, e: std::io::Error) -> TlsError {
    TlsError::Io {
        path: Some(path.to_path_buf()),
        detail: format!("nettls could not tell whether it is there: {e}"),
    }
}

/// The [`TlsError::Io`] for a file at `path` that should be there and is not.
pub(crate) fn missing(path: &Path) -> TlsError {
    TlsError::Io {
        path: Some(path.to_path_buf()),
        detail: "it is not there".to_string(),
    }
}

/// `e`, an error about the content of the file at `path`, with the path added
/// to its text; its class is kept. An error that already carries a path, and
/// one about memory, randomness or a lock, is returned as it is.
pub(crate) fn in_file(e: TlsError, path: &Path) -> TlsError {
    let at = |s: String| format!("{s}; read from {}", path.display());
    match e {
        TlsError::Pem(s) => TlsError::Pem(at(s)),
        TlsError::Certificate(s) => TlsError::Certificate(at(s)),
        TlsError::KeyMismatch(s) => TlsError::KeyMismatch(at(s)),
        TlsError::Proof(s) => TlsError::Proof(at(s)),
        TlsError::ProofInvalid(s) => TlsError::ProofInvalid(at(s)),
        TlsError::Envelope(s) => TlsError::Envelope(at(s)),
        TlsError::Params(s) => TlsError::Params(at(s)),
        TlsError::Sign(s) => TlsError::Sign(at(s)),
        other => other,
    }
}

/// Opens the file at `path` for reading. `None` when nothing is there. A file
/// of nettls' own must be a regular file, not a link; a file of the caller's
/// may be a link, and what it leads to must be a regular file *(0.12.0)*.
/// Anything else is refused before it is opened, so a named pipe or a device
/// is never opened. The file opened must be the one that was looked at.
fn open(path: &Path, whose: Whose) -> Result<Option<fs::File>, TlsError> {
    let looked = match whose {
        Whose::Own => look(path)?,
        Whose::Caller => look_through(path)?,
    };
    let seen = match looked {
        Entry::Absent if whose == Whose::Caller && matches!(look(path)?, Entry::Link) => {
            return Err(TlsError::Io {
                path: Some(path.to_path_buf()),
                detail: "it is a symbolic link, and what it leads to is not there".to_string(),
            });
        }
        Entry::Absent => return Ok(None),
        Entry::File(m) => m,
        other => return Err(refused(path, &other, "regular file")),
    };
    let f = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(TlsError::io(path, e)),
    };
    same_file(&f, &seen, path, NOT_READ)?;
    Ok(Some(f))
}

/// What a refusal of a file that was replaced says was not done.
const NOT_READ: &str = "it was not read";
/// What a refusal of a temp file that was replaced says was not done.
const NOT_PLACED: &str = "nothing was put in place";
/// What a refusal of an appended file that was replaced says was not done.
const NOT_WRITTEN: &str = "nothing was written";

/// Refuses the open file `f`, found at `path`, unless it is a regular file and
/// the one `seen` describes; `undone` says what was not done then. The
/// comparison of the two is made on unix.
fn same_file(f: &fs::File, seen: &fs::Metadata, path: &Path, undone: &str) -> Result<(), TlsError> {
    let opened = f.metadata().map_err(|e| TlsError::io(path, e))?;
    #[cfg(unix)]
    let same = {
        use std::os::unix::fs::MetadataExt;
        opened.dev() == seen.dev() && opened.ino() == seen.ino()
    };
    #[cfg(not(unix))]
    let same = {
        let _ = seen;
        true
    };
    if same && opened.is_file() {
        return Ok(());
    }
    Err(TlsError::Io {
        path: Some(path.to_path_buf()),
        detail: format!("it was replaced between being looked at and being opened; {undone}"),
    })
}

/// Reads the file at `path`, named `what` in errors, whole. `None` when nothing
/// is there. A file over `bound` bytes is refused before a byte is read, and
/// one that grows past it while it is read is refused once `bound + 1` bytes
/// have come.
pub(crate) fn read(
    path: &Path,
    what: &str,
    bound: usize,
    whose: Whose,
) -> Result<Option<Vec<u8>>, TlsError> {
    let Some(mut f) = open(path, whose)? else {
        return Ok(None);
    };
    read_capped(&mut f, path, what, bound).map(Some)
}

/// [`read`] for a file that may hold a secret: what is read goes into locked
/// memory. The buffer it is read into is made at `bound + 1` bytes before the
/// first byte is read, so it is never reallocated, and it is wiped on every way
/// out.
pub(crate) fn read_secret(
    path: &Path,
    what: &str,
    bound: usize,
    whose: Whose,
) -> Result<Option<krypto::SecretBuf>, TlsError> {
    let Some(mut f) = open(path, whose)? else {
        return Ok(None);
    };
    read_capped_secret(&mut f, path, what, bound).map(Some)
}

/// Whether a regular file is at `path`. `false` only when nothing is there; a
/// link, another kind of file, and a path that cannot be looked at are errors.
pub(crate) fn exists(path: &Path) -> Result<bool, TlsError> {
    match look(path)? {
        Entry::Absent => Ok(false),
        Entry::File(_) => Ok(true),
        other => Err(refused(path, &other, "regular file")),
    }
}

/// Whether a directory is at `dir`, a directory of nettls' own. `false` only
/// when nothing is there; a link, a file, a path that cannot be looked at, and
/// a directory whose contents cannot be reached are errors that name `dir`.
pub(crate) fn exists_dir(dir: &Path) -> Result<bool, TlsError> {
    match look(dir)? {
        Entry::Absent => Ok(false),
        Entry::Dir => {
            fs::read_dir(dir)
                .and_then(|_| fs::symlink_metadata(dir.join(".")))
                .map_err(|e| TlsError::Io {
                    path: Some(dir.to_path_buf()),
                    detail: format!("it is there, but its contents cannot be reached: {e}"),
                })?;
            Ok(true)
        }
        other => Err(refused(dir, &other, "directory")),
    }
}

/// Whether the caller's directory `dir` is there; it may be reached through a
/// link. `false` only when nothing is there; anything else that is not a
/// directory, and a path that cannot be looked at, are errors.
pub(crate) fn dir_is_there(dir: &Path) -> Result<bool, TlsError> {
    match fs::metadata(dir) {
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => Err(TlsError::Io {
            path: Some(dir.to_path_buf()),
            detail: "it is there but is not a directory; it was left as it is".to_string(),
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(could_not_tell(dir, e)),
    }
}

/// The hold an announcer has on its directory *(0.12.0)*: an exclusive lock on
/// the directory itself, taken on an open handle to it. It lasts as long as
/// this value, and ends when it is dropped, or when the process ends, so a
/// crash leaves nothing behind. Nothing is written in the directory for it.
pub(crate) struct DirHold {
    /// The open directory the lock is on; closing it releases the lock.
    _dir: fs::File,
}

/// Takes the hold on the directory `dir` for an announcer *(0.12.0)*. `None`
/// when the system or the file system does not support locking, and on
/// non-unix: the announcer then goes on without it. A directory another
/// holder has, in this process or another, is [`TlsError::Io`] naming it;
/// so is any other failure to open or lock it. The handle is opened with
/// close-on-exec, as std opens every file, so a child started as a new
/// program does not keep the hold; a forked copy of the process shares it
/// for as long as that copy lives. Take it once per announcer: a second try
/// in the same process, on a new handle, is refused like any other holder.
///
/// A directory found locked is tried again for up to [`HOLD_WAIT`] before it
/// is refused. A child that another thread is starting holds a copy of every
/// open handle until it has started its program, so for that moment a hold
/// that was just let go can still look taken although nobody uses the
/// directory; the wait outlasts that moment, and a real second holder is
/// still refused after it.
pub(crate) fn hold_dir(dir: &Path) -> Result<Option<DirHold>, TlsError> {
    #[cfg(unix)]
    {
        let deadline = std::time::Instant::now() + HOLD_WAIT;
        loop {
            let f = fs::File::open(dir).map_err(|e| TlsError::io(dir, e))?;
            match f.try_lock() {
                Ok(()) => return Ok(Some(DirHold { _dir: f })),
                Err(fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    drop(f);
                    std::thread::sleep(HOLD_RETRY);
                }
                Err(e) => return refused_hold(dir, e),
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(None)
    }
}

/// How long [`hold_dir`] tries a directory found locked before it refuses it.
#[cfg(unix)]
const HOLD_WAIT: std::time::Duration = std::time::Duration::from_secs(1);
/// How long [`hold_dir`] waits between two tries.
#[cfg(unix)]
const HOLD_RETRY: std::time::Duration = std::time::Duration::from_millis(15);

/// What [`hold_dir`] gives for a lock it did not get: the refusal for a
/// directory another holder has, `None` where locking is not supported, and
/// [`TlsError::Io`] for any other failure.
#[cfg(unix)]
fn refused_hold(dir: &Path, e: fs::TryLockError) -> Result<Option<DirHold>, TlsError> {
    match e {
        fs::TryLockError::WouldBlock => Err(TlsError::Io {
            path: Some(dir.to_path_buf()),
            detail: "another announcer, in this process or another, is using this \
                         directory; there can be one announcer per directory, so nothing was read \
                         or changed"
                .to_string(),
        }),
        fs::TryLockError::Error(e) if e.kind() == std::io::ErrorKind::Unsupported => Ok(None),
        fs::TryLockError::Error(e) => Err(TlsError::Io {
            path: Some(dir.to_path_buf()),
            detail: format!(
                "{e}; it could not be locked for this announcer, so nothing was read or changed"
            ),
        }),
    }
}

/// The [`TlsError::Io`] for the directory `dir`, which a write goes into, when
/// it is not there: a directory that vanished while it was in use is found,
/// not made again.
pub(crate) fn dir_missing(dir: &Path) -> TlsError {
    TlsError::Io {
        path: Some(dir.to_path_buf()),
        detail: "it is not there; nothing was written".to_string(),
    }
}

/// Creates `dir` and any missing parent, each with mode 0700, set explicitly
/// so that the umask does not change it, and each made durable in its parent.
/// An existing directory keeps its mode. A directory of the caller's may be
/// reached through a link; one of nettls' own (`Whose::Own`) must be a real
/// directory.
pub(crate) fn make_dir(dir: &Path, whose: Whose) -> Result<(), TlsError> {
    let mut to_make = Vec::new();
    let mut at = dir;
    loop {
        if at.as_os_str().is_empty() {
            break;
        }
        match fs::metadata(at) {
            Ok(m) if m.is_dir() => break,
            Ok(_) => {
                return Err(TlsError::Io {
                    path: Some(at.to_path_buf()),
                    detail: "it is there but is not a directory; it was left as it is".to_string(),
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => to_make.push(at),
            Err(e) => return Err(could_not_tell(at, e)),
        }
        match at.parent() {
            Some(p) => at = p,
            None => break,
        }
    }
    for d in to_make.into_iter().rev() {
        let mut b = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        match b.create(d) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(d, fs::Permissions::from_mode(0o700))
                        .map_err(|e| TlsError::io(d, e))?;
                }
                sync_parent(d, |e| {
                    format!(
                        "{e}; the directory {} was created, but its parent could not be synced, \
                         so it may not survive a crash",
                        d.display()
                    )
                })?;
            }
            // Made by another in the meantime: it is there, and keeps its mode.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(TlsError::io(d, e)),
        }
    }
    match (whose, look(dir)?) {
        (Whose::Caller, _) | (Whose::Own, Entry::Dir) => Ok(()),
        (Whose::Own, other) => Err(refused(dir, &other, "directory")),
    }
}

/// Refuses a write to `path` when the directory it goes into is not there or
/// is not a directory. Only the operations that set up a directory create it,
/// with [`make_dir`].
fn require_parent(path: &Path) -> Result<(), TlsError> {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => match dir_is_there(dir)? {
            true => Ok(()),
            false => Err(dir_missing(dir)),
        },
        _ => Ok(()),
    }
}

/// Refuses a write to `path` when something other than a regular file is there.
fn writable_target(path: &Path) -> Result<(), TlsError> {
    match look(path)? {
        Entry::Absent | Entry::File(_) => Ok(()),
        other => Err(refused(path, &other, "regular file")),
    }
}

/// Refuses content of `len` bytes, named `what`, for the file at `path`, read
/// back with a bound of `bound` bytes, when it is over that bound:
/// [`TlsError::Params`], before anything is written.
pub(crate) fn check_fits(
    path: &Path,
    what: &str,
    len: usize,
    bound: usize,
) -> Result<(), TlsError> {
    if len > bound {
        return Err(TlsError::Params(format!(
            "{what} is {len} bytes, over the bound of {bound} bytes {} is read back with; \
             nothing was written",
            path.display()
        )));
    }
    Ok(())
}

/// The temp file a write to `path` goes through: `path` with the extension
/// `tmp`, beside it.
pub(crate) fn temp_path(path: &Path) -> PathBuf {
    path.with_extension("tmp")
}

/// Writes `bytes` to `path`, named `what` in errors, as a whole or not at all,
/// with `mode`. Content over `bound`, the bound the file is read back with, is
/// refused before anything is written, and so is a write into a directory
/// that is not there. A leftover temp file, or a link in its place, is removed
/// first; the temp file is created with 0600 and only if nothing is there,
/// written, given `mode`, synced and renamed into place, and the directory is
/// synced. On a failure the temp file is removed; if only the last sync
/// failed, the error says the file is in place. On non-unix `mode` is ignored.
pub(crate) fn write(
    path: &Path,
    what: &str,
    bound: usize,
    bytes: &[u8],
    mode: u32,
) -> Result<(), TlsError> {
    check_fits(path, what, bytes.len(), bound)?;
    require_parent(path)?;
    writable_target(path)?;
    let tmp = temp_path(path);
    clear_temp(&tmp)?;
    let f = create_new(&tmp)?;
    let written = fill(f, &tmp, bytes, mode)
        .and_then(|()| fs::rename(&tmp, path).map_err(|e| TlsError::io(path, e)));
    if let Err(e) = written {
        return Err(without_temp(
            e,
            &tmp,
            "the next write of the file, or the next start of an Announcer,",
        ));
    }
    sync_dir(path, &format!("{} is in place", path.display()))
}

/// Writes a pair of files that belong together, `first` and then `second`,
/// each as [`write`] does: both temp files are written in full, each with its
/// mode and synced, and the directory is synced, before either is renamed into
/// place. Then `first` is renamed and the directory synced, then `second` is
/// renamed and the directory synced again, so `first`'s rename is on disk
/// before `second`'s is asked for. A temp file already there is not removed:
/// what an interrupted save left is settled before a pair is written.
///
/// A failure before the first rename, or of the first rename, removes both temp
/// files, `second`'s first, and leaves the pair in place as it was. If the sync
/// after the first rename or `second`'s rename fails, `second`'s temp file is
/// left, and the error says so.
pub(crate) fn write_pair(
    first: Target<'_>,
    second: Target<'_>,
    bound: usize,
) -> Result<(), TlsError> {
    check_fits(first.path, first.what, first.bytes.len(), bound)?;
    check_fits(second.path, second.what, second.bytes.len(), bound)?;
    require_parent(first.path)?;
    require_parent(second.path)?;
    writable_target(first.path)?;
    writable_target(second.path)?;
    let (first_tmp, second_tmp) = (temp_path(first.path), temp_path(second.path));
    let f = create_new(&first_tmp)?;
    if let Err(e) = fill(f, &first_tmp, first.bytes, first.mode) {
        return Err(without_temp(e, &first_tmp, PAIR_NEXT));
    }
    let staged = create_new(&second_tmp)
        .map_err(|e| (e, false))
        .and_then(|f| fill(f, &second_tmp, second.bytes, second.mode).map_err(|e| (e, true)))
        .and_then(|()| {
            sync_parent(first.path, |e| {
                format!(
                    "{e}; the temp files are written, but the directory could not be synced, \
                     so nothing was put in place"
                )
            })
            .map_err(|e| (e, true))
        })
        .and_then(|()| {
            fs::rename(&first_tmp, first.path).map_err(|e| (TlsError::io(first.path, e), true))
        });
    if let Err((e, second_made)) = staged {
        // `second` first: a crash in between then leaves `first`'s temp file,
        // which marks the pair in place as untouched. If `second`'s cannot be
        // removed, `first`'s is left as that mark.
        if second_made && let Err(r) = remove_made(&second_tmp) {
            return Err(with_detail(
                e,
                &format!(
                    "; the temp file {} could not be removed either ({r}), so {} was left \
                     beside it, and {PAIR_NEXT} removes both",
                    second_tmp.display(),
                    first_tmp.display()
                ),
            ));
        }
        return Err(without_temp(e, &first_tmp, PAIR_NEXT));
    }
    let second_left = || {
        format!(
            "{} was left in {}, which the next save, or the next load through \
             CertSource::auto or an Announcer, puts in place",
            second.what,
            second_tmp.display()
        )
    };
    sync_dir(first.path, &format!("{} is in place", first.path.display()))
        .map_err(|e| with_detail(e, &format!("; {}", second_left())))?;
    fs::rename(&second_tmp, second.path).map_err(|e| TlsError::Io {
        path: Some(second.path.to_path_buf()),
        detail: format!(
            "{e}; {} is in place, and {}",
            first.path.display(),
            second_left()
        ),
    })?;
    sync_dir(
        second.path,
        &format!(
            "{} and {} are in place",
            first.path.display(),
            second.path.display()
        ),
    )
}

/// Who settles a temp file of a pair that could not be removed.
const PAIR_NEXT: &str =
    "the next save of the pair, or the next load through CertSource::auto or an Announcer,";

/// Appends `record` to the file at `path`, named `what` in errors, which grows
/// and is read back with a bound of `bound` bytes. The file is created with
/// 0600, set explicitly, when it is not there; a directory that is not there
/// is an error, and nothing is created. A file that is there keeps its mode. The record goes in one write
/// and is synced. When the file does not end in a line break, as when an
/// earlier record was cut short, the record is written after one, so the piece
/// that was cut short is never joined to it. A record that would take the file
/// past `bound` is refused before anything is written.
pub(crate) fn append(path: &Path, what: &str, bound: usize, record: &[u8]) -> Result<(), TlsError> {
    let (mut f, created) = open_for_append(path)?;
    let io = |e: std::io::Error| TlsError::io(path, e);
    let len = f.metadata().map_err(io)?.len();
    let mut last = *b"\n";
    if len > 0 {
        f.seek(SeekFrom::End(-1)).map_err(io)?;
        f.read_exact(&mut last).map_err(io)?;
    }
    let mut out = Vec::new();
    let size = record.len().saturating_add(1);
    out.try_reserve_exact(size)
        .map_err(|_| no_memory_to_write(path, size))?;
    if last != *b"\n" {
        out.push(b'\n');
    }
    out.extend_from_slice(record);
    let after = len.saturating_add(to_u64(out.len()));
    if after > to_u64(bound) {
        return Err(TlsError::Io {
            path: Some(path.to_path_buf()),
            detail: format!(
                "{what} is {len} bytes, and the record of {} bytes would take it over the bound \
                 of {bound} bytes; nothing was written",
                out.len()
            ),
        });
    }
    f.write_all(&out).map_err(|e| TlsError::Io {
        path: Some(path.to_path_buf()),
        detail: format!(
            "{e}; part of the record may be in the file, and the reader passes over it"
        ),
    })?;
    f.sync_all().map_err(|e| TlsError::Io {
        path: Some(path.to_path_buf()),
        detail: format!("{e}; the record was written, but it could not be made durable"),
    })?;
    if created {
        sync_dir(path, &format!("{} was created", path.display()))?;
    }
    Ok(())
}

/// Opens the file at `path` for appending and reading, creating it with 0600
/// when nothing is there. Returns the file and whether it was created.
fn open_for_append(path: &Path) -> Result<(fs::File, bool), TlsError> {
    for _ in 0..2 {
        match look(path)? {
            Entry::Absent => {
                require_parent(path)?;
                let mut open = fs::OpenOptions::new();
                open.read(true).append(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    open.mode(0o600);
                }
                match open.open(path) {
                    Ok(f) => {
                        set_mode(&f, path, 0o600)?;
                        return Ok((f, true));
                    }
                    // Made by another in the meantime: look again.
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(TlsError::io(path, e)),
                }
            }
            Entry::File(seen) => {
                let f = fs::OpenOptions::new()
                    .read(true)
                    .append(true)
                    .open(path)
                    .map_err(|e| TlsError::io(path, e))?;
                same_file(&f, &seen, path, NOT_WRITTEN)?;
                return Ok((f, false));
            }
            other => return Err(refused(path, &other, "regular file")),
        }
    }
    Err(TlsError::Io {
        path: Some(path.to_path_buf()),
        detail: "it appeared and disappeared again while it was opened; nothing was written"
            .to_string(),
    })
}

/// Removes the regular file at `path`. Returns whether it was there. Anything
/// else at the path is refused and left as it is, and a removal that fails is
/// an error that names it and says it is still there; each error ends with
/// `consequence`, which says what that means.
pub(crate) fn remove(path: &Path, consequence: &str) -> Result<bool, TlsError> {
    match look(path)? {
        Entry::Absent => Ok(false),
        Entry::File(_) => removed(
            fs::remove_file(path),
            path,
            "removed, and it is",
            consequence,
        ),
        other => Err(with_detail(
            refused(path, &other, "regular file"),
            &format!("; {consequence}"),
        )),
    }
}

/// Removes the directory `dir`, of nettls' own, with what it holds. Returns
/// whether it was there. A link or anything else at the path is refused and
/// left as it is, and a removal that fails is an error that names it and says
/// what is left; each error ends with `consequence`.
pub(crate) fn remove_dir(dir: &Path, consequence: &str) -> Result<bool, TlsError> {
    match look(dir)? {
        Entry::Absent => Ok(false),
        Entry::Dir => removed(
            fs::remove_dir_all(dir),
            dir,
            "removed whole, and what is left of it is",
            consequence,
        ),
        other => Err(with_detail(
            refused(dir, &other, "directory"),
            &format!("; {consequence}"),
        )),
    }
}

/// Removes the directory `dir`, of nettls' own, only when it is empty.
/// Returns whether it was removed: `false` when it is not there, or holds
/// something. A link or anything else at the path, and a removal that fails
/// for another reason, are errors that end with `consequence`.
pub(crate) fn remove_dir_if_empty(dir: &Path, consequence: &str) -> Result<bool, TlsError> {
    match look(dir)? {
        Entry::Absent => Ok(false),
        Entry::Dir => match fs::remove_dir(dir) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => Ok(false),
            r => removed(r, dir, "removed, and it is", consequence),
        },
        other => Err(with_detail(
            refused(dir, &other, "directory"),
            &format!("; {consequence}"),
        )),
    }
}

/// The outcome of a removal of `path`: whether something was removed, or the
/// error that says it could not be `whole` still there, then `consequence`.
fn removed(
    r: std::io::Result<()>,
    path: &Path,
    whole: &str,
    consequence: &str,
) -> Result<bool, TlsError> {
    match r {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(TlsError::Io {
            path: Some(path.to_path_buf()),
            detail: format!("{e}; it could not be {whole} still there; {consequence}"),
        }),
    }
}

/// Settles the temp file a write to `target` goes through, as a start does: a
/// temp file, or a link in its place, is removed, and what was done is added
/// to `repaired`. Anything else there is an error that names it.
pub(crate) fn settle_temp(target: &Path, repaired: &mut Vec<String>) -> Result<(), TlsError> {
    let tmp = temp_path(target);
    if temp_file(&tmp, repaired)?.is_some() {
        remove_temp(&tmp)?;
        repaired.push(format!(
            "removed {}, a temp file an interrupted write of {} left: that write did not \
             finish, so nothing in place depends on it",
            tmp.display(),
            target.display()
        ));
    }
    Ok(())
}

/// What is at the temp path `tmp`: `None` when nothing is there, or when a
/// symbolic link was, which is removed without being followed and added to
/// `repaired`; its metadata when it is a regular file. Anything else, and a
/// link that cannot be removed, is an error that names it.
pub(crate) fn temp_file(
    tmp: &Path,
    repaired: &mut Vec<String>,
) -> Result<Option<fs::Metadata>, TlsError> {
    match look(tmp)? {
        Entry::Absent => Ok(None),
        Entry::File(m) => Ok(Some(m)),
        Entry::Link => {
            fs::remove_file(tmp).map_err(|e| TlsError::Io {
                path: Some(tmp.to_path_buf()),
                detail: format!(
                    "{e}; it is a symbolic link where a temp file goes, and it could not be \
                     removed, and it is still there"
                ),
            })?;
            repaired.push(format!(
                "removed the symbolic link at {}, where a temp file goes: nettls never puts a \
                 link there, and removing a link leaves what it points to untouched",
                tmp.display()
            ));
            Ok(None)
        }
        other => Err(refused(tmp, &other, "regular file")),
    }
}

/// Removes the temp file `tmp` an interrupted save left. Nothing there is
/// fine; a file that cannot be removed is an error that names it.
pub(crate) fn remove_temp(tmp: &Path) -> Result<(), TlsError> {
    match fs::remove_file(tmp) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(TlsError::Io {
            path: Some(tmp.to_path_buf()),
            detail: format!(
                "{e}; it was left by an interrupted save, and it could not be removed, and it is \
                 still there"
            ),
        }),
    }
}

/// Reads the temp file `tmp`, which [`temp_file`] found as `seen`, straight
/// into locked memory: it may hold a private key. A file that is no longer the
/// one that was looked at is an error and is not read; a file over `bound`
/// bytes is refused before it is read.
pub(crate) fn read_temp(
    tmp: &Path,
    seen: &fs::Metadata,
    what: &str,
    bound: usize,
) -> Result<krypto::SecretBuf, TlsError> {
    let mut f = fs::File::open(tmp).map_err(|e| TlsError::io(tmp, e))?;
    same_file(&f, seen, tmp, NOT_READ)?;
    read_capped_secret(&mut f, tmp, what, bound)
}

/// Puts the temp file `tmp`, which [`temp_file`] found as `seen`, in place as
/// `target`: it is given `mode` through the file that was opened and checked,
/// synced, renamed, and the directory is synced.
pub(crate) fn place_temp(
    tmp: &Path,
    seen: &fs::Metadata,
    target: &Path,
    mode: u32,
) -> Result<(), TlsError> {
    writable_target(target)?;
    let f = fs::File::open(tmp).map_err(|e| TlsError::io(tmp, e))?;
    same_file(&f, seen, tmp, NOT_PLACED)?;
    set_mode(&f, tmp, mode)?;
    f.sync_all().map_err(|e| TlsError::io(tmp, e))?;
    drop(f);
    fs::rename(tmp, target).map_err(|e| TlsError::Io {
        path: Some(target.to_path_buf()),
        detail: format!(
            "{e}; {} could not be put in place, and it is still there",
            tmp.display()
        ),
    })?;
    sync_dir(target, &format!("{} is in place", target.display()))
}

/// Removes a leftover temp file at `tmp` before a write, or a link in its
/// place. Anything else there is an error that names it.
fn clear_temp(tmp: &Path) -> Result<(), TlsError> {
    match look(tmp)? {
        Entry::Absent => Ok(()),
        Entry::File(_) | Entry::Link => remove_temp(tmp),
        other => Err(refused(tmp, &other, "regular file")),
    }
}

/// Creates `tmp` with 0600, only if nothing is there.
fn create_new(tmp: &Path) -> Result<fs::File, TlsError> {
    let mut open = fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    open.open(tmp).map_err(|e| TlsError::io(tmp, e))
}

/// Writes `bytes` to the new file `f` at `tmp`, gives it `mode` and syncs it.
fn fill(mut f: fs::File, tmp: &Path, bytes: &[u8], mode: u32) -> Result<(), TlsError> {
    f.write_all(bytes).map_err(|e| TlsError::io(tmp, e))?;
    set_mode(&f, tmp, mode)?;
    f.sync_all().map_err(|e| TlsError::io(tmp, e))
}

/// Gives the open file `f` at `path` `mode`, explicitly: the mode a file is
/// created with is filtered by the umask. On non-unix nothing is done.
fn set_mode(f: &fs::File, path: &Path, mode: u32) -> Result<(), TlsError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| TlsError::io(path, e))?;
    }
    #[cfg(not(unix))]
    let _ = (f, path, mode);
    Ok(())
}

/// `err`, a failed write through the temp file `tmp`, after `tmp` is removed.
/// If it cannot be removed, the error says so, and that `who` removes it.
fn without_temp(err: TlsError, tmp: &Path, who: &str) -> TlsError {
    match remove_made(tmp) {
        Ok(()) => err,
        Err(e) => with_detail(
            err,
            &format!(
                "; the temp file {} could not be removed either ({e}), and {who} removes it",
                tmp.display()
            ),
        ),
    }
}

/// Removes the temp file `tmp` a failed write made. Nothing there is fine.
fn remove_made(tmp: &Path) -> std::io::Result<()> {
    match fs::remove_file(tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// `e` with `extra` added to its detail when it is [`TlsError::Io`].
fn with_detail(e: TlsError, extra: &str) -> TlsError {
    match e {
        TlsError::Io { path, detail } => TlsError::Io {
            path,
            detail: format!("{detail}{extra}"),
        },
        other => other,
    }
}

/// Syncs the directory `path` lives in, so a `rename` into it survives a
/// crash. `placed` says what is already in place, for the error a failed sync
/// gives.
fn sync_dir(path: &Path, placed: &str) -> Result<(), TlsError> {
    sync_parent(path, |e| {
        format!(
            "{e}; {placed}, but the directory could not be synced, so the change may not \
             survive a crash"
        )
    })
}

/// Syncs the directory `path` lives in. `detail` words the error a failed sync
/// gives. On non-unix nothing is done.
fn sync_parent(path: &Path, detail: impl FnOnce(std::io::Error) -> String) -> Result<(), TlsError> {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| TlsError::Io {
                path: Some(dir.to_path_buf()),
                detail: detail(e),
            })?;
    }
    #[cfg(not(unix))]
    let _ = (path, detail);
    Ok(())
}

/// Reads the open file `f`, found at `path` and named `what`, whole. A file
/// longer than `bound` bytes is refused before a byte is read, and one that
/// grows past `bound` while it is read is refused once `bound + 1` bytes have
/// come, so no more than that is ever read.
fn read_capped(
    f: &mut fs::File,
    path: &Path,
    what: &str,
    bound: usize,
) -> Result<Vec<u8>, TlsError> {
    let len = f.metadata().map_err(|e| TlsError::io(path, e))?.len();
    if len > to_u64(bound) {
        return Err(over_bound(path, what, bound, Some(len)));
    }
    let size = usize::try_from(len).unwrap_or(bound).saturating_add(1);
    let mut out = Vec::new();
    out.try_reserve_exact(size)
        .map_err(|_| no_memory_to_read(path, size))?;
    f.take(to_u64(bound).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| TlsError::io(path, e))?;
    if out.len() > bound {
        return Err(over_bound(path, what, bound, None));
    }
    Ok(out)
}

/// [`read_capped`] into locked memory, through one buffer of `bound + 1` bytes
/// made before the first byte is read and wiped on every way out.
fn read_capped_secret(
    f: &mut fs::File,
    path: &Path,
    what: &str,
    bound: usize,
) -> Result<krypto::SecretBuf, TlsError> {
    let len = f.metadata().map_err(|e| TlsError::io(path, e))?.len();
    if len > to_u64(bound) {
        return Err(over_bound(path, what, bound, Some(len)));
    }
    let size = bound.saturating_add(1);
    let mut buf = Zeroizing::new(Vec::new());
    buf.try_reserve_exact(size)
        .map_err(|_| no_memory_to_read(path, size))?;
    buf.resize(size, 0);
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..) {
        if rest.is_empty() {
            break;
        }
        match f.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(TlsError::io(path, e)),
        }
    }
    if filled > bound {
        return Err(over_bound(path, what, bound, None));
    }
    buf.truncate(filled);
    crate::secret::hold(std::mem::take(&mut *buf))
}

/// The [`TlsError::Io`] for the file at `path`, named `what`, refused as over
/// `bound`: `len` is the length it had, or `None` when it grew past the bound
/// while it was read.
fn over_bound(path: &Path, what: &str, bound: usize, len: Option<u64>) -> TlsError {
    let detail = match len {
        Some(len) => {
            format!("{what} is {len} bytes, over the bound of {bound} bytes; it was not read")
        }
        None => format!(
            "{what} grew past the bound of {bound} bytes while it was read; what was read was not used"
        ),
    };
    TlsError::Io {
        path: Some(path.to_path_buf()),
        detail,
    }
}

/// The [`TlsError::Io`] for the file at `path` when `size` bytes to read it
/// into could not be reserved.
pub(crate) fn no_memory_to_read(path: &Path, size: usize) -> TlsError {
    TlsError::Io {
        path: Some(path.to_path_buf()),
        detail: format!(
            "the memory to read it, {size} bytes, could not be reserved; it was not read"
        ),
    }
}

/// The [`TlsError::Io`] for the file at `path` when `size` bytes to build
/// what is written to it could not be reserved.
pub(crate) fn no_memory_to_write(path: &Path, size: usize) -> TlsError {
    TlsError::Io {
        path: Some(path.to_path_buf()),
        detail: format!(
            "the memory to write it, {size} bytes, could not be reserved; nothing was written"
        ),
    }
}

/// `e`, the error a start or a load failed with, with what it repaired
/// before it failed added to its text: "; before this, " and the sentences of
/// `repaired`. Its class is kept. Nothing is added when nothing was repaired.
pub(crate) fn after_repairs(e: TlsError, repaired: &[String]) -> TlsError {
    if repaired.is_empty() {
        return e;
    }
    with_note(e, &format!("; before this, {}", repaired.join("; ")))
}

/// `e` with `note` added to its text, whatever its class; the class is kept.
pub(crate) fn with_note(e: TlsError, note: &str) -> TlsError {
    let add = |s: String| format!("{s}{note}");
    match e {
        TlsError::Io { path, detail } => TlsError::Io {
            path,
            detail: add(detail),
        },
        TlsError::Pem(s) => TlsError::Pem(add(s)),
        TlsError::KeyMismatch(s) => TlsError::KeyMismatch(add(s)),
        TlsError::Certificate(s) => TlsError::Certificate(add(s)),
        TlsError::Generate(s) => TlsError::Generate(add(s)),
        TlsError::Rustls(s) => TlsError::Rustls(add(s)),
        TlsError::Params(s) => TlsError::Params(add(s)),
        TlsError::Fingerprint(s) => TlsError::Fingerprint(add(s)),
        TlsError::Proof(s) => TlsError::Proof(add(s)),
        TlsError::ProofInvalid(s) => TlsError::ProofInvalid(add(s)),
        TlsError::Chain(s) => TlsError::Chain(add(s)),
        TlsError::Sign(s) => TlsError::Sign(add(s)),
        TlsError::Negotiation(s) => TlsError::Negotiation(add(s)),
        TlsError::Envelope(s) => TlsError::Envelope(add(s)),
        TlsError::LockedMemory(s) => TlsError::LockedMemory(add(s)),
        TlsError::Random(s) => TlsError::Random(add(s)),
        TlsError::LockPoisoned(s) => TlsError::LockPoisoned(add(s)),
        TlsError::Encode(s) => TlsError::Encode(add(s)),
    }
}

/// `n` as `u64`, which holds every `usize` on the targets nettls builds for.
fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nettls-files-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[cfg(unix)]
    fn mode_of(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn io_text(e: TlsError, path: &Path) -> String {
        match &e {
            TlsError::Io { path: p, .. } => assert_eq!(p.as_deref(), Some(path), "{e}"),
            other => panic!("expected Io for {}, got {other:?}", path.display()),
        }
        e.to_string()
    }

    #[cfg(unix)]
    #[test]
    fn a_leftover_temp_file_is_replaced_not_reused() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("leftover");
        let path = d.join("key.pem");
        // What an interrupted write leaves behind: content, and the umask's mode.
        fs::write(temp_path(&path), b"half a key").unwrap();
        fs::set_permissions(temp_path(&path), fs::Permissions::from_mode(0o644)).unwrap();

        write(&path, "the key", 64, b"the key", 0o600).unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"the key");
        assert_eq!(mode_of(&path), 0o600);
        assert!(!temp_path(&path).exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_where_the_temp_file_goes_is_not_followed() {
        let d = scratch("symlink");
        let path = d.join("key.pem");
        let elsewhere = d.join("elsewhere");
        fs::write(&elsewhere, b"not ours").unwrap();
        std::os::unix::fs::symlink(&elsewhere, temp_path(&path)).unwrap();

        write(&path, "the key", 64, b"the key", 0o600).unwrap();

        assert_eq!(fs::read(&elsewhere).unwrap(), b"not ours");
        assert_eq!(fs::read(&path).unwrap(), b"the key");
        assert!(
            !fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_directory_at_the_temp_path_stops_a_write_and_is_named() {
        let d = scratch("temp-dir");
        let path = d.join("pending-rotation.json");
        fs::create_dir(temp_path(&path)).unwrap();
        let text = io_text(
            write(&path, "the pending file", 64, b"{}", 0o600).unwrap_err(),
            &temp_path(&path),
        );
        assert!(
            text.contains("is a directory, not a regular file; it was left as it is"),
            "{text}"
        );
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_write_refuses_a_link_where_the_file_goes() {
        let d = scratch("target-link");
        let path = d.join("material.locked");
        let elsewhere = d.join("elsewhere");
        fs::write(&elsewhere, b"not ours").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        let text = io_text(
            write(&path, "the locked file", 64, b"x", 0o600).unwrap_err(),
            &path,
        );
        assert!(text.contains("is a symbolic link"), "{text}");
        assert_eq!(fs::read(&elsewhere).unwrap(), b"not ours");
        assert!(!temp_path(&path).exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn content_over_the_bound_it_is_read_back_with_is_not_written() {
        let d = scratch("write-bound");
        let path = d.join("missing").join("pending-rotation.json");
        let err = write(&path, "the pending file", 4, b"12345", 0o600).unwrap_err();
        assert!(matches!(err, TlsError::Params(_)), "{err:?}");
        assert!(
            err.to_string().contains(&format!(
                "the pending file is 5 bytes, over the bound of 4 bytes {} is read back with; \
                 nothing was written",
                path.display()
            )),
            "{err}"
        );
        assert!(!d.join("missing").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_write_into_a_directory_that_is_not_there_creates_nothing() {
        // A directory that vanished while it was in use is found.
        let d = scratch("write-no-dir");
        let gone = d.join("gone");
        let text = io_text(
            write(
                &gone.join("pending-rotation.json"),
                "the pending file",
                64,
                b"{}",
                0o600,
            )
            .unwrap_err(),
            &gone,
        );
        assert!(
            text.contains("it is not there; nothing was written"),
            "{text}"
        );
        let text = io_text(
            append(&gone.join("announcements.jsonl"), "the archive", 64, b"x\n").unwrap_err(),
            &gone,
        );
        assert!(
            text.contains("it is not there; nothing was written"),
            "{text}"
        );
        assert!(!gone.exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_written_file_gets_its_mode() {
        let d = scratch("write-mode");
        let path = d.join("cert.pem");
        write(&path, "the certificate chain as PEM", 64, b"cert", 0o644).unwrap();
        assert_eq!(mode_of(&path), 0o644);
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_of_its_own_whose_contents_cannot_be_reached_is_named_itself() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("unreachable-dir");
        let own = d.join("new");
        fs::create_dir(&own).unwrap();
        fs::set_permissions(&own, fs::Permissions::from_mode(0o000)).unwrap();
        let result = exists_dir(&own);
        fs::set_permissions(&own, fs::Permissions::from_mode(0o700)).unwrap();
        match result {
            // Root reads past the mode, and then there is nothing to test.
            Ok(_) => eprintln!("skipped: the directory could be read despite its mode"),
            Err(e) => {
                let text = io_text(e, &own);
                assert!(text.contains("its contents cannot be reached"), "{text}");
            }
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// A pair whose staging fails leaves no temp file it made, and the stored
    /// pair as it was. A directory where the temp key goes stops it.
    #[test]
    fn a_pair_that_cannot_be_staged_leaves_no_temp_file_and_the_pair_as_it_was() {
        let d = scratch("pair-staging");
        let cert = d.join("cert.pem");
        let key = d.join("key.pem");
        fs::write(&cert, b"the old cert").unwrap();
        fs::write(&key, b"the old key").unwrap();
        fs::create_dir(temp_path(&key)).unwrap();

        let target = |path, bytes, mode| Target {
            path,
            what: "a file",
            bytes,
            mode,
        };
        write_pair(
            target(&cert, b"the new cert", 0o644),
            target(&key, b"the new key", 0o600),
            64,
        )
        .unwrap_err();

        assert!(!temp_path(&cert).exists());
        assert!(temp_path(&key).is_dir());
        assert_eq!(fs::read(&cert).unwrap(), b"the old cert");
        assert_eq!(fs::read(&key).unwrap(), b"the old key");
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn key_directories_are_created_0700_and_existing_ones_are_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("dirs");
        let nested = d.join("a").join("b");
        make_dir(&nested, Whose::Caller).unwrap();
        assert_eq!(mode_of(&d.join("a")), 0o700);
        assert_eq!(mode_of(&nested), 0o700);

        let existing = d.join("existing");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o750)).unwrap();
        make_dir(&existing, Whose::Caller).unwrap();
        assert_eq!(mode_of(&existing), 0o750);
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_of_nettls_own_that_is_a_link_is_refused() {
        let d = scratch("own-dir-link");
        fs::create_dir(d.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(d.join("elsewhere"), d.join("new")).unwrap();
        let text = io_text(
            make_dir(&d.join("new"), Whose::Own).unwrap_err(),
            &d.join("new"),
        );
        assert!(text.contains("is a symbolic link"), "{text}");
        let text = io_text(exists_dir(&d.join("new")).unwrap_err(), &d.join("new"));
        assert!(text.contains("is a symbolic link"), "{text}");
        // The caller's directory may be reached through a link.
        make_dir(&d.join("new"), Whose::Caller).unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_read_refuses_a_link_a_directory_and_a_named_pipe_of_its_own() {
        let d = scratch("not-regular");
        let file = d.join("cert.pem");
        fs::write(&file, b"cert").unwrap();
        let link = d.join("link.pem");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let text = io_text(
            read(&link, "the certificate file", 64, Whose::Own).unwrap_err(),
            &link,
        );
        assert!(
            text.contains("is a symbolic link; nettls never puts a link there"),
            "{text}"
        );
        // A file the caller points at may be a link.
        let read_back = read(&link, "the certificate file", 64, Whose::Caller).unwrap();
        assert_eq!(read_back.as_deref(), Some(&b"cert"[..]));

        let text = io_text(
            read(&d, "the certificate file", 64, Whose::Own).unwrap_err(),
            &d,
        );
        assert!(
            text.contains("is a directory, not a regular file"),
            "{text}"
        );

        let pipe = d.join("pipe.pem");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        if made.is_ok_and(|s| s.success()) {
            let text = io_text(
                read(&pipe, "the key file", 64, Whose::Own).unwrap_err(),
                &pipe,
            );
            assert!(
                text.contains("is a named pipe, not a regular file"),
                "{text}"
            );
        } else {
            eprintln!("named pipe not checked: mkfifo did not run");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_is_not_the_one_looked_at_is_not_read() {
        let d = scratch("replaced");
        let (one, other) = (d.join("key.tmp"), d.join("other"));
        fs::write(&one, b"one").unwrap();
        fs::write(&other, b"other").unwrap();
        let seen = fs::symlink_metadata(&other).unwrap();
        let text = io_text(
            read_temp(&one, &seen, "the temp key file", 64).unwrap_err(),
            &one,
        );
        assert!(
            text.contains("was replaced between being looked at and being opened; it was not read"),
            "{text}"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn absent_is_none_and_a_path_that_cannot_be_looked_at_is_an_error() {
        let d = scratch("absent");
        assert!(
            read(&d.join("none"), "the pending file", 64, Whose::Own)
                .unwrap()
                .is_none()
        );
        // A missing directory is the same as the file being absent.
        let in_missing = d.join("missing").join("none");
        assert!(
            read(&in_missing, "the pending file", 64, Whose::Own)
                .unwrap()
                .is_none()
        );
        assert!(!exists(&in_missing).unwrap());
        // A file where a directory should be: nettls cannot tell.
        fs::write(d.join("file"), b"x").unwrap();
        let under_file = d.join("file").join("none");
        let text = io_text(exists(&under_file).unwrap_err(), &under_file);
        assert!(
            text.contains("could not tell whether it is there"),
            "{text}"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn content_that_grows_past_the_bound_while_it_is_read_is_refused() {
        // A file under /proc gives its length as 0 and holds more when read.
        let path = Path::new("/proc/self/status");
        let text = io_text(
            read(path, "the status file", 16, Whose::Caller).unwrap_err(),
            path,
        );
        assert!(
            text.contains("grew past the bound of 16 bytes while it was read"),
            "{text}"
        );
    }

    #[test]
    fn exists_says_true_for_a_regular_file_and_refuses_anything_else() {
        let d = scratch("exists");
        fs::write(d.join("file"), b"x").unwrap();
        assert!(exists(&d.join("file")).unwrap());
        assert!(!exists(&d.join("none")).unwrap());
        let text = io_text(exists(&d).unwrap_err(), &d);
        assert!(
            text.contains("is a directory, not a regular file"),
            "{text}"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn an_appended_file_is_created_for_the_owner_only_and_a_link_is_refused() {
        let d = scratch("append-new");
        let path = d.join("announcements.jsonl");
        append(&path, "the archive", 64, b"one\n").unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(fs::read(&path).unwrap(), b"one\n");

        let link = d.join("link.jsonl");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let text = io_text(
            append(&link, "the archive", 64, b"two\n").unwrap_err(),
            &link,
        );
        assert!(text.contains("is a symbolic link"), "{text}");
        assert_eq!(fs::read(&path).unwrap(), b"one\n");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_record_cut_short_is_kept_apart_from_the_next_one() {
        let d = scratch("append-torn");
        let path = d.join("announcements.jsonl");
        fs::write(&path, b"one\ntw").unwrap();
        append(&path, "the archive", 64, b"three\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"one\ntw\nthree\n");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_record_that_would_take_the_file_past_its_bound_is_not_written() {
        let d = scratch("append-full");
        let path = d.join("announcements.jsonl");
        fs::write(&path, b"12345\n").unwrap();
        append(&path, "the archive", 10, b"abc\n").unwrap();
        let text = io_text(append(&path, "the archive", 10, b"d\n").unwrap_err(), &path);
        assert!(
            text.contains(
                "the archive is 10 bytes, and the record of 2 bytes would take it over the bound \
                 of 10 bytes; nothing was written"
            ),
            "{text}"
        );
        assert_eq!(fs::read(&path).unwrap(), b"12345\nabc\n");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn remove_says_whether_anything_was_there_and_refuses_the_wrong_kind() {
        let d = scratch("remove");
        fs::write(d.join("file"), b"x").unwrap();
        fs::create_dir_all(d.join("dir").join("inner")).unwrap();
        let text = io_text(
            remove(&d.join("dir"), "it means this").unwrap_err(),
            &d.join("dir"),
        );
        assert!(
            text.contains(
                "is a directory, not a regular file; it was left as it is; it means this"
            ),
            "{text}"
        );
        let text = io_text(
            remove_dir(&d.join("file"), "unused").unwrap_err(),
            &d.join("file"),
        );
        assert!(
            text.contains("is a regular file, not a directory"),
            "{text}"
        );
        assert!(remove(&d.join("file"), "unused").unwrap());
        assert!(remove_dir(&d.join("dir"), "unused").unwrap());
        assert!(!remove(&d.join("file"), "unused").unwrap());
        assert!(!remove_dir(&d.join("dir"), "unused").unwrap());
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_removal_that_fails_names_the_path_and_what_it_means() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("remove-fails");
        let locked = d.join("locked");
        fs::create_dir(&locked).unwrap();
        fs::write(locked.join("file"), b"x").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
        let result = remove(&locked.join("file"), "the next start reads it");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        match result {
            // Root removes past the mode, and then there is nothing to test.
            Ok(_) => eprintln!("skipped: the file could be removed despite the mode"),
            Err(e) => {
                let text = io_text(e, &locked.join("file"));
                assert!(
                    text.contains(
                        "it could not be removed, and it is still there; the next start reads it"
                    ),
                    "{text}"
                );
            }
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_start_removes_a_temp_file_or_a_link_and_says_so() {
        let d = scratch("settle");
        let target = d.join("material.locked");
        fs::write(temp_path(&target), b"half").unwrap();
        let mut repaired = Vec::new();
        settle_temp(&target, &mut repaired).unwrap();
        assert!(!temp_path(&target).exists());
        assert_eq!(repaired.len(), 1);
        assert!(
            repaired[0].contains("a temp file an interrupted write of"),
            "{repaired:?}"
        );

        std::os::unix::fs::symlink(&target, temp_path(&target)).unwrap();
        settle_temp(&target, &mut repaired).unwrap();
        assert!(fs::symlink_metadata(temp_path(&target)).is_err());
        assert!(
            repaired[1].contains("removed the symbolic link at"),
            "{repaired:?}"
        );

        fs::create_dir(temp_path(&target)).unwrap();
        let text = io_text(
            settle_temp(&target, &mut repaired).unwrap_err(),
            &temp_path(&target),
        );
        assert!(
            text.contains("is a directory, not a regular file; it was left as it is"),
            "{text}"
        );
        let _ = fs::remove_dir_all(&d);
    }

    /// What touches the file system, written as code: a module other than
    /// this one that holds any of these touches it. The functions of
    /// `std::fs`, `std::os::unix::fs` and `tokio::fs` are reached through the
    /// module, in the call or in the `use` that imports it, also under another
    /// name; the rest are the functions of `Path` that look at the file
    /// system, called as methods or by path, and the file readers of
    /// `rustls-pki-types`. A call through this module, `files::name`, is
    /// taken out before the search.
    const FILE_SYSTEM: &[&str] = &[
        "std::fs",
        "fs::",
        "tokio::fs",
        "File::",
        "OpenOptions",
        "DirBuilder",
        "read_dir",
        "metadata(",
        "canonicalize(",
        "exists(",
        "is_file(",
        "is_dir(",
        "is_symlink(",
        "read_link(",
        "from_pem_file",
        "pem_file_iter",
    ];

    /// Whether `code` imports `fs` in a group of a `use`, whatever the root
    /// and the nesting, as in `use std::{fs, io}` or
    /// `use std::{collections::{BTreeMap}, fs as f}`.
    fn imports_fs_in_a_group(code: &str) -> bool {
        let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
        code.match_indices("use").any(|(at, word)| {
            let after = &code[at + word.len()..];
            if code[..at].chars().next_back().is_some_and(ident) || after.starts_with(ident) {
                return false;
            }
            let item = &after[..after.find(';').unwrap_or(after.len())];
            item.find('{').is_some_and(|open| {
                item[open..]
                    .split(|ch: char| !ident(ch))
                    .any(|name| name == "fs")
            })
        })
    }

    #[test]
    fn a_group_import_of_fs_is_seen_whatever_the_root_and_the_nesting() {
        for code in [
            "use std::{collections::{BTreeMap}, fs as f};",
            "use tokio::{fs, io};",
            "use std::os::unix::{fs, io};",
            "use std::{\n    collections::{BTreeMap},\n    fs,\n};",
        ] {
            assert!(imports_fs_in_a_group(code), "{code}");
        }
        assert!(!imports_fs_in_a_group("use std::{ffs_like, io};"));
    }

    /// `code` with every call through this module, `files::name`, taken out.
    fn without_calls_through_files(code: &str) -> String {
        let mut out = String::new();
        let mut rest = code;
        while let Some(at) = rest.find("files::") {
            out.push_str(&rest[..at]);
            let after = &rest[at + "files::".len()..];
            let name = after
                .find(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
                .unwrap_or(after.len());
            rest = &after[name..];
        }
        out.push_str(rest);
        out
    }

    /// The `.rs` files under `dir`, in its directories too.
    fn rust_files(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                out.extend(rust_files(&path));
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
        out
    }

    /// `src` with its comments removed and its string and char literals
    /// emptied, so only code is left.
    fn code_only(src: &str) -> String {
        let c: Vec<char> = src.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        let ident = |k: usize| k > 0 && (c[k - 1].is_alphanumeric() || c[k - 1] == '_');
        while i < c.len() {
            let hashes = c[i + 1..].iter().take_while(|&&h| h == '#').count();
            if c[i..].starts_with(&['/', '/']) {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            } else if c[i..].starts_with(&['/', '*']) {
                i += 2;
                while i < c.len() && !c[i..].starts_with(&['*', '/']) {
                    i += 1;
                }
                i += 2;
            } else if c[i] == 'r'
                && (!ident(i) || (c[i - 1] == 'b' && !ident(i - 1)))
                && c.get(i + 1 + hashes) == Some(&'"')
            {
                let close: Vec<char> = std::iter::once('"')
                    .chain(std::iter::repeat_n('#', hashes))
                    .collect();
                i += 2 + hashes;
                while i < c.len() && !c[i..].starts_with(&close) {
                    i += 1;
                }
                i += close.len();
                out.push_str("\"\"");
            } else if c[i] == '"' {
                i += 1;
                while i < c.len() && c[i] != '"' {
                    i += if c[i] == '\\' { 2 } else { 1 };
                }
                i += 1;
                out.push_str("\"\"");
            } else if c[i] == '\'' && c.get(i + 1) == Some(&'\\') {
                i += 3;
                while i < c.len() && c[i] != '\'' {
                    i += 1;
                }
                i += 1;
            } else if c[i] == '\'' && c.get(i + 2) == Some(&'\'') {
                i += 3;
            } else {
                out.push(c[i]);
                i += 1;
            }
        }
        out
    }

    /// `code` without its items under `#[cfg(test)]`: each ends at its first
    /// `;` before any `{`, or at the brace that closes its first `{`.
    fn without_tests(code: &str) -> String {
        let mut out = String::new();
        let mut rest = code;
        while let Some(at) = rest.find("#[cfg(test)]") {
            out.push_str(&rest[..at]);
            let item = &rest[at..];
            let end = match (item.find('{'), item.find(';')) {
                (Some(open), Some(semi)) if semi < open => semi + 1,
                (Some(open), _) => {
                    let mut depth = 0;
                    item[open..]
                        .char_indices()
                        .find(|&(_, ch)| {
                            depth += i32::from(ch == '{') - i32::from(ch == '}');
                            depth == 0
                        })
                        .map_or(item.len(), |(k, _)| open + k + 1)
                }
                (None, Some(semi)) => semi + 1,
                (None, None) => item.len(),
            };
            rest = &item[end..];
        }
        out.push_str(rest);
        out
    }

    /// The fence: outside this module, no code in `src/` or in the binding's
    /// `nettls-py/src/` touches the file system; tests may. The reader is
    /// shown to see the calls in this module, so a reader that sees nothing
    /// cannot pass. The published crate does not carry `nettls-py/`, and
    /// there only `src/` is read; a `nettls-py/` without `src/`, or one that
    /// cannot be looked at, fails.
    #[test]
    fn no_module_but_this_one_touches_the_file_system() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let binding_crate = Path::new(env!("CARGO_MANIFEST_DIR")).join("nettls-py");
        let binding = binding_crate.join("src");
        let calls = |path: &Path| {
            let code = without_tests(&code_only(&fs::read_to_string(path).unwrap()));
            let code = without_calls_through_files(&code);
            let mut found: Vec<String> = FILE_SYSTEM
                .iter()
                .filter(|t| code.contains(**t))
                .map(|t| format!("{}: {t}", path.display()))
                .collect();
            if imports_fs_in_a_group(&code) {
                found.push(format!("{}: std::{{… fs …}}", path.display()));
            }
            found
        };
        assert!(
            calls(&src.join("files.rs")).len() >= 8,
            "the fence does not see the calls in files.rs: {:?}",
            calls(&src.join("files.rs"))
        );
        let mut found = Vec::new();
        for path in rust_files(&src) {
            if path != src.join("files.rs") {
                found.extend(calls(&path));
            }
        }
        match fs::metadata(&binding_crate) {
            Ok(_) => {
                assert!(
                    binding.is_dir(),
                    "{} is there, but {} is not a directory",
                    binding_crate.display(),
                    binding.display()
                );
                let paths = rust_files(&binding);
                assert!(
                    paths.contains(&binding.join("lib.rs")),
                    "the fence does not see the binding's lib.rs: {paths:?}"
                );
                for path in paths {
                    found.extend(calls(&path));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("the published crate does not carry nettls-py/: only src/ was read");
            }
            Err(e) => panic!(
                "cannot tell whether {} is there: {e}",
                binding_crate.display()
            ),
        }
        assert!(
            found.is_empty(),
            "file system access outside files.rs: {found:#?}"
        );
    }

    #[test]
    fn a_content_error_gets_the_path_and_keeps_its_class() {
        let path = Path::new("state/material.locked");
        let e = in_file(
            TlsError::Envelope("the locked file is too short".into()),
            path,
        );
        assert!(matches!(e, TlsError::Envelope(_)), "{e:?}");
        assert!(
            e.to_string()
                .ends_with("the locked file is too short; read from state/material.locked"),
            "{e}"
        );
    }
}
