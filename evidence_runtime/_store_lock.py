"""Cross-process store locking for whole-file JSONL/JSON stores.

Every store in this runtime persists by rewriting its whole file
atomically (O_EXCL temp + replace). Atomic replace prevents torn
files, but two processes rewriting from stale in-memory snapshots
silently clobber each other: last writer wins, the other writer's
records vanish, and both callers were told success (audit
ff5dd38 C2/N3: 8 barrier-started writers, 8 successes, 1 record).

The class fix is a kernel ``flock`` on a stable lockfile next to
the store, held across the whole read-modify-write: acquire,
re-read/rebase onto whatever is on disk, derive the new record
from that fresh state, write atomically, release. Writers then
serialise instead of clobbering, and the hash chain always extends
the true on-disk head.

Properties, deliberately:

- The lockfile is ``<store>.lock`` beside the (resolved) store and
  is NEVER unlinked: unlinking a lockfile another process holds
  open defeats flock (the next opener locks a fresh inode and both
  holders believe they are exclusive). A leftover ``.lock`` file
  is inert.
- A symlinked lockfile (or symlinked parent dir) is refused, same
  as the stores themselves; the lockfile is opened O_NOFOLLOW and
  must be a regular file, and after acquiring, the path must still
  name the inode we locked (a swapped/unlinked lockfile retries
  instead of granting a phantom lock).
- Acquisition polls with a timeout and fails loudly
  (``StoreLockTimeout``) rather than hanging forever behind a
  wedged holder. The kernel drops the flock when a holder dies,
  so a crashed writer never wedges the store.
- Reentrancy: nested acquisition of the same store on the same
  thread is refcounted, so a consumer may hold the lock across a
  multi-step operation whose inner appends re-acquire it. Other
  threads/processes still block on the kernel flock (separate open
  file descriptions conflict even within one process).
- Fork safety: the fd is non-inheritable (O_CLOEXEC) and an
  at-fork handler closes inherited lock fds in the child without
  LOCK_UN (the parent's duplicate fd keeps its lock), so a forked
  child neither holds the parent's lock hostage nor believes it
  owns it. Held-lock tracking is keyed by pid as a second guard.
- This only serialises writers that take the lock. A writer that
  rewrites the store file directly, bypassing the store API, can
  still clobber; that is outside the lock's reach and is why every
  store mutation in this package goes through here.
"""
from __future__ import annotations

import contextlib
import fcntl
import os
import stat
import tempfile
import threading
import time
from pathlib import Path

DEFAULT_LOCK_TIMEOUT_S = 30.0
_POLL_S = 0.005


class StoreLockTimeout(TimeoutError):
    """The store lock was not acquired within the timeout: another
    writer holds it (or is wedged). Loud failure, never a silent
    unlocked write and never an unbounded hang."""


# (lockfile path, thread id) -> [pid, fd, refcount]
_HELD: dict[tuple[str, int], list] = {}
_HELD_GUARD = threading.Lock()


def _after_fork_child() -> None:
    # The child inherited duplicate fds for every lock the parent
    # held. Closing them (no LOCK_UN: flock is associated with the
    # open file description, and the parent's fd keeps the lock)
    # means the child neither extends the parent's lock lifetime
    # nor mistakes the inherited fd for its own acquisition.
    for _pid, fd, _refs in list(_HELD.values()):
        try:
            os.close(fd)
        except OSError:
            pass
    _HELD.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_child)


def lock_path_for(path: str | Path) -> Path:
    """The stable lockfile for a store path. Resolved first so
    different spellings (``./x``, symlinked ancestors) of the same
    store share one lockfile; the store file itself is refused as
    a symlink by the stores before they get here."""
    resolved = Path(path).resolve()
    return resolved.with_name(resolved.name + ".lock")


def _open_lockfile(lock_path: Path) -> int:
    parent = lock_path.parent
    if parent.is_symlink():
        raise ValueError(
            f"refusing store lock under symlinked dir: {parent}")
    parent.mkdir(parents=True, exist_ok=True)
    if parent.is_symlink() or not parent.is_dir():
        raise ValueError(
            f"store lock parent must be a real directory: {parent}")
    if lock_path.is_symlink():
        raise ValueError(
            f"refusing symlinked store lockfile: {lock_path}")
    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(lock_path, flags, 0o644)
    try:
        os.set_inheritable(fd, False)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(
                f"store lockfile is not a regular file: {lock_path}")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _still_names_locked_inode(lock_path: Path, fd: int) -> bool:
    """After acquiring, the lockfile path must still name the inode
    we locked. If it was unlinked/swapped while we waited, our
    flock guards an orphan inode and the next opener would lock a
    different file concurrently -- retry on the live path instead."""
    try:
        on_path = os.lstat(lock_path)
    except OSError:
        return False
    if stat.S_ISLNK(on_path.st_mode):
        return False
    held = os.fstat(fd)
    return (on_path.st_dev, on_path.st_ino) == \
        (held.st_dev, held.st_ino)


@contextlib.contextmanager
def store_lock(path: str | Path | None, *,
               timeout: float = DEFAULT_LOCK_TIMEOUT_S,
               label: str = "store"):
    """Hold the exclusive cross-process lock for one store file.

    ``path=None`` (in-memory store) is a no-op. Nested acquisition
    of the same store on the same thread is refcounted. Raises
    StoreLockTimeout after ``timeout`` seconds instead of writing
    unlocked or hanging forever."""
    if path is None:
        yield
        return
    if isinstance(timeout, bool) or not isinstance(
            timeout, (int, float)) or timeout < 0:
        raise ValueError("store lock timeout must be a number >= 0")
    lock_path = lock_path_for(path)
    key = (str(lock_path), threading.get_ident())
    pid = os.getpid()
    with _HELD_GUARD:
        entry = _HELD.get(key)
        if entry is not None and entry[0] == pid:
            entry[2] += 1
            fd = None
        else:
            # A stale entry from before a fork (pid mismatch): the
            # at-fork handler normally clears these; never treat an
            # inherited fd as our own acquisition.
            if entry is not None:
                del _HELD[key]
            fd = -1  # marker: must acquire
    if fd is None:
        try:
            yield
        finally:
            with _HELD_GUARD:
                entry = _HELD.get(key)
                if entry is not None and entry[0] == pid:
                    entry[2] -= 1
        return
    deadline = time.monotonic() + timeout
    while True:
        fd = _open_lockfile(lock_path)
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise StoreLockTimeout(
                            f"{label} store lock held by another "
                            f"writer for over {timeout}s: "
                            f"{lock_path}; refusing to write "
                            "unlocked (retry, or investigate the "
                            "holder)") from None
                    time.sleep(min(
                        _POLL_S,
                        max(0.0, deadline - time.monotonic())))
            if _still_names_locked_inode(lock_path, fd):
                break
            # Lockfile was swapped/unlinked under us: drop the
            # orphan lock and retry on the live path, still
            # bounded by the same deadline.
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
            fd = -1
            if time.monotonic() >= deadline:
                raise StoreLockTimeout(
                    f"{label} store lockfile kept being replaced: "
                    f"{lock_path}; refusing to write unlocked")
        except BaseException:
            if fd >= 0:
                os.close(fd)
            raise
    with _HELD_GUARD:
        _HELD[key] = [pid, fd, 1]
    try:
        yield
    finally:
        with _HELD_GUARD:
            entry = _HELD.pop(key, None)
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def atomic_write(path: Path, data: bytes) -> None:
    """Write via an O_EXCL temp file in the same directory +
    replace. Predictable temp names (``x.tmp``) let a planted
    symlink redirect the write; an O_EXCL temp created by tempfile
    cannot be pre-planted, and a symlinked target is refused
    outright. The temp is cleaned up on any failure. Callers hold
    ``store_lock(path)`` across their read-modify-write; this
    function alone only guarantees no torn file, not no clobber."""
    if path.is_symlink():
        raise ValueError(f"refusing to write through symlink: {path}")
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                    prefix=".tmp-", suffix=".part")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if path.is_symlink():
            raise ValueError(
                f"refusing to write through symlink: {path}")
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
