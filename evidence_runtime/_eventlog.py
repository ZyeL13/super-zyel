"""Shared hash-chained append-only JSONL event log.

The working-memory and calibration stores share the persistence
shape every other store in this runtime uses: strict JSON lines,
seq / prev_hash / hash chaining, atomic whole-file rewrite
(O_EXCL temp + replace, symlinked target/dir refused), size caps,
an external anchor, and full semantic replay on load and on every
live append (the caller's ``replay`` callable re-derives state from
the records and raises ValueError on anything internally
inconsistent, so live state can never diverge from replayed state).

Appends hold the cross-process store lock (``_store_lock``) across
rebase + derive + save, so concurrent writers serialise and extend
the true on-disk head instead of clobbering each other from stale
snapshots (audit ff5dd38 C2/N3). Consumers that derive record
bodies from current state (ids, capacity evictions) must do that
derivation inside ``locked()`` after ``refresh()``, or pass a
callable body to ``append``/``append_many``; a body derived from a
stale snapshot that no longer replays fails loudly, never silently
overwrites a concurrent writer.

Without an externally stored anchor a full rewrite is undetectable
from the file alone, exactly like the receipt ledger.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._store_lock import atomic_write as _atomic_write
from ._store_lock import store_lock
from .gate import strict_json
from .schema import GENESIS, canonical, sha256_hex

_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def record_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return sha256_hex(canonical(body))


class EventLog:
    def __init__(self, path, *, label: str, replay,
                 max_entries: int = 10_000,
                 max_entry_bytes: int = 65_536,
                 max_store_bytes: int = 16 * 1024 * 1024):
        self.label = label
        self._replay = replay
        self.max_entries = max_entries
        self.max_entry_bytes = max_entry_bytes
        self.max_store_bytes = max_store_bytes
        self.path: Path | None = None
        self.records: list[dict] = []
        if path is not None:
            if not isinstance(path, (str, Path)):
                raise ValueError(f"{label} store path must be str/Path")
            self.path = Path(path)
            self._guard_path()
            if self.path.exists():
                self._load()

    def _guard_path(self) -> None:
        assert self.path is not None
        if self.path.is_symlink():
            raise ValueError(
                f"refusing symlinked {self.label} store: {self.path}")
        if self.path.parent.is_symlink():
            raise ValueError(
                f"refusing {self.label} store under symlinked dir: "
                f"{self.path.parent}")
        if self.path.exists() and not self.path.is_file():
            raise ValueError(
                f"{self.label} store is not a regular file: {self.path}")

    def _load(self) -> None:
        assert self.path is not None
        raw = self.path.read_bytes()
        if len(raw) > self.max_store_bytes:
            raise ValueError(f"{self.label} store exceeds size cap")
        records: list[dict] = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            if len(line) > self.max_entry_bytes:
                raise ValueError(
                    f"{self.label} record exceeds entry size cap")
            try:
                record = strict_json(line)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError(
                    f"malformed {self.label} record: {exc}") from exc
            records.append(record)
            if len(records) > self.max_entries:
                raise ValueError(
                    f"{self.label} store exceeds entry count cap")
        self._replay(records)
        self.records = records

    def _save(self) -> None:
        if self.path is None:
            return
        self._guard_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.parent.is_symlink():
            raise ValueError(
                f"refusing {self.label} store under symlinked dir")
        data = "".join(
            json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n"
            for r in self.records).encode("utf-8")
        if len(data) > self.max_store_bytes:
            raise ValueError(f"{self.label} store exceeds size cap")
        _atomic_write(self.path, data)

    def _disk_records(self) -> list[dict]:
        """Records currently on disk (empty when no file yet)."""
        if self.path is None or not self.path.exists():
            return []
        self._guard_path()
        raw = self.path.read_bytes()
        if len(raw) > self.max_store_bytes:
            raise ValueError(f"{self.label} store exceeds size cap")
        records = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            if len(line) > self.max_entry_bytes:
                raise ValueError(
                    f"{self.label} record exceeds entry size cap")
            try:
                records.append(strict_json(line))
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError(
                    f"malformed {self.label} record: {exc}") from exc
            if len(records) > self.max_entries:
                raise ValueError(
                    f"{self.label} store exceeds entry count cap")
        return records

    def _rebase_onto_disk(self) -> None:
        """Never clobber a concurrent writer (audit A1): if the
        file grew past our in-memory snapshot with our records
        as an exact prefix, adopt the disk records as the new
        base before appending. A forked/diverged file fails
        closed instead of being whole-file overwritten."""
        if self.path is None:
            return
        disk = self._disk_records()
        ours = [r.get("hash") for r in self.records]
        theirs = [r.get("hash") for r in disk]
        if theirs == ours:
            return
        if len(theirs) > len(ours) \
                and theirs[:len(ours)] == ours:
            self._replay(disk)
            self.records = disk
            return
        raise ValueError(
            f"{self.label} store changed on disk since load "
            "(concurrent writer or fork); refusing to overwrite "
            "it with a stale snapshot")

    def locked(self):
        """Hold this log's cross-process store lock across a
        multi-step consumer operation. Reentrant on the same
        thread: appends inside re-acquire by refcount. Pair with
        refresh() first so state derivation sees every landed
        record. No-op for an in-memory log."""
        return store_lock(self.path, label=self.label)

    def refresh(self) -> None:
        """Adopt records another writer landed (replay-validated).
        Call inside locked() before deriving new records from
        current state; appends refresh again under the lock."""
        with self.locked():
            self._rebase_onto_disk()

    def append_many(self, bodies: list) -> list[dict]:
        """Append events atomically: replay-validated as one batch
        before anything is persisted; save failure rolls back.
        The whole rebase + derive + save runs under the
        cross-process store lock, so concurrent writers serialise
        and every append extends the true on-disk head -- never a
        silent whole-file clobber (C2/N3). A body may be a dict,
        or a callable taking the current (post-rebase) records and
        returning the body dict, for ids/state derived from the
        log itself."""
        if not bodies:
            return []
        with self.locked():
            return self._append_many_locked(bodies)

    def _append_many_locked(self, bodies: list) -> list[dict]:
        self._rebase_onto_disk()
        bodies = [body(list(self.records)) if callable(body)
                  else body for body in bodies]
        if not all(isinstance(body, dict) for body in bodies):
            raise ValueError(
                f"{self.label} event body must be a dict")
        if len(self.records) + len(bodies) > self.max_entries:
            raise ValueError(f"{self.label} store entry cap reached")
        new: list[dict] = []
        prev = self.records[-1]["hash"] if self.records else GENESIS
        for body in bodies:
            record = dict(body)
            record["seq"] = len(self.records) + len(new) + 1
            record["prev_hash"] = prev
            record["hash"] = record_hash(record)
            if len(canonical(record).encode("utf-8")) \
                    > self.max_entry_bytes:
                raise ValueError(
                    f"{self.label} record exceeds entry size cap")
            new.append(record)
            prev = record["hash"]
        self._replay(self.records + new)
        self.records.extend(new)
        try:
            self._save()
        except BaseException:
            del self.records[-len(new):]
            raise
        return new

    def append(self, body: dict) -> dict:
        return self.append_many([body])[0]

    def anchor(self) -> tuple[int, str]:
        head = self.records[-1]["hash"] if self.records else GENESIS
        return (len(self.records), head)

    def verify_chain(self, *, anchor: tuple[int, str] | None = None,
                     expected_head: str | None = None,
                     expected_length: int | None = None) -> bool:
        if anchor is not None:
            if not isinstance(anchor, (tuple, list)) or len(anchor) != 2:
                return False
            expected_length, expected_head = anchor
        if expected_length is not None and (
                type(expected_length) is not int or expected_length < 0):
            return False
        if expected_head is not None and (
                not isinstance(expected_head, str)
                or not _HASH_RE.match(expected_head)):
            return False
        length, head = self.anchor()
        if expected_length is not None and length != expected_length:
            return False
        if expected_head is not None and head != expected_head:
            return False
        try:
            self._replay(self.records)
        except (ValueError, TypeError, KeyError):
            return False
        return True

    def audit_trail(self) -> list[dict]:
        return json.loads(json.dumps(self.records))


def check_chain_record(record, seq: int, prev_hash: str,
                       keys: set, label: str) -> None:
    """Common shape/chain validation for one loaded record."""
    if not isinstance(record, dict) or set(record) != keys:
        raise ValueError(
            f"{label} record must have exactly {sorted(keys)}")
    if type(record["seq"]) is not int or record["seq"] != seq:
        raise ValueError(f"{label} record seq is not contiguous")
    if record["prev_hash"] != prev_hash:
        raise ValueError(f"{label} chain prev_hash linkage broken")
    if not isinstance(record["hash"], str) \
            or not _HASH_RE.match(record["hash"]) \
            or record_hash(record) != record["hash"]:
        raise ValueError(f"{label} record hash does not recompute")
