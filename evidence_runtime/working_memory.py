"""Working memory: a bounded, explicit working set.

Memory architecture, fourth of four (ARCHITECTURE.md): episodic is
the receipt ledger, procedural is the skills registry, semantic is
the gate-judged fact store, and working is this store -- the small
set of goals, hypotheses, observations, open questions, and pending
decisions the agent is currently holding, with provenance, expiry,
and a hard capacity bound.

Working items are NOT facts. Holding a hypothesis here earns zero
fact credit: an item becomes a semantic fact only through
``promote()``, which files it through semantic memory's existing
gate path (``assert_fact``) with evidence. Promotion is bound to
the item: the fact triple must be the claim triple declared at
``add()`` time (``claim=(subject, predicate, value)``, immutable
thereafter) and the fact source must be the item's source; a
caller-supplied triple/source that differs is refused, and an
item with no declared claim cannot promote at all. Without
evidence the promotion is NEEDS_EVIDENCE/unverified in semantic
memory and the working item stays put; a promotion landing
contested likewise leaves the item active (it is not resolved as
promoted-trusted). Only a trusted/corroborated-trusted fact
resolves the item. Contradictory hypotheses coexist, labelled
as hypotheses; working memory does not adjudicate them.

Expiry is a mutation-time rule, not just a view: an item due at
the operation time cannot be promoted, updated, resurrected, or
resolved. The attempt first records the ``expire`` event (the
sweep is never silent) and then refuses; replay refuses the same
shapes in a forged log.

Capacity is explicit and eviction is recorded, never silent. Adding
past capacity first expires due items, then evicts the lowest
priority, oldest item; expire/evict/resolve/update are all events
in the same append-only hash-chained log, so what was dropped and
why is auditable. Snapshot returns items always with source,
created_at, expires_at, age, priority, and links -- there is no
bare-content view, same rule as semantic memory.

Honest limits: this is an explicit store, not an attention
mechanism. Nothing here decides what deserves attention, decays
salience, or binds items to a context window; priority and expiry
are operator/agent-supplied labels recorded as asserted. Source is
an attestation string, not identity-bound. Without an externally
stored anchor a full log rewrite is undetectable from the file
alone, exactly like every other store here.
"""
from __future__ import annotations

import copy
import json
import math
import os
import re
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ._eventlog import EventLog, check_chain_record, record_hash
from .gate import strict_json
from .memory import SemanticMemory, _record_hash
from .schema import (GENESIS, EvidenceRef, Receipt, canonical,
                     now_iso, sha256_hex)
from .self_improve import _atomic_write

ITEM_KINDS = ("goal", "hypothesis", "observation", "open_question",
              "decision_pending")
LINK_KINDS = ("fact", "claim", "plan", "prediction", "other")
DEFAULT_CAPACITY = 64
MAX_CAPACITY = 1_024
MAX_CONTENT_CHARS = 1_024
MAX_FIELD_CHARS = 512
MAX_LINKS = 32
_EVENTS = {"add", "update", "resolve", "expire", "evict"}
_RECORD_KEYS = {"seq", "event", "at", "item_id", "item", "actor",
                "reason", "prev_hash", "hash"}
_ITEM_KEYS = {"id", "kind", "content", "source", "created_at",
              "expires_at", "priority", "links", "claim"}
# Pre-claim-binding logs carry no "claim" key; they still load
# (claim=None, so they cannot promote) rather than failing closed
# on history written before the binding existed.
_LEGACY_ITEM_KEYS = _ITEM_KEYS - {"claim"}
_CLAIM_KEYS = {"subject", "predicate", "value"}
_LINK_KEYS = {"kind", "id"}
_ID_RE = re.compile(r"^wm-(\d{6})$")
_FACT_ID_RE = re.compile(r"^mem-\d{6}$")


def _is_iso_ts(value) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _check_text(name: str, value, cap: int = MAX_FIELD_CHARS) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    if len(value) > cap:
        raise ValueError(f"{name} exceeds {cap} characters")
    return value


def _check_content(value):
    if type(value) is bool or type(value) is int:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("working content must be finite")
        return value
    if isinstance(value, str):
        return _check_text("content", value, MAX_CONTENT_CHARS)
    raise ValueError(
        "working content must be a string, int, float, or bool "
        f"scalar, got {type(value).__name__}")


def _check_links(links) -> list[dict]:
    if links is None:
        return []
    if not isinstance(links, (list, tuple)) or len(links) > MAX_LINKS:
        raise ValueError(f"links must be a list of at most {MAX_LINKS}")
    out = []
    seen = set()
    for link in links:
        if isinstance(link, dict):
            if set(link) != _LINK_KEYS:
                raise ValueError(
                    f"link must have exactly {sorted(_LINK_KEYS)}")
            kind, lid = link["kind"], link["id"]
        elif isinstance(link, (list, tuple)) and len(link) == 2:
            kind, lid = link
        else:
            raise ValueError("link must be {kind, id} or a (kind, id) pair")
        if kind not in LINK_KINDS:
            raise ValueError(f"unknown link kind: {kind!r}")
        lid = _check_text("link id", lid)
        if (kind, lid) in seen:
            raise ValueError(f"duplicate link: {kind}:{lid}")
        seen.add((kind, lid))
        out.append({"kind": kind, "id": lid})
    return out


def _check_priority(value) -> int:
    if type(value) is not int or not (0 <= value <= 100):
        raise ValueError("priority must be an int in [0, 100]")
    return value


def _check_claim(claim) -> dict | None:
    """The declared fact triple a promotion is bound to, or None.

    Accepts a (subject, predicate, value) triple or an exact
    {subject, predicate, value} dict; returns the canonical dict
    form recorded in the log."""
    if claim is None:
        return None
    if isinstance(claim, dict):
        if set(claim) != _CLAIM_KEYS:
            raise ValueError(
                f"claim must have exactly {sorted(_CLAIM_KEYS)}")
        subject, predicate, value = (claim["subject"],
                                     claim["predicate"],
                                     claim["value"])
    elif isinstance(claim, (list, tuple)) and len(claim) == 3:
        subject, predicate, value = claim
    else:
        raise ValueError(
            "claim must be a (subject, predicate, value) triple")
    return {"subject": _check_text("claim subject", subject),
            "predicate": _check_text("claim predicate", predicate),
            "value": _check_content(value)}


def _claim_equal(a, b) -> bool:
    """Canonical equality: 1, 1.0, and True are distinct values."""
    return canonical(a) == canonical(b)


def _snapshot_store_file(path: Path | None) -> dict:
    """Pre-promote snapshot of a store file (audit 8900ae7 N4):
    existence, exact bytes, and mode, so a failed promote can
    restore the file byte-for-byte. Callers pre-flight the
    symlink guards first; a symlinked path here is refused
    rather than followed."""
    snap = {"path": path, "existed": False, "bytes": None,
            "mode": None}
    if path is None:
        return snap
    if path.parent.is_symlink():
        raise ValueError(
            f"refusing store under symlinked dir: {path.parent}")
    if path.is_symlink():
        raise ValueError(f"refusing symlinked store: {path}")
    if path.exists():
        snap["existed"] = True
        snap["bytes"] = path.read_bytes()
        snap["mode"] = path.stat().st_mode & 0o7777
    return snap


def _restore_store_file(snap: dict, *,
                        unlink_symlink: bool) -> None:
    """Restore a snapshotted store file. ``unlink_symlink``
    is set only for the semantic store, whose pre-promote
    state promote() owns restoring: a symlink swapped in
    during the failed promote is removed and the original
    bytes rewritten atomically (never written through). A
    symlinked parent dir is never written through; that
    raises so the caller can report rollback failure instead
    of claiming atomicity it did not achieve."""
    path = snap["path"]
    if path is None:
        return
    # B10: a parent swapped for a symlink during promote must
    # never be written/unlinked through -- not even the
    # not-existed unlink or the bytes-equal early return,
    # which would otherwise act inside the planted target
    # dir. Refuse loudly so rollback failure is reported
    # instead of claiming atomicity.
    if path.parent.is_symlink():
        raise ValueError(
            f"refusing rollback through symlinked dir: "
            f"{path.parent}")
    if not snap["existed"]:
        if path.is_symlink():
            if unlink_symlink:
                path.unlink()
            return
        if path.exists():
            path.unlink()
        return
    if not path.is_symlink() and path.exists() \
            and path.read_bytes() == snap["bytes"]:
        if (path.stat().st_mode & 0o7777) != snap["mode"]:
            os.chmod(path, snap["mode"])
        return
    if path.parent.is_symlink():
        raise ValueError(
            f"refusing rollback through symlinked dir: "
            f"{path.parent}")
    if path.is_symlink():
        if not unlink_symlink:
            return
        path.unlink()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.is_symlink():
        raise ValueError(
            f"refusing rollback through symlinked dir: "
            f"{path.parent}")
    _atomic_write(path, snap["bytes"])
    os.chmod(path, snap["mode"])


class _SymlinkedParentError(ValueError):
    """Store parent dir is a symlink: never parse, read, write,
    or unlink through it (audit 741b33f B10, ff5dd38 C3)."""


def _guard_parent_not_symlink(path: Path) -> None:
    if path.parent.is_symlink():
        raise _SymlinkedParentError(
            f"refusing store under symlinked dir: {path.parent}")


def _parse_store_records(path: Path | None) -> list[dict] | None:
    """JSONL records on disk, None when absent or the store
    file itself is a symlink. The symlinked-parent guard runs
    BEFORE any parse/read (C3): planted content behind a
    symlinked parent is never parsed. Malformed content in a
    real store raises so rollback never clobbers unreadable
    concurrent state."""
    if path is None:
        return None
    _guard_parent_not_symlink(path)
    if path.is_symlink() or not path.exists():
        return None
    records = []
    for line in path.read_bytes().splitlines():
        if not line.strip():
            continue
        records.append(strict_json(line))
    return records


def _rollback_disk_records(path: Path | None) -> list[dict] | None:
    """Disk records for promote rollback, or None when they
    must not be read: no path, a symlinked store file, or a
    symlinked parent dir (C3). Returning None for a symlinked
    parent lets rollback still excise this promote's own
    record from memory; the file restore/write step then
    refuses loudly through its own parent guard, labelling
    that the on-disk store was not rolled back. Malformed
    content in a real (non-symlink) store still raises."""
    if path is None or path.parent.is_symlink() \
            or path.is_symlink():
        return None
    try:
        return _parse_store_records(path)
    except _SymlinkedParentError:
        # Parent swapped for a symlink between the check above
        # and the parse guard; same handling, nothing parsed.
        return None


def _capture_record_identity(records: list[dict],
                             entry_id) -> dict | None:
    """Identity of the record this promote's assert created:
    id + record hash + exact canonical bytes, captured the
    moment assert_fact returns (audit ff5dd38 C1). Rollback
    may excise only a record matching all three; anything
    else -- an identical concurrent fact, a mutated record --
    is not provably this promote's and is never deleted.
    Returns None when the created record cannot be singled
    out exactly once, so identity is unprovable."""
    matches = [r for r in records
               if isinstance(r, dict) and r.get("id") == entry_id]
    if len(matches) != 1 \
            or not isinstance(matches[0].get("hash"), str):
        return None
    record = matches[0]
    return {"id": entry_id, "hash": record["hash"],
            "bytes": canonical(record).encode("utf-8")}


def _concurrent_extras(base: list[dict], memory_records: list[dict],
                       disk_records: list[dict] | None) -> list[dict]:
    """Records landed after the pre-promote snapshot, from
    this instance and/or the store file (another instance),
    deduped by hash. Both histories must extend the snapshot
    prefix; a diverged history raises instead of being
    overwritten (audit 741b33f B6)."""
    if memory_records[:len(base)] != base:
        raise ValueError(
            "store records no longer extend the pre-promote "
            "snapshot; refusing rollback over diverged state")
    extras: list[dict] = []
    seen: set[str] = set()
    for record in memory_records[len(base):]:
        if record["hash"] not in seen:
            seen.add(record["hash"])
            extras.append(copy.deepcopy(record))
    if disk_records is not None:
        if disk_records[:len(base)] != base:
            raise ValueError(
                "store file no longer extends the pre-promote "
                "snapshot; refusing to clobber a concurrent "
                "writer's records")
        disk_extras = [copy.deepcopy(r)
                       for r in disk_records[len(base):]
                       if r["hash"] not in seen]
        # Interleave by seq (stable): each writer's own
        # records keep their relative order, which is the
        # order their dependencies were derived in.
        extras = sorted(extras + disk_extras,
                        key=lambda r: r["seq"])
    return extras


def _rechain_semantic(base: list[dict],
                      extras: list[dict]) -> list[dict]:
    """Base + extras with seq/id/chain fields re-derived.
    Excising the promote record shifts later records down;
    fact_id/supersedes references to surviving records are
    remapped to their new ids. A reference to the excised
    record is left dangling on purpose: replay then refuses
    and rollback reports the conflict instead of deleting a
    dependent concurrent fact."""
    records = copy.deepcopy(base)
    remap: dict[str, str] = {}
    prev = records[-1]["hash"] if records else GENESIS
    receipt_prev = records[-1]["receipt"]["hash"] \
        if records else GENESIS
    for record in extras:
        seq = len(records) + 1
        new_id = f"mem-{seq:06d}"
        remap[record["id"]] = new_id
        record["seq"] = seq
        record["id"] = new_id
        record["prev_hash"] = prev
        if record["fact_id"] in remap:
            record["fact_id"] = remap[record["fact_id"]]
        if record["supersedes"] in remap:
            record["supersedes"] = remap[record["supersedes"]]
        claim = record["claim"]
        claim["id"] = new_id
        claim["action"]["id"] = f"act-{seq:06d}"
        meta = claim["action"]["metadata"]
        if meta.get("supersedes") in remap:
            meta["supersedes"] = remap[meta["supersedes"]]
        verdict = record["verdict"]
        verdict["claim_id"] = new_id
        verdict["claim_hash"] = sha256_hex(canonical(
            {k: v for k, v in claim.items()
             if k != "created_at"}))
        receipt = record["receipt"]
        receipt["seq"] = seq
        receipt["claim_id"] = new_id
        receipt["prev_hash"] = receipt_prev
        receipt["verdict_hash"] = sha256_hex(canonical(
            {k: v for k, v in verdict.items()
             if k != "decided_at"}))
        receipt["hash"] = sha256_hex(canonical({
            k: receipt[k] for k in
            ("seq", "claim_id", "outcome", "verdict_hash",
             "prev_hash", "recorded_at")}))
        record["hash"] = _record_hash(record)
        prev = record["hash"]
        receipt_prev = receipt["hash"]
        records.append(record)
    return records


def _rechain_working(base: list[dict],
                     extras: list[dict]) -> list[dict]:
    """Base + extras re-sequenced/re-hashed. Item ids derive
    from add order, not seq, so they survive excision
    unchanged."""
    records = copy.deepcopy(base)
    prev = records[-1]["hash"] if records else GENESIS
    for record in extras:
        record["seq"] = len(records) + 1
        record["prev_hash"] = prev
        record["hash"] = record_hash(record)
        prev = record["hash"]
        records.append(record)
    return records


def _write_records_file(snap: dict, records: list[dict], *,
                        unlink_symlink: bool) -> None:
    """Persist merged rollback records, honouring the same
    symlink rules as _restore_store_file (B10 parent guard
    included)."""
    path = snap["path"]
    if path is None:
        return
    if path.parent.is_symlink():
        raise ValueError(
            f"refusing rollback through symlinked dir: "
            f"{path.parent}")
    if path.is_symlink():
        if not unlink_symlink:
            raise ValueError(
                f"refusing rollback over symlinked store: {path}")
        path.unlink()
    if not records and not snap["existed"]:
        if path.exists():
            path.unlink()
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.is_symlink():
        raise ValueError(
            f"refusing rollback through symlinked dir: "
            f"{path.parent}")
    data = "".join(
        json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n"
        for r in records).encode("utf-8")
    _atomic_write(path, data)
    if snap["mode"] is not None:
        os.chmod(path, snap["mode"])


def _validate_item(item) -> None:
    if not isinstance(item, dict) or set(item) not in (
            _ITEM_KEYS, _LEGACY_ITEM_KEYS):
        raise ValueError(
            f"working item must have exactly {sorted(_ITEM_KEYS)}")
    if not isinstance(item["id"], str) or not _ID_RE.match(item["id"]):
        raise ValueError("working item id is malformed")
    if item["kind"] not in ITEM_KINDS:
        raise ValueError(f"unknown working item kind: {item['kind']!r}")
    _check_content(item["content"])
    _check_text("source", item["source"])
    if not _is_iso_ts(item["created_at"]):
        raise ValueError("working item created_at must be ISO")
    if item["expires_at"] is not None:
        if not _is_iso_ts(item["expires_at"]):
            raise ValueError("working item expires_at must be ISO")
        if _parse_ts(item["expires_at"]) <= _parse_ts(item["created_at"]):
            raise ValueError(
                "working item expires_at must be after created_at")
    _check_priority(item["priority"])
    if _check_links(item["links"]) != item["links"]:
        raise ValueError("working item links are not canonical")
    if "claim" in item and not _claim_equal(
            _check_claim(item["claim"]), item["claim"]):
        raise ValueError("working item claim is not canonical")


@dataclass(frozen=True)
class WorkingItem:
    """A working item WITH provenance. No bare-content view."""
    id: str
    kind: str
    content: object
    status: str  # active | resolved | expired | evicted
    source: str
    created_at: str
    expires_at: str | None
    priority: int
    links: tuple
    age_seconds: float
    record_seq: int
    record_hash: str
    reason: str | None = None
    # Declared promotion triple {subject, predicate, value} or
    # None (no claim declared: the item cannot promote).
    claim: dict | None = None

    def to_dict(self) -> dict:
        return {
            "id": self.id, "kind": self.kind, "content": self.content,
            "status": self.status, "source": self.source,
            "created_at": self.created_at,
            "expires_at": self.expires_at, "priority": self.priority,
            "links": [dict(l) for l in self.links],
            "age_seconds": self.age_seconds,
            "record_seq": self.record_seq,
            "record_hash": self.record_hash, "reason": self.reason,
            "claim": dict(self.claim) if self.claim else None,
        }


class WorkingMemory:
    """Bounded working set over a hash-chained event log.

    path=None keeps events in memory only. ``capacity`` bounds the
    number of simultaneously active items; loading a log whose
    replay exceeds the configured capacity fails closed."""

    def __init__(self, path: str | Path | None = None, *,
                 capacity: int = DEFAULT_CAPACITY):
        if type(capacity) is not int or not (1 <= capacity <= MAX_CAPACITY):
            raise ValueError(
                f"capacity must be an int in [1, {MAX_CAPACITY}]")
        self.capacity = capacity
        self._log = EventLog(path, label="working memory",
                             replay=self._replay)
        # Serialises mutations on this instance (B6); promote
        # holds it (and the semantic lock) across the whole
        # assert+close+rollback section. RLock for same-thread
        # seam re-entry, whose records rollback preserves.
        self._lock = threading.RLock()

    def _refresh_from_disk(self) -> None:
        """Incorporate working records another instance landed
        on the same log file before mutating (B6): appends
        rewrite the whole file from in-memory records, so a
        stale snapshot would erase concurrent items. Disk
        extending memory reloads; diverged histories refuse."""
        path = self._log.path
        if path is None:
            return
        self._log._guard_path()
        disk = _parse_store_records(path)
        if disk is None or disk == self._log.records:
            return
        if len(disk) > len(self._log.records) and \
                disk[:len(self._log.records)] == self._log.records:
            self._replay(disk)
            self._log.records = disk
            return
        if len(self._log.records) > len(disk) and \
                self._log.records[:len(disk)] == disk:
            return
        raise ValueError(
            "working log on disk has diverged from this "
            "instance's records; refusing to overwrite a "
            "concurrent writer's items -- reload and retry")

    # -- replay --------------------------------------------------------
    def _replay(self, records: list[dict]) -> dict[str, dict]:
        items: dict[str, dict] = {}
        prev = GENESIS
        prev_at: datetime | None = None
        add_count = 0
        for i, record in enumerate(records, start=1):
            check_chain_record(record, i, prev, _RECORD_KEYS,
                               "working memory")
            prev = record["hash"]
            event = record["event"]
            if event not in _EVENTS:
                raise ValueError(f"unknown working event: {event!r}")
            if not _is_iso_ts(record["at"]):
                raise ValueError("working event at must be ISO")
            at = _parse_ts(record["at"])
            if prev_at is not None and at < prev_at:
                raise ValueError(
                    "working event timestamps must be non-decreasing")
            prev_at = at
            _check_text("actor", record["actor"])
            if not isinstance(record["item_id"], str) \
                    or not _ID_RE.match(record["item_id"]):
                raise ValueError("working event item_id is malformed")
            item_id = record["item_id"]
            if event == "add":
                add_count += 1
                if item_id != f"wm-{add_count:06d}":
                    raise ValueError(
                        "working add id does not re-derive from order")
                if item_id in items:
                    raise ValueError(f"duplicate working item {item_id}")
                _validate_item(record["item"])
                item = dict(record["item"])
                legacy = "claim" not in item
                item.setdefault("claim", None)
                if item["id"] != item_id \
                        or item["created_at"] != record["at"] \
                        or item["source"] != record["actor"] \
                        or record["reason"] is not None:
                    raise ValueError(
                        "working add does not bind item/actor/time")
                items[item_id] = {"item": item, "status": "active",
                                  "reason": None, "seq": i,
                                  "legacy": legacy,
                                  "hash": record["hash"]}
                active = sum(1 for s in items.values()
                             if s["status"] == "active")
                if active > self.capacity:
                    raise ValueError(
                        "working log exceeds configured capacity; "
                        "eviction must be recorded before admission")
                continue
            state = items.get(item_id)
            if state is None:
                raise ValueError(
                    f"working {event} names unknown item {item_id}")
            if state["status"] != "active":
                raise ValueError(
                    f"working {event} on {state['status']} item "
                    f"{item_id}")
            # Expiry binds at mutation time in replay too: a due
            # item may only expire; update/resolve/evict after its
            # expiry is internally impossible history (S2-2).
            if event != "expire" and self._due(state, at):
                raise ValueError(
                    f"working {event} on expired item {item_id}: "
                    "due items expire, they do not mutate or "
                    "resurrect")
            if event == "update":
                _validate_item(record["item"])
                new = dict(record["item"])
                new.setdefault("claim", None)
                old = state["item"]
                if record["reason"] is not None or (
                        new["id"], new["kind"], new["source"],
                        new["created_at"]) != (
                        old["id"], old["kind"], old["source"],
                        old["created_at"]) or not _claim_equal(
                        new["claim"], old["claim"]):
                    raise ValueError(
                        "working update must keep id/kind/source/"
                        "created_at/claim immutable")
                if new["expires_at"] is not None and _parse_ts(
                        new["expires_at"]) <= at:
                    raise ValueError(
                        "working update sets an expiry at or before "
                        "the update time")
                state["item"] = new
                state["seq"], state["hash"] = i, record["hash"]
                continue
            if record["item"] is not None:
                raise ValueError(
                    f"working {event} must not carry an item snapshot")
            _check_text("reason", record["reason"])
            if event == "resolve" and record["reason"].startswith(
                    "promoted:"):
                # A promotion resolution names a semantic fact and
                # is only readable for an item that declared the
                # claim it promoted (legacy pre-binding logs are
                # the disclosed exception).
                fact_id = record["reason"][len("promoted:"):]
                if not _FACT_ID_RE.match(fact_id):
                    raise ValueError(
                        "working promoted resolution must name a "
                        "mem- fact id")
                if state["item"]["claim"] is None \
                        and not state.get("legacy"):
                    raise ValueError(
                        "working promoted resolution on an item "
                        "with no declared claim")
            if event == "expire":
                expires = state["item"]["expires_at"]
                if expires is None or at < _parse_ts(expires):
                    raise ValueError(
                        "working expire before the item's expiry")
            if event == "evict" and record["reason"] != "capacity":
                raise ValueError("working evict reason must be capacity")
            state["status"] = {"resolve": "resolved",
                               "expire": "expired",
                               "evict": "evicted"}[event]
            state["reason"] = record["reason"]
            state["seq"], state["hash"] = i, record["hash"]
        return items

    def _items(self) -> dict[str, dict]:
        return self._replay(self._log.records)

    @staticmethod
    def _due(state: dict, now: datetime) -> bool:
        expires = state["item"]["expires_at"]
        return expires is not None and now >= _parse_ts(expires)

    def _to_item(self, state: dict, now: datetime) -> WorkingItem:
        item = state["item"]
        status = state["status"]
        if status == "active" and self._due(state, now):
            status = "expired"  # due but not yet swept; never active
        return WorkingItem(
            id=item["id"], kind=item["kind"], content=item["content"],
            status=status, source=item["source"],
            created_at=item["created_at"],
            expires_at=item["expires_at"], priority=item["priority"],
            links=tuple(dict(l) for l in item["links"]),
            age_seconds=max(
                0.0, (now - _parse_ts(item["created_at"]))
                .total_seconds()),
            record_seq=state["seq"], record_hash=state["hash"],
            reason=state["reason"],
            claim=dict(item["claim"]) if item.get("claim") else None)

    def _check_monotonic(self, at: str) -> None:
        """Refuse a backdated operation BEFORE any side effect in
        either store (promote atomicity, S2-3)."""
        if self._log.records and _parse_ts(at) < _parse_ts(
                self._log.records[-1]["at"]):
            raise ValueError(
                "working event timestamps must be non-decreasing")

    def _refuse_if_due(self, item_id: str, state: dict, *,
                       actor: str, at: str, verb: str) -> None:
        """S2-2: a due-but-unswept item is expired, not mutable.
        Record the expire event first (never silent), then refuse.
        Caller must have checked monotonicity so the expire record
        itself is appendable."""
        if state["status"] == "active" and self._due(
                state, _parse_ts(at)):
            self._log.append({
                "event": "expire", "at": at, "item_id": item_id,
                "item": None, "actor": actor, "reason": "expired"})
            raise ValueError(
                f"cannot {verb} expired item {item_id}: expiry "
                f"{state['item']['expires_at']} reached at {at} "
                "(expire recorded)")

    # -- operations ------------------------------------------------------
    def add(self, kind, content, *, source, priority: int = 50,
            links=None, created_at: str | None = None,
            expires_at: str | None = None, claim=None,
            **kwargs) -> WorkingItem:
        """Add an item. ``claim=(subject, predicate, value)``
        declares, immutably, the fact triple ``promote()`` is bound
        to; without it the item can never promote."""
        with self._lock:
            self._refresh_from_disk()
            return self._add_locked(
                kind, content, source=source, priority=priority,
                links=links, created_at=created_at,
                expires_at=expires_at, claim=claim, **kwargs)

    def _add_locked(self, kind, content, *, source,
                    priority: int = 50, links=None,
                    created_at: str | None = None,
                    expires_at: str | None = None, claim=None,
                    **kwargs) -> WorkingItem:
        if kwargs:
            raise ValueError(
                f"unexpected arguments {sorted(kwargs)}: working "
                "items carry no caller-supplied status or verdict")
        if kind not in ITEM_KINDS:
            raise ValueError(f"unknown working item kind: {kind!r}")
        content = _check_content(content)
        source = _check_text("source", source)
        priority = _check_priority(priority)
        links = _check_links(links)
        claim = _check_claim(claim)
        created_at = created_at or now_iso()
        if not _is_iso_ts(created_at):
            raise ValueError("created_at must be an ISO timestamp")
        if expires_at is not None and (
                not _is_iso_ts(expires_at)
                or _parse_ts(expires_at) <= _parse_ts(created_at)):
            raise ValueError(
                "expires_at must be an ISO timestamp after created_at")
        now = _parse_ts(created_at)
        items = self._items()
        bodies: list[dict] = []
        # Expire due items first, recorded; then evict lowest
        # priority / oldest until there is room. Never silent.
        active = {i: s for i, s in items.items()
                  if s["status"] == "active"}
        for item_id in sorted(active):
            if self._due(active[item_id], now):
                bodies.append({
                    "event": "expire", "at": created_at,
                    "item_id": item_id, "item": None, "actor": source,
                    "reason": "expired"})
                del active[item_id]
        while len(active) >= self.capacity:
            victim = min(
                active,
                key=lambda i: (active[i]["item"]["priority"],
                               active[i]["item"]["created_at"], i))
            bodies.append({
                "event": "evict", "at": created_at, "item_id": victim,
                "item": None, "actor": source, "reason": "capacity"})
            del active[victim]
        add_count = sum(1 for r in self._log.records
                        if r["event"] == "add") + 1
        item_id = f"wm-{add_count:06d}"
        item = {"id": item_id, "kind": kind, "content": content,
                "source": source, "created_at": created_at,
                "expires_at": expires_at, "priority": priority,
                "links": links, "claim": claim}
        bodies.append({"event": "add", "at": created_at,
                       "item_id": item_id, "item": item,
                       "actor": source, "reason": None})
        self._log.append_many(bodies)
        return self._to_item(self._items()[item_id], now)

    def update(self, item_id, *, actor, at: str | None = None,
               content=None, priority=None, links=None,
               expires_at=None, clear_expiry: bool = False,
               **kwargs) -> WorkingItem:
        with self._lock:
            self._refresh_from_disk()
            return self._update_locked(
                item_id, actor=actor, at=at, content=content,
                priority=priority, links=links,
                expires_at=expires_at,
                clear_expiry=clear_expiry, **kwargs)

    def _update_locked(self, item_id, *, actor,
                       at: str | None = None, content=None,
                       priority=None, links=None, expires_at=None,
                       clear_expiry: bool = False,
                       **kwargs) -> WorkingItem:
        if kwargs:
            raise ValueError(
                f"unexpected arguments {sorted(kwargs)}: claim, "
                "source, kind, and created_at are immutable")
        actor = _check_text("actor", actor)
        at = at or now_iso()
        if not _is_iso_ts(at):
            raise ValueError("at must be an ISO timestamp")
        self._check_monotonic(at)
        items = self._items()
        state = items.get(item_id) if isinstance(item_id, str) else None
        if state is None:
            raise ValueError(f"unknown working item: {item_id!r}")
        if state["status"] != "active":
            raise ValueError(
                f"cannot update {state['status']} item {item_id}")
        new = dict(state["item"])
        if content is not None:
            new["content"] = _check_content(content)
        if priority is not None:
            new["priority"] = _check_priority(priority)
        if links is not None:
            new["links"] = _check_links(links)
        if expires_at is not None and not _is_iso_ts(expires_at):
            raise ValueError("expires_at must be an ISO timestamp")
        # Due at operation time: record expiry, refuse (no
        # resurrection via clear_expiry / extended expiry either).
        self._refuse_if_due(item_id, state, actor=actor, at=at,
                            verb="update")
        if clear_expiry:
            new["expires_at"] = None
        elif expires_at is not None:
            if _parse_ts(expires_at) <= _parse_ts(new["created_at"]) \
                    or _parse_ts(expires_at) <= _parse_ts(at):
                raise ValueError(
                    "expires_at must be ISO after created_at and "
                    "after the update time")
            new["expires_at"] = expires_at
        self._log.append({"event": "update", "at": at,
                          "item_id": item_id, "item": new,
                          "actor": actor, "reason": None})
        return self._to_item(self._items()[item_id], _parse_ts(at))

    def _close(self, event: str, item_id, *, actor, reason,
               at: str | None, _promoted: bool = False) -> WorkingItem:
        with self._lock:
            self._refresh_from_disk()
            return self._close_locked(
                event, item_id, actor=actor, reason=reason,
                at=at, _promoted=_promoted)

    def _close_locked(self, event: str, item_id, *, actor, reason,
                      at: str | None,
                      _promoted: bool = False) -> WorkingItem:
        actor = _check_text("actor", actor)
        reason = _check_text("reason", reason)
        if reason.startswith("promoted:") and not _promoted:
            raise ValueError(
                "promoted:<fact> resolutions are reserved for "
                "promote(); a caller cannot record a promotion "
                "that did not go through the gate")
        at = at or now_iso()
        if not _is_iso_ts(at):
            raise ValueError("at must be an ISO timestamp")
        self._check_monotonic(at)
        items = self._items()
        state = items.get(item_id) if isinstance(item_id, str) else None
        if state is None:
            raise ValueError(f"unknown working item: {item_id!r}")
        if state["status"] != "active":
            raise ValueError(
                f"cannot {event} {state['status']} item {item_id}")
        self._refuse_if_due(item_id, state, actor=actor, at=at,
                            verb=event)
        self._log.append({"event": event, "at": at,
                          "item_id": item_id, "item": None,
                          "actor": actor, "reason": reason})
        return self._to_item(self._items()[item_id], _parse_ts(at))

    def resolve(self, item_id, *, actor, resolution,
                at: str | None = None) -> WorkingItem:
        return self._close("resolve", item_id, actor=actor,
                           reason=resolution, at=at)

    def sweep(self, *, actor, at: str | None = None) -> list[WorkingItem]:
        """Record expiry for every due active item; returns them."""
        with self._lock:
            self._refresh_from_disk()
            return self._sweep_locked(actor=actor, at=at)

    def _sweep_locked(self, *, actor,
                      at: str | None = None) -> list[WorkingItem]:
        actor = _check_text("actor", actor)
        at = at or now_iso()
        if not _is_iso_ts(at):
            raise ValueError("at must be an ISO timestamp")
        self._check_monotonic(at)
        now = _parse_ts(at)
        items = self._items()
        due = [i for i in sorted(items)
               if items[i]["status"] == "active"
               and self._due(items[i], now)]
        if due:
            self._log.append_many([{
                "event": "expire", "at": at, "item_id": i,
                "item": None, "actor": actor, "reason": "expired"}
                for i in due])
            items = self._items()
        return [self._to_item(items[i], now) for i in due]

    def promote(self, item_id, memory, subject=None, predicate=None,
                value=None, *, source=None, claim=None,
                evidence=None, evidence_data=None,
                at: str | None = None, **kwargs):
        # Hold both store locks across validation, assert,
        # close, and any rollback (B6): a concurrent writer on
        # either object lands wholly before or after, never
        # inside the rollback window where a snapshot restore
        # could erase it.
        if type(memory) is SemanticMemory:
            with self._lock, memory._lock:
                return self._promote_locked(
                    item_id, memory, subject, predicate, value,
                    source=source, claim=claim, evidence=evidence,
                    evidence_data=evidence_data, at=at, **kwargs)
        return self._promote_locked(
            item_id, memory, subject, predicate, value,
            source=source, claim=claim, evidence=evidence,
            evidence_data=evidence_data, at=at, **kwargs)

    def _promote_locked(self, item_id, memory, subject=None,
                        predicate=None, value=None, *,
                        source=None, claim=None, evidence=None,
                        evidence_data=None,
                        at: str | None = None, **kwargs):
        """Promote a working item to semantic memory THROUGH THE GATE.

        Bound to the item (S2-1): the promoted triple is the claim
        declared at add() time and the fact source is the item's
        source. The optional positional triple / ``claim=`` /
        ``source=`` are accepted only when they exactly equal the
        declared claim / item source; any mismatch is refused and
        an item with no declared claim cannot promote.

        Atomicity (S2-3, audit 8900ae7 N4): everything the
        resolution needs -- monotonic timestamp, item active
        and not due, binding, evidence shape, and both store
        paths' symlink/regular-file guards -- is validated
        BEFORE ``assert_fact``. Validation alone is not
        atomicity, though: an IO/save failure can still land
        after the assert (working log symlink-swapped or
        unwritable at resolution time, semantic save failing
        mid-assert). So both stores are snapshotted before
        the assert and ANY failure after it rolls semantic
        memory back -- in-memory records, ledger receipts,
        and the store file byte-for-byte -- and restores the
        working log if its records changed. Rollback excises
        only this promote's own records (audit 741b33f B6):
        both store locks are held across the section, writers
        on other instances are incorporated by refresh, and
        any concurrent record that still landed is preserved
        and re-chained rather than deleted by snapshot
        restore; a concurrent record depending on the
        promoted fact makes rollback refuse loudly instead.
        The excised semantic record must match the identity
        (id + hash + exact bytes) captured when assert_fact
        returned (ff5dd38 C1): an assert that raised before
        landing excises nothing, so an identical concurrent
        fact survives, and an unprovable identity deletes
        nothing and fails loudly. Rollback never parses or
        reads a store through a symlinked parent/file (C3);
        a symlinked parent leaves memory rolled back, the
        planted content untouched, and the unrestored disk
        store labelled by the loud rollback failure.
        A raised promote therefore leaves semantic memory
        unchanged (concurrent writers' facts aside) and a
        retry is the first promotion, never corroboration of
        a leaked fact. If rollback itself fails, that is
        raised loudly instead of claiming atomicity. A second
        promote of a resolved item is refused by the status
        check.

        Without recognised evidence the result is unverified and
        the item stays active. A contested landing also leaves the
        item active (labelled by the returned fact status, never
        resolved as promoted-trusted). Only a fact whose status is
        trusted resolves the item, recorded ``promoted:<fact id>``.
        Returns semantic memory's AssertResult."""
        if kwargs:
            raise ValueError(f"unexpected arguments {sorted(kwargs)}")
        if type(memory) is not SemanticMemory:
            raise ValueError(
                "promote requires a SemanticMemory instance")
        at = at or now_iso()
        if not _is_iso_ts(at):
            raise ValueError("at must be an ISO timestamp")
        # Validate evidence shape up front (mirroring assert_fact)
        # so no deterministic failure can land after the assert.
        evidence_list = list(evidence) if evidence is not None else []
        if not all(isinstance(e, EvidenceRef)
                   for e in evidence_list):
            raise ValueError("evidence must be EvidenceRef objects")
        if any(e.kind == "plan_report" for e in evidence_list):
            raise ValueError(
                "plan_report is planner-internal completion "
                "evidence, never fact evidence")
        if evidence_data is not None and (
                not isinstance(evidence_data, dict) or not all(
                    isinstance(k, str)
                    and isinstance(v, (bytes, bytearray))
                    for k, v in evidence_data.items())):
            raise ValueError("evidence_data must map str -> bytes")
        # Incorporate concurrent working records landed on
        # disk before validating/snapshotting (B6).
        self._refresh_from_disk()
        self._check_monotonic(at)
        items = self._items()
        state = items.get(item_id) if isinstance(item_id, str) else None
        if state is None:
            raise ValueError(f"unknown working item: {item_id!r}")
        if state["status"] != "active":
            raise ValueError(
                f"cannot promote {state['status']} item {item_id}")
        item = state["item"]
        declared = item.get("claim")
        if declared is None:
            raise ValueError(
                f"cannot promote {item_id}: no claim triple was "
                "declared at add() time, so there is nothing "
                "bound to promote; add a new item with "
                "claim=(subject, predicate, value)")
        supplied = [subject, predicate, value]
        if claim is not None and any(s is not None for s in supplied):
            raise ValueError(
                "supply the promotion triple once, not both "
                "positionally and as claim=")
        if claim is not None:
            supplied_claim = _check_claim(claim)
        elif any(s is not None for s in supplied):
            if any(s is None for s in supplied):
                raise ValueError(
                    "promotion triple must be complete or omitted")
            supplied_claim = _check_claim(tuple(supplied))
        else:
            supplied_claim = None
        if supplied_claim is not None and not _claim_equal(
                supplied_claim, declared):
            raise ValueError(
                "promotion triple does not match the item's "
                f"declared claim {declared!r}; refusing to file a "
                "different fact under this item")
        if source is not None:
            source = _check_text("source", source)
            if source != item["source"]:
                raise ValueError(
                    "promotion source does not match the item's "
                    f"source {item['source']!r}; refusing to file "
                    "the item's claim under another source")
        # Expiry last among refusals that record: a due item's
        # expire event is recorded, then promotion refuses, with
        # semantic memory untouched.
        self._refuse_if_due(item_id, state, actor=item["source"],
                            at=at, verb="promote")
        # N4 pre-flight: a working log (or semantic store)
        # symlink-swapped / replaced since add() refuses HERE,
        # before any semantic side effect, not at resolution
        # time after the fact has landed.
        if self._log.path is not None:
            self._log._guard_path()
        if memory.path is not None:
            memory._guard_path()
        # N4 snapshot: pre-flight cannot close the race (swap
        # or IO failure between here and the resolution
        # append), so snapshot both stores and roll back on
        # any post-assert failure.
        semantic_snap = {
            "records": memory.audit_trail(),
            "receipts": list(memory.ledger.receipts),
            "file": _snapshot_store_file(memory.path),
        }
        working_snap = {
            "records": self.audit_trail(),
            "file": _snapshot_store_file(self._log.path),
        }
        result = None
        own_identity = None
        own_resolve_reason = None
        try:
            result = memory.assert_fact(
                declared["subject"], declared["predicate"],
                declared["value"], source=item["source"],
                evidence=evidence_list,
                evidence_data=evidence_data,
                asserted_at=at)
            # C1: capture the created record's identity now,
            # before any later failure. If assert_fact raised
            # above, result/own_identity stay None and rollback
            # deletes no semantic record at all -- an identical
            # concurrent fact is not this promote's to excise.
            own_identity = _capture_record_identity(
                memory._records, result.entry_id)
            if result.fact is not None \
                    and result.fact.status == "trusted":
                own_resolve_reason = f"promoted:{result.fact.id}"
                self._close("resolve", item_id,
                            actor=item["source"],
                            reason=own_resolve_reason,
                            at=at, _promoted=True)
        except BaseException as exc:
            try:
                self._rollback_promote(
                    memory, semantic_snap, working_snap,
                    item_id=item_id, source=item["source"], at=at,
                    own_identity=own_identity,
                    own_landed=result is not None,
                    own_resolve_reason=own_resolve_reason)
            except BaseException as rollback_exc:
                raise ValueError(
                    f"promote failed ({exc!r}) and semantic "
                    f"rollback also failed ({rollback_exc!r}); "
                    "semantic memory may contain the promoted "
                    "fact -- inspect both stores before "
                    "retrying") from exc
            raise
        return result

    def _rollback_promote(self, memory, semantic_snap,
                          working_snap, *, item_id, source, at,
                          own_identity, own_landed,
                          own_resolve_reason) -> None:
        """Undo a failed promote WITHOUT clobbering concurrent
        writers (audit 741b33f B6).

        Snapshot restore is only safe when nothing else
        landed: it rewrites memory and disk to the pre-promote
        state, deleting any legit fact/item a concurrent
        writer added during the promote. So rollback excises
        only this promote's own records and preserves every
        other record landed since the snapshot -- in memory
        or on disk via another instance -- re-chaining the
        survivors and replay-validating before anything is
        installed. With no concurrent records this reduces to
        the exact byte-for-byte snapshot restore. If a
        concurrent record depends on the promoted fact (it
        corroborates/supersedes it) or histories diverged,
        excision cannot replay: nothing is overwritten and
        the conflict raises loudly for the operator.

        C1 (ff5dd38): the semantic record excised must match
        the identity captured when this promote's assert
        returned (id + hash + exact bytes). If assert raised
        before landing, own_identity is None and NOTHING is
        excised -- an identical concurrent fact survives. If
        assert landed but identity is unprovable or no longer
        matches, nothing is deleted and rollback fails loudly.

        C3 (ff5dd38): disk records are fetched only through
        _rollback_disk_records, which guards a symlinked
        parent/file BEFORE any parse/read; planted content is
        never parsed. In-memory rollback is installed before
        the file step, whose parent guard then refuses loudly
        if the disk store cannot be restored. Both stores'
        rollbacks are attempted even if the first fails, so
        state is left as consistent as possible and labelled
        by the raised error."""
        errors: list[Exception] = []
        try:
            self._rollback_semantic(memory, semantic_snap,
                                    own_identity=own_identity,
                                    own_landed=own_landed)
        except Exception as exc:  # noqa: BLE001 - re-raised below
            errors.append(exc)
        try:
            self._rollback_working(
                working_snap, item_id=item_id, source=source,
                at=at, own_resolve_reason=own_resolve_reason)
        except Exception as exc:  # noqa: BLE001 - re-raised below
            errors.append(exc)
        if len(errors) == 1:
            raise errors[0]
        if errors:
            raise ValueError(
                f"semantic rollback failed ({errors[0]!r}); "
                f"working rollback also failed "
                f"({errors[1]!r})") from errors[0]

    def _rollback_semantic(self, memory, semantic_snap, *,
                           own_identity, own_landed) -> None:
        base = semantic_snap["records"]
        disk_records = _rollback_disk_records(memory.path)
        extras = _concurrent_extras(base, memory._records,
                                    disk_records)
        own = None
        if own_identity is not None:
            matches = [
                r for r in extras
                if r.get("id") == own_identity["id"]
                and r.get("hash") == own_identity["hash"]
                and canonical(r).encode("utf-8")
                == own_identity["bytes"]]
            if len(matches) != 1:
                raise ValueError(
                    "promote record identity (id + hash + exact "
                    "bytes) no longer matches exactly one landed "
                    "record; refusing to delete any semantic "
                    "record -- inspect the store before retrying")
            own = matches[0]
        elif own_landed:
            raise ValueError(
                "assert returned but the promote record identity "
                "was not captured, so no landed record is "
                "provably this promote's; refusing to delete "
                "any semantic record -- inspect the store "
                "before retrying")
        # own_identity None + not landed: assert raised before
        # landing, so every extra is a concurrent writer's and
        # all survive, identical tuple or not (C1).
        survivors = [r for r in extras if r is not own]
        if not survivors:
            memory._records = copy.deepcopy(base)
            memory.ledger.receipts = list(
                semantic_snap["receipts"])
            _restore_store_file(semantic_snap["file"],
                                unlink_symlink=True)
        else:
            merged = _rechain_semantic(base, survivors)
            # Replay before installing: a dependent concurrent
            # record refuses here, preserving current state.
            SemanticMemory._replay(merged)
            # Install in memory before the file step (C3): if
            # the file step refuses (symlinked parent), memory
            # is already rolled back and the loud error labels
            # the unrestored disk store.
            memory._records = merged
            memory.ledger.receipts = [
                Receipt(seq=r["receipt"]["seq"],
                        claim_id=r["receipt"]["claim_id"],
                        outcome=r["receipt"]["outcome"],
                        verdict_hash=r["receipt"]["verdict_hash"],
                        prev_hash=r["receipt"]["prev_hash"],
                        recorded_at=r["receipt"]["recorded_at"],
                        hash=r["receipt"]["hash"])
                for r in merged]
            _write_records_file(semantic_snap["file"], merged,
                                unlink_symlink=True)

    def _rollback_working(self, working_snap, *, item_id, source,
                          at, own_resolve_reason) -> None:
        wbase = working_snap["records"]
        wdisk = _rollback_disk_records(self._log.path)
        wextras = _concurrent_extras(wbase, self._log.records,
                                     wdisk)
        # Only a resolve this promote actually attempted can be
        # its own: own_resolve_reason is set only once a trusted
        # fact landed and close began, and the record must match
        # item/actor/time/reason exactly. Assert-raised and
        # untrusted promotes delete no working record.
        wown = None
        if own_resolve_reason is not None:
            for record in wextras:
                if record["event"] == "resolve" \
                        and record["item_id"] == item_id \
                        and record["actor"] == source \
                        and record["at"] == at \
                        and record["reason"] == own_resolve_reason:
                    wown = record
                    break
        wsurvivors = [r for r in wextras if r is not wown]
        if not wsurvivors:
            # Restore only if records actually changed (a
            # failure after a landed append). A symlink-swapped
            # working path is left in place as tamper evidence
            # for the operator, never silently un-swapped --
            # but a symlinked PARENT refuses loudly (B10).
            if self._log.records != wbase or (
                    wdisk is not None and wdisk != wbase):
                self._log.records = copy.deepcopy(wbase)
                _restore_store_file(working_snap["file"],
                                    unlink_symlink=False)
        else:
            wmerged = _rechain_working(wbase, wsurvivors)
            self._replay(wmerged)
            self._log.records = wmerged
            _write_records_file(working_snap["file"], wmerged,
                                unlink_symlink=False)

    # -- query -----------------------------------------------------------
    def snapshot(self, *, now: str | None = None,
                 kind: str | None = None) -> list[WorkingItem]:
        """Active, non-expired items, priority first, always with
        provenance/age/expiry. Expired-due items are excluded even
        before a sweep records their expiry."""
        if kind is not None and kind not in ITEM_KINDS:
            raise ValueError(f"unknown working item kind: {kind!r}")
        now_dt = _parse_ts(now) if now is not None else \
            datetime.now().astimezone()
        if now is not None and not _is_iso_ts(now):
            raise ValueError("now must be an ISO timestamp")
        items = self._items()
        out = [self._to_item(s, now_dt) for s in items.values()
               if s["status"] == "active" and not self._due(s, now_dt)
               and (kind is None or s["item"]["kind"] == kind)]
        out.sort(key=lambda w: (-w.priority, w.created_at, w.id))
        return out

    def get(self, item_id: str, *,
            now: str | None = None) -> WorkingItem | None:
        if not isinstance(item_id, str):
            raise ValueError("item_id must be a string")
        if now is not None and not _is_iso_ts(now):
            raise ValueError("now must be an ISO timestamp")
        now_dt = _parse_ts(now) if now is not None else \
            datetime.now().astimezone()
        state = self._items().get(item_id)
        return self._to_item(state, now_dt) if state else None

    def anchor(self) -> tuple[int, str]:
        return self._log.anchor()

    def verify_chain(self, **kwargs) -> bool:
        return self._log.verify_chain(**kwargs)

    def audit_trail(self) -> list[dict]:
        return self._log.audit_trail()
