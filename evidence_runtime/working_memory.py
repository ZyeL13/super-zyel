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
import math
import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ._eventlog import EventLog, check_chain_record
from .memory import SemanticMemory
from .schema import GENESIS, EvidenceRef, canonical, now_iso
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
        working log if its records changed. A raised promote
        therefore leaves semantic memory unchanged and a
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
        try:
            result = memory.assert_fact(
                declared["subject"], declared["predicate"],
                declared["value"], source=item["source"],
                evidence=evidence_list,
                evidence_data=evidence_data,
                asserted_at=at)
            if result.fact is not None \
                    and result.fact.status == "trusted":
                self._close("resolve", item_id,
                            actor=item["source"],
                            reason=f"promoted:{result.fact.id}",
                            at=at, _promoted=True)
        except BaseException as exc:
            try:
                memory._records = copy.deepcopy(
                    semantic_snap["records"])
                memory.ledger.receipts = list(
                    semantic_snap["receipts"])
                _restore_store_file(semantic_snap["file"],
                                    unlink_symlink=True)
                # Working log: its append already rolls back
                # in-memory records on save failure; restore
                # only if records actually changed (a failure
                # after a landed append). A symlink-swapped
                # working path is left in place as tamper
                # evidence for the operator, never silently
                # un-swapped.
                if self._log.records != working_snap["records"]:
                    self._log.records = copy.deepcopy(
                        working_snap["records"])
                    _restore_store_file(working_snap["file"],
                                        unlink_symlink=False)
            except BaseException as rollback_exc:
                raise ValueError(
                    f"promote failed ({exc!r}) and semantic "
                    f"rollback also failed ({rollback_exc!r}); "
                    "semantic memory may contain the promoted "
                    "fact -- inspect both stores before "
                    "retrying") from exc
            raise
        return result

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
