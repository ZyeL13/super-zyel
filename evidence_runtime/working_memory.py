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
gate path (``assert_fact``) with evidence. Without evidence the
promotion is NEEDS_EVIDENCE/unverified in semantic memory and the
working item stays put. Contradictory hypotheses coexist, labelled
as hypotheses; working memory does not adjudicate them.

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

import math
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ._eventlog import EventLog, check_chain_record
from .schema import GENESIS, now_iso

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
              "expires_at", "priority", "links"}
_LINK_KEYS = {"kind", "id"}
_ID_RE = re.compile(r"^wm-(\d{6})$")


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


def _validate_item(item) -> None:
    if not isinstance(item, dict) or set(item) != _ITEM_KEYS:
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
                item = record["item"]
                if item["id"] != item_id \
                        or item["created_at"] != record["at"] \
                        or item["source"] != record["actor"] \
                        or record["reason"] is not None:
                    raise ValueError(
                        "working add does not bind item/actor/time")
                items[item_id] = {"item": item, "status": "active",
                                  "reason": None, "seq": i,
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
            if event == "update":
                _validate_item(record["item"])
                new, old = record["item"], state["item"]
                if record["reason"] is not None or (
                        new["id"], new["kind"], new["source"],
                        new["created_at"]) != (
                        old["id"], old["kind"], old["source"],
                        old["created_at"]):
                    raise ValueError(
                        "working update must keep id/kind/source/"
                        "created_at immutable")
                state["item"] = new
                state["seq"], state["hash"] = i, record["hash"]
                continue
            if record["item"] is not None:
                raise ValueError(
                    f"working {event} must not carry an item snapshot")
            _check_text("reason", record["reason"])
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
            reason=state["reason"])

    # -- operations ------------------------------------------------------
    def add(self, kind, content, *, source, priority: int = 50,
            links=None, created_at: str | None = None,
            expires_at: str | None = None, **kwargs) -> WorkingItem:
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
                "links": links}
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
            raise ValueError(f"unexpected arguments {sorted(kwargs)}")
        actor = _check_text("actor", actor)
        at = at or now_iso()
        if not _is_iso_ts(at):
            raise ValueError("at must be an ISO timestamp")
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
        if clear_expiry:
            new["expires_at"] = None
        elif expires_at is not None:
            if not _is_iso_ts(expires_at) or _parse_ts(expires_at) \
                    <= _parse_ts(new["created_at"]):
                raise ValueError(
                    "expires_at must be ISO after created_at")
            new["expires_at"] = expires_at
        self._log.append({"event": "update", "at": at,
                          "item_id": item_id, "item": new,
                          "actor": actor, "reason": None})
        return self._to_item(self._items()[item_id], _parse_ts(at))

    def _close(self, event: str, item_id, *, actor, reason,
               at: str | None) -> WorkingItem:
        actor = _check_text("actor", actor)
        reason = _check_text("reason", reason)
        at = at or now_iso()
        if not _is_iso_ts(at):
            raise ValueError("at must be an ISO timestamp")
        items = self._items()
        state = items.get(item_id) if isinstance(item_id, str) else None
        if state is None:
            raise ValueError(f"unknown working item: {item_id!r}")
        if state["status"] != "active":
            raise ValueError(
                f"cannot {event} {state['status']} item {item_id}")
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

    def promote(self, item_id, memory, subject, predicate, value, *,
                source, evidence=None, evidence_data=None,
                at: str | None = None):
        """Promote a working item to semantic memory THROUGH THE GATE.

        The working item itself earns nothing: ``memory.assert_fact``
        re-runs the gate, so without recognised evidence the result
        is unverified and the item stays active. Only an ACCEPTED
        promotion resolves the working item, with the fact id as the
        recorded resolution. Returns semantic memory's AssertResult."""
        at = at or now_iso()
        items = self._items()
        state = items.get(item_id) if isinstance(item_id, str) else None
        if state is None:
            raise ValueError(f"unknown working item: {item_id!r}")
        if state["status"] != "active":
            raise ValueError(
                f"cannot promote {state['status']} item {item_id}")
        result = memory.assert_fact(
            subject, predicate, value, source=source,
            evidence=evidence, evidence_data=evidence_data,
            asserted_at=at)
        if result.fact is not None and result.status in (
                "trusted", "contested", "corroborated"):
            self.resolve(item_id, actor=source,
                         resolution=f"promoted:{result.fact.id}", at=at)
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
