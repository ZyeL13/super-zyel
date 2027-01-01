"""Semantic memory with provenance: facts enter only through the gate.

Memory architecture, third of four (ARCHITECTURE.md): episodic is the
receipt ledger, procedural is the skills registry, semantic is this
store, working is the bounded working set in
working_memory.py.

A memory entry is a fact CLAIM, never a bare fact. Asserting
(subject, predicate, value) files a ``fact_asserted`` claim with the
fail-closed gate (canonical bar: at least one recognised evidence
kind, content schema-validated, bytes re-hashed):

- ACCEPTED       -> trusted fact, queryable by default.
- NEEDS_EVIDENCE -> stored as unverified, queryable only when
                    explicitly requested, never returned as trusted.
- REJECTED       -> not stored as a fact at all; the rejection is
                    kept in the audit trail (the record chain).

Provenance is mandatory and immutable. Every record embeds the full
claim (whose hash commits to subject/predicate/value/source and the
evidence refs), the gate verdict, and a receipt; the record itself
is hash-chained (seq / prev_hash / hash, anchor() for external
storage, like the receipt ledger). Query returns MemoryFact objects
that always carry source, asserted_at, evidence refs with hashes,
verdict and receipt references, corroborations, and derived
confidence. There is deliberately no API that returns a bare value
stripped of provenance, and no API that inserts a caller-supplied
verdict: assert_fact() always re-runs the gate itself, so a forged
or flipped Verdict object cannot insert a fact.

Contradictions never silently overwrite. Two ACCEPTED facts with the
same subject+predicate and different values are both kept and both
flagged contested; the default (trusted-only) query returns neither
until the conflict is resolved. Resolution is an explicit supersede:
a new gated assertion naming the superseded fact id and a reason.
The superseded fact stays in the store, marked superseded, never
deleted. Re-asserting the same value is corroboration, counted per
distinct source; the same source repeating itself does not inflate
anything. Source distinctness is normalised (strip + casefold), so
"alice", "Alice", and " alice " are one corroborator, not three;
the source string itself is recorded as asserted. Subject/predicate
matching stays exact (see honest limits).

Confidence is derived, never self-reported (a caller-supplied
confidence is refused): base 0.50 for one distinct evidence kind,
0.65 for two, 0.75 for three or more, +0.10 per corroborating
distinct source beyond the first, capped at 0.95; contested and
superseded facts are capped at 0.40 (a superseded value never reads
as high-confidence, however corroborated it once was); unverified
entries are 0.0.

Replay does not trust recorded verdicts or record kinds: loading
re-derives the gate check skeleton and outcome from each recorded
claim/evidence shape and replays the record-kind semantics against
the facts derived so far (an ACCEPTED assert/corroborate/supersede
needs recognised evidence; a corroborate must name an existing,
active fact with exactly matching subject/predicate/value; a
supersede must name an existing, active fact with matching
subject/predicate and a different value; fact_id must be the id the
live classification would have derived). A forged hash-chained
append that violates any of these fails load instead of counting.
``plan_report`` evidence is refused here: it is planner-internal
completion evidence, and a fabricated report blob must not mint
evidence-kind credit for a fact assertion.

Honest limits, plainly: provenance proves who asserted a fact and
which evidence hashes were presented, not that the fact is true.
Producer authenticity is the same disclosed H4 gap as the rest of
the runtime: a fabricated but well-formed evidence blob passes the
content schema, and the source string is an attestation unless the
evidence came from a trusted producer (like the eval runner).
Conflict detection is exact subject+predicate matching only; there
is no NLP entailment, synonym, or unit-normalisation layer, so
"version is 0.1.1" and "release is v0.1.1" do not collide here.
Evidence kinds are the gate's recognised kinds (commit,
test_report, eval_report, market_snapshot, witness_report;
plan_report is refused, see above); a generic document kind does
not exist yet. The source/actor string is an attestation recorded
as asserted, not identity-bound. The store file is
append-only by construction and hash-chained, but without an
externally stored anchor a full rewrite is undetectable from the
file alone, exactly like the receipt ledger.
"""
from __future__ import annotations

import json
import math
import re
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ._store_lock import atomic_write as _atomic_write
from ._store_lock import store_lock
from .gate import (ANY_EVIDENCE_CLAIM_TYPES,
                   CANONICAL_REQUIRED_EVIDENCE, DEFAULT_CLAIM_TYPES,
                   RECOGNISED_EVIDENCE_KINDS, evaluate, strict_json)
from .ledger import ReceiptLedger
from .schema import (GENESIS, Action, Claim, EvidenceRef, Outcome,
                     Receipt, Verdict, canonical, now_iso, sha256_hex)

CLAIM_TYPE = "fact_asserted"
MAX_ENTRIES = 10_000
MAX_ENTRY_BYTES = 65_536
MAX_STORE_BYTES = 16 * 1024 * 1024
MAX_FIELD_CHARS = 512
MAX_VALUE_CHARS = 4_096
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_RECORD_KINDS = {"assert", "assert_unverified", "reject",
                 "corroborate", "supersede"}
_RECORD_KEYS = {"seq", "id", "kind", "subject", "predicate", "value",
                "source", "asserted_at", "claim", "verdict", "receipt",
                "fact_id", "supersedes", "reason", "prev_hash", "hash"}
_CLAIM_KEYS = {"id", "action", "claim_type", "statement",
               "required_evidence", "evidence", "created_at"}
_ACTION_KEYS = {"id", "actor", "kind", "description", "metadata"}
_EVIDENCE_KEYS = {"id", "kind", "source", "sha256", "size_bytes",
                  "captured_at", "metadata"}
_VERDICT_KEYS = {"outcome", "claim_id", "claim_hash", "checks",
                 "evidence_refs", "rationale", "decided_at"}
_CHECK_KEYS = {"name", "status", "detail"}
_RECEIPT_KEYS = {"seq", "claim_id", "outcome", "verdict_hash",
                 "prev_hash", "recorded_at", "hash"}
_METADATA_KEYS = {"subject", "predicate", "value", "source",
                  "supersedes"}
# Content checks that may legitimately be "missing" (witness
# REVIEW); every other kind's content check is pass/fail.
# plan_report is refused in memory entirely, so it never appears.
_CONTENT_MISSING_KINDS = {"witness_report"}


def _normalise_source(source: str) -> str:
    """Corroboration distinctness key: strip + casefold, so source
    string variants of one producer cannot inflate confidence."""
    return source.strip().casefold()


def _is_iso_ts(value) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _check_text(name: str, value, cap: int = MAX_FIELD_CHARS) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    if len(value) > cap:
        raise ValueError(f"{name} exceeds {cap} characters")
    return value


def _check_value(value):
    """Fact values are JSON scalars; containers would make equality
    and contradiction semantics murky, so they are refused."""
    if type(value) is bool or type(value) is int:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("fact value must be finite")
        return value
    if isinstance(value, str):
        return _check_text("value", value, MAX_VALUE_CHARS)
    raise ValueError(
        "fact value must be a string, int, float, or bool scalar, "
        f"got {type(value).__name__}")


@dataclass(frozen=True)
class MemoryFact:
    """A fact WITH its provenance. There is no bare-value view."""
    id: str
    subject: str
    predicate: str
    value: object
    status: str  # trusted | contested | superseded | unverified
    source: str
    asserted_at: str
    evidence: tuple  # tuple of evidence-ref dicts (kind/source/sha256/...)
    verdict_outcome: str
    verdict_hash: str
    receipt_hash: str
    record_seq: int
    record_hash: str
    confidence: float
    corroborating_sources: tuple = ()
    supersedes: str | None = None
    superseded_by: str | None = None
    reason: str | None = None

    def to_dict(self) -> dict:
        return {
            "id": self.id, "subject": self.subject,
            "predicate": self.predicate, "value": self.value,
            "status": self.status, "source": self.source,
            "asserted_at": self.asserted_at,
            "evidence": [dict(e) for e in self.evidence],
            "verdict_outcome": self.verdict_outcome,
            "verdict_hash": self.verdict_hash,
            "receipt_hash": self.receipt_hash,
            "record_seq": self.record_seq,
            "record_hash": self.record_hash,
            "confidence": self.confidence,
            "corroborating_sources": list(self.corroborating_sources),
            "supersedes": self.supersedes,
            "superseded_by": self.superseded_by,
            "reason": self.reason,
        }


@dataclass
class AssertResult:
    entry_id: str
    outcome: Outcome
    status: str  # trusted | contested | unverified | rejected | corroborated
    verdict: Verdict
    fact: MemoryFact | None = None


def _validate_claim_shape(claim) -> None:
    """Exact claim/action/evidence shape, mirroring gate.evaluate's
    shape rules (strings, int size, dict metadata)."""
    if not isinstance(claim, dict) or set(claim) != _CLAIM_KEYS:
        raise ValueError(
            f"claim must have exactly {sorted(_CLAIM_KEYS)}")
    for name in ("id", "claim_type", "statement"):
        if not isinstance(claim[name], str):
            raise ValueError(f"claim.{name} must be a string")
    if not _is_iso_ts(claim["created_at"]):
        raise ValueError("claim.created_at must be an ISO timestamp")
    action = claim["action"]
    if not isinstance(action, dict) or set(action) != _ACTION_KEYS \
            or not all(isinstance(action[f], str)
                       for f in ("id", "actor", "kind", "description")) \
            or not isinstance(action["metadata"], dict):
        raise ValueError("claim.action is malformed")
    if not isinstance(claim["required_evidence"], list) or not all(
            isinstance(k, str) for k in claim["required_evidence"]):
        raise ValueError("claim.required_evidence must be a list of str")
    if not isinstance(claim["evidence"], list):
        raise ValueError("claim.evidence must be a list")
    for ref in claim["evidence"]:
        if not isinstance(ref, dict) or set(ref) != _EVIDENCE_KEYS \
                or not all(isinstance(ref[f], str)
                           for f in ("id", "kind", "source", "sha256",
                                     "captured_at")) \
                or type(ref["size_bytes"]) is not int \
                or ref["size_bytes"] < 0 \
                or not isinstance(ref["metadata"], dict):
            raise ValueError("evidence ref is malformed")


def _rederive_verdict(claim: dict, verdict: dict) -> None:
    """Re-derive the gate's check skeleton and outcome from the
    recorded claim/evidence shape; the recorded verdict must match.

    Mirrors gate.evaluate check generation for fact_asserted (the
    any-recognised-kind canonical bar, no declared requirements on
    the live path). Evidence bytes are not in the store, so an
    integrity/content status is constrained to what the recorded
    shape allows (integrity cannot pass for an unrecognised kind, a
    malformed hash, a duplicate id, or zero-size evidence), and the
    outcome must equal the outcome those statuses derive. ACCEPTED
    additionally requires non-empty recognised evidence."""
    claim_type = claim["claim_type"]
    if claim_type != CLAIM_TYPE:
        raise ValueError(f"unknown claim type in log: {claim_type!r}")
    evidence = claim["evidence"]
    present = {ref["kind"] for ref in evidence}
    required = list(CANONICAL_REQUIRED_EVIDENCE[claim_type])
    skeleton: list[tuple[str, frozenset]] = []
    for kind in claim["required_evidence"]:
        if kind not in RECOGNISED_EVIDENCE_KINDS:
            skeleton.append((f"required_evidence:{kind}",
                             frozenset({"fail"})))
        elif kind not in required:
            required.append(kind)
    for kind in required:
        skeleton.append((f"evidence:{kind}", frozenset(
            {"pass"} if kind in present else {"missing"})))
    if claim_type in ANY_EVIDENCE_CLAIM_TYPES and not required:
        skeleton.append(("evidence:any", frozenset(
            {"pass"} if present & RECOGNISED_EVIDENCE_KINDS
            else {"missing"})))
    outcome = verdict.get("outcome")
    if outcome == "ACCEPTED":
        if not evidence:
            raise ValueError(
                "ACCEPTED fact with no evidence: the canonical bar "
                "requires at least one recognised evidence kind")
        for ref in evidence:
            if ref["kind"] not in RECOGNISED_EVIDENCE_KINDS:
                raise ValueError(
                    "ACCEPTED fact carries unrecognised evidence "
                    f"kind {ref['kind']!r}")
            if not _HASH_RE.match(ref["sha256"]) \
                    or ref["size_bytes"] <= 0:
                raise ValueError(
                    "ACCEPTED fact evidence has a malformed hash "
                    "commitment or zero size")
        missing = [k for k in required if k not in present]
        if missing:
            raise ValueError(
                "ACCEPTED fact missing required evidence kinds: "
                f"{missing}")
        if len({ref["id"] for ref in evidence}) != len(evidence):
            raise ValueError(
                "ACCEPTED fact carries duplicate evidence ids")
    checks = verdict.get("checks")
    if not isinstance(checks, list) or not checks or not all(
            isinstance(c, dict) and set(c) == _CHECK_KEYS
            and isinstance(c["name"], str)
            and isinstance(c["detail"], str)
            and c["status"] in ("pass", "fail", "missing")
            for c in checks):
        raise ValueError("verdict checks are malformed")
    idx = 0

    def take(name: str, allowed: frozenset) -> str:
        nonlocal idx
        if idx >= len(checks) or checks[idx]["name"] != name \
                or checks[idx]["status"] not in allowed:
            raise ValueError(
                f"verdict checks do not re-derive from the claim: "
                f"expected {name} in {sorted(allowed)} at check "
                f"{idx}, got "
                f"{checks[idx] if idx < len(checks) else None!r}")
        status = checks[idx]["status"]
        idx += 1
        return status

    for name, allowed in skeleton:
        take(name, allowed)
    seen_ids: set[str] = set()
    for ref in evidence:
        if ref["id"] in seen_ids:
            take(f"integrity:{ref['id']}", frozenset({"fail"}))
            continue
        seen_ids.add(ref["id"])
        if ref["kind"] not in RECOGNISED_EVIDENCE_KINDS \
                or not _HASH_RE.match(ref["sha256"]):
            allowed = frozenset({"fail"})
        elif ref["size_bytes"] == 0:
            allowed = frozenset({"missing", "fail"})
        else:
            allowed = frozenset({"pass", "missing", "fail"})
        status = take(f"integrity:{ref['id']}", allowed)
        if status == "pass":
            content_allowed = frozenset(
                {"pass", "fail", "missing"}
                if ref["kind"] in _CONTENT_MISSING_KINDS
                else {"pass", "fail"})
            take(f"content:{ref['kind']}", content_allowed)
    if idx != len(checks):
        raise ValueError(
            "verdict carries checks the gate would not produce for "
            "this claim")
    statuses = [c["status"] for c in checks]
    if "fail" in statuses:
        derived, why = "REJECTED", "a deterministic check failed"
    elif "missing" in statuses:
        derived, why = ("NEEDS_EVIDENCE",
                        "evidence is missing or unverifiable")
    else:
        derived, why = "ACCEPTED", "all deterministic checks pass"
    if outcome != derived:
        raise ValueError(
            f"verdict outcome {outcome!r} does not re-derive from "
            f"its checks and evidence shape ({derived!r})")
    if verdict.get("evidence_refs") != [ref["id"] for ref in evidence]:
        raise ValueError("verdict evidence_refs do not name the claim "
                         "evidence")
    if verdict.get("rationale") != f"{claim_type}: {why}":
        raise ValueError("verdict rationale does not re-derive")


def _record_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return sha256_hex(canonical(body))


def _validate_record(record, seq: int, prev_hash: str) -> None:
    """Strict shape + binding validation for one loaded record.

    Recomputes the record hash, the claim hash (from the stored
    claim), and the verdict hash (from the stored verdict), binds the
    deterministic claim fields the live path produces, and
    re-derives the verdict from the claim/evidence shape, so a
    hand-edited or internally inconsistent entry (ACCEPTED with no
    evidence, outcome/check mismatch) fails load instead of
    verifying. Record-kind semantics against prior facts are
    replayed in SemanticMemory._replay. A fully consistent
    fabrication with well-formed evidence still loads: that is the
    disclosed H4 / anchor boundary, same as the receipt ledger."""
    if not isinstance(record, dict) or set(record) != _RECORD_KEYS:
        raise ValueError(
            f"memory record must have exactly {sorted(_RECORD_KEYS)}")
    if type(record["seq"]) is not int or record["seq"] != seq:
        raise ValueError("memory record seq is not contiguous")
    if record["id"] != f"mem-{seq:06d}":
        raise ValueError("memory record id does not match its seq")
    if record["kind"] not in _RECORD_KINDS:
        raise ValueError(f"unknown memory record kind: {record['kind']!r}")
    for name in ("subject", "predicate", "source"):
        _check_text(name, record[name])
    _check_value(record["value"])
    if not _is_iso_ts(record["asserted_at"]):
        raise ValueError("memory asserted_at must be an ISO timestamp")
    if record["prev_hash"] != prev_hash:
        raise ValueError("memory chain prev_hash linkage broken")
    if not isinstance(record["hash"], str) \
            or not _HASH_RE.match(record["hash"]) \
            or _record_hash(record) != record["hash"]:
        raise ValueError("memory record hash does not recompute")
    for name in ("fact_id", "supersedes"):
        if record[name] is not None and not isinstance(record[name], str):
            raise ValueError(f"memory {name} must be a string or null")
    if record["reason"] is not None:
        _check_text("reason", record["reason"])
    claim = record["claim"]
    verdict = record["verdict"]
    receipt = record["receipt"]
    if not all(isinstance(x, dict) for x in (claim, verdict, receipt)):
        raise ValueError("memory claim/verdict/receipt must be objects")
    _validate_claim_shape(claim)
    if set(verdict) != _VERDICT_KEYS:
        raise ValueError(
            f"verdict must have exactly {sorted(_VERDICT_KEYS)}")
    if set(receipt) != _RECEIPT_KEYS:
        raise ValueError(
            f"receipt must have exactly {sorted(_RECEIPT_KEYS)}")
    # Claim hash recomputes from the stored claim (created_at excluded,
    # exactly like Claim.claim_hash).
    body = {k: v for k, v in claim.items() if k != "created_at"}
    if sha256_hex(canonical(body)) != verdict.get("claim_hash"):
        raise ValueError(
            "memory verdict claim_hash does not recompute from claim")
    if claim.get("claim_type") != CLAIM_TYPE \
            or claim.get("id") != record["id"] \
            or claim.get("required_evidence") != []:
        raise ValueError("memory claim does not name this record")
    meta = claim["action"]["metadata"]
    if set(meta) != _METADATA_KEYS or (
            meta.get("subject"), meta.get("predicate"),
            canonical(meta.get("value")), meta.get("source")) != (
            record["subject"], record["predicate"],
            canonical(record["value"]), record["source"]) \
            or not (meta.get("supersedes") is None
                    or isinstance(meta.get("supersedes"), str)):
        raise ValueError("memory claim does not commit to this fact")
    # Deterministic bindings the live path always produces.
    if claim["action"]["id"] != f"act-{seq:06d}" \
            or claim["action"]["actor"] != record["source"] \
            or claim["action"]["kind"] != "assert_fact" \
            or claim["action"]["description"] != (
                f"{record['subject']} {record['predicate']} = "
                f"{record['value']!r}") \
            or claim.get("statement") != (
                f"{record['subject']} {record['predicate']} is "
                f"{record['value']!r} "
                f"(asserted by {record['source']})") \
            or claim["created_at"] != record["asserted_at"] \
            or verdict.get("decided_at") != record["asserted_at"] \
            or receipt.get("recorded_at") != record["asserted_at"]:
        raise ValueError(
            "memory claim actor/time/text do not re-derive")
    vbody = {k: v for k, v in verdict.items() if k != "decided_at"}
    if sha256_hex(canonical(vbody)) != receipt.get("verdict_hash"):
        raise ValueError(
            "memory receipt verdict_hash does not recompute")
    outcome = verdict.get("outcome")
    if outcome not in {o.value for o in Outcome} \
            or receipt.get("outcome") != outcome \
            or receipt.get("claim_id") != record["id"] \
            or verdict.get("claim_id") != record["id"] \
            or type(receipt.get("seq")) is not int \
            or receipt.get("seq") != seq:
        raise ValueError("memory receipt does not name this verdict")
    for key in ("verdict_hash", "prev_hash", "hash"):
        if not isinstance(receipt.get(key), str) \
                or not _HASH_RE.match(receipt[key]):
            raise ValueError(f"memory receipt {key} must be sha256 hex")
    rbody = {k: receipt[k] for k in
             ("seq", "claim_id", "outcome", "verdict_hash",
              "prev_hash", "recorded_at")}
    if sha256_hex(canonical(rbody)) != receipt["hash"]:
        raise ValueError("memory receipt hash does not recompute")
    expected_kind = {"ACCEPTED": None, "REJECTED": "reject",
                     "NEEDS_EVIDENCE": "assert_unverified"}[outcome]
    if expected_kind is not None and record["kind"] != expected_kind:
        raise ValueError("memory record kind does not match outcome")
    if outcome == "ACCEPTED" and record["kind"] not in (
            "assert", "corroborate", "supersede"):
        raise ValueError("ACCEPTED memory record has a non-fact kind")
    if any(ref["kind"] == "plan_report" for ref in claim["evidence"]):
        raise ValueError(
            "plan_report is planner-internal completion evidence, "
            "never fact evidence")
    # The verdict itself is re-derived, never trusted (M9).
    _rederive_verdict(claim, verdict)

class SemanticMemory:
    """Append-only, gate-judged fact store.

    path=None keeps records in memory only. With a path, records
    persist as hash-chained JSONL; every append rewrites the file
    atomically (O_EXCL temp + replace, symlinked target refused),
    and loading re-validates the whole chain fail-closed."""

    def __init__(self, path: str | Path | None = None):
        self.path: Path | None = None
        self._records: list[dict] = []
        self.ledger = ReceiptLedger()
        # Serialises writers on this instance (audit 741b33f
        # B6): promote() holds it across assert+close+rollback
        # so a concurrent assert_fact on the same object lands
        # either wholly before or wholly after the promote,
        # never inside its rollback window. RLock: gate/close
        # seams re-entering on the same thread still work, and
        # rollback preserves their records by excision.
        self._lock = threading.RLock()
        if path is not None:
            if not isinstance(path, (str, Path)):
                raise ValueError("memory store path must be str/Path")
            self.path = Path(path)
            self._guard_path()
            if self.path.exists():
                self._load()

    # -- persistence -------------------------------------------------
    def _guard_path(self) -> None:
        assert self.path is not None
        if self.path.is_symlink():
            raise ValueError(
                f"refusing symlinked memory store: {self.path}")
        parent = self.path.parent
        if parent.is_symlink():
            raise ValueError(
                f"refusing memory store under symlinked dir: {parent}")
        if self.path.exists() and not self.path.is_file():
            raise ValueError(
                f"memory store is not a regular file: {self.path}")

    def _load(self) -> None:
        assert self.path is not None
        raw = self.path.read_bytes()
        if len(raw) > MAX_STORE_BYTES:
            raise ValueError("memory store exceeds size cap")
        records: list[dict] = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            if len(line) > MAX_ENTRY_BYTES:
                raise ValueError("memory record exceeds entry size cap")
            try:
                record = strict_json(line)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError(f"malformed memory record: {exc}") \
                    from exc
            records.append(record)
            if len(records) > MAX_ENTRIES:
                raise ValueError("memory store exceeds entry count cap")
        # Full semantic replay: shape, hashes, chains, verdict
        # re-derivation, and record-kind semantics.
        self._replay(records)
        self._records = records
        self._sync_ledger(records, keep_prefix_provenance=False)

    def _sync_ledger(self, records: list[dict], *,
                     keep_prefix_provenance: bool) -> None:
        """Rebuild the internal receipt ledger from records,
        keeping provenance labels aligned 1:1 with receipts.
        Adopted foreign records are unverified-loaded; our own
        prefix keeps the labels it earned live."""
        old = self.ledger._provenance
        self.ledger.receipts = [
            Receipt(seq=r["receipt"]["seq"],
                    claim_id=r["receipt"]["claim_id"],
                    outcome=r["receipt"]["outcome"],
                    verdict_hash=r["receipt"]["verdict_hash"],
                    prev_hash=r["receipt"]["prev_hash"],
                    recorded_at=r["receipt"]["recorded_at"],
                    hash=r["receipt"]["hash"])
            for r in records]
        if keep_prefix_provenance:
            kept = old[:len(records)]
            self.ledger._provenance = kept + ["unverified-loaded"] * (
                len(records) - len(kept))
        else:
            self.ledger._provenance = \
                ["unverified-loaded"] * len(records)

    def _pop_receipt(self) -> None:
        self.ledger.receipts.pop()
        if len(self.ledger._provenance) > len(self.ledger.receipts):
            self.ledger._provenance.pop()

    def _disk_records(self) -> list[dict] | None:
        """Records currently on disk, or None when no file.
        Malformed content raises: a whole-file rewrite must
        never silently clobber state it cannot read (B6)."""
        if self.path is None or not self.path.exists():
            return None
        raw = self.path.read_bytes()
        if len(raw) > MAX_STORE_BYTES:
            raise ValueError("memory store exceeds size cap")
        records = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            if len(line) > MAX_ENTRY_BYTES:
                raise ValueError("memory record exceeds entry size cap")
            try:
                records.append(strict_json(line))
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError(
                    f"malformed memory record on disk: {exc}") \
                    from exc
            if len(records) > MAX_ENTRIES:
                raise ValueError("memory store exceeds entry count cap")
        return records

    def _refresh_from_disk(self) -> None:
        """Incorporate records another instance/process landed
        on the same store file before writing (B6): the save
        path rewrites the whole file from in-memory records,
        so writing from a stale snapshot would erase a
        concurrent writer's fact. Disk extending memory is
        reloaded (full replay); memory extending disk (a
        prior save never landed) proceeds; genuinely diverged
        histories refuse rather than clobber either side."""
        if self.path is None:
            return
        self._guard_path()
        disk = self._disk_records()
        if disk is None or disk == self._records:
            return
        if len(disk) > len(self._records) \
                and disk[:len(self._records)] == self._records:
            self._replay(disk)
            self._records = disk
            self._sync_ledger(disk, keep_prefix_provenance=True)
            return
        if len(self._records) > len(disk) \
                and self._records[:len(disk)] == disk:
            return
        raise ValueError(
            "memory store on disk has diverged from this "
            "instance's records; refusing to overwrite a "
            "concurrent writer's facts -- reload the store "
            "and retry")

    def _save(self) -> None:
        if self.path is None:
            return
        self._guard_path()
        # Compare-and-swap guard (B6), now belt-and-braces under
        # the cross-process store lock (C2): a lock-respecting
        # writer cannot land between refresh and save, but a
        # writer bypassing the lock still cannot be silently
        # clobbered -- refuse, the caller rolls its own record
        # back, and a retry refreshes first.
        disk = self._disk_records()
        if disk is not None and disk != self._records and not (
                len(disk) < len(self._records)
                and self._records[:len(disk)] == disk):
            raise ValueError(
                "memory store changed on disk under this "
                "instance; refusing to clobber concurrent "
                "records -- retry so the store refreshes")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.parent.is_symlink():
            raise ValueError("refusing memory store under symlinked dir")
        text = "".join(
            json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n"
            for r in self._records)
        data = text.encode("utf-8")
        if len(data) > MAX_STORE_BYTES:
            raise ValueError("memory store exceeds size cap")
        _atomic_write(self.path, data)

    def anchor(self) -> tuple[int, str]:
        """(length, head hash) to store OUTSIDE the store file.
        Without it, truncation/full rewrite is undetectable from the
        file alone (same boundary as the receipt ledger)."""
        head = self._records[-1]["hash"] if self._records else GENESIS
        return (len(self._records), head)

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
            self._replay(self._records)
        except (ValueError, TypeError, KeyError):
            return False
        return self.ledger.verify_chain()

    # -- derived state -----------------------------------------------
    @staticmethod
    def _replay(records: list[dict]) -> dict[str, dict]:
        """Validate records and derive fact state by replaying them.

        Single state-derivation path for load, verify_chain, live
        append, and query. Beyond shape/hash/verdict re-derivation
        (_validate_record), each record's kind semantics are checked
        against the facts derived from prior records, exactly as the
        live assert_fact classification derives them: ghost targets,
        mismatched corroborate/supersede, and wrong fact_id
        derivation fail instead of counting."""
        facts: dict[str, dict] = {}
        prev = GENESIS
        receipt_prev = GENESIS

        def active_match(record: dict, exclude: str | None = None):
            """The active fact assert_fact would corroborate, if any:
            same subject+predicate and canonically equal value."""
            for fact_id, state in facts.items():
                r = state["record"]
                if fact_id != exclude \
                        and state["superseded_by"] is None \
                        and (r["subject"], r["predicate"]) == (
                            record["subject"], record["predicate"]) \
                        and canonical(r["value"]) == canonical(
                            record["value"]):
                    return fact_id
            return None

        def check_supersede_target(record: dict, target_id) -> dict:
            state = facts.get(target_id) if isinstance(
                target_id, str) else None
            if state is None:
                raise ValueError(
                    f"supersede names unknown fact: {target_id!r}")
            if state["superseded_by"] is not None:
                raise ValueError(
                    f"fact {target_id} is already superseded")
            target = state["record"]
            if (target["subject"], target["predicate"]) != (
                    record["subject"], record["predicate"]):
                raise ValueError(
                    "supersede subject/predicate do not match the "
                    "target fact")
            if canonical(target["value"]) == canonical(record["value"]):
                raise ValueError(
                    "superseding with the same value is corroboration, "
                    "not supersession")
            return state

        for i, record in enumerate(records, start=1):
            _validate_record(record, i, prev)
            if record["receipt"]["prev_hash"] != receipt_prev:
                raise ValueError("memory receipt chain linkage broken")
            prev = record["hash"]
            receipt_prev = record["receipt"]["hash"]
            kind = record["kind"]
            meta_supersedes = record["claim"]["action"]["metadata"][
                "supersedes"]
            if kind in ("reject", "assert_unverified"):
                # No fact effect; the attempted supersede (if any) is
                # still bound to a real, matching target, as the live
                # path validates it before the gate.
                if record["fact_id"] is not None \
                        or record["supersedes"] is not None \
                        or record["reason"] is not None:
                    raise ValueError(
                        f"{kind} record carries fact/supersede effect")
                if meta_supersedes is not None:
                    check_supersede_target(record, meta_supersedes)
                continue
            # ACCEPTED kinds from here (enforced in _validate_record,
            # including the recognised-evidence bar).
            if kind == "assert":
                if meta_supersedes is not None \
                        or record["supersedes"] is not None \
                        or record["reason"] is not None:
                    raise ValueError("assert record carries supersede")
                if record["fact_id"] != record["id"]:
                    raise ValueError(
                        "assert fact_id does not re-derive (must be "
                        "the record's own id)")
                if active_match(record) is not None:
                    raise ValueError(
                        "assert duplicates an active fact with the "
                        "same subject/predicate/value; the live "
                        "classification is corroborate")
                facts[record["id"]] = {
                    "record": record, "superseded_by": None,
                    "corroborators": []}
            elif kind == "corroborate":
                if meta_supersedes is not None \
                        or record["supersedes"] is not None \
                        or record["reason"] is not None:
                    raise ValueError(
                        "corroborate record carries supersede")
                target_id = active_match(record)
                if target_id is None:
                    raise ValueError(
                        "corroborate names no active fact with "
                        "matching subject/predicate/value (ghost or "
                        "mismatched target)")
                if record["fact_id"] != target_id:
                    raise ValueError(
                        "corroborate fact_id does not re-derive")
                facts[target_id]["corroborators"].append(record)
            else:  # supersede
                if record["supersedes"] is None \
                        or meta_supersedes != record["supersedes"]:
                    raise ValueError(
                        "supersede record does not name its target")
                _check_text("reason", record["reason"])
                target_state = check_supersede_target(
                    record, record["supersedes"])
                other_id = active_match(
                    record, exclude=record["supersedes"])
                expected_fact_id = other_id or record["id"]
                if record["fact_id"] != expected_fact_id:
                    raise ValueError(
                        "supersede fact_id does not re-derive")
                if other_id is not None:
                    # Corroborate-while-superseding: no duplicate
                    # fact, the record corroborates the other fact.
                    facts[other_id]["corroborators"].append(record)
                else:
                    facts[record["id"]] = {
                        "record": record, "superseded_by": None,
                        "corroborators": []}
                target_state["superseded_by"] = record["id"]
        return facts

    def _facts(self) -> dict[str, dict]:
        """fact_id -> derived state, replayed from the record chain."""
        return self._replay(self._records)

    def _statuses(self, facts: dict[str, dict]) -> dict[str, str]:
        active: dict[tuple, set] = {}
        for fact_id, state in facts.items():
            if state["superseded_by"] is not None:
                continue
            r = state["record"]
            key = (r["subject"], r["predicate"])
            active.setdefault(key, set()).add(canonical(r["value"]))
        statuses = {}
        for fact_id, state in facts.items():
            r = state["record"]
            if state["superseded_by"] is not None:
                statuses[fact_id] = "superseded"
            elif len(active.get((r["subject"], r["predicate"]),
                                set())) > 1:
                statuses[fact_id] = "contested"
            else:
                statuses[fact_id] = "trusted"
        return statuses

    @staticmethod
    def _confidence(record: dict, corroborators: list[dict],
                    status: str) -> float:
        if status == "unverified":
            return 0.0
        kinds = {e["kind"] for e in record["claim"]["evidence"]}
        base = {0: 0.0, 1: 0.50, 2: 0.65}.get(len(kinds), 0.75)
        # Distinctness is normalised (strip + casefold): source
        # string variants of one producer count once.
        sources = {_normalise_source(record["source"])} | {
            _normalise_source(c["source"]) for c in corroborators}
        confidence = min(0.95, base + 0.10 * (len(sources) - 1))
        if status in ("contested", "superseded"):
            # Superseded caps like contested: a replaced value never
            # reads as high-confidence (L14).
            confidence = min(confidence, 0.40)
        return round(confidence, 4)

    def _to_fact(self, fact_id: str, facts: dict[str, dict],
                 statuses: dict[str, str]) -> MemoryFact:
        state = facts[fact_id]
        r = state["record"]
        status = statuses[fact_id]
        # One entry per normalised-distinct corroborator (first-seen
        # spelling), excluding variants of the original source.
        seen = {_normalise_source(r["source"])}
        distinct = []
        for c in state["corroborators"]:
            key = _normalise_source(c["source"])
            if key not in seen:
                seen.add(key)
                distinct.append(c["source"])
        sources = tuple(sorted(distinct))
        return MemoryFact(
            id=fact_id, subject=r["subject"], predicate=r["predicate"],
            value=r["value"], status=status, source=r["source"],
            asserted_at=r["asserted_at"],
            evidence=tuple(dict(e) for e in r["claim"]["evidence"]),
            verdict_outcome=r["verdict"]["outcome"],
            verdict_hash=r["receipt"]["verdict_hash"],
            receipt_hash=r["receipt"]["hash"],
            record_seq=r["seq"], record_hash=r["hash"],
            confidence=self._confidence(r, state["corroborators"],
                                        status),
            corroborating_sources=sources,
            supersedes=r["supersedes"],
            superseded_by=state["superseded_by"], reason=r["reason"])

    def _unverified_fact(self, record: dict) -> MemoryFact:
        return MemoryFact(
            id=record["id"], subject=record["subject"],
            predicate=record["predicate"], value=record["value"],
            status="unverified", source=record["source"],
            asserted_at=record["asserted_at"],
            evidence=tuple(dict(e) for e in record["claim"]["evidence"]),
            verdict_outcome=record["verdict"]["outcome"],
            verdict_hash=record["receipt"]["verdict_hash"],
            receipt_hash=record["receipt"]["hash"],
            record_seq=record["seq"], record_hash=record["hash"],
            confidence=0.0, supersedes=record["supersedes"],
            reason=record["reason"])

    # -- assertion -----------------------------------------------------
    def assert_fact(self, subject, predicate, value, *, source,
                    evidence=None, evidence_data=None,
                    asserted_at: str | None = None,
                    supersedes: str | None = None,
                    reason: str | None = None,
                    **kwargs) -> AssertResult:
        """File a fact claim through the gate and record the outcome.

        The caller supplies the fact and its evidence, never a
        verdict and never a confidence: both are derived here.
        Serialised on this instance, and across processes by the
        store lock held across refresh + derive + save (C2), so a
        concurrent writer's landed fact is incorporated before
        this record's seq/id/prev_hash are derived, never erased
        by a stale whole-file rewrite."""
        with self._lock, store_lock(self.path, label="memory"):
            self._refresh_from_disk()
            return self._assert_fact_locked(
                subject, predicate, value, source=source,
                evidence=evidence, evidence_data=evidence_data,
                asserted_at=asserted_at, supersedes=supersedes,
                reason=reason, **kwargs)

    def _assert_fact_locked(self, subject, predicate, value, *,
                            source, evidence=None,
                            evidence_data=None,
                            asserted_at: str | None = None,
                            supersedes: str | None = None,
                            reason: str | None = None,
                            **kwargs) -> AssertResult:
        if kwargs:
            raise ValueError(
                f"unexpected arguments {sorted(kwargs)}: verdicts and "
                "confidence are derived by the gate/store, never "
                "caller-supplied")
        subject = _check_text("subject", subject)
        predicate = _check_text("predicate", predicate)
        source = _check_text("source", source)
        value = _check_value(value)
        asserted_at = asserted_at or now_iso()
        if not _is_iso_ts(asserted_at):
            raise ValueError("asserted_at must be an ISO timestamp")
        evidence = list(evidence) if evidence is not None else []
        if not all(isinstance(e, EvidenceRef) for e in evidence):
            raise ValueError("evidence must be EvidenceRef objects")
        if any(e.kind == "plan_report" for e in evidence):
            raise ValueError(
                "plan_report is planner-internal completion evidence, "
                "never fact evidence")
        if evidence_data is not None and (
                not isinstance(evidence_data, dict) or not all(
                    isinstance(k, str)
                    and isinstance(v, (bytes, bytearray))
                    for k, v in evidence_data.items())):
            raise ValueError("evidence_data must map str -> bytes")
        if len(self._records) >= MAX_ENTRIES:
            raise ValueError("memory store entry cap reached")

        facts = self._facts()
        statuses = self._statuses(facts)
        if supersedes is not None:
            if not isinstance(supersedes, str) \
                    or supersedes not in facts:
                raise ValueError(
                    f"supersedes unknown fact: {supersedes!r}")
            if statuses[supersedes] == "superseded":
                raise ValueError(
                    f"fact {supersedes} is already superseded")
            target = facts[supersedes]["record"]
            if (target["subject"], target["predicate"]) != (
                    subject, predicate):
                raise ValueError(
                    "supersede must name a fact with the same "
                    "subject+predicate")
            if canonical(target["value"]) == canonical(value):
                raise ValueError(
                    "superseding with the same value is corroboration, "
                    "not supersession")
            _check_text("reason", reason)
        elif reason is not None:
            raise ValueError("reason only applies to a supersede")

        seq = len(self._records) + 1
        entry_id = f"mem-{seq:06d}"
        claim = Claim(
            id=entry_id,
            action=Action(
                id=f"act-{seq:06d}", actor=source, kind="assert_fact",
                description=f"{subject} {predicate} = {value!r}",
                metadata={"subject": subject, "predicate": predicate,
                          "value": value, "source": source,
                          "supersedes": supersedes}),
            claim_type=CLAIM_TYPE,
            statement=f"{subject} {predicate} is {value!r} "
                      f"(asserted by {source})",
            required_evidence=(), evidence=evidence,
            created_at=asserted_at)
        verdict = evaluate(
            claim, evidence_data=evidence_data,
            known_types=DEFAULT_CLAIM_TYPES + (CLAIM_TYPE,),
            decided_at=asserted_at)
        receipt = self.ledger.append(verdict, recorded_at=asserted_at)

        kind, fact_id = "assert", entry_id
        if verdict.outcome is Outcome.NEEDS_EVIDENCE:
            kind, fact_id = "assert_unverified", None
        elif verdict.outcome is Outcome.REJECTED:
            kind, fact_id = "reject", None
        elif supersedes is not None:
            kind = "supersede"
            # Same value as another active fact: corroborate that
            # fact while superseding the target, no duplicate fact.
            for other_id, state in facts.items():
                r = state["record"]
                if other_id != supersedes \
                        and state["superseded_by"] is None \
                        and (r["subject"], r["predicate"]) == (
                            subject, predicate) \
                        and canonical(r["value"]) == canonical(value):
                    fact_id = other_id
                    break
        else:
            for other_id, state in facts.items():
                r = state["record"]
                if state["superseded_by"] is None \
                        and (r["subject"], r["predicate"]) == (
                            subject, predicate) \
                        and canonical(r["value"]) == canonical(value):
                    kind, fact_id = "corroborate", other_id
                    break

        record = {
            "seq": seq, "id": entry_id, "kind": kind,
            "subject": subject, "predicate": predicate, "value": value,
            "source": source, "asserted_at": asserted_at,
            "claim": claim.to_dict(), "verdict": verdict.to_dict(),
            "receipt": receipt.to_dict(), "fact_id": fact_id,
            "supersedes": supersedes if kind == "supersede" else None,
            "reason": reason if kind == "supersede" else None,
            "prev_hash": self._records[-1]["hash"]
            if self._records else GENESIS,
            "hash": "",
        }
        # An unverified/rejected supersede attempt has no effect, but
        # keep what was attempted visible in the audit trail claim
        # metadata; record-level supersedes stays null so derived
        # state never applies it.
        record["hash"] = _record_hash(record)
        if len(canonical(record).encode("utf-8")) > MAX_ENTRY_BYTES:
            self._pop_receipt()
            raise ValueError("memory record exceeds entry size cap")
        # Single replay path: a live append must pass the same
        # semantic re-derivation as a loaded store, before it is
        # persisted, so live state can never diverge from replay.
        try:
            self._replay(self._records + [record])
        except BaseException:
            self._pop_receipt()
            raise
        self._records.append(record)
        try:
            self._save()
        except BaseException:
            self._records.pop()
            self._pop_receipt()
            raise

        facts = self._facts()
        statuses = self._statuses(facts)
        if verdict.outcome is Outcome.REJECTED:
            return AssertResult(entry_id, verdict.outcome, "rejected",
                                verdict, None)
        if verdict.outcome is Outcome.NEEDS_EVIDENCE:
            return AssertResult(entry_id, verdict.outcome, "unverified",
                                verdict, self._unverified_fact(record))
        fact = self._to_fact(fact_id, facts, statuses)
        status = "corroborated" if kind == "corroborate" \
            else fact.status
        return AssertResult(entry_id, verdict.outcome, status,
                            verdict, fact)

    # -- query ---------------------------------------------------------
    def query(self, subject: str | None = None,
              predicate: str | None = None, *,
              include_unverified: bool = False,
              include_contested: bool = False,
              include_superseded: bool = False) -> list[MemoryFact]:
        """Facts with provenance, deterministic order (record seq).

        Default is trusted-only: contested, superseded, and
        unverified entries appear only when explicitly requested.
        Rejected assertions are never facts; see audit_trail()."""
        for name, val in (("subject", subject), ("predicate", predicate)):
            if val is not None and not isinstance(val, str):
                raise ValueError(f"{name} filter must be a string")
        facts = self._facts()
        statuses = self._statuses(facts)
        out: list[MemoryFact] = []
        for record in self._records:
            if subject is not None and record["subject"] != subject:
                continue
            if predicate is not None \
                    and record["predicate"] != predicate:
                continue
            if record["kind"] in ("assert", "supersede") \
                    and record["fact_id"] == record["id"]:
                status = statuses[record["id"]]
                if status == "contested" and not include_contested:
                    continue
                if status == "superseded" and not include_superseded:
                    continue
                out.append(self._to_fact(record["id"], facts, statuses))
            elif record["kind"] == "assert_unverified" \
                    and include_unverified:
                out.append(self._unverified_fact(record))
        return out

    def get(self, fact_id: str) -> MemoryFact | None:
        """One fact by id, always with provenance (any status)."""
        if not isinstance(fact_id, str):
            raise ValueError("fact_id must be a string")
        facts = self._facts()
        if fact_id in facts:
            return self._to_fact(fact_id, facts, self._statuses(facts))
        for record in self._records:
            if record["id"] == fact_id \
                    and record["kind"] == "assert_unverified":
                return self._unverified_fact(record)
        return None

    def audit_trail(self) -> list[dict]:
        """Every record, including rejections, with full provenance
        (claim, verdict, receipt, chain hashes). Copies, so callers
        cannot mutate store state through the returned dicts."""
        return json.loads(json.dumps(self._records))
