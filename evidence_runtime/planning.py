"""Plan-as-claims: a plan is a DAG of claims, not a to-do list an
agent can tick off by assertion.

Roadmap phase 1 (ARCHITECTURE.md). A plan is {id, goal, steps}; each
step names a gate-known claim type, the evidence kinds it requires
(on top of the gate's canonical bar, never below it), and the steps
it depends on. The planner judges step claims; it does not generate
plans and does not execute steps. Plan generation stays rented from
the LLM, execution stays with consumer systems, and what this module
owns is the state machine between them:

- pending              dependencies not yet ACCEPTED.
- ready                dependencies ACCEPTED; claim may be filed.
- blocked_on_evidence  claimed, gate said NEEDS_EVIDENCE. Not done;
                       dependents stay pending. May be re-claimed
                       with more evidence.
- done                 claimed, gate ACCEPTED. Only reachable that
                       way: there is no mark-done API, and caller
                       verdict objects are never trusted — claim_step
                       always re-runs the gate itself on the
                       submitted evidence, exactly like memory and
                       self-improvement apply.
- failed               claimed, gate REJECTED (tampered/contradicted
                       evidence). Terminal for this plan version:
                       dependents are blocked permanently until the
                       plan is revised. Revision is a new plan that
                       supersedes the old one; history never mutates.

Claiming a step whose dependencies are not done is refused outright
(ValueError, no event recorded): dependency order is planner state,
not an evidence question. Claiming a done or failed step is refused
the same way.

Plan status and progress are derived from step verdicts, never
self-reported: not_started / in_progress / blocked (some step is
blocked_on_evidence) / failed (some step failed) / completed (every
step ACCEPTED). Filing completion (file_completion) builds a
``plan_report`` evidence blob from the derived state — the caller
supplies no numbers and no outcomes — and files a ``plan_completed``
claim through the gate: ACCEPTED only when every step is ACCEPTED,
NEEDS_EVIDENCE while steps are outstanding, REJECTED if any step
failed. The verdict leaves a receipt in the planner's ledger.

Persistence is an append-only, hash-chained JSONL event log
(plan_created / step_claimed / completion_filed), same patterns as
semantic memory: seq / prev_hash / hash, anchor() for external
storage, strict JSON, atomic O_EXCL writes, symlinked store refused,
and loading re-validates every event and replays the state machine,
so a tampered or semantically impossible log (a step claimed before
its dependencies, a completion report that does not match the
replayed state) fails load instead of verifying. Replay does not
trust recorded verdicts: the gate check skeleton (required-evidence,
evidence, integrity, and content checks) and the verdict outcome are
re-derived from the recorded claim and evidence shape, so an
ACCEPTED verdict with no evidence, a missing canonical evidence
kind, an unrecognised kind, or a completion ACCEPTED over pending
steps fails load even when every hash in the log was recomputed.
Evidence bytes are not stored in the log, so content checks for
ordinary kinds can only be checked for shape/plausibility on replay
(the completion plan_report is the exception: its bytes are the
recorded report, re-derived from replayed state and re-checked
exactly). ``plan_report`` is planner-internal evidence: it is valid
only for the completion filing the planner itself builds, never as
step evidence, so a fabricated report blob cannot mint
evidence-kind credit for a step claim. The actor string is recorded
as asserted (attestation, not identity-bound; see honest limits).

Honest limits, plainly: the planner proves step claims were judged
against submitted evidence, not that the underlying work is good —
evidence authenticity is the same disclosed H4 gap as the rest of
the runtime, and step claim types are the gate's types (a step that
needs a trusted producer, like an eval, still needs that producer).
``skill_improvement`` is deliberately not a step claim type: the
gate alone does not prove an eval ran, that binding lives in
self_improve. Dependencies are a DAG only: no conditional branches,
no loops, no replanning intelligence. Without an externally stored
anchor, a full log rewrite is undetectable from the file alone.
"""
from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from ._store_lock import atomic_write as _atomic_write
from ._store_lock import store_lock
from .gate import (ANY_EVIDENCE_CLAIM_TYPES,
                   CANONICAL_REQUIRED_EVIDENCE,
                   RECOGNISED_EVIDENCE_KINDS, evaluate, strict_json)
from .ledger import ReceiptLedger
from .schema import (GENESIS, Action, Claim, EvidenceRef, Outcome,
                     Receipt, Verdict, canonical, now_iso, sha256_hex)

COMPLETION_CLAIM_TYPE = "plan_completed"
# Step claim types the gate can judge standalone. skill_improvement
# is excluded on purpose (see module docstring).
STEP_CLAIM_TYPES = ("tests_pass", "bug_fixed", "shipped",
                    "action_done", "fact_asserted")
MAX_EVENTS = 10_000
MAX_STEPS = 200
MAX_EVENT_BYTES = 262_144
MAX_STORE_BYTES = 16 * 1024 * 1024
MAX_FIELD_CHARS = 512
MAX_TEXT_CHARS = 4_096
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_EVENT_KINDS = {"plan_created", "step_claimed", "completion_filed"}
_EVENT_KEYS = {"seq", "id", "kind", "plan_id", "step_id", "actor",
               "recorded_at", "plan", "report", "claim", "verdict",
               "receipt", "prev_hash", "hash"}
_PLAN_KEYS = {"id", "goal", "created_by", "created_at", "supersedes",
              "steps"}
_STEP_KEYS = {"id", "description", "claim_type", "required_evidence",
              "depends_on", "actor"}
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
# Content checks that may legitimately be "missing" (uncertainty,
# not failure): witness REVIEW and a plan_report with steps
# outstanding. Every other kind's content check is pass/fail.
_CONTENT_MISSING_KINDS = {"witness_report", "plan_report"}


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

    Mirrors gate.evaluate check generation: declared-kind checks,
    canonical+declared evidence checks, the any-evidence bar, then
    per-ref integrity (and content, only when integrity passed).
    Evidence bytes are not in the log, so an integrity/content
    status is constrained to what the recorded shape allows (e.g.
    integrity cannot pass for an unrecognised kind, a malformed
    hash, a duplicate id, or zero-size evidence), and the outcome
    must equal the outcome those statuses derive. An ACCEPTED
    verdict additionally requires non-empty recognised evidence
    satisfying the canonical bar for the claim type."""
    claim_type = claim["claim_type"]
    if claim_type not in CANONICAL_REQUIRED_EVIDENCE:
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
                "ACCEPTED verdict with no evidence: the canonical "
                "bar requires recognised evidence")
        for ref in evidence:
            if ref["kind"] not in RECOGNISED_EVIDENCE_KINDS:
                raise ValueError(
                    "ACCEPTED verdict carries unrecognised evidence "
                    f"kind {ref['kind']!r}")
            if not _HASH_RE.match(ref["sha256"]) \
                    or ref["size_bytes"] <= 0:
                raise ValueError(
                    "ACCEPTED verdict evidence has a malformed hash "
                    "commitment or zero size")
        missing = [k for k in required if k not in present]
        if missing:
            raise ValueError(
                "ACCEPTED verdict missing canonical/required "
                f"evidence kinds: {missing}")
        if len({ref["id"] for ref in evidence}) != len(evidence):
            raise ValueError(
                "ACCEPTED verdict carries duplicate evidence ids")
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
            # Empty bytes fail, unsupplied bytes are missing; a
            # zero-size ref can never have passed re-hash.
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


@dataclass(frozen=True)
class Step:
    id: str
    description: str
    claim_type: str
    required_evidence: tuple = ()
    depends_on: tuple = ()
    actor: str = "agent"

    def to_dict(self) -> dict:
        return {"id": self.id, "description": self.description,
                "claim_type": self.claim_type,
                "required_evidence": list(self.required_evidence),
                "depends_on": list(self.depends_on),
                "actor": self.actor}


@dataclass(frozen=True)
class Plan:
    id: str
    goal: str
    steps: tuple
    created_by: str = "agent"
    created_at: str = field(default_factory=now_iso)
    supersedes: str | None = None

    def to_dict(self) -> dict:
        return {"id": self.id, "goal": self.goal,
                "created_by": self.created_by,
                "created_at": self.created_at,
                "supersedes": self.supersedes,
                "steps": [s.to_dict() for s in self.steps]}


@dataclass(frozen=True)
class StepState:
    id: str
    description: str
    claim_type: str
    required_evidence: tuple
    depends_on: tuple
    actor: str
    status: str  # pending|ready|blocked_on_evidence|done|failed
    attempts: int = 0
    verdict_outcome: str | None = None
    verdict_hash: str | None = None
    receipt_hash: str | None = None

    def to_dict(self) -> dict:
        return {"id": self.id, "description": self.description,
                "claim_type": self.claim_type,
                "required_evidence": list(self.required_evidence),
                "depends_on": list(self.depends_on),
                "actor": self.actor, "status": self.status,
                "attempts": self.attempts,
                "verdict_outcome": self.verdict_outcome,
                "verdict_hash": self.verdict_hash,
                "receipt_hash": self.receipt_hash}


@dataclass(frozen=True)
class PlanState:
    id: str
    goal: str
    status: str  # not_started|in_progress|blocked|failed|completed
    steps: tuple
    created_by: str
    created_at: str
    supersedes: str | None = None
    completion_filed: bool = False

    @property
    def progress(self) -> tuple[int, int]:
        """(accepted, total), derived from step verdicts only."""
        done = sum(1 for s in self.steps if s.status == "done")
        return (done, len(self.steps))

    def step(self, step_id: str) -> StepState:
        for s in self.steps:
            if s.id == step_id:
                return s
        raise KeyError(step_id)

    def to_dict(self) -> dict:
        done, total = self.progress
        return {"id": self.id, "goal": self.goal,
                "status": self.status,
                "progress": {"accepted": done, "total": total},
                "created_by": self.created_by,
                "created_at": self.created_at,
                "supersedes": self.supersedes,
                "completion_filed": self.completion_filed,
                "steps": [s.to_dict() for s in self.steps]}


@dataclass
class ClaimStepResult:
    plan_id: str
    step_id: str
    outcome: Outcome
    step_status: str
    plan_status: str
    verdict: Verdict
    receipt: Receipt


@dataclass
class CompletionResult:
    plan_id: str
    outcome: Outcome
    plan_status: str
    verdict: Verdict
    receipt: Receipt
    report: dict


def _validate_step(raw) -> dict:
    if isinstance(raw, Step):
        raw = raw.to_dict()
    if not isinstance(raw, dict) or set(raw) != _STEP_KEYS:
        raise ValueError(
            f"step must have exactly {sorted(_STEP_KEYS)}")
    step = {
        "id": _check_text("step.id", raw["id"]),
        "description": _check_text("step.description",
                                   raw["description"], MAX_TEXT_CHARS),
        "claim_type": raw["claim_type"],
        "actor": _check_text("step.actor", raw["actor"]),
    }
    if step["claim_type"] not in STEP_CLAIM_TYPES:
        raise ValueError(
            f"unknown step claim_type: {step['claim_type']!r}; "
            f"gate-known step types are {list(STEP_CLAIM_TYPES)}")
    for name in ("required_evidence", "depends_on"):
        value = raw[name]
        if isinstance(value, tuple):
            value = list(value)
        if not isinstance(value, list) or not all(
                isinstance(v, str) and v for v in value):
            raise ValueError(f"step.{name} must be a list of strings")
        if len(set(value)) != len(value):
            raise ValueError(f"step.{name} has duplicates")
        step[name] = value
    for kind in step["required_evidence"]:
        if kind not in RECOGNISED_EVIDENCE_KINDS:
            raise ValueError(
                f"unrecognised evidence kind required by step: "
                f"{kind!r}")
        if kind == "plan_report":
            raise ValueError(
                "plan_report is planner-internal completion evidence, "
                "never step evidence")
    return step


def validate_plan(raw) -> dict:
    """Validate a plan definition fail-closed; returns the canonical
    dict form. Raises ValueError on any shape/semantic defect."""
    if isinstance(raw, Plan):
        raw = raw.to_dict()
    if not isinstance(raw, dict) or set(raw) != _PLAN_KEYS:
        raise ValueError(f"plan must have exactly {sorted(_PLAN_KEYS)}")
    plan = {
        "id": _check_text("plan.id", raw["id"]),
        "goal": _check_text("plan.goal", raw["goal"], MAX_TEXT_CHARS),
        "created_by": _check_text("plan.created_by", raw["created_by"]),
        "created_at": raw["created_at"],
        "supersedes": raw["supersedes"],
    }
    if not _is_iso_ts(plan["created_at"]):
        raise ValueError("plan.created_at must be an ISO timestamp")
    if plan["supersedes"] is not None:
        _check_text("plan.supersedes", plan["supersedes"])
        if plan["supersedes"] == plan["id"]:
            raise ValueError("a plan cannot supersede itself")
    steps_raw = raw["steps"]
    if isinstance(steps_raw, tuple):
        steps_raw = list(steps_raw)
    if not isinstance(steps_raw, list) or not steps_raw:
        raise ValueError("plan.steps must be a non-empty list")
    if len(steps_raw) > MAX_STEPS:
        raise ValueError(f"plan exceeds {MAX_STEPS} steps")
    steps = [_validate_step(s) for s in steps_raw]
    ids = [s["id"] for s in steps]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate step id in plan")
    known = set(ids)
    for step in steps:
        for dep in step["depends_on"]:
            if dep == step["id"]:
                raise ValueError(f"step {step['id']} depends on itself")
            if dep not in known:
                raise ValueError(
                    f"step {step['id']} depends on unknown step {dep!r}")
    # Cycle check (Kahn): every step must become reachable.
    remaining = {s["id"]: set(s["depends_on"]) for s in steps}
    done: set[str] = set()
    while remaining:
        ready = [sid for sid, deps in remaining.items()
                 if deps <= done]
        if not ready:
            raise ValueError(
                f"dependency cycle among steps {sorted(remaining)}")
        for sid in ready:
            done.add(sid)
            del remaining[sid]
    plan["steps"] = steps
    return plan


def _event_hash(event: dict) -> str:
    body = {k: v for k, v in event.items() if k != "hash"}
    return sha256_hex(canonical(body))


class Planner:
    """Append-only plan event log with gate-judged step claims.

    path=None keeps events in memory only. With a path, events
    persist as hash-chained JSONL; every append rewrites the file
    atomically (O_EXCL temp + replace, symlinked target refused),
    and loading re-validates and replays the whole log fail-closed.
    """

    def __init__(self, path: str | Path | None = None):
        self.path: Path | None = None
        self._events: list[dict] = []
        self.ledger = ReceiptLedger()
        # Serialises mutations on this instance; the cross-process
        # store lock (held across refresh + derive + save in every
        # mutator) serialises writers across instances/processes
        # so whole-file rewrites never clobber (audit C2 class).
        self._lock = threading.RLock()
        if path is not None:
            if not isinstance(path, (str, Path)):
                raise ValueError("plan store path must be str/Path")
            self.path = Path(path)
            self._guard_path()
            if self.path.exists():
                self._load()

    # -- persistence -------------------------------------------------
    def _guard_path(self) -> None:
        assert self.path is not None
        if self.path.is_symlink():
            raise ValueError(f"refusing symlinked plan store: {self.path}")
        if self.path.parent.is_symlink():
            raise ValueError(
                f"refusing plan store under symlinked dir: "
                f"{self.path.parent}")
        if self.path.exists() and not self.path.is_file():
            raise ValueError(
                f"plan store is not a regular file: {self.path}")

    def _load(self) -> None:
        assert self.path is not None
        raw = self.path.read_bytes()
        if len(raw) > MAX_STORE_BYTES:
            raise ValueError("plan store exceeds size cap")
        events: list[dict] = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            if len(line) > MAX_EVENT_BYTES:
                raise ValueError("plan event exceeds size cap")
            try:
                event = strict_json(line)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError(f"malformed plan event: {exc}") from exc
            events.append(event)
            if len(events) > MAX_EVENTS:
                raise ValueError("plan store exceeds event count cap")
        # Full semantic replay: shape, hashes, chain, state machine.
        self._replay(events)
        self._events = events
        self._sync_ledger(events, keep_prefix_provenance=False)

    def _sync_ledger(self, events: list[dict], *,
                     keep_prefix_provenance: bool) -> None:
        """Rebuild the internal receipt ledger from events,
        keeping provenance labels aligned 1:1 with receipts."""
        old = self.ledger._provenance
        self.ledger.receipts = [
            Receipt(seq=e["receipt"]["seq"],
                    claim_id=e["receipt"]["claim_id"],
                    outcome=e["receipt"]["outcome"],
                    verdict_hash=e["receipt"]["verdict_hash"],
                    prev_hash=e["receipt"]["prev_hash"],
                    recorded_at=e["receipt"]["recorded_at"],
                    hash=e["receipt"]["hash"])
            for e in events if e["receipt"] is not None]
        if keep_prefix_provenance:
            kept = old[:len(self.ledger.receipts)]
            self.ledger._provenance = kept + ["unverified-loaded"] * (
                len(self.ledger.receipts) - len(kept))
        else:
            self.ledger._provenance = \
                ["unverified-loaded"] * len(self.ledger.receipts)

    def _pop_receipt(self) -> None:
        self.ledger.receipts.pop()
        if len(self.ledger._provenance) > len(self.ledger.receipts):
            self.ledger._provenance.pop()

    def _disk_events(self) -> list[dict] | None:
        """Events currently on disk, or None when no file.
        Malformed content raises: a whole-file rewrite must never
        silently clobber state it cannot read."""
        if self.path is None or not self.path.exists():
            return None
        raw = self.path.read_bytes()
        if len(raw) > MAX_STORE_BYTES:
            raise ValueError("plan store exceeds size cap")
        events = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            if len(line) > MAX_EVENT_BYTES:
                raise ValueError("plan event exceeds size cap")
            try:
                event = strict_json(line)
            except (ValueError, UnicodeDecodeError) as exc:
                raise ValueError(
                    f"malformed plan event on disk: {exc}") from exc
            events.append(event)
            if len(events) > MAX_EVENTS:
                raise ValueError("plan store exceeds event count cap")
        return events

    def _refresh_from_disk(self) -> None:
        """Incorporate events another instance/process landed
        before deriving new ones (C2 class): disk extending memory
        is reloaded (full replay); memory extending disk (a prior
        save never landed) proceeds; diverged histories refuse
        rather than clobber either side. Call under the store
        lock, so refresh + derive + save is one critical section."""
        if self.path is None:
            return
        self._guard_path()
        disk = self._disk_events()
        if disk is None or disk == self._events:
            return
        if len(disk) > len(self._events) \
                and disk[:len(self._events)] == self._events:
            self._replay(disk)
            self._events = disk
            self._sync_ledger(disk, keep_prefix_provenance=True)
            return
        if len(self._events) > len(disk) \
                and self._events[:len(disk)] == disk:
            return
        raise ValueError(
            "plan store on disk has diverged from this instance's "
            "events; refusing to overwrite a concurrent writer's "
            "events -- reload the store and retry")

    def _save(self) -> None:
        if self.path is None:
            return
        self._guard_path()
        # CAS guard under the store lock: a writer bypassing the
        # lock still cannot be silently clobbered.
        disk = self._disk_events()
        if disk is not None and disk != self._events and not (
                len(disk) < len(self._events)
                and self._events[:len(disk)] == disk):
            raise ValueError(
                "plan store changed on disk under this instance; "
                "refusing to clobber concurrent events -- retry "
                "so the store refreshes")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.parent.is_symlink():
            raise ValueError("refusing plan store under symlinked dir")
        text = "".join(
            json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n"
            for e in self._events)
        data = text.encode("utf-8")
        if len(data) > MAX_STORE_BYTES:
            raise ValueError("plan store exceeds size cap")
        _atomic_write(self.path, data)

    def anchor(self) -> tuple[int, str]:
        """(length, head hash) to store OUTSIDE the store file."""
        head = self._events[-1]["hash"] if self._events else GENESIS
        return (len(self._events), head)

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
            self._replay(self._events)
        except (ValueError, TypeError, KeyError):
            return False
        return self.ledger.verify_chain()

    # -- replay / derived state ---------------------------------------
    def _replay(self, events: list[dict]) -> dict:
        """Validate events and derive plan states by replaying them.

        This is the single state-derivation path: live state and
        loaded state are both produced here, so replay reproducing
        state is structural, and a log that claims a step before its
        dependencies were ACCEPTED fails instead of verifying."""
        plans: dict[str, dict] = {}
        prev_hash = GENESIS
        receipt_prev = GENESIS
        receipt_seq = 0
        for i, event in enumerate(events, start=1):
            if not isinstance(event, dict) or set(event) != _EVENT_KEYS:
                raise ValueError(
                    f"plan event must have exactly {sorted(_EVENT_KEYS)}")
            if type(event["seq"]) is not int or event["seq"] != i:
                raise ValueError("plan event seq is not contiguous")
            if event["id"] != f"evt-{i:06d}":
                raise ValueError("plan event id does not match its seq")
            if event["kind"] not in _EVENT_KINDS:
                raise ValueError(
                    f"unknown plan event kind: {event['kind']!r}")
            _check_text("event.plan_id", event["plan_id"])
            _check_text("event.actor", event["actor"])
            if not _is_iso_ts(event["recorded_at"]):
                raise ValueError(
                    "plan event recorded_at must be an ISO timestamp")
            if event["prev_hash"] != prev_hash:
                raise ValueError("plan chain prev_hash linkage broken")
            if not isinstance(event["hash"], str) \
                    or not _HASH_RE.match(event["hash"]) \
                    or _event_hash(event) != event["hash"]:
                raise ValueError("plan event hash does not recompute")
            prev_hash = event["hash"]

            if event["kind"] == "plan_created":
                if event["step_id"] is not None \
                        or event["report"] is not None \
                        or event["claim"] is not None \
                        or event["verdict"] is not None \
                        or event["receipt"] is not None:
                    raise ValueError(
                        "plan_created carries only the plan")
                plan = validate_plan(event["plan"])
                if plan["id"] != event["plan_id"]:
                    raise ValueError("plan_created id mismatch")
                if event["actor"] != plan["created_by"] \
                        or event["recorded_at"] != plan["created_at"]:
                    raise ValueError(
                        "plan_created actor/time do not name the plan")
                if plan["id"] in plans:
                    raise ValueError(f"duplicate plan id: {plan['id']}")
                if plan["supersedes"] is not None \
                        and plan["supersedes"] not in plans:
                    raise ValueError(
                        "plan supersedes an unknown plan: "
                        f"{plan['supersedes']}")
                plans[plan["id"]] = {
                    "plan": plan,
                    "steps": {s["id"]: {"attempts": 0, "outcome": None,
                                        "verdict_hash": None,
                                        "receipt_hash": None}
                              for s in plan["steps"]},
                    "completion_filed": False,
                }
                continue

            state = plans.get(event["plan_id"])
            if state is None:
                raise ValueError(
                    f"event for unknown plan: {event['plan_id']}")
            if event["plan"] is not None:
                raise ValueError("only plan_created carries a plan")
            receipt_seq += 1
            self._validate_judged_event(
                event, receipt_seq, receipt_prev)
            receipt_prev = event["receipt"]["hash"]

            if event["kind"] == "step_claimed":
                if event["report"] is not None:
                    raise ValueError("step_claimed carries no report")
                step_id = event["step_id"]
                step = next((s for s in state["plan"]["steps"]
                             if s["id"] == step_id), None)
                if step is None:
                    raise ValueError(f"claim for unknown step {step_id!r}")
                self._validate_step_claim(event, state, step)
                derived = self._step_status(state, step_id)
                if derived in ("done", "failed"):
                    raise ValueError(
                        f"step {step_id} claimed after terminal "
                        f"state {derived}")
                for dep in step["depends_on"]:
                    if self._step_status(state, dep) != "done":
                        raise ValueError(
                            f"step {step_id} claimed before dependency "
                            f"{dep} was ACCEPTED")
                slot = state["steps"][step_id]
                slot["attempts"] += 1
                slot["outcome"] = event["verdict"]["outcome"]
                slot["verdict_hash"] = event["receipt"]["verdict_hash"]
                slot["receipt_hash"] = event["receipt"]["hash"]
            else:  # completion_filed
                if event["step_id"] is not None:
                    raise ValueError("completion_filed names no step")
                if state["completion_filed"]:
                    # Live file_completion refuses outright once an
                    # ACCEPTED completion is filed: no further
                    # completion event of any outcome can exist.
                    raise ValueError(
                        "completion filed after ACCEPTED completion")
                expected = self._completion_report(state)
                if event["report"] != expected:
                    raise ValueError(
                        "completion report does not match replayed "
                        "plan state")
                self._validate_completion_claim(event, state, expected)
                if event["verdict"]["outcome"] == "ACCEPTED":
                    state["completion_filed"] = True
        return plans

    @staticmethod
    def _validate_judged_event(event: dict, receipt_seq: int,
                               receipt_prev: str) -> None:
        claim, verdict, receipt = (event["claim"], event["verdict"],
                                   event["receipt"])
        if not all(isinstance(x, dict)
                   for x in (claim, verdict, receipt)):
            raise ValueError("judged event needs claim/verdict/receipt")
        _validate_claim_shape(claim)
        if set(verdict) != _VERDICT_KEYS:
            raise ValueError(
                f"verdict must have exactly {sorted(_VERDICT_KEYS)}")
        if set(receipt) != _RECEIPT_KEYS:
            raise ValueError(
                f"receipt must have exactly {sorted(_RECEIPT_KEYS)}")
        body = {k: v for k, v in claim.items() if k != "created_at"}
        if sha256_hex(canonical(body)) != verdict.get("claim_hash"):
            raise ValueError(
                "verdict claim_hash does not recompute from claim")
        vbody = {k: v for k, v in verdict.items() if k != "decided_at"}
        if sha256_hex(canonical(vbody)) != receipt.get("verdict_hash"):
            raise ValueError("receipt verdict_hash does not recompute")
        outcome = verdict.get("outcome")
        if outcome not in {o.value for o in Outcome} \
                or receipt.get("outcome") != outcome \
                or receipt.get("claim_id") != claim.get("id") \
                or verdict.get("claim_id") != claim.get("id") \
                or type(receipt.get("seq")) is not int \
                or receipt.get("seq") != receipt_seq \
                or receipt.get("prev_hash") != receipt_prev:
            raise ValueError("receipt does not name this verdict")
        for key in ("verdict_hash", "prev_hash", "hash"):
            if not isinstance(receipt.get(key), str) \
                    or not _HASH_RE.match(receipt[key]):
                raise ValueError(f"receipt {key} must be sha256 hex")
        rbody = {k: receipt[k] for k in
                 ("seq", "claim_id", "outcome", "verdict_hash",
                  "prev_hash", "recorded_at")}
        if sha256_hex(canonical(rbody)) != receipt["hash"]:
            raise ValueError("receipt hash does not recompute")
        # Deterministic bindings the live path always produces.
        if claim["action"]["actor"] != event["actor"] \
                or claim["created_at"] != event["recorded_at"] \
                or verdict.get("decided_at") != event["recorded_at"] \
                or receipt.get("recorded_at") != event["recorded_at"] \
                or claim["action"]["id"] != f"act-{event['seq']:06d}":
            raise ValueError(
                "judged event actor/time/action do not re-derive")
        # The verdict itself is re-derived, never trusted: check
        # skeleton + outcome from claim/evidence shape (M9).
        _rederive_verdict(claim, verdict)

    @staticmethod
    def _validate_step_claim(event: dict, state: dict,
                             step: dict) -> None:
        claim = event["claim"]
        if claim.get("claim_type") != step["claim_type"] \
                or list(claim.get("required_evidence") or []) != \
                list(step["required_evidence"]) \
                or claim["action"]["kind"] != "plan_step" \
                or claim["action"]["description"] != step["description"] \
                or claim["action"]["metadata"] != {
                    "plan_id": event["plan_id"], "step_id": step["id"]} \
                or claim.get("id") != (
                    f"{event['plan_id']}:{step['id']}:{event['seq']}") \
                or claim.get("statement") != (
                    f"plan {event['plan_id']} step {step['id']}: "
                    f"{step['description']}"):
            raise ValueError(
                "step claim does not commit to this plan step")
        if any(ref["kind"] == "plan_report"
               for ref in claim["evidence"]):
            raise ValueError(
                "plan_report is planner-internal completion evidence, "
                "never step evidence")

    @staticmethod
    def _validate_completion_claim(event: dict, state: dict,
                                   expected: dict) -> None:
        claim = event["claim"]
        blob = canonical(expected).encode("utf-8")
        if claim.get("claim_type") != COMPLETION_CLAIM_TYPE \
                or claim.get("required_evidence") != ["plan_report"] \
                or claim["action"]["kind"] != "plan_completion" \
                or claim["action"]["description"] != (
                    f"plan {event['plan_id']} completed: "
                    f"{state['plan']['goal']}") \
                or claim["action"]["metadata"] != {
                    "plan_id": event["plan_id"]} \
                or claim.get("id") != (
                    f"{event['plan_id']}:completion:{event['seq']}") \
                or claim.get("statement") != (
                    f"plan {event['plan_id']} is complete"):
            raise ValueError(
                "completion claim does not name this plan")
        evidence = claim["evidence"]
        if len(evidence) != 1 \
                or evidence[0]["kind"] != "plan_report" \
                or evidence[0]["id"] != f"plan:{event['plan_id']}:report" \
                or evidence[0]["source"] != "planner:derived-state" \
                or evidence[0]["captured_at"] != event["recorded_at"] \
                or evidence[0]["size_bytes"] != len(blob) \
                or evidence[0]["metadata"] != {} \
                or evidence[0]["sha256"] != sha256_hex(blob):
            raise ValueError(
                "completion evidence does not commit to the "
                "replayed report")
        # Outcome re-derived from the replayed report itself: the
        # report bytes are recorded, so this is exact, not shape
        # only. ACCEPTED completion over pending/failed steps is
        # semantically impossible and fails load.
        outcomes = [s["outcome"] for s in expected["steps"]]
        if all(o == "ACCEPTED" for o in outcomes):
            derived, content = "ACCEPTED", "pass"
        elif any(o == "REJECTED" for o in outcomes):
            derived, content = "REJECTED", "fail"
        else:
            derived, content = "NEEDS_EVIDENCE", "missing"
        checks = {c["name"]: c["status"]
                  for c in event["verdict"]["checks"]}
        if event["verdict"]["outcome"] != derived \
                or checks.get("content:plan_report") != content \
                or checks.get(
                    f"integrity:plan:{event['plan_id']}:report") \
                != "pass":
            raise ValueError(
                "completion outcome does not re-derive from the "
                "replayed plan state")

    @staticmethod
    def _step_status(state: dict, step_id: str) -> str:
        slot = state["steps"][step_id]
        if slot["outcome"] == "ACCEPTED":
            return "done"
        if slot["outcome"] == "REJECTED":
            return "failed"
        if slot["outcome"] == "NEEDS_EVIDENCE":
            return "blocked_on_evidence"
        step = next(s for s in state["plan"]["steps"]
                    if s["id"] == step_id)
        if all(Planner._step_status(state, dep) == "done"
               for dep in step["depends_on"]):
            return "ready"
        return "pending"

    @staticmethod
    def _plan_status(state: dict) -> str:
        statuses = [Planner._step_status(state, s["id"])
                    for s in state["plan"]["steps"]]
        if any(s == "failed" for s in statuses):
            return "failed"
        if all(s == "done" for s in statuses):
            return "completed"
        if any(s == "blocked_on_evidence" for s in statuses):
            return "blocked"
        if any(state["steps"][s["id"]]["attempts"]
               for s in state["plan"]["steps"]):
            return "in_progress"
        return "not_started"

    @staticmethod
    def _completion_report(state: dict) -> dict:
        steps = []
        for step in state["plan"]["steps"]:
            slot = state["steps"][step["id"]]
            outcome = slot["outcome"] or "PENDING"
            steps.append({"step_id": step["id"], "outcome": outcome,
                          "verdict_hash": slot["verdict_hash"]})
        return {"plan_id": state["plan"]["id"], "steps": steps}

    def _state(self, plan_id: str) -> dict:
        plans = self._replay(self._events)
        state = plans.get(plan_id)
        if state is None:
            raise ValueError(f"unknown plan: {plan_id!r}")
        return state

    def _append(self, event: dict, receipt: Receipt | None) -> None:
        if len(self._events) >= MAX_EVENTS:
            raise ValueError("plan store event cap reached")
        event["hash"] = _event_hash(event)
        if len(canonical(event).encode("utf-8")) > MAX_EVENT_BYTES:
            if receipt is not None:
                self._pop_receipt()
            raise ValueError("plan event exceeds size cap")
        # Single replay path: a live append must pass the same
        # semantic re-derivation as a loaded log, before it is
        # persisted, so live state can never diverge from replay.
        try:
            self._replay(self._events + [event])
        except BaseException:
            if receipt is not None:
                self._pop_receipt()
            raise
        self._events.append(event)
        try:
            self._save()
        except BaseException:
            self._events.pop()
            if receipt is not None:
                self._pop_receipt()
            raise

    def _next_event(self, kind: str, plan_id: str,
                    step_id: str | None, actor: str,
                    recorded_at: str) -> dict:
        seq = len(self._events) + 1
        return {"seq": seq, "id": f"evt-{seq:06d}", "kind": kind,
                "plan_id": plan_id, "step_id": step_id, "actor": actor,
                "recorded_at": recorded_at, "plan": None,
                "report": None, "claim": None, "verdict": None,
                "receipt": None,
                "prev_hash": self._events[-1]["hash"]
                if self._events else GENESIS,
                "hash": ""}

    # -- public API ----------------------------------------------------
    def create_plan(self, plan_id, goal, steps, *,
                    created_by="agent",
                    created_at: str | None = None,
                    supersedes: str | None = None,
                    **kwargs) -> PlanState:
        with self._lock, store_lock(self.path, label="plan"):
            self._refresh_from_disk()
            return self._create_plan_locked(
                plan_id, goal, steps, created_by=created_by,
                created_at=created_at, supersedes=supersedes,
                **kwargs)

    def _create_plan_locked(self, plan_id, goal, steps, *,
                            created_by="agent",
                            created_at: str | None = None,
                            supersedes: str | None = None,
                            **kwargs) -> PlanState:
        """Register a plan. History never mutates: revising a plan
        means creating a new plan that supersedes the old one."""
        if kwargs:
            raise ValueError(
                f"unexpected arguments {sorted(kwargs)}: plan status "
                "and progress are derived, never caller-supplied")
        if isinstance(steps, tuple):
            steps = list(steps)
        plan = validate_plan({
            "id": plan_id, "goal": goal, "created_by": created_by,
            "created_at": created_at or now_iso(),
            "supersedes": supersedes,
            "steps": [s.to_dict() if isinstance(s, Step) else s
                      for s in steps] if isinstance(steps, list)
            else steps})
        plans = self._replay(self._events)
        if plan["id"] in plans:
            raise ValueError(f"duplicate plan id: {plan['id']}")
        if plan["supersedes"] is not None \
                and plan["supersedes"] not in plans:
            raise ValueError(
                f"supersedes unknown plan: {plan['supersedes']}")
        event = self._next_event("plan_created", plan["id"], None,
                                 plan["created_by"], plan["created_at"])
        event["plan"] = plan
        self._append(event, None)
        return self.get_plan(plan["id"])

    def claim_step(self, plan_id, step_id, *, evidence=None,
                   evidence_data=None, actor: str | None = None,
                   claimed_at: str | None = None,
                   **kwargs) -> ClaimStepResult:
        with self._lock, store_lock(self.path, label="plan"):
            self._refresh_from_disk()
            return self._claim_step_locked(
                plan_id, step_id, evidence=evidence,
                evidence_data=evidence_data, actor=actor,
                claimed_at=claimed_at, **kwargs)

    def _claim_step_locked(self, plan_id, step_id, *,
                           evidence=None, evidence_data=None,
                           actor: str | None = None,
                           claimed_at: str | None = None,
                           **kwargs) -> ClaimStepResult:
        """File a step-completion claim through the gate.

        The caller supplies evidence, never a verdict, a status, or
        progress: the planner re-runs the gate itself, so a forged
        Verdict object cannot complete a step. Steps whose
        dependencies are not ACCEPTED, and done/failed steps, are
        refused before the gate (no event recorded)."""
        if kwargs:
            raise ValueError(
                f"unexpected arguments {sorted(kwargs)}: verdicts, "
                "status, and progress are derived by the gate/planner, "
                "never caller-supplied")
        _check_text("plan_id", plan_id)
        _check_text("step_id", step_id)
        claimed_at = claimed_at or now_iso()
        if not _is_iso_ts(claimed_at):
            raise ValueError("claimed_at must be an ISO timestamp")
        evidence = list(evidence) if evidence is not None else []
        if not all(isinstance(e, EvidenceRef) for e in evidence):
            raise ValueError("evidence must be EvidenceRef objects")
        if any(e.kind == "plan_report" for e in evidence):
            raise ValueError(
                "plan_report is planner-internal completion evidence, "
                "never step evidence")
        if evidence_data is not None and (
                not isinstance(evidence_data, dict) or not all(
                    isinstance(k, str)
                    and isinstance(v, (bytes, bytearray))
                    for k, v in evidence_data.items())):
            raise ValueError("evidence_data must map str -> bytes")
        state = self._state(plan_id)
        step = next((s for s in state["plan"]["steps"]
                     if s["id"] == step_id), None)
        if step is None:
            raise ValueError(f"unknown step {step_id!r} in {plan_id}")
        actor = _check_text("actor", actor or step["actor"])
        status = self._step_status(state, step_id)
        if status in ("done", "failed"):
            raise ValueError(
                f"step {step_id} is already {status}; "
                + ("a failed step blocks its dependents until the "
                   "plan is revised" if status == "failed"
                   else "done steps cannot be re-claimed"))
        unmet = [dep for dep in step["depends_on"]
                 if self._step_status(state, dep) != "done"]
        if unmet:
            raise ValueError(
                f"step {step_id} claimed before dependencies "
                f"ACCEPTED: {unmet}")
        seq = len(self._events) + 1
        claim = Claim(
            id=f"{plan_id}:{step_id}:{seq}",
            action=Action(
                id=f"act-{seq:06d}", actor=actor, kind="plan_step",
                description=step["description"],
                metadata={"plan_id": plan_id, "step_id": step_id}),
            claim_type=step["claim_type"],
            statement=f"plan {plan_id} step {step_id}: "
                      f"{step['description']}",
            required_evidence=tuple(step["required_evidence"]),
            evidence=evidence, created_at=claimed_at)
        verdict = evaluate(
            claim, evidence_data=evidence_data,
            known_types=STEP_CLAIM_TYPES + (COMPLETION_CLAIM_TYPE,),
            decided_at=claimed_at)
        receipt = self.ledger.append(verdict, recorded_at=claimed_at)
        event = self._next_event("step_claimed", plan_id, step_id,
                                 actor, claimed_at)
        event["claim"] = claim.to_dict()
        event["verdict"] = verdict.to_dict()
        event["receipt"] = receipt.to_dict()
        self._append(event, receipt)
        new_state = self._state(plan_id)
        return ClaimStepResult(
            plan_id=plan_id, step_id=step_id, outcome=verdict.outcome,
            step_status=self._step_status(new_state, step_id),
            plan_status=self._plan_status(new_state),
            verdict=verdict, receipt=receipt)

    def file_completion(self, plan_id, *, actor: str = "agent",
                        filed_at: str | None = None,
                        **kwargs) -> CompletionResult:
        with self._lock, store_lock(self.path, label="plan"):
            self._refresh_from_disk()
            return self._file_completion_locked(
                plan_id, actor=actor, filed_at=filed_at, **kwargs)

    def _file_completion_locked(self, plan_id, *,
                                actor: str = "agent",
                                filed_at: str | None = None,
                                **kwargs) -> CompletionResult:
        """File plan completion as a claim through the gate.

        The plan_report evidence is built from derived state, never
        supplied by the caller: ACCEPTED only when every step is
        ACCEPTED, NEEDS_EVIDENCE while steps are outstanding,
        REJECTED if any step failed."""
        if kwargs:
            raise ValueError(
                f"unexpected arguments {sorted(kwargs)}: the "
                "completion report is derived from plan state, never "
                "caller-supplied")
        _check_text("plan_id", plan_id)
        actor = _check_text("actor", actor)
        filed_at = filed_at or now_iso()
        if not _is_iso_ts(filed_at):
            raise ValueError("filed_at must be an ISO timestamp")
        state = self._state(plan_id)
        if state["completion_filed"]:
            raise ValueError(
                f"plan {plan_id} completion already filed ACCEPTED")
        report = self._completion_report(state)
        blob = canonical(report).encode("utf-8")
        seq = len(self._events) + 1
        claim = Claim(
            id=f"{plan_id}:completion:{seq}",
            action=Action(
                id=f"act-{seq:06d}", actor=actor,
                kind="plan_completion",
                description=f"plan {plan_id} completed: "
                            f"{state['plan']['goal']}",
                metadata={"plan_id": plan_id}),
            claim_type=COMPLETION_CLAIM_TYPE,
            statement=f"plan {plan_id} is complete",
            required_evidence=("plan_report",),
            evidence=[EvidenceRef.from_bytes(
                id=f"plan:{plan_id}:report", kind="plan_report",
                source="planner:derived-state", data=blob,
                captured_at=filed_at)],
            created_at=filed_at)
        verdict = evaluate(
            claim, evidence_data={claim.evidence[0].id: blob},
            known_types=STEP_CLAIM_TYPES + (COMPLETION_CLAIM_TYPE,),
            decided_at=filed_at)
        receipt = self.ledger.append(verdict, recorded_at=filed_at)
        event = self._next_event("completion_filed", plan_id, None,
                                 actor, filed_at)
        event["report"] = report
        event["claim"] = claim.to_dict()
        event["verdict"] = verdict.to_dict()
        event["receipt"] = receipt.to_dict()
        self._append(event, receipt)
        return CompletionResult(
            plan_id=plan_id, outcome=verdict.outcome,
            plan_status=self._plan_status(self._state(plan_id)),
            verdict=verdict, receipt=receipt, report=report)

    def get_plan(self, plan_id: str) -> PlanState:
        if not isinstance(plan_id, str):
            raise ValueError("plan_id must be a string")
        state = self._state(plan_id)
        plan = state["plan"]
        steps = tuple(
            StepState(
                id=s["id"], description=s["description"],
                claim_type=s["claim_type"],
                required_evidence=tuple(s["required_evidence"]),
                depends_on=tuple(s["depends_on"]), actor=s["actor"],
                status=self._step_status(state, s["id"]),
                attempts=state["steps"][s["id"]]["attempts"],
                verdict_outcome=state["steps"][s["id"]]["outcome"],
                verdict_hash=state["steps"][s["id"]]["verdict_hash"],
                receipt_hash=state["steps"][s["id"]]["receipt_hash"])
            for s in plan["steps"])
        return PlanState(
            id=plan["id"], goal=plan["goal"],
            status=self._plan_status(state), steps=steps,
            created_by=plan["created_by"],
            created_at=plan["created_at"],
            supersedes=plan["supersedes"],
            completion_filed=state["completion_filed"])

    def list_plans(self) -> list[PlanState]:
        plans = self._replay(self._events)
        return [self.get_plan(pid) for pid in plans]

    def audit_trail(self) -> list[dict]:
        """Every event with full claim/verdict/receipt provenance.
        Copies, so callers cannot mutate store state."""
        return json.loads(json.dumps(self._events))
