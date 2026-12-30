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
replayed state) fails load instead of verifying.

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
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .gate import (RECOGNISED_EVIDENCE_KINDS, evaluate, strict_json)
from .ledger import ReceiptLedger
from .schema import (GENESIS, Action, Claim, EvidenceRef, Outcome,
                     Receipt, Verdict, canonical, now_iso, sha256_hex)
from .self_improve import _atomic_write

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
        self.ledger.receipts = [
            Receipt(seq=e["receipt"]["seq"],
                    claim_id=e["receipt"]["claim_id"],
                    outcome=e["receipt"]["outcome"],
                    verdict_hash=e["receipt"]["verdict_hash"],
                    prev_hash=e["receipt"]["prev_hash"],
                    recorded_at=e["receipt"]["recorded_at"],
                    hash=e["receipt"]["hash"])
            for e in events if e["receipt"] is not None]

    def _save(self) -> None:
        if self.path is None:
            return
        self._guard_path()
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
                expected = self._completion_report(state)
                if event["report"] != expected:
                    raise ValueError(
                        "completion report does not match replayed "
                        "plan state")
                claim = event["claim"]
                meta = (claim.get("action") or {}).get("metadata") or {}
                if claim.get("claim_type") != COMPLETION_CLAIM_TYPE \
                        or meta.get("plan_id") != event["plan_id"]:
                    raise ValueError(
                        "completion claim does not name this plan")
                evidence = claim.get("evidence") or []
                if len(evidence) != 1 \
                        or evidence[0].get("kind") != "plan_report" \
                        or evidence[0].get("sha256") != sha256_hex(
                            canonical(expected)):
                    raise ValueError(
                        "completion evidence does not commit to the "
                        "replayed report")
                if event["verdict"]["outcome"] == "ACCEPTED":
                    if state["completion_filed"]:
                        raise ValueError(
                            "duplicate ACCEPTED completion filing")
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
        checks = verdict.get("checks")
        if not isinstance(checks, list) or not checks or not all(
                isinstance(c, dict)
                and c.get("status") in ("pass", "fail", "missing")
                for c in checks):
            raise ValueError("verdict checks are malformed")
        statuses = [c["status"] for c in checks]
        if outcome == "ACCEPTED" and any(s != "pass" for s in statuses):
            raise ValueError("ACCEPTED verdict with non-pass checks")
        if outcome == "REJECTED" and "fail" not in statuses:
            raise ValueError("REJECTED verdict without a fail check")
        if outcome == "NEEDS_EVIDENCE" and (
                "missing" not in statuses or "fail" in statuses):
            raise ValueError("NEEDS_EVIDENCE verdict is inconsistent")

    @staticmethod
    def _validate_step_claim(event: dict, state: dict,
                             step: dict) -> None:
        claim = event["claim"]
        meta = (claim.get("action") or {}).get("metadata") or {}
        if claim.get("claim_type") != step["claim_type"] \
                or list(claim.get("required_evidence") or []) != \
                list(step["required_evidence"]) \
                or meta.get("plan_id") != event["plan_id"] \
                or meta.get("step_id") != step["id"]:
            raise ValueError(
                "step claim does not commit to this plan step")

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
            raise ValueError("plan event exceeds size cap")
        self._events.append(event)
        try:
            self._save()
        except BaseException:
            self._events.pop()
            if receipt is not None:
                self.ledger.receipts.pop()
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
    def create_plan(self, plan_id, goal, steps, *, created_by="agent",
                    created_at: str | None = None,
                    supersedes: str | None = None, **kwargs) -> PlanState:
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
