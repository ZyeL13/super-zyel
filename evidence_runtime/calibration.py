"""Confidence calibration: stated confidence vs recorded outcomes.

Metacognition embryo (ARCHITECTURE.md): the runtime already derives
confidence for semantic facts and refuses caller-supplied scores.
This store closes the loop the other way: predictions are recorded
with their stated confidence BEFORE the outcome is known, outcomes
are resolved only through the fail-closed gate (a
``forecast_outcome`` claim with recognised evidence, re-hashed and
content-validated), and calibration -- Brier score, reliability
bins, expected calibration error -- is derived from the recorded
pairs. Nobody injects a score: caller-supplied brier/ece/outcome
verdicts are refused, unresolved predictions are excluded and
counted, duplicate resolution is refused, and resolution cannot
predate the prediction.

Minimum-n honesty: below ``MIN_RESOLVED`` resolved predictions the
report status is INSUFFICIENT with counts only -- no Brier, no ECE,
no calibration claim from a handful of outcomes. ``min_resolved``
can only raise that floor, never lower it. Withholding only the
below-floor cell is NOT enough (audit 8900ae7 N1): 20 alice + 1 bob
with alice and overall scores released recovers bob's Brier exactly
by differencing, and the same algebra works across by_source,
by_kind, bins, and overall in combination. So release is
floor-safe as a whole: if ANY non-empty cell of ANY released
partition (by_source, by_kind, reliability bins) -- or of any
INTERSECTION of those partitions (source x kind x bin, audit
741b33f B1: every marginal can clear the floor while an
alice x verdict intersection holds a single outcome whose Brier
the marginals jointly recover exactly) -- is below the floor,
ALL score aggregates are withheld -- overall Brier/ECE,
every subgroup score (above-floor groups included, they are the
differencing complement), per-bin mean/observed/gap, and suggested
confidences -- counts only, status SUPPRESSED_DIFFERENCING_RISK,
labelled ``suppressed_differencing_risk``. Scores release only
when every non-empty cell in every partition is at or above the
floor (empty bins carry no outcomes and do not trigger
suppression). The per-bin observed frequency is reported as a
labelled suggestion (``suggestion_not_applied``) only on such a
full release; it is never auto-applied to fact confidence or
anywhere else. Adjusting confidence is an operator decision,
recorded elsewhere if taken.

Integration: a semantic fact's derived confidence can be registered
as a prediction (opt-in) only through
``register_fact_prediction(fact, memory)``, which binds to a real
``MemoryFact`` verified against that ``SemanticMemory`` (same id,
triple, source, derived confidence, status); duck-typed or
tampered facts are refused, as are superseded/contested/unverified
facts (already decided, or confidence is a cap rather than a
belief). Registration time is the prediction's creation time --
never backdated to the fact's ``asserted_at``, which is recorded
separately as ``fact_asserted_at``. Confidence is bound as-of
creation time (audit 8900ae7 N2): an explicit ``created_at``
before the fact's latest confidence-affecting event (assertion or
any corroboration recorded in that memory) is refused, so a
confidence earned by later corroboration cannot be recorded as if
held earlier; a future ``created_at`` is refused too. Registration
also records the fact's assertion ``record_hash`` as
``fact_record_hash``, and ``resolve_fact_prediction`` verifies it
(audit 8900ae7 N3): a foreign memory reusing the same fact id,
triple, and source but holding a different assertion record
refuses, while legitimate trusted -> superseded/contested
transitions of the SAME assertion record in the same memory still
resolve/refuse by status. Fact predictions resolve only through
``resolve_fact_prediction`` (superseded -> false, trusted -> true,
contested refuses); the generic ``resolve()`` refuses kind=fact
so the contested guard cannot be bypassed. Plan-step forecasts
register the same way by reference. Pre-binding logs (no
``fact_record_hash``) still load, but their fact predictions are
unbound and ``resolve_fact_prediction`` refuses them fail-closed
rather than resolving against an unverifiable memory.

Honest limits: calibration measures stated confidence against
RECORDED outcomes. Outcome evidence carries the same disclosed H4
producer-authenticity gap as all evidence here (fabricated but
well-formed evidence passes the schema), the prediction statement
and source are attestations, and a forecaster who only registers
easy predictions calibrates beautifully on a biased sample -- the
store cannot detect selection bias in what was never recorded.
Without an externally stored anchor a full log rewrite is
undetectable from the file alone. Fact binding is to the assertion
record hash: a byte-identical copy of that record (a fork of the
same memory history) is the same record and cannot be told apart
from the original memory by the hash alone -- divergent later
history on an identical prefix is indistinguishable from the same
memory having taken that path. Explicit timestamps remain caller
attestations (no wall-clock anchor), bounded by the as-of/future
refusals above and, at fact resolution (audit 741b33f B3), by
the determining event: ``resolved_at`` before the supersede/
corroboration that decided the outcome, or in the future for
any kind, refuses. Differencing safety is per report:
two released reports taken at different times can still be
differenced against each other (resolved counts only grow, so a
cell cannot fall below the floor between reports at the same
floor, but a single new outcome between two released aggregates
is visible in the delta, as with any aggregate release).
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ._eventlog import EventLog, check_chain_record
from .gate import (ANY_EVIDENCE_CLAIM_TYPES,
                   CANONICAL_REQUIRED_EVIDENCE, DEFAULT_CLAIM_TYPES,
                   evaluate, recognised_kinds_for)
from .ledger import ReceiptLedger
from .memory import MemoryFact, SemanticMemory
from .schema import (GENESIS, Action, Claim, EvidenceRef, Outcome,
                     Receipt, canonical, now_iso, sha256_hex)

CLAIM_TYPE = "forecast_outcome"
PREDICTION_KINDS = ("fact", "verdict", "forecast", "plan_step")
MIN_RESOLVED = 20
BIN_COUNT = 10
MAX_FIELD_CHARS = 512
MAX_STATEMENT_CHARS = 1_024
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_RECORD_KEYS = {"seq", "event", "at", "prediction_id", "prediction",
                "outcome", "claim", "verdict", "receipt",
                "prev_hash", "hash"}
_PREDICTION_KEYS = {"id", "statement", "confidence", "source",
                    "kind", "ref_id", "created_at",
                    "fact_asserted_at", "fact_record_hash"}
# Pre-binding logs carry no fact_asserted_at and/or no
# fact_record_hash (N3); they still load (normalised to None)
# rather than failing on old history. An unbound fact prediction
# (fact_record_hash None) loads but refuses to resolve.
_LEGACY_PREDICTION_KEY_SETS = (
    _PREDICTION_KEYS - {"fact_asserted_at"},
    _PREDICTION_KEYS - {"fact_record_hash"},
    _PREDICTION_KEYS - {"fact_asserted_at", "fact_record_hash"})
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
_METADATA_KEYS = {"prediction_id", "outcome", "source"}
_CONTENT_MISSING_KINDS = {"witness_report"}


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


def _check_confidence(value) -> float:
    if type(value) is bool or not isinstance(value, (int, float)):
        raise ValueError("confidence must be a number in (0, 1)")
    value = float(value)
    if not math.isfinite(value) or not (0.0 < value < 1.0):
        raise ValueError(
            "confidence must be in (0, 1) exclusive; 0 and 1 are "
            "certainty claims this store does not record")
    return value


def _normalise_ref(ref_id: str) -> str:
    """Reference dedupe key: strip + casefold, so alias spellings
    of one reference cannot double-count a prediction (S2-7)."""
    return ref_id.strip().casefold()


def _validate_prediction(prediction) -> None:
    if not isinstance(prediction, dict) \
            or set(prediction) not in ((_PREDICTION_KEYS,)
                                       + _LEGACY_PREDICTION_KEY_SETS):
        raise ValueError(
            f"prediction must have exactly {sorted(_PREDICTION_KEYS)}")
    if not isinstance(prediction["id"], str) \
            or not re.match(r"^pred-\d{6}$", prediction["id"]):
        raise ValueError("prediction id is malformed")
    _check_text("statement", prediction["statement"],
                MAX_STATEMENT_CHARS)
    _check_confidence(prediction["confidence"])
    if type(prediction["confidence"]) is not float:
        raise ValueError("recorded confidence must be a float")
    _check_text("source", prediction["source"])
    if prediction["kind"] not in PREDICTION_KINDS:
        raise ValueError(
            f"unknown prediction kind: {prediction['kind']!r}")
    if prediction["ref_id"] is not None:
        _check_text("ref_id", prediction["ref_id"])
    if not _is_iso_ts(prediction["created_at"]):
        raise ValueError("prediction created_at must be ISO")
    fact_asserted_at = prediction.get("fact_asserted_at")
    if fact_asserted_at is not None:
        if prediction["kind"] != "fact" \
                or not _is_iso_ts(fact_asserted_at):
            raise ValueError(
                "fact_asserted_at is fact-kind only and must be ISO")
        if datetime.fromisoformat(fact_asserted_at) \
                > datetime.fromisoformat(prediction["created_at"]):
            raise ValueError(
                "fact prediction created before the fact was "
                "asserted")
    fact_record_hash = prediction.get("fact_record_hash")
    if fact_record_hash is not None:
        if prediction["kind"] != "fact" \
                or not isinstance(fact_record_hash, str) \
                or not _HASH_RE.match(fact_record_hash):
            raise ValueError(
                "fact_record_hash is fact-kind only and must be "
                "sha256 hex")


def _rederive_verdict(claim: dict, verdict: dict) -> None:
    """Re-derive gate check skeleton/outcome for forecast_outcome
    (any-recognised-kind bar), mirroring gate.evaluate. ACCEPTED
    requires non-empty recognised evidence with well-formed hash
    commitments; plan_report earns no credit here."""
    recognised = recognised_kinds_for(CLAIM_TYPE)
    evidence = claim["evidence"]
    present = {ref["kind"] for ref in evidence}
    required = list(CANONICAL_REQUIRED_EVIDENCE[CLAIM_TYPE])
    skeleton: list[tuple[str, frozenset]] = []
    for kind in claim["required_evidence"]:
        if kind not in recognised:
            skeleton.append((f"required_evidence:{kind}",
                             frozenset({"fail"})))
        elif kind not in required:
            required.append(kind)
    for kind in required:
        skeleton.append((f"evidence:{kind}", frozenset(
            {"pass"} if kind in present else {"missing"})))
    if CLAIM_TYPE in ANY_EVIDENCE_CLAIM_TYPES and not required:
        skeleton.append(("evidence:any", frozenset(
            {"pass"} if present & recognised else {"missing"})))
    outcome = verdict.get("outcome")
    if outcome == "ACCEPTED":
        if not evidence:
            raise ValueError(
                "ACCEPTED outcome with no evidence: resolution "
                "requires recognised evidence")
        for ref in evidence:
            if ref["kind"] not in recognised:
                raise ValueError(
                    "ACCEPTED outcome carries unrecognised evidence "
                    f"kind {ref['kind']!r}")
            if not _HASH_RE.match(ref["sha256"]) \
                    or ref["size_bytes"] <= 0:
                raise ValueError(
                    "ACCEPTED outcome evidence has a malformed hash "
                    "commitment or zero size")
        if len({ref["id"] for ref in evidence}) != len(evidence):
            raise ValueError(
                "ACCEPTED outcome carries duplicate evidence ids")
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
                "verdict checks do not re-derive from the claim: "
                f"expected {name} in {sorted(allowed)} at check {idx}")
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
        if ref["kind"] not in recognised \
                or not _HASH_RE.match(ref["sha256"]):
            allowed = frozenset({"fail"})
        elif ref["size_bytes"] == 0:
            allowed = frozenset({"missing", "fail"})
        else:
            allowed = frozenset({"pass", "missing", "fail"})
        status = take(f"integrity:{ref['id']}", allowed)
        if status == "pass":
            take(f"content:{ref['kind']}", frozenset(
                {"pass", "fail", "missing"}
                if ref["kind"] in _CONTENT_MISSING_KINDS
                else {"pass", "fail"}))
    if idx != len(checks):
        raise ValueError(
            "verdict carries checks the gate would not produce")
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
            f"verdict outcome {outcome!r} does not re-derive "
            f"({derived!r})")
    if verdict.get("evidence_refs") != [ref["id"] for ref in evidence]:
        raise ValueError("verdict evidence_refs do not name the claim "
                         "evidence")
    if verdict.get("rationale") != f"{CLAIM_TYPE}: {why}":
        raise ValueError("verdict rationale does not re-derive")


def _validate_resolution_record(record: dict, prediction: dict) -> None:
    claim, verdict, receipt = (record["claim"], record["verdict"],
                               record["receipt"])
    if not all(isinstance(x, dict) for x in (claim, verdict, receipt)):
        raise ValueError("calibration claim/verdict/receipt must be "
                         "objects")
    if set(claim) != _CLAIM_KEYS or set(verdict) != _VERDICT_KEYS \
            or set(receipt) != _RECEIPT_KEYS:
        raise ValueError("calibration claim/verdict/receipt shape")
    if not isinstance(claim["action"], dict) \
            or set(claim["action"]) != _ACTION_KEYS \
            or not isinstance(claim["evidence"], list) \
            or not isinstance(claim["required_evidence"], list):
        raise ValueError("calibration claim is malformed")
    for ref in claim["evidence"]:
        if not isinstance(ref, dict) or set(ref) != _EVIDENCE_KEYS \
                or not all(isinstance(ref[f], str) for f in
                           ("id", "kind", "source", "sha256",
                            "captured_at")) \
                or type(ref["size_bytes"]) is not int \
                or ref["size_bytes"] < 0 \
                or not isinstance(ref["metadata"], dict):
            raise ValueError("evidence ref is malformed")
    seq = record["seq"]
    pid = record["prediction_id"]
    if claim["id"] != f"{pid}-outcome-{seq:06d}" \
            or claim["claim_type"] != CLAIM_TYPE \
            or claim["required_evidence"] != [] \
            or claim["created_at"] != record["at"] \
            or verdict.get("decided_at") != record["at"] \
            or receipt.get("recorded_at") != record["at"]:
        raise ValueError("calibration claim does not name this record")
    meta = claim["action"]["metadata"]
    if set(meta) != _METADATA_KEYS \
            or meta.get("prediction_id") != pid \
            or meta.get("outcome") is not record["outcome"] \
            or not isinstance(meta.get("source"), str) \
            or claim["action"]["actor"] != meta["source"] \
            or claim["action"]["id"] != f"act-{seq:06d}" \
            or claim["action"]["kind"] != "resolve_prediction" \
            or claim["action"]["description"] != (
                f"prediction {pid} resolved "
                f"{str(record['outcome']).lower()}") \
            or claim["statement"] != (
                f"prediction {pid} ({prediction['statement']}) "
                f"resolved {str(record['outcome']).lower()}"):
        raise ValueError(
            "calibration claim does not commit to this resolution")
    body = {k: v for k, v in claim.items() if k != "created_at"}
    if sha256_hex(canonical(body)) != verdict.get("claim_hash"):
        raise ValueError("verdict claim_hash does not recompute")
    vbody = {k: v for k, v in verdict.items() if k != "decided_at"}
    if sha256_hex(canonical(vbody)) != receipt.get("verdict_hash"):
        raise ValueError("receipt verdict_hash does not recompute")
    outcome = verdict.get("outcome")
    if outcome not in {o.value for o in Outcome} \
            or receipt.get("outcome") != outcome \
            or receipt.get("claim_id") != claim["id"] \
            or verdict.get("claim_id") != claim["id"] \
            or type(receipt.get("seq")) is not int \
            or receipt.get("seq") < 1:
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
    if any(ref["kind"] == "plan_report" for ref in claim["evidence"]):
        raise ValueError(
            "plan_report is planner-internal, never outcome evidence")
    _rederive_verdict(claim, verdict)


@dataclass(frozen=True)
class Prediction:
    id: str
    statement: str
    confidence: float
    source: str
    kind: str
    ref_id: str | None
    created_at: str
    status: str  # unresolved | resolved
    outcome: bool | None
    resolved_at: str | None
    record_seq: int
    record_hash: str
    # Fact predictions only: when the fact was asserted, recorded
    # separately from (never as) the registration/creation time.
    fact_asserted_at: str | None = None
    # Fact predictions only (N3): assertion record hash of the
    # bound fact, verified again at resolution. None on legacy
    # pre-binding records, which refuse to resolve.
    fact_record_hash: str | None = None

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in (
            "id", "statement", "confidence", "source", "kind",
            "ref_id", "created_at", "status", "outcome",
            "resolved_at", "record_seq", "record_hash",
            "fact_asserted_at", "fact_record_hash")}


@dataclass
class ResolveResult:
    prediction_id: str
    outcome: bool
    verdict: object  # gate Verdict
    status: str  # resolved | unresolved (attempt not accepted)


SUPPRESSED_DIFFERENCING_RISK = "suppressed_differencing_risk"


@dataclass(frozen=True)
class CalibrationReport:
    # CALIBRATED (scores released) | INSUFFICIENT (below floor) |
    # SUPPRESSED_DIFFERENCING_RISK (N1: enough outcomes overall,
    # but a below-floor partition cell makes every score aggregate
    # a differencing complement, so counts only).
    status: str
    resolved: int
    unresolved: int
    attempts: int
    min_resolved: int
    brier: float | None
    ece: float | None
    bins: tuple
    by_source: dict
    by_kind: dict
    suggestion: dict | None  # labelled suggestion_not_applied
    # SUPPRESSED_DIFFERENCING_RISK label when scores are withheld
    # for differencing safety, else None.
    suppression: str | None = None

    def to_dict(self) -> dict:
        return {
            "status": self.status, "resolved": self.resolved,
            "unresolved": self.unresolved, "attempts": self.attempts,
            "min_resolved": self.min_resolved, "brier": self.brier,
            "ece": self.ece, "bins": [dict(b) for b in self.bins],
            "by_source": self.by_source, "by_kind": self.by_kind,
            "suggestion": self.suggestion,
            "suppression": self.suppression,
        }


def _metrics(pairs: list[tuple[float, bool]]) -> tuple[float, float, list]:
    """Brier, ECE, reliability bins from (confidence, outcome)."""
    n = len(pairs)
    brier = sum((c - (1.0 if o else 0.0)) ** 2 for c, o in pairs) / n
    bins = []
    ece = 0.0
    for i in range(BIN_COUNT):
        lo, hi = i / BIN_COUNT, (i + 1) / BIN_COUNT
        members = [(c, o) for c, o in pairs
                   if lo <= c < hi or (i == BIN_COUNT - 1 and c == hi)]
        if members:
            mean_pred = sum(c for c, _ in members) / len(members)
            observed = sum(1 for _, o in members if o) / len(members)
            gap = abs(mean_pred - observed)
            ece += len(members) / n * gap
        else:
            mean_pred = observed = gap = None
        bins.append({"lo": lo, "hi": hi, "count": len(members),
                     "mean_predicted": mean_pred,
                     "observed_frequency": observed, "gap": gap})
    return round(brier, 6), round(ece, 6), bins


class CalibrationStore:
    """Predictions + gate-resolved outcomes, hash-chained."""

    def __init__(self, path: str | Path | None = None):
        self.ledger = ReceiptLedger()
        self._log = EventLog(path, label="calibration",
                             replay=self._replay)
        self.ledger.receipts = [
            Receipt(seq=r["receipt"]["seq"],
                    claim_id=r["receipt"]["claim_id"],
                    outcome=r["receipt"]["outcome"],
                    verdict_hash=r["receipt"]["verdict_hash"],
                    prev_hash=r["receipt"]["prev_hash"],
                    recorded_at=r["receipt"]["recorded_at"],
                    hash=r["receipt"]["hash"])
            for r in self._log.records if r["receipt"] is not None]

    # -- replay ----------------------------------------------------------
    def _replay(self, records: list[dict]) -> dict[str, dict]:
        predictions: dict[str, dict] = {}
        prev = GENESIS
        receipt_prev = GENESIS
        prev_at: datetime | None = None
        pred_count = 0
        seen_refs: set[tuple] = set()
        attempts = 0
        receipt_count = 0
        for i, record in enumerate(records, start=1):
            check_chain_record(record, i, prev, _RECORD_KEYS,
                               "calibration")
            prev = record["hash"]
            if not _is_iso_ts(record["at"]):
                raise ValueError("calibration event at must be ISO")
            at = datetime.fromisoformat(record["at"])
            if prev_at is not None and at < prev_at:
                raise ValueError(
                    "calibration timestamps must be non-decreasing")
            prev_at = at
            event = record["event"]
            if event == "prediction":
                pred_count += 1
                if record["prediction_id"] != f"pred-{pred_count:06d}":
                    raise ValueError(
                        "prediction id does not re-derive from order")
                if any(record[k] is not None for k in
                       ("outcome", "claim", "verdict", "receipt")):
                    raise ValueError(
                        "prediction record carries resolution fields")
                _validate_prediction(record["prediction"])
                prediction = dict(record["prediction"])
                prediction.setdefault("fact_asserted_at", None)
                prediction.setdefault("fact_record_hash", None)
                if prediction["id"] != record["prediction_id"] \
                        or prediction["created_at"] != record["at"]:
                    raise ValueError(
                        "prediction record does not bind its prediction")
                if prediction["ref_id"] is not None:
                    # One reference, one prediction: normalised
                    # (strip+casefold) and across kinds, so alias
                    # or kind-switched refs cannot double-count.
                    key = _normalise_ref(prediction["ref_id"])
                    if key in seen_refs:
                        raise ValueError(
                            f"duplicate prediction for ref "
                            f"{prediction['ref_id']!r}: one "
                            "reference, one prediction, no double count")
                    seen_refs.add(key)
                predictions[prediction["id"]] = {
                    "prediction": prediction, "outcome": None,
                    "resolved_at": None, "seq": i,
                    "hash": record["hash"]}
                continue
            if event not in ("resolution", "resolution_attempt"):
                raise ValueError(f"unknown calibration event: {event!r}")
            state = predictions.get(record["prediction_id"]) \
                if isinstance(record["prediction_id"], str) else None
            if state is None:
                raise ValueError(
                    "resolution names unknown prediction "
                    f"{record['prediction_id']!r}")
            if state["outcome"] is not None:
                raise ValueError(
                    "duplicate resolution: prediction already resolved")
            if type(record["outcome"]) is not bool:
                raise ValueError("resolution outcome must be a bool")
            if record["prediction"] is not None:
                raise ValueError(
                    "resolution record carries a prediction")
            if at < datetime.fromisoformat(
                    state["prediction"]["created_at"]):
                raise ValueError(
                    "resolution predates the prediction")
            _validate_resolution_record(record, state["prediction"])
            receipt_count += 1
            if record["receipt"]["seq"] != receipt_count:
                raise ValueError(
                    "calibration receipt seq is not contiguous")
            if record["receipt"]["prev_hash"] != receipt_prev:
                raise ValueError(
                    "calibration receipt chain linkage broken")
            receipt_prev = record["receipt"]["hash"]
            accepted = record["verdict"]["outcome"] == "ACCEPTED"
            if event == "resolution" and not accepted:
                raise ValueError(
                    "resolution event without an ACCEPTED verdict")
            if event == "resolution_attempt" and accepted:
                raise ValueError(
                    "ACCEPTED outcome recorded as a mere attempt")
            if accepted:
                state["outcome"] = record["outcome"]
                state["resolved_at"] = record["at"]
            else:
                attempts += 1
        return {"predictions": predictions, "attempts": attempts}

    def _state(self) -> dict:
        return self._replay(self._log.records)

    # -- recording ---------------------------------------------------------
    def register_prediction(self, statement, confidence, *, source,
                            kind: str = "forecast",
                            ref_id: str | None = None,
                            created_at: str | None = None,
                            **kwargs) -> Prediction:
        """Record a prediction with its stated confidence, before
        the outcome is known. Scores are never accepted here, and
        kind="fact" is refused: fact predictions bind to semantic
        memory through register_fact_prediction, never to a
        caller-asserted confidence/ref."""
        if kind == "fact":
            raise ValueError(
                "kind='fact' predictions must register through "
                "register_fact_prediction(fact, memory), bound to "
                "a verified semantic fact")
        return self._register(
            statement, confidence, source=source, kind=kind,
            ref_id=ref_id, created_at=created_at,
            fact_asserted_at=None, fact_record_hash=None, **kwargs)

    def _register(self, statement, confidence, *, source, kind,
                  ref_id, created_at, fact_asserted_at,
                  fact_record_hash, **kwargs) -> Prediction:
        if kwargs:
            raise ValueError(
                f"unexpected arguments {sorted(kwargs)}: calibration "
                "scores are derived from recorded outcomes, never "
                "caller-supplied")
        statement = _check_text("statement", statement,
                                MAX_STATEMENT_CHARS)
        confidence = _check_confidence(confidence)
        source = _check_text("source", source)
        if kind not in PREDICTION_KINDS:
            raise ValueError(f"unknown prediction kind: {kind!r}")
        if ref_id is not None:
            ref_id = _check_text("ref_id", ref_id)
        created_at = created_at or now_iso()
        if not _is_iso_ts(created_at):
            raise ValueError("created_at must be an ISO timestamp")
        if datetime.fromisoformat(created_at) \
                > datetime.fromisoformat(now_iso()):
            raise ValueError(
                "created_at is in the future: a prediction "
                "cannot be recorded as created at a time that "
                "has not happened (and a future-dated record "
                "would wedge the log's non-decreasing "
                "timestamps)")
        state = self._state()
        if ref_id is not None and any(
                s["prediction"]["ref_id"] is not None
                and _normalise_ref(s["prediction"]["ref_id"])
                == _normalise_ref(ref_id)
                for s in state["predictions"].values()):
            raise ValueError(
                f"duplicate prediction for ref {ref_id!r}: one "
                "reference, one prediction (alias/kind variants "
                "included)")
        pred_count = sum(1 for r in self._log.records
                         if r["event"] == "prediction") + 1
        prediction = {
            "id": f"pred-{pred_count:06d}", "statement": statement,
            "confidence": confidence, "source": source, "kind": kind,
            "ref_id": ref_id, "created_at": created_at,
            "fact_asserted_at": fact_asserted_at,
            "fact_record_hash": fact_record_hash}
        self._log.append({
            "event": "prediction", "at": created_at,
            "prediction_id": prediction["id"],
            "prediction": prediction, "outcome": None,
            "claim": None, "verdict": None, "receipt": None})
        return self.get(prediction["id"])

    def register_fact_prediction(self, fact, memory=None, *,
                                 created_at: str | None = None,
                                 **kwargs) -> Prediction:
        """Opt-in integration, bound (S2-6/S2-7): a semantic fact's
        DERIVED confidence becomes the stated confidence of a
        prediction that the fact holds.

        ``fact`` must be exactly a MemoryFact and ``memory`` the
        SemanticMemory it lives in; the fact is re-read from
        memory and id/triple/source/confidence/status/asserted_at
        must match the stored fact, so duck-typed, fabricated, or
        tampered facts refuse. Only trusted facts register:
        superseded (outcome already decided), contested
        (confidence is a 0.40 cap, not a belief, and resolution
        would refuse), and unverified facts all refuse.

        Creation time is registration time (default now), never
        backdated to ``fact.asserted_at`` -- that is recorded
        separately as ``fact_asserted_at``. Confidence is bound
        as-of creation (N2): an explicit ``created_at`` before the
        fact's latest confidence-affecting event in this memory
        (assertion, or any corroboration -- including
        corroborate-while-superseding records naming this fact)
        is refused, because the recorded confidence is the
        CURRENT derived value and backdating it would claim it
        was held before it was earned. A future ``created_at``
        is refused likewise. The assertion ``record_hash`` is
        recorded as ``fact_record_hash`` for resolve-time binding
        (N3). Explicit timestamps otherwise remain caller
        attestations, as everywhere in this runtime (no
        wall-clock anchor beyond the future refusal)."""
        if kwargs:
            raise ValueError(f"unexpected arguments {sorted(kwargs)}")
        if type(fact) is not MemoryFact:
            raise ValueError(
                "fact prediction requires a real MemoryFact from "
                "semantic memory, not a duck-typed object")
        if type(memory) is not SemanticMemory:
            raise ValueError(
                "register_fact_prediction requires the "
                "SemanticMemory the fact lives in: "
                "register_fact_prediction(fact, memory)")
        stored = memory.get(fact.id)
        if stored is None:
            raise ValueError(
                f"fact {fact.id!r} not in semantic memory; "
                "refusing an unbound fact prediction")
        if (stored.subject, stored.predicate, stored.source,
                stored.status, stored.asserted_at,
                stored.record_hash) != (
                fact.subject, fact.predicate, fact.source,
                fact.status, fact.asserted_at, fact.record_hash) \
                or canonical(stored.value) != canonical(fact.value) \
                or stored.confidence != fact.confidence:
            raise ValueError(
                "fact does not match the fact stored in semantic "
                "memory (triple/source/confidence/status differ); "
                "refusing a tampered fact prediction")
        if stored.status != "trusted":
            raise ValueError(
                f"fact is {stored.status}: only trusted facts "
                "register as predictions (superseded is already "
                "decided, contested confidence is a cap, "
                "unverified earned nothing)")
        created_at = created_at or now_iso()
        if not _is_iso_ts(created_at):
            raise ValueError("created_at must be an ISO timestamp")
        created_dt = datetime.fromisoformat(created_at)
        if created_dt < datetime.fromisoformat(stored.asserted_at):
            raise ValueError(
                "fact prediction cannot be created before the "
                "fact was asserted")
        # N2: confidence as-of creation. The derived confidence
        # being recorded includes every corroboration already in
        # this memory; a created_at before the latest such event
        # would backdate confidence that had not been earned yet
        # at that time (e.g. asserted 0.5 at T0, corroborated to
        # 0.8 at T1, registered created_at=T0 recording 0.8).
        latest_event = datetime.fromisoformat(stored.asserted_at)
        for record in memory.audit_trail():
            if record.get("fact_id") == stored.id \
                    and record.get("id") != stored.id \
                    and record.get("kind") in ("corroborate",
                                               "supersede"):
                at = record.get("asserted_at")
                if _is_iso_ts(at):
                    latest_event = max(
                        latest_event, datetime.fromisoformat(at))
        if created_dt < latest_event:
            raise ValueError(
                "fact prediction created_at predates the fact's "
                "latest confidence-affecting event "
                f"({latest_event.isoformat()}): refusing to "
                "backdate the current derived confidence to a "
                "time before it was earned")
        if created_dt > datetime.fromisoformat(now_iso()):
            raise ValueError(
                "fact prediction created_at is in the future: "
                "registration time is creation time, and current "
                "confidence cannot be bound to a future creation")
        return self._register(
            f"{stored.subject} {stored.predicate} is "
            f"{stored.value!r}",
            _check_confidence(stored.confidence),
            source=stored.source, kind="fact", ref_id=stored.id,
            created_at=created_at,
            fact_asserted_at=stored.asserted_at,
            fact_record_hash=stored.record_hash)

    def resolve(self, prediction_id, outcome, *, source,
                evidence=None, evidence_data=None,
                resolved_at: str | None = None,
                **kwargs) -> ResolveResult:
        """Resolve through the gate. The caller asserts the outcome
        and brings evidence; the gate decides. A non-ACCEPTED
        verdict is recorded as an attempt and resolves nothing.

        kind=fact predictions refuse here (S2-7): they resolve
        only through resolve_fact_prediction, so the contested/
        undecided refusal cannot be bypassed by asserting an
        outcome directly."""
        entry = self._state()["predictions"].get(prediction_id) \
            if isinstance(prediction_id, str) else None
        if entry is not None \
                and entry["prediction"]["kind"] == "fact":
            raise ValueError(
                "fact predictions resolve only through "
                "resolve_fact_prediction(prediction_id, memory); "
                "generic resolve would bypass the contested/"
                "undecided refusal")
        return self._resolve(
            prediction_id, outcome, source=source,
            evidence=evidence, evidence_data=evidence_data,
            resolved_at=resolved_at, **kwargs)

    def _resolve(self, prediction_id, outcome, *, source,
                 evidence=None, evidence_data=None,
                 resolved_at: str | None = None,
                 **kwargs) -> ResolveResult:
        if kwargs:
            raise ValueError(
                f"unexpected arguments {sorted(kwargs)}: verdicts "
                "and scores are derived, never caller-supplied")
        if type(outcome) is not bool:
            raise ValueError("outcome must be a bool")
        source = _check_text("source", source)
        resolved_at = resolved_at or now_iso()
        if not _is_iso_ts(resolved_at):
            raise ValueError("resolved_at must be an ISO timestamp")
        if datetime.fromisoformat(resolved_at) \
                > datetime.fromisoformat(now_iso()):
            raise ValueError(
                "resolved_at is in the future: an outcome "
                "cannot be recorded as resolved at a time that "
                "has not happened")
        evidence = list(evidence) if evidence is not None else []
        if not all(isinstance(e, EvidenceRef) for e in evidence):
            raise ValueError("evidence must be EvidenceRef objects")
        if any(e.kind == "plan_report" for e in evidence):
            raise ValueError(
                "plan_report is planner-internal, never outcome "
                "evidence")
        if evidence_data is not None and (
                not isinstance(evidence_data, dict) or not all(
                    isinstance(k, str)
                    and isinstance(v, (bytes, bytearray))
                    for k, v in evidence_data.items())):
            raise ValueError("evidence_data must map str -> bytes")
        state = self._state()
        entry = state["predictions"].get(prediction_id) \
            if isinstance(prediction_id, str) else None
        if entry is None:
            raise ValueError(f"unknown prediction: {prediction_id!r}")
        if entry["outcome"] is not None:
            raise ValueError(
                "duplicate resolution: prediction already resolved")
        prediction = entry["prediction"]
        if datetime.fromisoformat(resolved_at) < datetime.fromisoformat(
                prediction["created_at"]):
            raise ValueError("resolution predates the prediction")
        seq = len(self._log.records) + 1
        claim = Claim(
            id=f"{prediction_id}-outcome-{seq:06d}",
            action=Action(
                id=f"act-{seq:06d}", actor=source,
                kind="resolve_prediction",
                description=f"prediction {prediction_id} resolved "
                            f"{str(outcome).lower()}",
                metadata={"prediction_id": prediction_id,
                          "outcome": outcome, "source": source}),
            claim_type=CLAIM_TYPE,
            statement=f"prediction {prediction_id} "
                      f"({prediction['statement']}) resolved "
                      f"{str(outcome).lower()}",
            required_evidence=(), evidence=evidence,
            created_at=resolved_at)
        verdict = evaluate(
            claim, evidence_data=evidence_data,
            known_types=DEFAULT_CLAIM_TYPES + (CLAIM_TYPE,),
            decided_at=resolved_at)
        receipt = self.ledger.append(verdict, recorded_at=resolved_at)
        accepted = verdict.outcome is Outcome.ACCEPTED
        try:
            self._log.append({
                "event": "resolution" if accepted
                else "resolution_attempt",
                "at": resolved_at, "prediction_id": prediction_id,
                "prediction": None, "outcome": outcome,
                "claim": claim.to_dict(), "verdict": verdict.to_dict(),
                "receipt": receipt.to_dict()})
        except BaseException:
            self.ledger.receipts.pop()
            raise
        return ResolveResult(prediction_id, outcome, verdict,
                             "resolved" if accepted else "unresolved")

    def resolve_fact_prediction(self, prediction_id, memory, *,
                                source, evidence=None,
                                evidence_data=None,
                                resolved_at: str | None = None
                                ) -> ResolveResult:
        """Resolve a fact prediction from the fact's current status:
        superseded -> false, trusted -> true, contested/unverified
        refuses (the outcome is not known yet). Still gate-judged
        with resolver-supplied outcome evidence. The memory must
        be a real SemanticMemory holding the SAME fact record
        bound at registration (N3): the fact's assertion
        ``record_hash`` (and asserted_at/statement/source) must
        match the recorded binding, so a foreign memory reusing
        the id/triple/source with a different assertion record
        refuses. Corroboration and supersession append new
        records and leave the assertion record hash unchanged,
        so legitimate status transitions of the bound fact still
        resolve. Legacy pre-binding predictions carry no
        ``fact_record_hash`` and refuse fail-closed."""
        if type(memory) is not SemanticMemory:
            raise ValueError(
                "resolve_fact_prediction requires a SemanticMemory")
        state = self._state()
        entry = state["predictions"].get(prediction_id) \
            if isinstance(prediction_id, str) else None
        if entry is None:
            raise ValueError(f"unknown prediction: {prediction_id!r}")
        prediction = entry["prediction"]
        if prediction["kind"] != "fact" or not prediction["ref_id"]:
            raise ValueError("not a fact prediction")
        fact = memory.get(prediction["ref_id"])
        if fact is None:
            raise ValueError(
                f"fact {prediction['ref_id']} not in semantic memory")
        bound_hash = prediction.get("fact_record_hash")
        if bound_hash is None:
            raise ValueError(
                "fact prediction carries no fact_record_hash "
                "binding (legacy pre-binding record); refusing to "
                "resolve against an unverifiable memory")
        if fact.record_hash != bound_hash:
            raise ValueError(
                "fact in this memory does not match the assertion "
                "record bound at registration (record_hash "
                "mismatch); refusing to resolve against a "
                "foreign memory reusing the fact id")
        if prediction.get("fact_asserted_at") is not None \
                and fact.asserted_at != prediction["fact_asserted_at"]:
            raise ValueError(
                "fact in this memory does not match the fact "
                "prediction's asserted_at binding")
        if prediction["statement"] != (
                f"{fact.subject} {fact.predicate} is {fact.value!r}") \
                or prediction["source"] != fact.source:
            raise ValueError(
                "fact in this memory does not match the fact "
                "prediction's statement/source binding")
        if fact.status == "superseded":
            outcome = False
        elif fact.status == "trusted":
            outcome = True
        else:
            raise ValueError(
                f"fact is {fact.status}: outcome not known yet, "
                "refusing to resolve")
        # B3: the resolution timestamp is bound to the event
        # that DETERMINES the outcome. The status being read
        # (superseded by a later assertion, or trusted as of
        # its latest corroboration) only exists from that
        # event on; a resolved_at before it backdates
        # knowledge of an outcome that had not happened yet,
        # exactly the as-of violation N2 refuses at
        # registration. A future resolved_at refuses in
        # _resolve for every kind.
        determining_at = datetime.fromisoformat(fact.asserted_at)
        for record in memory.audit_trail():
            if record.get("fact_id") == fact.id \
                    or record.get("supersedes") == fact.id:
                at = record.get("asserted_at")
                if _is_iso_ts(at):
                    determining_at = max(
                        determining_at,
                        datetime.fromisoformat(at))
        effective_resolved = resolved_at or now_iso()
        if not _is_iso_ts(effective_resolved):
            raise ValueError("resolved_at must be an ISO timestamp")
        if datetime.fromisoformat(effective_resolved) \
                < determining_at:
            raise ValueError(
                "resolved_at predates the fact event that "
                "determines this outcome "
                f"({determining_at.isoformat()}): refusing to "
                "backdate resolution before the superseding/"
                "corroborating event that decided it")
        return self._resolve(
            prediction_id, outcome, source=source, evidence=evidence,
            evidence_data=evidence_data, resolved_at=resolved_at)

    # -- query / report ----------------------------------------------------
    def get(self, prediction_id: str) -> Prediction | None:
        if not isinstance(prediction_id, str):
            raise ValueError("prediction_id must be a string")
        entry = self._state()["predictions"].get(prediction_id)
        if entry is None:
            return None
        p = entry["prediction"]
        return Prediction(
            id=p["id"], statement=p["statement"],
            confidence=p["confidence"], source=p["source"],
            kind=p["kind"], ref_id=p["ref_id"],
            created_at=p["created_at"],
            status="resolved" if entry["outcome"] is not None
            else "unresolved",
            outcome=entry["outcome"],
            resolved_at=entry["resolved_at"],
            record_seq=entry["seq"], record_hash=entry["hash"],
            fact_asserted_at=p.get("fact_asserted_at"),
            fact_record_hash=p.get("fact_record_hash"))

    def predictions(self) -> list[Prediction]:
        return [self.get(pid)
                for pid in self._state()["predictions"]]

    def report(self, *, min_resolved: int = MIN_RESOLVED
               ) -> CalibrationReport:
        """Calibration report. ``min_resolved`` may only RAISE the
        floor above MIN_RESOLVED, never lower it (S2-4): a smaller
        value is clamped to MIN_RESOLVED and the report carries
        the effective floor.

        Floor-safe release (N1, B1): withholding only a
        below-floor cell still leaks it by differencing against
        the overall and above-floor complements (21*overall -
        20*alice = bob), across by_source/by_kind/bins/overall
        in any combination -- and marginals clearing the floor
        is not enough, because a below-floor source x kind x
        bin intersection cell is recoverable from the marginals
        jointly. So if any non-empty finest-grain cell is below
        the floor, every score aggregate is withheld (overall,
        all subgroups, bins, suggestions), counts only, status
        SUPPRESSED_DIFFERENCING_RISK labelled
        ``suppressed_differencing_risk``. Scores release only
        when every non-empty source x kind x bin cell meets the
        floor; empty cells do not trigger suppression."""
        if type(min_resolved) is not int or min_resolved < 1:
            raise ValueError("min_resolved must be a positive int")
        floor = max(MIN_RESOLVED, min_resolved)
        state = self._state()
        entries = list(state["predictions"].values())
        resolved = [e for e in entries if e["outcome"] is not None]
        pairs = [(e["prediction"]["confidence"], e["outcome"])
                 for e in resolved]
        if len(resolved) < floor:
            return CalibrationReport(
                status="INSUFFICIENT", resolved=len(resolved),
                unresolved=len(entries) - len(resolved),
                attempts=state["attempts"], min_resolved=floor,
                brier=None, ece=None, bins=(), by_source={},
                by_kind={}, suggestion=None)
        brier, ece, bins = _metrics(pairs)

        def groups_for(key: str) -> dict[str, list]:
            groups: dict[str, list] = {}
            for e in resolved:
                groups.setdefault(e["prediction"][key], []).append(
                    (e["prediction"]["confidence"], e["outcome"]))
            return groups

        source_groups = groups_for("source")
        kind_groups = groups_for("kind")
        # N1+B1 differencing check over EVERY released partition
        # AND every intersection of them: marginals alone are
        # not the release algebra. Released aggregates are sums
        # over source x kind x bin cells, so a single non-empty
        # below-floor cell at that finest grain -- even when
        # every source/kind/bin marginal clears the floor --
        # can be recovered exactly by combining marginals
        # (alice + verdict - overall style inclusion-exclusion
        # over a support pattern that makes the system full
        # rank). Checking the finest cells subsumes the
        # marginals: any below-floor marginal contains a
        # below-floor finest cell. When every non-empty finest
        # cell clears the floor, every aggregate combination
        # that isolates a union of cells isolates at least a
        # floor-sized union, so no below-floor cell is
        # recoverable from the released aggregates.
        finest: dict[tuple, int] = {}
        for e in resolved:
            p = e["prediction"]
            confidence = p["confidence"]
            # Same binning as _metrics (lo <= c < hi on float
            # edges): int(c * BIN_COUNT) disagrees at boundary
            # confidences like 0.3 (0.3 * 10 == 2.999...),
            # which would misassign the finest cell.
            bin_index = next(
                i for i in range(BIN_COUNT)
                if i / BIN_COUNT <= confidence
                < (i + 1) / BIN_COUNT
                or i == BIN_COUNT - 1)
            key = (p["source"], p["kind"], bin_index)
            finest[key] = finest.get(key, 0) + 1
        suppressed = any(count < floor
                         for count in finest.values())
        if suppressed:
            for b in bins:
                b["mean_predicted"] = None
                b["observed_frequency"] = None
                b["gap"] = None
                b["status"] = SUPPRESSED_DIFFERENCING_RISK
            brier = ece = None
        else:
            for b in bins:
                b["status"] = ("CALIBRATED" if b["count"] >= floor
                               else "INSUFFICIENT")

        def breakdown(groups: dict[str, list]) -> dict:
            out = {}
            for name in sorted(groups):
                if suppressed:
                    # Counts only, above-floor groups included:
                    # their scores are the differencing complement
                    # that would recover the below-floor cell.
                    out[name] = {
                        "resolved": len(groups[name]),
                        "brier": None, "ece": None,
                        "status": SUPPRESSED_DIFFERENCING_RISK}
                else:
                    g_brier, g_ece, _ = _metrics(groups[name])
                    out[name] = {
                        "resolved": len(groups[name]),
                        "brier": g_brier, "ece": g_ece,
                        "status": "CALIBRATED"}
            return out

        suggestion = {
            "label": "suggestion_not_applied",
            "note": ("suppressed_differencing_risk: a below-floor "
                     "partition cell makes bin frequencies "
                     "recoverable by differencing, so no suggested "
                     "confidence is released; never auto-applied "
                     "to fact confidence"
                     if suppressed else
                     "observed frequency per bin at or above the "
                     "minimum-n floor; never auto-applied to fact "
                     "confidence"),
            "bins": [
                {"lo": b["lo"], "hi": b["hi"], "count": b["count"],
                 "suggested_confidence": None if suppressed
                 else b["observed_frequency"]}
                for b in bins],
        }
        return CalibrationReport(
            status=("SUPPRESSED_DIFFERENCING_RISK" if suppressed
                    else "CALIBRATED"),
            resolved=len(resolved),
            unresolved=len(entries) - len(resolved),
            attempts=state["attempts"], min_resolved=floor,
            brier=brier, ece=ece, bins=tuple(bins),
            by_source=breakdown(source_groups),
            by_kind=breakdown(kind_groups),
            suggestion=suggestion,
            suppression=(SUPPRESSED_DIFFERENCING_RISK
                         if suppressed else None))

    def anchor(self) -> tuple[int, str]:
        return self._log.anchor()

    def verify_chain(self, **kwargs) -> bool:
        return self._log.verify_chain(**kwargs) \
            and self.ledger.verify_chain()

    def audit_trail(self) -> list[dict]:
        return self._log.audit_trail()
