"""Fail-closed gate: the only path from a claim to a verdict.

Semantics merged from receipt-agent.evaluate() and deadlock's verdict
rules: missing evidence never becomes ACCEPTED; contradicted/tampered
evidence is REJECTED; an LLM never decides (an arbiter may explain a
verdict afterwards; it cannot override a deterministic check).

Required evidence is canonical, defined by the runtime per claim type,
never by the claimant. A claimant may only ADD recognised kinds on top
of the canonical set; declaring less (or declaring nonsense kinds)
never lowers the bar:

    tests_pass        -> test_report
    bug_fixed         -> commit + test_report
    shipped           -> commit
    action_done       -> at least one recognised evidence kind
    skill_improvement -> eval_report
    fact_asserted     -> at least one recognised evidence kind
                         (semantic memory entry; see memory.py)
    plan_completed    -> plan_report
                         (plan-as-claims completion; see planning.py)
    forecast_outcome  -> at least one recognised evidence kind
                         (prediction resolution; see calibration.py)
    transfer_result   -> eval_report
                         (transfer experiment result filing; see
                         transfer.py -- the claim is that the filed
                         outcome/numbers are accurate, so an honest
                         negative result is ACCEPTED as filed)

Evidence CONTENT is schema-validated per kind, not just attached.
Semantically empty evidence (``b"{}"``, ``b"pass"``, a failed test
report, a BLOCK witness report) never accepts a claim:

    test_report     JSON object, integer ``passed`` > 0, integer
                    ``failed`` == 0; optional integer ``skipped`` >= 0
                    and ``total`` which, if present, must equal
                    passed + failed + skipped. Booleans/floats are
                    not integers here.
    commit          a bare 40- or 64-hex sha, or a JSON object with a
                    ``sha`` field of that shape.
    witness_report  JSON object with ``verdict``: PASS passes, REVIEW
                    is missing (uncertainty, never certainty), BLOCK
                    or anything else fails.
    market_snapshot JSON object with non-empty string ``pool`` and
                    finite numbers ``price`` > 0, ``volume_24h`` >= 0,
                    ``liquidity_usd`` >= 0.
    eval_report     JSON object with string ``metric``, finite
                    ``before``/``after``, boolean ``higher_is_better``,
                    integer ``n`` >= 5. (Binding to a specific patch
                    and runner verification live in self_improve;
                    the gate alone does not prove an eval ran.)
    plan_report     JSON object with non-empty ``plan_id`` and a
                    non-empty ``steps`` list of {step_id, outcome,
                    verdict_hash}: all ACCEPTED passes, any REJECTED
                    fails, anything outstanding is missing. (The
                    planner builds this from derived state and the
                    event log replays it; the gate alone does not
                    prove the steps ran.)

JSON evidence is parsed strictly: duplicate keys and the non-JSON
constants NaN/Infinity are rejected. Unrecognised evidence kinds
satisfy nothing and fail the gate, as do empty evidence bytes,
duplicate evidence ids, and type-confused claim/evidence fields
(fail-closed Checks or ValueError, never an uncaught TypeError).

Verdicts are signed with a runtime-held HMAC key (see ledger.py):
only verdicts this gate produced can be recorded. The key never
leaves the process; code that can import the gate and call evaluate()
is inside the trust boundary by definition.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import secrets

from .schema import Check, Claim, EvidenceRef, Outcome, Verdict, now_iso

DEFAULT_CLAIM_TYPES = ("tests_pass", "bug_fixed", "shipped", "action_done")

CANONICAL_REQUIRED_EVIDENCE: dict[str, tuple[str, ...]] = {
    "tests_pass": ("test_report",),
    "bug_fixed": ("commit", "test_report"),
    "shipped": ("commit",),
    "action_done": (),
    "skill_improvement": ("eval_report",),
    "fact_asserted": (),
    "plan_completed": ("plan_report",),
    "forecast_outcome": (),
    "transfer_result": ("eval_report",),
}

# Claim types whose canonical bar is "at least one recognised
# evidence kind" rather than a fixed kind list. The claimant still
# cannot lower it to zero or invent kinds.
ANY_EVIDENCE_CLAIM_TYPES = frozenset(
    {"action_done", "fact_asserted", "forecast_outcome"})

RECOGNISED_EVIDENCE_KINDS = frozenset({
    "commit", "test_report", "eval_report", "market_snapshot",
    "witness_report", "plan_report",
})

# Kinds that only earn credit for one claim type: a plan_report is
# planner-internal evidence for plan_completed, never generic
# evidence credit for action_done/fact_asserted/anything else
# (audit L12). Outside its claim type it is unrecognised.
CLAIM_TYPE_ONLY_KINDS = {"plan_report": "plan_completed"}


def recognised_kinds_for(claim_type: str) -> frozenset:
    return frozenset(
        k for k in RECOGNISED_EVIDENCE_KINDS
        if CLAIM_TYPE_ONLY_KINDS.get(k, claim_type) == claim_type)

_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
MAX_EVIDENCE_BYTES = 1_048_576

_VERDICT_KEY = secrets.token_bytes(32)


def sign_verdict(verdict: Verdict) -> Verdict:
    verdict.signature = hmac.new(
        _VERDICT_KEY, verdict.reproducibility_hash().encode(),
        hashlib.sha256).hexdigest()
    return verdict


def verdict_signature_valid(verdict: Verdict) -> bool:
    sig = getattr(verdict, "signature", None)
    if not isinstance(sig, str) or not sig:
        return False
    try:
        expected = hmac.new(
            _VERDICT_KEY, verdict.reproducibility_hash().encode(),
            hashlib.sha256).hexdigest()
    except Exception:
        return False
    return hmac.compare_digest(sig, expected)


def strict_json(blob: bytes):
    """Parse JSON strictly: duplicate keys / NaN / Infinity rejected.

    Fail-closed on adversarial nesting too: a deeply nested document
    raises ValueError, never an uncaught RecursionError, so every
    caller that handles malformed JSON handles this."""
    def no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON key: {key!r}")
            obj[key] = value
        return obj

    def no_constants(name):
        raise ValueError(f"non-JSON constant in evidence: {name}")

    if isinstance(blob, str):
        text = blob
    elif isinstance(blob, (bytes, bytearray)):
        text = bytes(blob).decode("utf-8")
    else:
        raise ValueError("strict_json needs bytes or str")
    try:
        return json.loads(text, object_pairs_hook=no_dupes,
                          parse_constant=no_constants)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None


def _is_int(value) -> bool:
    return type(value) is int


def _is_finite_number(value) -> bool:
    if type(value) is int:
        return abs(value) <= 10 ** 308
    return type(value) is float and math.isfinite(value)


def _content_check(kind: str, blob: bytes) -> Check:
    name = f"content:{kind}"
    try:
        if kind == "commit":
            text = blob.decode("utf-8").strip()
            if _SHA_RE.match(text):
                return Check(name, "pass", f"commit sha {text[:12]}...")
            obj = strict_json(blob)
            sha = obj.get("sha") if isinstance(obj, dict) else None
            if isinstance(sha, str) and _SHA_RE.match(sha):
                return Check(name, "pass", f"commit sha {sha[:12]}...")
            return Check(name, "fail",
                         "commit evidence must be a 40/64-hex sha or "
                         "JSON with a sha field of that shape")
        obj = strict_json(blob)
        if not isinstance(obj, dict):
            return Check(name, "fail",
                         f"{kind} evidence must be a JSON object")
        if kind == "test_report":
            passed, failed = obj.get("passed"), obj.get("failed")
            skipped = obj.get("skipped", 0)
            if not (_is_int(passed) and _is_int(failed)
                    and _is_int(skipped)):
                return Check(name, "fail",
                             "test_report needs integer passed/failed"
                             "(/skipped) counts")
            if passed <= 0 or failed != 0 or skipped < 0:
                return Check(name, "fail",
                             f"test_report does not show a passing "
                             f"suite: passed={passed} failed={failed} "
                             f"skipped={skipped}")
            if "total" in obj and (not _is_int(obj["total"])
                                   or obj["total"]
                                   != passed + failed + skipped):
                return Check(name, "fail",
                             "test_report total is inconsistent with "
                             "passed+failed+skipped")
            return Check(name, "pass",
                         f"test_report: {passed} passed, 0 failed")
        if kind == "witness_report":
            verdict = obj.get("verdict")
            if verdict == "PASS":
                return Check(name, "pass", "witness verdict PASS")
            if verdict == "REVIEW":
                return Check(name, "missing",
                             "witness verdict REVIEW: uncertainty is "
                             "not evidence")
            return Check(name, "fail",
                         f"witness verdict {verdict!r} is not PASS")
        if kind == "market_snapshot":
            pool = obj.get("pool")
            price, volume, liquidity = (obj.get("price"),
                                        obj.get("volume_24h"),
                                        obj.get("liquidity_usd"))
            if not isinstance(pool, str) or not pool.strip():
                return Check(name, "fail",
                             "market_snapshot needs a non-empty pool")
            if not (_is_finite_number(price) and price > 0
                    and _is_finite_number(volume) and volume >= 0
                    and _is_finite_number(liquidity) and liquidity >= 0):
                return Check(name, "fail",
                             "market_snapshot needs finite price > 0, "
                             "volume_24h >= 0, liquidity_usd >= 0")
            return Check(name, "pass",
                         f"market_snapshot for pool {pool!r}")
        if kind == "eval_report":
            metric, before, after = (obj.get("metric"), obj.get("before"),
                                     obj.get("after"))
            higher, n = obj.get("higher_is_better"), obj.get("n")
            if (not isinstance(metric, str) or not metric.strip()
                    or not _is_finite_number(before)
                    or not _is_finite_number(after)
                    or type(higher) is not bool
                    or not _is_int(n) or n < 5):
                return Check(name, "fail",
                             "eval_report needs metric, finite "
                             "before/after, boolean higher_is_better, "
                             "integer n >= 5")
            return Check(name, "pass", f"eval_report {metric} n={n}")
        if kind == "plan_report":
            plan_id, steps = obj.get("plan_id"), obj.get("steps")
            if not isinstance(plan_id, str) or not plan_id.strip() \
                    or not isinstance(steps, list) or not steps:
                return Check(name, "fail",
                             "plan_report needs plan_id and a "
                             "non-empty steps list")
            seen = set()
            outcomes = []
            for step in steps:
                if not isinstance(step, dict) \
                        or set(step) != {"step_id", "outcome",
                                         "verdict_hash"} \
                        or not isinstance(step["step_id"], str) \
                        or not step["step_id"]:
                    return Check(name, "fail",
                                 "plan_report steps must be "
                                 "{step_id, outcome, verdict_hash}")
                if step["step_id"] in seen:
                    return Check(name, "fail",
                                 "plan_report has duplicate step ids")
                seen.add(step["step_id"])
                outcome = step["outcome"]
                if outcome not in ("ACCEPTED", "NEEDS_EVIDENCE",
                                   "REJECTED", "PENDING"):
                    return Check(name, "fail",
                                 f"plan_report step outcome "
                                 f"{outcome!r} is not a verdict")
                if outcome == "ACCEPTED" and not (
                        isinstance(step["verdict_hash"], str)
                        and _SHA_RE.match(step["verdict_hash"])):
                    return Check(name, "fail",
                                 "ACCEPTED plan step needs a "
                                 "verdict_hash commitment")
                if outcome == "PENDING" \
                        and step["verdict_hash"] is not None:
                    return Check(name, "fail",
                                 "PENDING plan step cannot carry a "
                                 "verdict_hash")
                outcomes.append(outcome)
            if any(o == "REJECTED" for o in outcomes):
                return Check(name, "fail",
                             "plan has a REJECTED step; it cannot "
                             "complete as filed")
            if all(o == "ACCEPTED" for o in outcomes):
                return Check(name, "pass",
                             f"plan {plan_id}: all {len(steps)} "
                             "steps ACCEPTED")
            return Check(name, "missing",
                         f"plan {plan_id}: steps outstanding "
                         f"{outcomes}")
    except (ValueError, UnicodeDecodeError) as exc:
        return Check(name, "fail", f"{kind} evidence is malformed: {exc}")
    return Check(name, "fail", f"unrecognised evidence kind: {kind!r}")


def _claim_shape_errors(claim) -> list[str]:
    errors = []
    if not isinstance(claim, Claim):
        return [f"claim must be a Claim, got {type(claim).__name__}"]
    for field_name in ("id", "claim_type", "statement", "created_at"):
        if not isinstance(getattr(claim, field_name), str):
            errors.append(f"claim.{field_name} must be a string")
    action = claim.action
    if action is None or not all(
            isinstance(getattr(action, f, None), str)
            for f in ("id", "actor", "kind", "description")):
        errors.append("claim.action needs string id/actor/kind/description")
    elif not isinstance(action.metadata, dict):
        errors.append("claim.action.metadata must be a dict")
    if not isinstance(claim.required_evidence, (tuple, list)) or not all(
            isinstance(k, str) for k in claim.required_evidence):
        errors.append("claim.required_evidence must be a tuple/list of str")
    if not isinstance(claim.evidence, list):
        errors.append("claim.evidence must be a list")
    else:
        for ref in claim.evidence:
            if not isinstance(ref, EvidenceRef):
                errors.append("claim.evidence entries must be EvidenceRef")
                break
            if not all(isinstance(getattr(ref, f), str)
                       for f in ("id", "kind", "source", "sha256",
                                 "captured_at")):
                errors.append("evidence id/kind/source/sha256/captured_at "
                              "must be strings")
                break
            if not _is_int(ref.size_bytes) or ref.size_bytes < 0:
                errors.append("evidence size_bytes must be a "
                              "non-negative int")
                break
            if not isinstance(ref.metadata, dict):
                errors.append("evidence metadata must be a dict")
                break
    return errors


def evaluate(claim: Claim,
             evidence_data: dict[str, bytes] | None = None,
             extra_checks: list[Check] | None = None,
             known_types: tuple[str, ...] = DEFAULT_CLAIM_TYPES,
             decided_at: str | None = None) -> Verdict:
    """Judge one claim deterministically.

    evidence_data: optional {evidence_id: bytes}. When supplied, each
    ref is re-hashed and its content schema-validated; a mismatch or
    malformed content is REJECTED. When a ref has no bytes supplied,
    integrity is "missing", not pass.
    extra_checks: adapter results, trusted code inside the boundary;
    they must be Check objects or the gate fails closed.
    """
    shape_errors = _claim_shape_errors(claim)
    if shape_errors:
        raise ValueError(f"malformed claim: {shape_errors}")
    if evidence_data is not None and not isinstance(evidence_data, dict):
        raise ValueError("evidence_data must be a dict of id -> bytes")
    if known_types is not None and (
            not isinstance(known_types, (tuple, list))
            or not all(isinstance(t, str) for t in known_types)):
        raise ValueError("known_types must be a tuple/list of str")
    checks: list[Check] = []

    if (claim.claim_type not in known_types
            or claim.claim_type not in CANONICAL_REQUIRED_EVIDENCE):
        checks.append(Check("claim_type", "fail",
                            f"unknown claim type: {claim.claim_type}"))
        return _verdict(claim, checks, decided_at)

    recognised = recognised_kinds_for(claim.claim_type)
    canonical = CANONICAL_REQUIRED_EVIDENCE[claim.claim_type]
    declared = tuple(claim.required_evidence or ())
    required = list(canonical)
    for kind in declared:
        if kind not in recognised:
            checks.append(Check(
                f"required_evidence:{kind}", "fail",
                f"unrecognised evidence kind declared: {kind!r}; "
                f"requirements are canonical, not claimant-defined"))
        elif kind not in required:
            required.append(kind)

    present = claim.evidence_kinds()
    for kind in required:
        if kind in present:
            checks.append(Check(f"evidence:{kind}", "pass",
                                f"{kind} evidence attached"))
        else:
            checks.append(Check(f"evidence:{kind}", "missing",
                                f"no {kind} evidence attached"))
    if claim.claim_type in ANY_EVIDENCE_CLAIM_TYPES and not required:
        if present & recognised:
            checks.append(Check("evidence:any", "pass",
                                "recognised evidence attached"))
        else:
            checks.append(Check(
                "evidence:any", "missing",
                f"{claim.claim_type} requires at least one recognised "
                "evidence kind"))

    seen_ids: set[str] = set()
    data = evidence_data or {}
    for ref in claim.evidence:
        if ref.id in seen_ids:
            checks.append(Check(f"integrity:{ref.id}", "fail",
                                "duplicate evidence id"))
            continue
        seen_ids.add(ref.id)
        if ref.kind not in recognised:
            checks.append(Check(
                f"integrity:{ref.id}", "fail",
                f"unrecognised evidence kind: {ref.kind!r}"))
        elif not ref.hash_well_formed:
            checks.append(Check(f"integrity:{ref.id}", "fail",
                                "malformed sha256 commitment"))
        elif ref.id in data:
            blob = data[ref.id]
            if not isinstance(blob, (bytes, bytearray)) or not blob:
                checks.append(Check(f"integrity:{ref.id}", "fail",
                                    "empty evidence bytes prove nothing"))
            elif len(blob) > MAX_EVIDENCE_BYTES:
                checks.append(Check(
                    f"integrity:{ref.id}", "fail",
                    f"evidence exceeds {MAX_EVIDENCE_BYTES} bytes"))
            elif ref.verify(bytes(blob)):
                checks.append(Check(f"integrity:{ref.id}", "pass",
                                    "bytes match hash commitment"))
                checks.append(_content_check(ref.kind, bytes(blob)))
            else:
                checks.append(Check(f"integrity:{ref.id}", "fail",
                                    "evidence bytes do not match hash "
                                    "(tampered or wrong artifact)"))
        else:
            checks.append(Check(f"integrity:{ref.id}", "missing",
                                "evidence bytes not supplied for re-hash"))

    if extra_checks:
        if not isinstance(extra_checks, (list, tuple)) or not all(
                isinstance(c, Check) for c in extra_checks):
            checks.append(Check("extra_checks", "fail",
                                "extra_checks must be Check objects"))
        else:
            checks.extend(extra_checks)

    return _verdict(claim, checks, decided_at)


def _verdict(claim: Claim, checks: list[Check],
             decided_at: str | None) -> Verdict:
    if any(c.status == "fail" for c in checks):
        outcome, why = Outcome.REJECTED, "a deterministic check failed"
    elif any(c.status == "missing" for c in checks) or not checks:
        outcome, why = (Outcome.NEEDS_EVIDENCE,
                        "evidence is missing or unverifiable")
    else:
        outcome, why = Outcome.ACCEPTED, "all deterministic checks pass"
    try:
        claim_hash = claim.claim_hash()
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"claim is not canonically serializable: {exc}") from exc
    verdict = Verdict(
        outcome=outcome, claim_id=claim.id, claim_hash=claim_hash,
        checks=checks, evidence_refs=[e.id for e in claim.evidence],
        rationale=f"{claim.claim_type}: {why}",
        decided_at=decided_at or now_iso())
    errors = verdict.validate()
    if errors:
        raise RuntimeError(f"invalid verdict constructed: {errors}")
    return sign_verdict(verdict)
