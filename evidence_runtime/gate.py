"""Fail-closed gate: the only path from a claim to a verdict.

Semantics merged from receipt-agent.evaluate() and deadlock's verdict
rules: missing evidence never becomes ACCEPTED; contradicted/tampered
evidence is REJECTED; an LLM never decides (an arbiter may explain a
verdict afterwards, it cannot override a deterministic check).

Required evidence is canonical, defined by the runtime per claim type,
never by the claimant. A claimant may only ADD recognised kinds on top
of the canonical set; declaring less (or declaring nonsense kinds)
never lowers the bar:

    tests_pass        -> test_report
    bug_fixed         -> commit + test_report
    shipped           -> commit
    action_done       -> at least one recognised evidence kind
    skill_improvement -> eval_report

Unrecognised evidence kinds satisfy nothing and fail the gate, as do
empty evidence bytes and duplicate evidence ids.
"""
from __future__ import annotations

from .schema import Check, Claim, Outcome, Verdict, now_iso

# Claim types carried over from receipt-agent; extend via `known_types`
# only together with a canonical requirement entry below.
DEFAULT_CLAIM_TYPES = ("tests_pass", "bug_fixed", "shipped", "action_done")

CANONICAL_REQUIRED_EVIDENCE: dict[str, tuple[str, ...]] = {
    "tests_pass": ("test_report",),
    "bug_fixed": ("commit", "test_report"),
    "shipped": ("commit",),
    "action_done": (),  # special: at least one recognised kind, below
    "skill_improvement": ("eval_report",),
}

RECOGNISED_EVIDENCE_KINDS = frozenset({
    "commit", "test_report", "eval_report", "market_snapshot",
    "witness_report",
})


def evaluate(claim: Claim,
             evidence_data: dict[str, bytes] | None = None,
             extra_checks: list[Check] | None = None,
             known_types: tuple[str, ...] = DEFAULT_CLAIM_TYPES,
             decided_at: str | None = None) -> Verdict:
    """Judge one claim deterministically.

    evidence_data: optional {evidence_id: bytes}. When supplied, each
    ref is re-hashed; a mismatch is tampered evidence -> REJECTED.
    When a ref has no bytes supplied, integrity is "missing", not pass:
    an unverifiable hash commitment alone never accepts a claim.
    extra_checks: results from adapters (witness gate, policy enforcer).
    """
    checks: list[Check] = []

    if (claim.claim_type not in known_types
            or claim.claim_type not in CANONICAL_REQUIRED_EVIDENCE):
        checks.append(Check("claim_type", "fail",
                            f"unknown claim type: {claim.claim_type}"))
        return _verdict(claim, checks, decided_at)

    canonical = CANONICAL_REQUIRED_EVIDENCE[claim.claim_type]
    declared = tuple(claim.required_evidence or ())
    # Claimant-declared kinds may only add recognised requirements.
    required = list(canonical)
    for kind in declared:
        if kind not in RECOGNISED_EVIDENCE_KINDS:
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
    if claim.claim_type == "action_done" and not required:
        if present & RECOGNISED_EVIDENCE_KINDS:
            checks.append(Check("evidence:any", "pass",
                                "recognised evidence attached"))
        else:
            checks.append(Check(
                "evidence:any", "missing",
                "action_done requires at least one recognised "
                "evidence kind"))

    seen_ids: set[str] = set()
    data = evidence_data or {}
    for ref in claim.evidence:
        if ref.id in seen_ids:
            checks.append(Check(f"integrity:{ref.id}", "fail",
                                "duplicate evidence id"))
            continue
        seen_ids.add(ref.id)
        if ref.kind not in RECOGNISED_EVIDENCE_KINDS:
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
            elif ref.verify(bytes(blob)):
                checks.append(Check(f"integrity:{ref.id}", "pass",
                                    "bytes match hash commitment"))
            else:
                checks.append(Check(f"integrity:{ref.id}", "fail",
                                    "evidence bytes do not match hash "
                                    "(tampered or wrong artifact)"))
        else:
            checks.append(Check(f"integrity:{ref.id}", "missing",
                                "evidence bytes not supplied for re-hash"))

    if extra_checks:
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
    verdict = Verdict(
        outcome=outcome, claim_id=claim.id, claim_hash=claim.claim_hash(),
        checks=checks, evidence_refs=[e.id for e in claim.evidence],
        rationale=f"{claim.claim_type}: {why}",
        decided_at=decided_at or now_iso())
    errors = verdict.validate()
    if errors:  # internal invariant; fail closed rather than emit it
        raise RuntimeError(f"invalid verdict constructed: {errors}")
    return verdict
