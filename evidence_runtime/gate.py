"""Fail-closed gate: the only path from a claim to a verdict.

Semantics merged from receipt-agent.evaluate() and deadlock's verdict
rules: missing evidence never becomes ACCEPTED; contradicted/tampered
evidence is REJECTED; an LLM never decides (an arbiter may explain a
verdict afterwards, it cannot override a deterministic check).
"""
from __future__ import annotations

from .schema import Check, Claim, Outcome, Verdict, now_iso

# Claim types carried over from receipt-agent; extend via `known_types`.
DEFAULT_CLAIM_TYPES = ("tests_pass", "bug_fixed", "shipped", "action_done")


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

    if claim.claim_type not in known_types:
        checks.append(Check("claim_type", "fail",
                            f"unknown claim type: {claim.claim_type}"))
        return _verdict(claim, checks, decided_at)

    if not claim.required_evidence:
        checks.append(Check("required_evidence", "missing",
                            "claim declares no required evidence; "
                            "nothing to verify against"))
    present = claim.evidence_kinds()
    for kind in claim.required_evidence:
        if kind in present:
            checks.append(Check(f"evidence:{kind}", "pass",
                                f"{kind} evidence attached"))
        else:
            checks.append(Check(f"evidence:{kind}", "missing",
                                f"no {kind} evidence attached"))

    data = evidence_data or {}
    for ref in claim.evidence:
        if not ref.hash_well_formed:
            checks.append(Check(f"integrity:{ref.id}", "fail",
                                "malformed sha256 commitment"))
        elif ref.id in data:
            if ref.verify(data[ref.id]):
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
