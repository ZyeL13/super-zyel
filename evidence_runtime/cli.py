"""CLI demos: evidence-first claim flow + self-improvement loop.

    python3 -m evidence_runtime               # claim demo
    python3 -m evidence_runtime demo          # same
    python3 -m evidence_runtime improve-demo  # skill patch loop

Flow: agent claims done -> evidence attached -> witness/policy checks
-> gate verdict -> receipt appended to the hash chain. Then the same
claim without evidence -> NEEDS_EVIDENCE -> dispute path (objection
must reference evidence). No LLM anywhere in the verdict path.
"""
from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

from .adapters import BudgetPolicyEnforcer, StaticEvidenceProducer
from .gate import evaluate
from .ledger import ReceiptLedger
from .schema import Action, Claim, Dispute, Outcome
from .self_improve import (SkillPatchProposal, SkillRegistry,
                           apply_proposal, evaluate_proposal,
                           make_bound_eval_report, make_eval_evidence)
from .schema import sha256_hex
from .witness_adapter import WitnessGateAdapter

T0 = "2026-12-29T00:00:00+00:00"  # fixed demo clock: reproducible hashes


def _claim(evidence) -> Claim:
    return Claim(
        id="CLM-001",
        action=Action(id="ACT-001", actor="builder-agent",
                      kind="code_change",
                      description="fix flaky parser test",
                      metadata={"amount": 0, "counterparty": "ci"}),
        claim_type="tests_pass",
        statement="parser tests pass after the fix",
        required_evidence=("commit", "test_report"),
        evidence=evidence, created_at=T0)


def run_demo(out=print) -> int:
    ledger = ReceiptLedger()
    producer = StaticEvidenceProducer(
        "github", {"commit": b"commit abc123 exists on main",
                   "test_report": b"pytest: 42 passed"},
        source="github:ZyeL13/example")
    witness = WitnessGateAdapter(
        runner=lambda claim: ("PASS", "diff respects base contract"))
    policy = BudgetPolicyEnforcer(max_amount=10,
                                  allowed_counterparties={"ci"})

    # 1) Claim with evidence -> gate -> verdict -> receipt.
    claim = _claim([])
    claim.evidence = producer.produce(claim)
    verdict = evaluate(
        claim, evidence_data=producer.data(),
        extra_checks=[witness.check(claim), policy.check(claim.action)],
        decided_at=T0)
    receipt = ledger.append(verdict, recorded_at=T0)
    out(f"[1] claim {claim.id}: {claim.statement}")
    for c in verdict.checks:
        out(f"    check {c.name}: {c.status} ({c.detail})")
    out(f"    verdict: {verdict.outcome.value}")
    out(f"    receipt #{receipt.seq} hash={receipt.hash[:16]}... "
        f"prev={receipt.prev_hash[:16]}...")

    # 2) Same claim, evidence missing -> NEEDS_EVIDENCE, never ACCEPTED.
    bare = _claim([])
    verdict2 = evaluate(bare, extra_checks=[witness.check(bare)],
                        decided_at=T0)
    receipt2 = ledger.append(verdict2, recorded_at=T0)
    out(f"[2] claim {bare.id} without evidence: "
        f"verdict {verdict2.outcome.value} "
        f"(receipt #{receipt2.seq} hash={receipt2.hash[:16]}...)")
    assert verdict2.outcome is Outcome.NEEDS_EVIDENCE

    # 3) Dispute path: objection must reference known evidence.
    dispute = Dispute(claim_id=bare.id)
    known = {e.id for e in claim.evidence}
    try:
        dispute.raise_objection("auditor-agent", "trust me, it fails",
                                [], known)
        out("[3] ERROR: unreferenced objection was admitted")
        return 1
    except ValueError as exc:
        out(f"[3] unreferenced objection rejected: {exc}")
    obj = dispute.raise_objection(
        "auditor-agent", "test report predates the fix commit",
        ["github:test_report"], known)
    out(f"    referenced objection admitted: {obj.id} "
        f"refs={obj.evidence_refs} round={obj.round}")

    out(f"[4] ledger chain valid: {ledger.verify_chain()} "
        f"({len(ledger.receipts)} receipts, "
        f"head={ledger.head_hash()[:16]}...)")
    return 0 if ledger.verify_chain() else 1


def run_improve_demo(out=print) -> int:
    """Skill patch loop, run on a scratch copy so the committed skill
    is never mutated: no eval -> NEEDS_EVIDENCE; regression ->
    REJECTED; improvement without human approval -> ACCEPTED but
    apply refused; with approval -> applied + receipt."""
    skills_src = Path(__file__).resolve().parent.parent / "skills"
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp) / "skills"
        shutil.copytree(skills_src, scratch)
        registry = SkillRegistry(scratch)
        entry = registry.get("evidence-first-claims")
        assert entry is not None and not registry.verify()
        base = registry.skill_bytes(entry).decode("utf-8")
        proposed = base + ("\n- Attach the eval report before claiming "
                           "an improvement; a patch without eval "
                           "evidence is NEEDS_EVIDENCE.\n")
        ledger = ReceiptLedger()

        def proposal(pid: str, report: dict | None) -> SkillPatchProposal:
            ref = data = None
            if report is not None:
                report = make_bound_eval_report(
                    skill_name=entry.name, base_sha256=entry.sha256,
                    proposed_sha256=sha256_hex(proposed), **report)
                ref, data = make_eval_evidence(
                    report, evidence_id=f"eval:{pid}", captured_at=T0)
            return SkillPatchProposal(
                id=pid, skill_name=entry.name,
                base_version=entry.version, base_sha256=entry.sha256,
                proposed_content=proposed,
                rationale="claims filed with eval evidence attached",
                diff_summary="add eval-evidence rule",
                eval_report=report, eval_evidence=ref, eval_data=data,
                created_at=T0)

        # 1) No eval evidence -> NEEDS_EVIDENCE, never ACCEPTED.
        p1 = proposal("IMP-001", None)
        v1 = evaluate_proposal(registry, p1, decided_at=T0)
        out(f"[1] proposal {p1.id} without eval: {v1.outcome.value}")
        assert v1.outcome is Outcome.NEEDS_EVIDENCE

        # 2) Eval regression -> REJECTED.
        p2 = proposal("IMP-002", {"metric": "claims_accepted_rate",
                                  "before": 0.80, "after": 0.62,
                                  "higher_is_better": True, "n": 50})
        v2 = evaluate_proposal(registry, p2, decided_at=T0)
        out(f"[2] proposal {p2.id} with regression "
            f"(0.80 -> 0.62): {v2.outcome.value}")
        assert v2.outcome is Outcome.REJECTED

        # 3) Improvement -> ACCEPTED, but apply without human
        #    approval is refused. No auto-apply path exists.
        p3 = proposal("IMP-003", {"metric": "claims_accepted_rate",
                                  "before": 0.62, "after": 0.80,
                                  "higher_is_better": True, "n": 50})
        v3 = evaluate_proposal(registry, p3, decided_at=T0)
        out(f"[3] proposal {p3.id} with improvement "
            f"(0.62 -> 0.80): {v3.outcome.value}")
        assert v3.outcome is Outcome.ACCEPTED
        try:
            apply_proposal(registry, p3, v3, ledger, recorded_at=T0)
            out("    ERROR: applied without human approval")
            return 1
        except PermissionError as exc:
            out(f"    apply without human approval refused: {exc}")

        # 4) With explicit human approval -> applied in scratch,
        #    version bumped, registry hash updated, receipt chained.
        receipt = apply_proposal(registry, p3, v3, ledger,
                                 human_approved=True, recorded_at=T0)
        new_entry = registry.get(entry.name)
        out(f"[4] human approved -> applied: {entry.name} "
            f"v{new_entry.version}, registry verify: "
            f"{registry.verify() or 'clean'}")
        out(f"    receipt #{receipt.seq} hash={receipt.hash[:16]}... "
            f"ledger chain valid: {ledger.verify_chain()}")
        return 0 if ledger.verify_chain() and not registry.verify() else 1


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] == "demo":
        return run_demo()
    if argv[0] == "improve-demo":
        return run_improve_demo()
    print("usage: python3 -m evidence_runtime [demo|improve-demo]",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
