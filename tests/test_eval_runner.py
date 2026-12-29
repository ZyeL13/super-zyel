"""Trusted eval runner: numbers are produced by executing the
registered suite, and the gate recomputes them. Forged reports —
invented numbers, fake suite hash, results that do not recompute,
duplicate case ids — are REJECTED."""
import copy
import hashlib
import json

import pytest

from evidence_runtime.eval_runner import (EvalSuiteError,
                                          TrustedEvalRunner, parse_suite,
                                          pass_rates, score_suite)
from evidence_runtime.ledger import ReceiptLedger
from evidence_runtime.schema import Outcome
from evidence_runtime.self_improve import (SkillPatchProposal,
                                           SkillRegistry, apply_proposal,
                                           evaluate_proposal,
                                           make_eval_evidence)
from test_self_improve import GUTTED, SKILL_BODY, T0, proposal, registry

__all__ = ["registry"]  # fixture re-export for pytest


def _reattach(p, report):
    ref, data = make_eval_evidence(report, evidence_id="eval:forged",
                                   captured_at=T0)
    p.eval_report, p.eval_evidence, p.eval_data = report, ref, data
    return p


def test_runner_scores_known_content(registry):
    entry = registry.get("demo-skill")
    runner = TrustedEvalRunner(registry)
    fields = runner.run(entry, SKILL_BODY, SKILL_BODY + "\nBetter rule.\n")
    assert fields["n"] == 8
    assert fields["before"] == 0.5 and fields["after"] == 0.625
    assert fields["runner"] == "trusted-eval-runner"
    assert fields["suite_sha256"] == entry.eval_sha256
    gutted = runner.run(entry, SKILL_BODY, GUTTED)
    assert gutted["after"] == 0.125


def test_suite_validation_fail_closed():
    for bad in (b"not json", b"{}", b'{"cases": []}',
                b'{"cases": [{"id": "a", "type": "exec", "pattern": "x"}]}',
                b'{"cases": [{"id": "a", "type": "regex", "pattern": "("}]}',
                b'{"cases": [{"id": "a", "type": "contains", "pattern": ""}]}',
                b'{"cases": [{"id": "a", "type": "contains", "pattern": "x"},'
                b' {"id": "a", "type": "contains", "pattern": "y"}]}'):
        with pytest.raises(EvalSuiteError):
            parse_suite(bad)


def test_suite_tamper_detected(registry):
    entry = registry.get("demo-skill")
    suite_path = registry.root / entry.eval_path
    suite = json.loads(suite_path.read_text())
    suite["cases"] = suite["cases"][:5]  # quietly drop failing cases
    suite_path.write_text(json.dumps(suite))
    assert registry.verify()  # hash pin catches it
    with pytest.raises(EvalSuiteError, match="hash"):
        TrustedEvalRunner(registry).run(entry, SKILL_BODY, SKILL_BODY)
    # And a proposal evaluated against the tampered suite is REJECTED.
    p = proposal(registry)
    p.proposed_content = SKILL_BODY + "\nBetter rule.\n"
    assert evaluate_proposal(registry, p,
                             decided_at=T0).outcome is not Outcome.ACCEPTED


def test_forged_invented_numbers_rejected(registry):
    # Hand-written report, bound correctly, plausible numbers, but no
    # runner structure: exactly the old self-reported hole.
    from test_self_improve import IMPROVING
    p = proposal(registry, report=dict(IMPROVING, n=8))
    assert evaluate_proposal(registry, p,
                             decided_at=T0).outcome is Outcome.REJECTED


def test_forged_suite_hash_and_results_rejected(registry):
    from test_self_improve import IMPROVING
    honest = proposal(registry, report=IMPROVING)
    assert evaluate_proposal(registry, honest,
                             decided_at=T0).outcome is Outcome.ACCEPTED

    fake_hash = copy.deepcopy(honest.eval_report)
    fake_hash["suite_sha256"] = "0" * 64
    p = _reattach(proposal(registry, pid="IMP-002"), fake_hash)
    p.proposed_content = honest.proposed_content
    assert evaluate_proposal(registry, p,
                             decided_at=T0).outcome is Outcome.REJECTED

    # Real suite hash copied, results fabricated to look perfect:
    # gate re-scores content, so fabrication is caught.
    fabricated = copy.deepcopy(honest.eval_report)
    for r in fabricated["results"]:
        r["before"], r["after"] = False, True
    fabricated["before"], fabricated["after"] = 0.0, 1.0
    p2 = _reattach(proposal(registry, pid="IMP-003"), fabricated)
    p2.proposed_content = honest.proposed_content
    assert evaluate_proposal(registry, p2,
                             decided_at=T0).outcome is Outcome.REJECTED

    # Results that do not recompute to the reported numbers.
    skewed = copy.deepcopy(honest.eval_report)
    skewed["after"] = 1.0
    p3 = _reattach(proposal(registry, pid="IMP-004"), skewed)
    p3.proposed_content = honest.proposed_content
    assert evaluate_proposal(registry, p3,
                             decided_at=T0).outcome is Outcome.REJECTED

    # Duplicate case ids.
    dup = copy.deepcopy(honest.eval_report)
    dup["results"][1]["id"] = dup["results"][0]["id"]
    p4 = _reattach(proposal(registry, pid="IMP-005"), dup)
    p4.proposed_content = honest.proposed_content
    assert evaluate_proposal(registry, p4,
                             decided_at=T0).outcome is Outcome.REJECTED


def test_honest_runner_report_applies_end_to_end(registry):
    from test_self_improve import IMPROVING
    p = proposal(registry, report=IMPROVING)
    verdict = evaluate_proposal(registry, p, decided_at=T0)
    assert verdict.outcome is Outcome.ACCEPTED
    ledger = ReceiptLedger()
    receipt = apply_proposal(registry, p, verdict, ledger,
                             human_approved=True, recorded_at=T0)
    assert receipt.outcome == "ACCEPTED"
    assert registry.get("demo-skill").version == "0.1.1"
    assert SkillRegistry(registry.root).verify() == []


def test_suite_path_traversal_and_symlink_refused(registry, tmp_path):
    entry = registry.get("demo-skill")
    for bad in ("../outside/eval.json", "/etc/passwd",
                "demo-skill/../../outside.json"):
        forged = copy.copy(entry)
        forged.eval_path = bad
        with pytest.raises((ValueError, EvalSuiteError)):
            registry.eval_suite_bytes(forged)
    # Symlinked suite file: guard refuses even if hash would match.
    suite_path = registry.root / entry.eval_path
    real = suite_path.read_bytes()
    outside = tmp_path / "outside-eval.json"
    outside.write_bytes(real)
    suite_path.unlink()
    suite_path.symlink_to(outside)
    assert registry.verify()
    with pytest.raises((ValueError, EvalSuiteError)):
        TrustedEvalRunner(registry).run(entry, SKILL_BODY, SKILL_BODY)


def test_real_skill_suite_scores(registry):
    # The shipped suite: current content 12/12 (v0.1.1, IMP-REAL-001
    # applied through the loop itself), gutted far lower.
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent / "skills"
    reg = SkillRegistry(root)
    assert reg.verify() == []
    entry = reg.get("evidence-first-claims")
    base = reg.skill_bytes(entry).decode()
    runner = TrustedEvalRunner(reg)
    fields = runner.run(entry, base, base)
    assert fields["n"] >= 8 and fields["before"] == 1.0
    gutted = runner.run(entry, base, "# x\nDone.\n")
    assert gutted["after"] < fields["before"]
