"""Cycle artifacts (audit d97dafb N1) + README CLI commands (N2).

N1: a receipt alone is opaque; the committed cycle artifact must let
a verifier recompute claim/verdict/receipt binding from contents,
and a hand-forged receipt must FAIL. The backfilled IMP-REAL-001
artifact is reconstructed and must say so: PASS_WITH_RECONSTRUCTION
_GAP, never plain PASS.

N2: every README-advertised CLI command exits 0 at HEAD, covered
here so a broken demo cannot ship silently again.
"""
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evidence_runtime.cli import _DEMO_PROPOSED, _demo_registry
from evidence_runtime.cycle import (apply_and_record_cycle,
                                    load_cycle_artifact,
                                    verify_cycle_artifact,
                                    write_cycle_artifact)
from evidence_runtime.eval_runner import TrustedEvalRunner
from evidence_runtime.ledger import ReceiptLedger
from evidence_runtime.schema import Receipt, sha256_hex
from evidence_runtime.self_improve import (SkillPatchProposal,
                                           SkillRegistry,
                                           evaluate_proposal)

ROOT = Path(__file__).resolve().parent.parent
T0 = "2026-12-29T00:00:00+00:00"


@pytest.fixture()
def applied_cycle(tmp_path):
    """A genuine applied cycle in a scratch registry + its artifact."""
    registry = _demo_registry(tmp_path / "skills")
    entry = registry.get("demo-claims")
    proposal = SkillPatchProposal(
        id="IMP-T01", skill_name=entry.name,
        base_version=entry.version, base_sha256=entry.sha256,
        proposed_content=_DEMO_PROPOSED, rationale="add eval rule",
        diff_summary="add eval-evidence rule", created_at=T0)
    TrustedEvalRunner(registry).evaluate_proposal(
        proposal, evidence_id="eval:IMP-T01", captured_at=T0)
    verdict = evaluate_proposal(registry, proposal, decided_at=T0)
    receipt, path = apply_and_record_cycle(
        registry, proposal, verdict, ReceiptLedger(),
        human_approved=True, approved_by="test-operator",
        approved_at=T0, recorded_at=T0)
    return registry, proposal, verdict, receipt, path


def test_cycle_artifact_roundtrip_passes(applied_cycle):
    registry, _, _, _, path = applied_cycle
    assert path == registry.root / "cycles" / "IMP-T01.json"
    result = verify_cycle_artifact(load_cycle_artifact(path), registry)
    assert result["status"] == "PASS", result["checks"]
    assert all(c["status"] == "pass" for c in result["checks"])


def test_forged_receipt_fails_verification(applied_cycle):
    registry, _, _, _, path = applied_cycle
    artifact = load_cycle_artifact(path)
    # The audit's forgery: invented verdict_hash, receipt hash
    # recomputed so the receipt is internally consistent.
    forged = Receipt(seq=1, claim_id="IMP-T01", outcome="ACCEPTED",
                     verdict_hash="a" * 64, prev_hash="0" * 64,
                     recorded_at=T0)
    forged.hash = forged.compute_hash()
    artifact["receipt"] = forged.to_dict()
    result = verify_cycle_artifact(artifact, registry)
    assert result["status"] == "FAIL"
    failed = {c["name"] for c in result["checks"]
              if c["status"] != "pass"}
    assert failed == {"receipt:verdict_binding"}


def test_tampered_verdict_and_eval_fail(applied_cycle):
    registry, _, _, _, path = applied_cycle
    base = load_cycle_artifact(path)

    tampered = copy.deepcopy(base)
    tampered["verdict"]["checks"][0]["detail"] = "edited afterwards"
    assert verify_cycle_artifact(tampered, registry)["status"] == "FAIL"

    tampered = copy.deepcopy(base)
    tampered["eval"]["report"]["after"] = 1.0
    tampered["eval"]["report"]["before"] = 0.0  # inflated improvement
    result = verify_cycle_artifact(tampered, registry)
    assert result["status"] == "FAIL"

    tampered = copy.deepcopy(base)
    tampered["proposal"]["proposed_content"] += "\nSneaky extra rule.\n"
    result = verify_cycle_artifact(tampered, registry)
    assert result["status"] == "FAIL"

    tampered = copy.deepcopy(base)
    tampered["approval"]["human_approved"] = "yes"
    assert verify_cycle_artifact(tampered, registry)["status"] == "FAIL"


def test_malformed_artifact_fails_closed():
    for bad in (None, [], {}, {"format": "nope", "version": 1},
                {"format": "super-zyel/cycle-artifact", "version": 1}):
        assert verify_cycle_artifact(bad)["status"] == "FAIL"


def test_unsafe_proposal_id_refused_as_filename(applied_cycle):
    registry, proposal, verdict, receipt, _ = applied_cycle
    proposal.id = "../escape"
    with pytest.raises(ValueError):
        write_cycle_artifact(registry, proposal, verdict, receipt,
                             base_content="x", approved_by="op")


def test_backfilled_imp_real_001_is_honest_gap():
    path = ROOT / "skills" / "cycles" / "IMP-REAL-001.json"
    artifact = load_cycle_artifact(path)
    registry = SkillRegistry(ROOT / "skills")
    result = verify_cycle_artifact(artifact, registry)
    # Exactly one failing check: the original receipt cannot bind to
    # the reconstructed verdict, and the artifact declares that.
    assert result["status"] == "PASS_WITH_RECONSTRUCTION_GAP"
    failed = [c["name"] for c in result["checks"]
              if c["status"] != "pass"]
    assert failed == ["receipt:verdict_binding"]
    recon = artifact["reconstruction"]
    assert recon["original_verdict_hash_reproducible"] is False
    assert recon["original_verdict_hash"].startswith("827116a6")
    assert artifact["receipt"]["hash"].startswith("de1de0e4")
    assert artifact["approval"]["approved_at"] is None
    # Committed contents are the real base -> v0.1.1 pair.
    assert sha256_hex(artifact["proposal"]["proposed_content"]) == \
        registry.get("evidence-first-claims").sha256
    report = artifact["eval"]["report"]
    assert report["n"] == 12 and report["after"] == 1.0
    assert abs(report["before"] - 10 / 12) < 1e-9
    # Stripping the reconstruction declaration turns the gap into FAIL:
    # the gap status is earned by declaring it, not by the mismatch.
    stripped = copy.deepcopy(artifact)
    del stripped["reconstruction"]
    assert verify_cycle_artifact(stripped, registry)["status"] == "FAIL"


@pytest.mark.parametrize("argv", [
    [],
    ["demo"],
    ["improve-demo"],
    ["eval"],
    ["verify-cycle", "skills/cycles/IMP-REAL-001.json"],
])
def test_readme_cli_commands_exit_zero(argv):
    proc = subprocess.run(
        [sys.executable, "-m", "evidence_runtime", *argv],
        cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
