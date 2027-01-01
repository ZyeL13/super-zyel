"""Transfer experiment harness: pre-registration, core
preservation, threshold derivation, honest negative filing."""
import json
from pathlib import Path

import pytest

from evidence_runtime._eventlog import record_hash
from evidence_runtime.cli import main, run_transfer_demo
from evidence_runtime.schema import sha256_hex
from evidence_runtime.transfer import (TransferError, TransferLog,
                                       core_hash, derive_outcome,
                                       split_adaptation)

ROOT = Path(__file__).resolve().parent.parent
T0 = "2027-01-02T00:00:00+00:00"
T1 = "2027-01-02T01:00:00+00:00"

SOURCE = """# Claims skill
<!-- transfer:adaptation:start id=domain -->
Software claims: a claim is never a fact.
<!-- transfer:adaptation:end id=domain -->
Declare the evidence kinds before collecting them.
Missing evidence is NEEDS_EVIDENCE, never ACCEPTED.
Record the verdict in the hash-chained receipt ledger.
Never let an LLM decide the verdict.
"""
SUITE = {"skill": "target-skill", "version": 1, "cases": [
    {"id": "severity", "type": "contains", "pattern": "severity"},
    {"id": "scope", "type": "contains", "pattern": "in scope"},
    {"id": "repro", "type": "contains",
     "pattern": "reproduction steps"},
    {"id": "impact", "type": "contains",
     "pattern": "demonstrated impact"},
    {"id": "redact", "type": "contains", "pattern": "redact"},
    {"id": "core", "type": "contains", "pattern": "NEEDS_EVIDENCE"},
]}
SUITE_BYTES = json.dumps(SUITE).encode()
ADAPTED_GOOD = SOURCE.replace(
    "Software claims: a claim is never a fact.",
    "Bounty claims: severity with rationale, in scope only, "
    "reproduction steps, demonstrated impact, redact tokens.")
ADAPTED_WEAK = SOURCE.replace(
    "Software claims: a claim is never a fact.",
    "Bounty claims: a finding is never a fact.")


def registered_log(tmp_path=None, **kw):
    log = TransferLog(tmp_path / "transfer.jsonl" if tmp_path else None)
    log.register(
        "exp-1", actor="operator", source_skill_name="claims",
        source_domain="software-claims",
        target_skill_name="target-skill",
        target_domain="bounty-report-claims",
        source_content=SOURCE, target_suite_bytes=SUITE_BYTES,
        threshold=kw.pop("threshold", 0.8),
        min_n=kw.pop("min_n", 5), registered_at=T0, **kw)
    return log


def score(log, target=ADAPTED_GOOD, suite=SUITE_BYTES, **kw):
    return log.score(
        "exp-1", actor="operator", source_content=SOURCE,
        target_content=target, target_suite_bytes=suite,
        scored_at=T1, **kw)


def test_split_adaptation_and_core_hash():
    segments, adaptations = split_adaptation(SOURCE)
    assert [rid for rid, _ in adaptations] == ["domain"]
    assert len(segments) == 2
    assert "NEEDS_EVIDENCE" in segments[1]
    # Same core, different adaptation: same core hash.
    seg2, _ = split_adaptation(ADAPTED_GOOD)
    assert core_hash(segments) == core_hash(seg2)
    # One core byte different: different hash.
    seg3, _ = split_adaptation(SOURCE.replace("ledger", "ledgerr"))
    assert core_hash(segments) != core_hash(seg3)


@pytest.mark.parametrize("content", [
    "<!-- transfer:adaptation:start id=a -->\nx\n",
    "<!-- transfer:adaptation:end id=a -->\nx\n",
    "<!-- transfer:adaptation:start id=a -->\n"
    "<!-- transfer:adaptation:start id=b -->\n"
    "<!-- transfer:adaptation:end id=b -->\n"
    "<!-- transfer:adaptation:end id=a -->\n",
    "<!-- transfer:adaptation:start id=a -->\nx\n"
    "<!-- transfer:adaptation:end id=b -->\n",
    "<!-- transfer:adaptation:start id=a -->\nx\n"
    "<!-- transfer:adaptation:end id=a -->\n"
    "<!-- transfer:adaptation:start id=a -->\ny\n"
    "<!-- transfer:adaptation:end id=a -->\n",
])
def test_malformed_markers_refused(content):
    with pytest.raises(TransferError):
        split_adaptation(content + "\ncore text\n")


def test_pass_outcome_filed():
    log = registered_log()
    result = score(log)
    assert result.outcome == "pass"
    assert result.before == pytest.approx(1 / 6)
    assert result.after == 1.0
    assert result.n == 6
    assert result.verdict.outcome.value == "ACCEPTED"
    assert result.claim.claim_type == "transfer_result"
    assert log.verify_chain(anchor=log.anchor())


def test_negative_result_filed_not_suppressed():
    log = registered_log()
    result = score(log, target=ADAPTED_WEAK)
    assert result.outcome == "fail"
    assert result.after == pytest.approx(1 / 6)
    # Filing is accurate, so the gate accepts the filing; the
    # experiment outcome stays fail in the log.
    assert result.verdict.outcome.value == "ACCEPTED"
    exp = log.get("exp-1")
    assert exp["scoring"]["outcome"] == "fail"


def test_unregistered_scoring_refused():
    log = TransferLog()
    with pytest.raises(TransferError, match="never registered"):
        score(log)


def test_core_tamper_refused_not_scored():
    log = registered_log()
    tampered = ADAPTED_GOOD.replace("NEEDS_EVIDENCE", "NEEDS_EVIDENCX")
    with pytest.raises(TransferError, match="core differs"):
        score(log, target=tampered)
    assert log.get("exp-1")["scoring"] is None


def test_suite_swap_after_registration_detected():
    log = registered_log()
    swapped = json.dumps(
        {**SUITE, "cases": SUITE["cases"][:5]}).encode()
    with pytest.raises(TransferError, match="suite changed"):
        score(log, suite=swapped)
    assert log.get("exp-1")["scoring"] is None


def test_double_scoring_and_duplicate_registration_refused():
    log = registered_log()
    score(log)
    with pytest.raises(TransferError, match="already scored"):
        score(log)
    with pytest.raises(TransferError, match="already registered"):
        log.register(
            "exp-1", actor="operator", source_skill_name="claims",
            source_domain="software-claims",
            target_skill_name="target-skill",
            target_domain="bounty-report-claims",
            source_content=SOURCE, target_suite_bytes=SUITE_BYTES,
            threshold=0.8, min_n=5, registered_at=T1)


def test_threshold_verdict_exact():
    # 11/14 = 0.7857 < 0.8 fails; 12/15 = 0.8 exactly passes.
    assert derive_outcome(1, 11, 14, threshold=0.8, min_n=12) == "fail"
    assert derive_outcome(1, 12, 15, threshold=0.8, min_n=12) == "pass"
    assert derive_outcome(0, 4, 5, threshold=0.8, min_n=5) == "pass"
    # Below minimum n: insufficient whatever the score.
    assert derive_outcome(0, 5, 5, threshold=0.8, min_n=12) \
        == "insufficient"
    # Ceiling: source already at threshold, no improvement shown.
    assert derive_outcome(12, 12, 15, threshold=0.8, min_n=12) \
        == "insufficient"
    # Regression is a fail, not insufficient.
    assert derive_outcome(10, 9, 10, threshold=0.8, min_n=5) == "fail"


def test_adaptation_diff_measured_and_fraction_capped():
    log = registered_log()
    result = score(log)
    diff = result.adaptation_diff
    assert [r["id"] for r in diff["regions"]] == ["domain"]
    assert diff["regions"][0]["target_bytes"] > \
        diff["regions"][0]["source_bytes"]
    assert diff["total_target_adaptation_bytes"] == \
        diff["regions"][0]["target_bytes"]
    assert 0 < diff["adaptation_fraction"] <= 0.5
    # A target that is mostly adaptation is refused pre-scoring.
    log2 = registered_log(max_adaptation_fraction=0.1)
    with pytest.raises(TransferError, match="adaptation fraction"):
        score(log2)


def test_declared_surface_for_unmarked_source():
    source = ("# Software claims\nA claim is never a fact.\n"
              "Missing evidence is NEEDS_EVIDENCE.\n")
    log = TransferLog()
    log.register(
        "exp-2", actor="operator", source_skill_name="claims",
        source_domain="software-claims",
        target_skill_name="target-skill",
        target_domain="bounty-report-claims",
        source_content=source, target_suite_bytes=SUITE_BYTES,
        threshold=0.8, min_n=5, registered_at=T0,
        adaptation_surface=[{"id": "domain",
                             "source_text": "# Software claims\n"}])
    target = ("<!-- transfer:adaptation:start id=domain -->\n"
              "# Bounty claims: severity, in scope, reproduction "
              "steps, demonstrated impact, redact\n"
              "<!-- transfer:adaptation:end id=domain -->"
              "A claim is never a fact.\n"
              "Missing evidence is NEEDS_EVIDENCE.\n")
    result = log.score(
        "exp-2", actor="operator", source_content=source,
        target_content=target, target_suite_bytes=SUITE_BYTES,
        scored_at=T1)
    assert result.outcome == "pass"
    # Ambiguous or missing declared spans are refused.
    with pytest.raises(TransferError, match="more than once"):
        TransferLog().register(
            "exp-3", actor="operator", source_skill_name="claims",
            source_domain="software-claims",
            target_skill_name="target-skill",
            target_domain="bounty-report-claims",
            source_content="x x NEEDS_EVIDENCE",
            target_suite_bytes=SUITE_BYTES, threshold=0.8, min_n=5,
            registered_at=T0,
            adaptation_surface=[{"id": "domain", "source_text": "x"}])


def test_same_domain_and_bad_threshold_refused():
    with pytest.raises(TransferError, match="domains must differ"):
        TransferLog().register(
            "exp-1", actor="operator", source_skill_name="claims",
            source_domain="software-claims",
            target_skill_name="target-skill",
            target_domain="software-claims",
            source_content=SOURCE, target_suite_bytes=SUITE_BYTES,
            threshold=0.8, min_n=5, registered_at=T0)
    for bad in (0, 1.5, True, float("nan")):
        with pytest.raises(TransferError):
            registered_log(threshold=bad)


def test_replay_tamper_detected(tmp_path):
    log = registered_log(tmp_path)
    score(log, target=ADAPTED_WEAK)
    path = tmp_path / "transfer.jsonl"
    records = [json.loads(line)
               for line in path.read_text().splitlines()]
    # Naive edit: chain hash breaks on reload.
    records[1]["outcome"] = "pass"
    path.write_text("".join(json.dumps(r) + "\n" for r in records))
    with pytest.raises(ValueError):
        TransferLog(path)
    # Rehashed forgery: outcome still does not derive from the
    # pre-declared threshold, replay refuses.
    records[1]["hash"] = record_hash(records[1])
    path.write_text("".join(json.dumps(r) + "\n" for r in records))
    with pytest.raises(ValueError, match="does not derive"):
        TransferLog(path)


def test_scoring_before_registration_timestamp_refused():
    log = registered_log()
    with pytest.raises(TransferError, match="precedes"):
        log.score("exp-1", actor="operator", source_content=SOURCE,
                  target_content=ADAPTED_GOOD,
                  target_suite_bytes=SUITE_BYTES,
                  scored_at="2026-01-01T00:00:00+00:00")


def test_transfer_demo_and_extra_args():
    lines = []
    assert run_transfer_demo(out=lines.append) == 0
    assert any("outcome=fail" in line for line in lines)
    assert main(["transfer-demo", "extra"]) == 2


def test_transfer_001_registration_artifacts():
    """The committed first experiment: registration precedes any
    scoring in the log, suite/source hashes match the files."""
    here = ROOT / "experiments" / "transfer-001"
    log = TransferLog(here / "transfer-log.jsonl")
    exp = log.get("transfer-001")
    assert exp is not None
    reg = exp["registration"]
    suite_bytes = (here / "target-eval.json").read_bytes()
    assert reg["target_suite_sha256"] == sha256_hex(suite_bytes)
    assert reg["suite_n"] == 14
    assert reg["threshold"] == 0.8 and reg["min_n"] == 12
    source = (ROOT / "skills" / "evidence-first-claims"
              / "SKILL.md").read_bytes()
    assert reg["source_sha256"] == sha256_hex(source)
    registry = json.loads(
        (ROOT / "skills" / "registry.json").read_text())
    entry = next(e for e in registry["skills"]
                 if e["name"] == "evidence-first-claims")
    assert reg["source_sha256"] == entry["sha256"]
    assert log.verify_chain(anchor=log.anchor())
    # Scored exactly once, after registration, result filed.
    scoring = exp["scoring"]
    assert scoring is not None
    assert scoring["outcome"] == "pass"
    assert scoring["report"]["before"] == pytest.approx(1 / 14)
    assert scoring["report"]["after"] == 1.0
    assert scoring["verdict"]["outcome"] == "ACCEPTED"
    target = (here / "target-skill.md").read_bytes()
    assert scoring["target_sha256"] == sha256_hex(target)
    assert scoring["target_core_sha256"] == reg["core_sha256"]
    result = json.loads((here / "result.json").read_text())
    assert result["outcome"] == scoring["outcome"]
    assert result["log_anchor"] == list(log.anchor())
