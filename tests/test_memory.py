"""Semantic memory: facts enter only through the gate, provenance
is never stripped, contradictions never silently overwrite."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evidence_runtime import (EvidenceRef, Outcome, SemanticMemory,
                              Verdict, Check)
from evidence_runtime.cli import main
from evidence_runtime.memory import MAX_FIELD_CHARS
from evidence_runtime.schema import canonical, sha256_hex

ROOT = Path(__file__).resolve().parent.parent
T0 = "2026-12-30T00:00:00+00:00"
COMMIT = b"a" * 40
REPORT = b'{"passed": 10, "failed": 0, "total": 10}'


def ev(eid="e1", kind="commit", blob=COMMIT, source="gh:example"):
    ref = EvidenceRef.from_bytes(id=eid, kind=kind, source=source,
                                 data=blob, captured_at=T0)
    return [ref], {eid: blob}


def assert_trusted(memory, value="0.1.1", source="agent-a",
                   subject="skill", predicate="version"):
    evidence, data = ev()
    return memory.assert_fact(subject, predicate, value, source=source,
                              evidence=evidence, evidence_data=data,
                              asserted_at=T0)


# --- gate entry ------------------------------------------------------

def test_fact_with_evidence_becomes_trusted_with_provenance():
    memory = SemanticMemory()
    result = assert_trusted(memory)
    assert result.outcome is Outcome.ACCEPTED
    assert result.status == "trusted"
    facts = memory.query("skill", "version")
    assert len(facts) == 1
    fact = facts[0]
    assert fact.value == "0.1.1"
    # Provenance is always attached, never a bare value.
    assert fact.source == "agent-a"
    assert fact.asserted_at == T0
    assert fact.evidence[0]["kind"] == "commit"
    assert fact.evidence[0]["sha256"] == sha256_hex(COMMIT)
    assert fact.verdict_outcome == "ACCEPTED"
    assert len(fact.verdict_hash) == 64
    assert len(fact.receipt_hash) == 64
    assert fact.confidence == 0.50  # one evidence kind, derived
    d = fact.to_dict()
    for key in ("source", "evidence", "verdict_hash", "receipt_hash",
                "confidence", "asserted_at"):
        assert key in d


def test_fact_without_evidence_is_unverified_never_trusted():
    memory = SemanticMemory()
    result = memory.assert_fact("skill", "version", "9.9.9",
                                source="rumour", asserted_at=T0)
    assert result.outcome is Outcome.NEEDS_EVIDENCE
    assert result.status == "unverified"
    assert memory.query("skill", "version") == []
    unverified = memory.query("skill", "version",
                              include_unverified=True)
    assert [f.value for f in unverified] == ["9.9.9"]
    assert unverified[0].confidence == 0.0
    assert unverified[0].status == "unverified"


def test_evidence_ref_without_bytes_is_unverified():
    memory = SemanticMemory()
    evidence, _ = ev()
    result = memory.assert_fact("skill", "version", "0.1.1",
                                source="agent-a", evidence=evidence,
                                asserted_at=T0)
    assert result.outcome is Outcome.NEEDS_EVIDENCE
    assert memory.query() == []


def test_tampered_evidence_bytes_rejected_not_stored_as_fact():
    memory = SemanticMemory()
    evidence, _ = ev()
    result = memory.assert_fact(
        "skill", "version", "0.1.1", source="agent-a",
        evidence=evidence, evidence_data={"e1": b"b" * 40},
        asserted_at=T0)
    assert result.outcome is Outcome.REJECTED
    assert result.fact is None
    assert memory.query(include_unverified=True,
                        include_contested=True,
                        include_superseded=True) == []
    # The rejection itself is in the audit trail.
    trail = memory.audit_trail()
    assert len(trail) == 1 and trail[0]["kind"] == "reject"


def test_semantically_empty_evidence_rejected():
    memory = SemanticMemory()
    evidence, data = ev(kind="test_report", blob=b'{"passed": 0, '
                                                  b'"failed": 99}')
    result = memory.assert_fact("skill", "version", "0.1.1",
                                source="agent-a", evidence=evidence,
                                evidence_data=data, asserted_at=T0)
    assert result.outcome is Outcome.REJECTED
    assert memory.query() == []


def test_forged_verdict_cannot_insert_fact():
    memory = SemanticMemory()
    forged = Verdict(outcome=Outcome.ACCEPTED, claim_id="mem-000001",
                     claim_hash="a" * 64,
                     checks=[Check("x", "pass")], rationale="trust me")
    # No API accepts a verdict (or a confidence): both are derived.
    with pytest.raises(ValueError):
        memory.assert_fact("skill", "version", "0.1.1", source="mallory",
                           verdict=forged, asserted_at=T0)
    with pytest.raises(ValueError):
        memory.assert_fact("skill", "version", "0.1.1", source="mallory",
                           confidence=0.99, asserted_at=T0)
    assert memory.query() == []
    assert memory.audit_trail() == []


def test_self_reported_confidence_ignored_by_derivation():
    memory = SemanticMemory()
    evidence, data = ev()
    evidence2, data2 = ev("e2", "test_report", REPORT)
    result = memory.assert_fact(
        "skill", "version", "0.1.1", source="agent-a",
        evidence=evidence + evidence2,
        evidence_data={**data, **data2}, asserted_at=T0)
    # Two evidence kinds -> 0.65, whatever the caller hoped for.
    assert result.fact.confidence == 0.65


# --- contradiction / supersede / corroboration ------------------------

def test_contradiction_contested_no_silent_overwrite():
    memory = SemanticMemory()
    assert_trusted(memory, "0.1.1", source="agent-a")
    result = assert_trusted(memory, "0.2.0", source="agent-b")
    assert result.status == "contested"
    # Trusted-only default returns neither side.
    assert memory.query("skill", "version") == []
    contested = memory.query("skill", "version", include_contested=True)
    assert sorted(f.value for f in contested) == ["0.1.1", "0.2.0"]
    assert all(f.status == "contested" for f in contested)
    assert all(f.confidence <= 0.40 for f in contested)


def test_supersede_with_evidence_resolves_and_keeps_history():
    memory = SemanticMemory()
    assert_trusted(memory, "0.1.1", source="agent-a")
    bad = assert_trusted(memory, "0.2.0", source="agent-b")
    evidence, data = ev("e9")
    result = memory.assert_fact(
        "skill", "version", "0.1.1", source="agent-a",
        supersedes=bad.fact.id, reason="wrong release asserted",
        evidence=evidence, evidence_data=data, asserted_at=T0)
    assert result.outcome is Outcome.ACCEPTED
    trusted = memory.query("skill", "version")
    assert [f.value for f in trusted] == ["0.1.1"]
    history = memory.query("skill", "version", include_superseded=True)
    superseded = [f for f in history if f.status == "superseded"]
    assert len(superseded) == 1 and superseded[0].value == "0.2.0"
    assert superseded[0].superseded_by == result.entry_id
    # Superseded fact is still gettable with provenance, never deleted.
    assert memory.get(bad.fact.id).status == "superseded"


def test_supersede_without_evidence_refused_no_effect():
    memory = SemanticMemory()
    assert_trusted(memory, "0.1.1", source="agent-a")
    bad = assert_trusted(memory, "0.2.0", source="agent-b")
    result = memory.assert_fact(
        "skill", "version", "0.1.1", source="agent-a",
        supersedes=bad.fact.id, reason="trust me", asserted_at=T0)
    assert result.outcome is Outcome.NEEDS_EVIDENCE
    # Still contested; the unverified supersede changed nothing.
    assert memory.query("skill", "version") == []
    assert memory.get(bad.fact.id).status == "contested"


def test_supersede_validation_fail_closed():
    memory = SemanticMemory()
    fact = assert_trusted(memory, "0.1.1").fact
    evidence, data = ev("e9")
    with pytest.raises(ValueError):  # unknown fact
        memory.assert_fact("skill", "version", "0.2.0", source="a",
                           supersedes="mem-999999", reason="r",
                           evidence=evidence, evidence_data=data,
                           asserted_at=T0)
    with pytest.raises(ValueError):  # same value = corroboration
        memory.assert_fact("skill", "version", "0.1.1", source="a",
                           supersedes=fact.id, reason="r",
                           evidence=evidence, evidence_data=data,
                           asserted_at=T0)
    with pytest.raises(ValueError):  # missing reason
        memory.assert_fact("skill", "version", "0.2.0", source="a",
                           supersedes=fact.id,
                           evidence=evidence, evidence_data=data,
                           asserted_at=T0)
    with pytest.raises(ValueError):  # wrong subject+predicate
        memory.assert_fact("other", "version", "0.2.0", source="a",
                           supersedes=fact.id, reason="r",
                           evidence=evidence, evidence_data=data,
                           asserted_at=T0)
    assert [f.value for f in memory.query()] == ["0.1.1"]


def test_corroboration_distinct_sources_only():
    memory = SemanticMemory()
    first = assert_trusted(memory, "0.1.1", source="agent-a")
    assert first.fact.confidence == 0.50
    again = assert_trusted(memory, "0.1.1", source="agent-a")
    assert again.status == "corroborated"
    assert again.fact.id == first.fact.id
    # Same source repeating itself does not inflate confidence.
    assert again.fact.confidence == 0.50
    assert again.fact.corroborating_sources == ()
    other = assert_trusted(memory, "0.1.1", source="agent-b")
    assert other.fact.confidence == 0.60
    assert other.fact.corroborating_sources == ("agent-b",)
    # Still one fact, not duplicates.
    assert len(memory.query("skill", "version")) == 1


def test_query_filters_and_deterministic_order():
    memory = SemanticMemory()
    assert_trusted(memory, "0.1.1", subject="skill")
    assert_trusted(memory, "MIT", subject="skill", predicate="license")
    assert_trusted(memory, "1.0", subject="other")
    assert [f.predicate for f in memory.query("skill")] == [
        "version", "license"]
    assert [f.value for f in memory.query(predicate="license")] == [
        "MIT"]
    assert len(memory.query()) == 3
    with pytest.raises(ValueError):
        memory.query(subject=123)


# --- persistence / chain ----------------------------------------------

def test_persistence_roundtrip_and_anchor(tmp_path):
    path = tmp_path / "memory.jsonl"
    memory = SemanticMemory(path)
    assert_trusted(memory)
    memory.assert_fact("skill", "version", "9.9.9", source="rumour",
                       asserted_at=T0)
    anchor = memory.anchor()
    assert anchor[0] == 2
    reloaded = SemanticMemory(path)
    assert reloaded.verify_chain(anchor=anchor)
    assert [f.value for f in reloaded.query()] == ["0.1.1"]
    assert reloaded.query(include_unverified=True)[-1].value == "9.9.9"
    # Appending after reload continues the chain.
    assert_trusted(reloaded, "MIT", predicate="license")
    assert SemanticMemory(path).verify_chain()
    assert SemanticMemory(path).anchor()[0] == 3


def test_store_tamper_detected_on_load(tmp_path):
    path = tmp_path / "memory.jsonl"
    memory = SemanticMemory(path)
    assert_trusted(memory)
    lines = path.read_text().splitlines()
    record = json.loads(lines[0])
    record["value"] = "6.6.6"  # hand-edit the fact
    path.write_text(json.dumps(record) + "\n")
    with pytest.raises(ValueError):
        SemanticMemory(path)


def test_store_truncation_detected_with_anchor(tmp_path):
    path = tmp_path / "memory.jsonl"
    memory = SemanticMemory(path)
    assert_trusted(memory)
    assert_trusted(memory, "MIT", predicate="license")
    anchor = memory.anchor()
    lines = path.read_text().splitlines()
    path.write_text(lines[0] + "\n")  # truncate to a valid prefix
    truncated = SemanticMemory(path)
    assert truncated.verify_chain()  # internal consistency only
    assert not truncated.verify_chain(anchor=anchor)
    assert not truncated.verify_chain(expected_length=True)


def test_store_duplicate_keys_and_nan_rejected(tmp_path):
    path = tmp_path / "memory.jsonl"
    memory = SemanticMemory(path)
    assert_trusted(memory)
    raw = path.read_text()
    path.write_text(raw.replace('"seq": 1', '"seq": 1, "seq": 1'))
    with pytest.raises(ValueError):
        SemanticMemory(path)
    path.write_text('{"seq": NaN}\n')
    with pytest.raises(ValueError):
        SemanticMemory(path)


def test_symlink_store_path_refused(tmp_path):
    target = tmp_path / "real.jsonl"
    target.write_text("")
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)
    with pytest.raises(ValueError):
        SemanticMemory(link)
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    link_dir = tmp_path / "linkdir"
    link_dir.symlink_to(real_dir, target_is_directory=True)
    with pytest.raises(ValueError):
        SemanticMemory(link_dir / "memory.jsonl")


def test_audit_trail_copies_cannot_mutate_store():
    memory = SemanticMemory()
    assert_trusted(memory)
    trail = memory.audit_trail()
    trail[0]["value"] = "hacked"
    assert memory.query()[0].value == "0.1.1"
    assert memory.verify_chain()


# --- type boundaries ----------------------------------------------------

@pytest.mark.parametrize("kwargs", [
    {"subject": None}, {"subject": 123}, {"subject": ""},
    {"subject": "x" * (MAX_FIELD_CHARS + 1)},
    {"predicate": ["version"]}, {"source": None}, {"source": ""},
    {"value": None}, {"value": ["0.1.1"]}, {"value": {"v": 1}},
    {"value": float("nan")}, {"value": float("inf")},
    {"asserted_at": "garbage"}, {"asserted_at": 123},
    {"evidence": ["not-a-ref"]}, {"evidence_data": {"e1": "text"}},
    {"evidence_data": []},
])
def test_type_confusion_fail_closed(kwargs):
    memory = SemanticMemory()
    call = {"subject": "skill", "predicate": "version",
            "value": "0.1.1", "source": "agent-a", "asserted_at": T0}
    call.update(kwargs)
    with pytest.raises(ValueError):
        memory.assert_fact(**call)
    assert memory.audit_trail() == []


def test_scalar_value_types_and_canonical_distinction():
    memory = SemanticMemory()
    assert_trusted(memory, 164, predicate="test_count")
    assert memory.query(predicate="test_count")[0].value == 164
    # 1 and True are different values canonically: contested, not merged.
    assert_trusted(memory, 1, predicate="flag")
    result = assert_trusted(memory, True, predicate="flag")
    assert result.status == "contested"


def test_no_bare_value_api():
    memory = SemanticMemory()
    for name in ("get_value", "value_of", "lookup", "recall_value"):
        assert not hasattr(memory, name)


# --- CLI ------------------------------------------------------------------

def test_memory_demo_cli_exit_zero():
    proc = subprocess.run(
        [sys.executable, "-m", "evidence_runtime", "memory-demo"],
        cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "contested" in proc.stdout
    assert "provenance:" in proc.stdout
    assert "chain valid: True" in proc.stdout


def test_memory_demo_extra_args_usage_error():
    assert main(["memory-demo", "extra"]) == 2
