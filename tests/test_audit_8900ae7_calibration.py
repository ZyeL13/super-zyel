"""Audit 8900ae7 calibration regressions N1-N3.

N1 subgroup differencing: a below-floor cell in any released
partition (by_source/by_kind/bins) suppresses every score
aggregate, so no combination of released aggregates recovers the
small subgroup's score; counts stay, labelled
suppressed_differencing_risk. All-cells-above-floor still releases.

N2 fact backdate confidence: created_at before the fact's latest
confidence-affecting event (assertion/corroboration) refuses, as
does a future created_at; confidence is bound as-of creation.

N3 foreign-memory resolve: registration records the assertion
record_hash; resolving against a foreign memory reusing the
id/triple/source refuses, legitimate same-memory status
transitions still resolve, legacy unbound records refuse.
"""
import json

import pytest

from evidence_runtime.calibration import CalibrationStore
from evidence_runtime.memory import SemanticMemory
from evidence_runtime.schema import EvidenceRef, canonical, sha256_hex

T0 = "2026-12-31T00:00:00+00:00"
T1 = "2026-12-31T01:00:00+00:00"
T2 = "2026-12-31T02:00:00+00:00"
T3 = "2026-12-31T03:00:00+00:00"
T4 = "2026-12-31T04:00:00+00:00"
COMMIT = b"9f2c4a1b8e7d6c5a4b3a291807f6e5d4c3b2a190"
REPORT = b'{"passed": 10, "failed": 0, "total": 10}'


def ev(eid="ev:1", kind="commit", blob=COMMIT):
    return EvidenceRef.from_bytes(
        id=eid, kind=kind, source="github:example", data=blob,
        captured_at=T1)


def _seed(store, specs):
    """specs: list of (confidence, outcome, source[, kind])."""
    ids = []
    for i, spec in enumerate(specs):
        confidence, _outcome, source = spec[:3]
        kind = spec[3] if len(spec) > 3 else "forecast"
        ids.append(store.register_prediction(
            f"event {i}", confidence, source=source, kind=kind,
            created_at=T0).id)
    for i, (pid, spec) in enumerate(zip(ids, specs)):
        result = store.resolve(
            pid, spec[1], source="resolver",
            evidence=[ev(f"ev:{i}", "test_report", REPORT)],
            evidence_data={f"ev:{i}": REPORT}, resolved_at=T1)
        assert result.status == "resolved"
    return ids


def _assert_all_scores_suppressed(report):
    assert report.status == "SUPPRESSED_DIFFERENCING_RISK"
    assert report.suppression == "suppressed_differencing_risk"
    assert report.to_dict()["suppression"] == \
        "suppressed_differencing_risk"
    assert report.brier is None and report.ece is None
    for group in list(report.by_source.values()) \
            + list(report.by_kind.values()):
        assert group["brier"] is None and group["ece"] is None
        assert group["status"] == "suppressed_differencing_risk"
    for b in report.bins:
        assert b["mean_predicted"] is None
        assert b["observed_frequency"] is None
        assert b["gap"] is None
        assert b["status"] == "suppressed_differencing_risk"
    assert all(b["suggested_confidence"] is None
               for b in report.suggestion["bins"])
    assert "suppressed_differencing_risk" in \
        report.suggestion["note"]


# ---------------------------------------------------------------- N1
def test_n1_trigger_alice_bob_differencing_suppressed():
    store = CalibrationStore()
    _seed(store, [(0.9, True, "alice")] * 20
          + [(0.9, False, "bob")])
    report = store.report()
    # Old release: 21*overall - 20*alice = 0.81 = bob's Brier.
    # Now no released aggregate carries a score to difference.
    _assert_all_scores_suppressed(report)
    assert report.resolved == 21
    assert report.by_source["alice"]["resolved"] == 20
    assert report.by_source["bob"]["resolved"] == 1
    assert report.by_kind["forecast"]["resolved"] == 21
    assert report.bins[9]["count"] == 21


def test_n1_by_kind_below_floor_suppresses_source_and_overall():
    store = CalibrationStore()
    _seed(store, [(0.9, True, "agent", "forecast")] * 20
          + [(0.9, False, "agent", "verdict")])
    report = store.report()
    _assert_all_scores_suppressed(report)
    # by_source cell (21) is above floor but is the complement.
    assert report.by_source["agent"]["resolved"] == 21
    assert report.by_kind["verdict"]["resolved"] == 1


def test_n1_bin_below_floor_suppresses_everything():
    store = CalibrationStore()
    _seed(store, [(0.9, True, "agent")] * 20
          + [(0.5, False, "agent")])
    report = store.report()
    _assert_all_scores_suppressed(report)
    assert report.bins[9]["count"] == 20
    assert report.bins[5]["count"] == 1
    assert report.by_source["agent"]["resolved"] == 21


def test_n1_cross_partition_below_floor_cell_suppresses_clean_cells():
    # by_source cells (20/20) and the single bin (40) are clean;
    # only by_kind has a below-floor cell. Cross-partition
    # differencing (source vs kind vs overall) must still fail.
    store = CalibrationStore()
    _seed(store, [(0.9, True, "alice", "forecast")] * 20
          + [(0.9, True, "bob", "forecast")] * 19
          + [(0.9, False, "bob", "verdict")])
    report = store.report()
    _assert_all_scores_suppressed(report)
    assert report.by_source["alice"]["resolved"] == 20
    assert report.by_source["bob"]["resolved"] == 20
    assert report.bins[9]["count"] == 40


def test_n1_raised_floor_also_suppresses():
    store = CalibrationStore()
    _seed(store, [(0.9, True, "alice")] * 20
          + [(0.9, True, "bob")] * 20)
    assert store.report().status == "CALIBRATED"
    raised = store.report(min_resolved=30)
    _assert_all_scores_suppressed(raised)
    assert raised.min_resolved == 30


def test_n1_all_cells_above_floor_releases_scores():
    store = CalibrationStore()
    _seed(store, [(0.5, i < 10, "alice") for i in range(20)]
          + [(0.9, i < 18, "bob") for i in range(20)])
    report = store.report()
    assert report.status == "CALIBRATED"
    assert report.suppression is None
    assert report.brier is not None and report.ece is not None
    assert report.by_source["alice"]["status"] == "CALIBRATED"
    assert report.by_source["alice"]["brier"] == 0.25
    assert report.by_source["bob"]["brier"] == 0.09
    assert report.by_kind["forecast"]["resolved"] == 40
    assert report.by_kind["forecast"]["brier"] == report.brier
    assert report.bins[5]["observed_frequency"] == 0.5
    assert report.bins[5]["status"] == "CALIBRATED"
    assert report.bins[9]["observed_frequency"] == 0.9
    assert report.suggestion["bins"][9]["suggested_confidence"] \
        == 0.9
    # Empty bins carry no outcomes and do not suppress release.
    assert report.bins[0]["count"] == 0
    assert report.bins[0]["status"] == "INSUFFICIENT"
    assert report.bins[0]["observed_frequency"] is None


# ---------------------------------------------------------------- N2
def _corroborated_fact(memory):
    fact = memory.assert_fact(
        "pkg", "version", "1.0", source="builder", asserted_at=T0,
        evidence=[ev("ev:a")],
        evidence_data={"ev:a": COMMIT}).fact
    assert fact.confidence == 0.5
    for i, (source, at) in enumerate(
            (("b", T1), ("c", T2), ("d", T3))):
        memory.assert_fact(
            "pkg", "version", "1.0", source=source, asserted_at=at,
            evidence=[ev(f"ev:corr{i}")],
            evidence_data={f"ev:corr{i}": COMMIT})
    fact = memory.get(fact.id)
    assert fact.confidence == 0.8
    return fact


def test_n2_backdated_registration_refused_as_of_latest_event():
    memory, store = SemanticMemory(), CalibrationStore()
    fact = _corroborated_fact(memory)
    # Confidence 0.8 was earned at T3; recording it at T0 (when
    # confidence was 0.5) or T2 (0.7) is backdating.
    for backdated in (T0, T1, T2):
        with pytest.raises(ValueError, match="backdate"):
            store.register_fact_prediction(
                fact, memory, created_at=backdated)
    assert store.predictions() == []
    pred = store.register_fact_prediction(fact, memory,
                                          created_at=T3)
    assert pred.confidence == 0.8 and pred.created_at == T3
    assert pred.fact_asserted_at == T0


def test_n2_corroborate_while_superseding_event_bounds_creation():
    memory, store = SemanticMemory(), CalibrationStore()
    fact = memory.assert_fact(
        "pkg", "version", "1.0", source="a", asserted_at=T0,
        evidence=[ev("ev:a")],
        evidence_data={"ev:a": COMMIT}).fact
    rival = memory.assert_fact(
        "pkg", "version", "2.0", source="b", asserted_at=T1,
        evidence=[ev("ev:b")],
        evidence_data={"ev:b": COMMIT}).fact
    assert memory.get(fact.id).status == "contested"
    # Superseding the rival with fact's value corroborates fact
    # at T2 and restores trusted status / uncapped confidence.
    memory.assert_fact(
        "pkg", "version", "1.0", source="c", asserted_at=T2,
        supersedes=rival.id, reason="2.0 was a typo",
        evidence=[ev("ev:c")], evidence_data={"ev:c": COMMIT})
    fact = memory.get(fact.id)
    assert fact.status == "trusted" and fact.confidence == 0.6
    with pytest.raises(ValueError, match="backdate"):
        store.register_fact_prediction(fact, memory, created_at=T1)
    pred = store.register_fact_prediction(fact, memory,
                                          created_at=T2)
    assert pred.confidence == 0.6


def test_n2_future_created_at_refused():
    memory, store = SemanticMemory(), CalibrationStore()
    fact = memory.assert_fact(
        "pkg", "version", "1.0", source="builder", asserted_at=T0,
        evidence=[ev("ev:a")],
        evidence_data={"ev:a": COMMIT}).fact
    with pytest.raises(ValueError, match="future"):
        store.register_fact_prediction(
            fact, memory, created_at="2999-01-01T00:00:00+00:00")
    assert store.predictions() == []


# ---------------------------------------------------------------- N3
def _fact_in(memory, eid="ev:a", at=T0):
    return memory.assert_fact(
        "pkg", "version", "1.0", source="builder", asserted_at=at,
        evidence=[ev(eid)], evidence_data={eid: COMMIT}).fact


def test_n3_foreign_memory_superseded_refused_same_memory_resolves():
    mem1, mem2, store = SemanticMemory(), SemanticMemory(), \
        CalibrationStore()
    fact = _fact_in(mem1)
    pred = store.register_fact_prediction(fact, mem1, created_at=T0)
    assert pred.fact_record_hash == fact.record_hash
    assert pred.to_dict()["fact_record_hash"] == fact.record_hash
    # mem2: same id/triple/source, different assertion record,
    # then superseded there while mem1 stays trusted.
    foreign = _fact_in(mem2, eid="ev:foreign", at=T1)
    assert foreign.id == fact.id
    assert foreign.record_hash != fact.record_hash
    mem2.assert_fact(
        "pkg", "version", "2.0", source="builder", asserted_at=T2,
        supersedes=foreign.id, reason="released",
        evidence=[ev("ev:z")], evidence_data={"ev:z": COMMIT})
    assert mem2.get(foreign.id).status == "superseded"
    assert mem1.get(fact.id).status == "trusted"
    with pytest.raises(ValueError, match="record_hash"):
        store.resolve_fact_prediction(
            pred.id, mem2, source="resolver",
            evidence=[ev("ev:r", "test_report", REPORT)],
            evidence_data={"ev:r": REPORT}, resolved_at=T3)
    assert store.get(pred.id).status == "unresolved"
    result = store.resolve_fact_prediction(
        pred.id, mem1, source="resolver",
        evidence=[ev("ev:r2", "test_report", REPORT)],
        evidence_data={"ev:r2": REPORT}, resolved_at=T3)
    assert result.status == "resolved" and result.outcome is True


def test_n3_foreign_memory_trusted_also_refused():
    mem1, mem2, store = SemanticMemory(), SemanticMemory(), \
        CalibrationStore()
    fact = _fact_in(mem1)
    pred = store.register_fact_prediction(fact, mem1, created_at=T0)
    foreign = _fact_in(mem2, eid="ev:foreign")
    assert foreign.status == "trusted"
    assert foreign.record_hash != fact.record_hash
    with pytest.raises(ValueError, match="foreign memory"):
        store.resolve_fact_prediction(
            pred.id, mem2, source="resolver",
            evidence=[ev("ev:r", "test_report", REPORT)],
            evidence_data={"ev:r": REPORT}, resolved_at=T1)
    assert store.get(pred.id).status == "unresolved"


def test_n3_same_memory_corroborate_then_supersede_resolves_false():
    memory, store = SemanticMemory(), CalibrationStore()
    fact = _fact_in(memory)
    pred = store.register_fact_prediction(fact, memory,
                                          created_at=T0)
    # Corroboration changes confidence, not the assertion record.
    memory.assert_fact(
        "pkg", "version", "1.0", source="other", asserted_at=T1,
        evidence=[ev("ev:corr")],
        evidence_data={"ev:corr": COMMIT})
    assert memory.get(fact.id).confidence == 0.6
    assert memory.get(fact.id).record_hash == fact.record_hash
    memory.assert_fact(
        "pkg", "version", "2.0", source="builder", asserted_at=T2,
        supersedes=fact.id, reason="released",
        evidence=[ev("ev:z")], evidence_data={"ev:z": COMMIT})
    assert memory.get(fact.id).status == "superseded"
    assert memory.get(fact.id).record_hash == fact.record_hash
    result = store.resolve_fact_prediction(
        pred.id, memory, source="resolver",
        evidence=[ev("ev:r", "test_report", REPORT)],
        evidence_data={"ev:r": REPORT}, resolved_at=T3)
    assert result.status == "resolved" and result.outcome is False


def test_n3_binding_persists_across_reload(tmp_path):
    path = tmp_path / "calibration.jsonl"
    memory, store = SemanticMemory(), CalibrationStore(path)
    fact = _fact_in(memory)
    pred = store.register_fact_prediction(fact, memory,
                                          created_at=T0)
    reloaded = CalibrationStore(path)
    got = reloaded.get(pred.id)
    assert got.fact_record_hash == fact.record_hash
    foreign_mem = SemanticMemory()
    _fact_in(foreign_mem, eid="ev:foreign")
    with pytest.raises(ValueError, match="record_hash"):
        reloaded.resolve_fact_prediction(
            pred.id, foreign_mem, source="resolver",
            evidence=[ev("ev:r", "test_report", REPORT)],
            evidence_data={"ev:r": REPORT}, resolved_at=T1)
    result = reloaded.resolve_fact_prediction(
        pred.id, memory, source="resolver",
        evidence=[ev("ev:r2", "test_report", REPORT)],
        evidence_data={"ev:r2": REPORT}, resolved_at=T1)
    assert result.status == "resolved" and result.outcome is True


def test_n3_legacy_unbound_fact_prediction_loads_but_refuses(tmp_path):
    path = tmp_path / "calibration.jsonl"
    memory, store = SemanticMemory(), CalibrationStore(path)
    fact = _fact_in(memory)
    pred = store.register_fact_prediction(fact, memory,
                                          created_at=T0)
    # Rewrite as a pre-binding log: no fact_record_hash /
    # fact_asserted_at keys, rechained.
    records = [json.loads(line)
               for line in path.read_text().splitlines()]
    assert len(records) == 1
    records[0]["prediction"].pop("fact_record_hash")
    records[0]["prediction"].pop("fact_asserted_at")
    records[0]["hash"] = sha256_hex(canonical(
        {k: v for k, v in records[0].items() if k != "hash"}))
    path.write_text(canonical(records[0]) + "\n")
    reloaded = CalibrationStore(path)
    got = reloaded.get(pred.id)
    assert got.fact_record_hash is None
    assert got.fact_asserted_at is None
    with pytest.raises(ValueError, match="fact_record_hash"):
        reloaded.resolve_fact_prediction(
            pred.id, memory, source="resolver",
            evidence=[ev("ev:r", "test_report", REPORT)],
            evidence_data={"ev:r": REPORT}, resolved_at=T1)
    assert reloaded.get(pred.id).status == "unresolved"
