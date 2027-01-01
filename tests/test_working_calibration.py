"""Working memory + confidence calibration: bounded set, recorded
eviction/expiry, promotion only through the gate; predictions
resolved only through the gate, calibration derived, minimum-n
honesty. Adversarial: forged logs, score injection, type confusion.
"""
import json

import pytest

from evidence_runtime.calibration import CalibrationStore
from evidence_runtime.memory import SemanticMemory
from evidence_runtime.schema import EvidenceRef, canonical, sha256_hex
from evidence_runtime.working_memory import WorkingMemory

T0 = "2026-12-31T00:00:00+00:00"
T1 = "2026-12-31T01:00:00+00:00"
T2 = "2026-12-31T02:00:00+00:00"
COMMIT = b"9f2c4a1b8e7d6c5a4b3a291807f6e5d4c3b2a190"
REPORT = b'{"passed": 10, "failed": 0, "total": 10}'


def ev(eid="ev:1", kind="commit", blob=COMMIT):
    return EvidenceRef.from_bytes(
        id=eid, kind=kind, source="github:example", data=blob,
        captured_at=T1)


# ------------------------------------------------------------ working
def test_capacity_eviction_recorded_lowest_priority_oldest():
    wm = WorkingMemory(capacity=2)
    wm.add("goal", "g", source="op", priority=50, created_at=T0)
    wm.add("hypothesis", "h1", source="agent", priority=10,
           created_at=T0)
    wm.add("hypothesis", "h2", source="agent", priority=90,
           created_at=T0)
    snap = wm.snapshot(now=T0)
    assert [i.content for i in snap] == ["h2", "g"]
    evictions = [r for r in wm.audit_trail() if r["event"] == "evict"]
    assert len(evictions) == 1
    assert evictions[0]["item_id"] == "wm-000002"
    assert evictions[0]["reason"] == "capacity"
    assert wm.get("wm-000002", now=T0).status == "evicted"
    assert wm.verify_chain(anchor=wm.anchor())


def test_expired_excluded_and_sweep_records():
    wm = WorkingMemory()
    wm.add("observation", "temp", source="agent", created_at=T0,
           expires_at=T1)
    wm.add("goal", "keep", source="op", created_at=T0)
    assert [i.content for i in wm.snapshot(now=T2)] == ["keep"]
    assert wm.get("wm-000001", now=T2).status == "expired"
    swept = wm.sweep(actor="agent", at=T2)
    assert [i.id for i in swept] == ["wm-000001"]
    assert [r["event"] for r in wm.audit_trail()] == [
        "add", "add", "expire"]
    # Expire-before-due is not a thing replay accepts.
    wm2 = WorkingMemory()
    wm2.add("observation", "temp", source="agent", created_at=T0,
            expires_at=T2)
    assert wm2.sweep(actor="agent", at=T1) == []


def test_contradictory_hypotheses_coexist_labelled():
    wm = WorkingMemory()
    wm.add("hypothesis", "x is true", source="a", created_at=T0)
    wm.add("hypothesis", "x is false", source="b", created_at=T0)
    snap = wm.snapshot(now=T0, kind="hypothesis")
    assert {i.content for i in snap} == {"x is true", "x is false"}
    assert all(i.source and i.created_at for i in snap)


def test_promotion_without_evidence_earns_nothing():
    wm = WorkingMemory()
    memory = SemanticMemory()
    item = wm.add("hypothesis", "disk is slow", source="agent",
                  created_at=T0, claim=("disk", "bottleneck", "slow"))
    result = wm.promote(item.id, memory, "disk", "bottleneck",
                        "slow", source="agent", at=T0)
    assert result.status == "unverified"
    assert memory.query("disk", "bottleneck") == []
    assert wm.get(item.id, now=T0).status == "active"
    # With evidence: gate accepts, fact trusted, item resolved.
    result = wm.promote(item.id, memory, "disk", "bottleneck",
                        "slow", source="agent", evidence=[ev()],
                        evidence_data={"ev:1": COMMIT}, at=T1)
    assert result.status == "trusted"
    assert [f.value for f in memory.query("disk", "bottleneck")] \
        == ["slow"]
    resolved = wm.get(item.id, now=T1)
    assert resolved.status == "resolved"
    assert resolved.reason == f"promoted:{result.fact.id}"


def test_update_resolve_and_immutables():
    wm = WorkingMemory()
    item = wm.add("open_question", "why?", source="agent",
                  created_at=T0)
    updated = wm.update(item.id, actor="op", at=T1, priority=99,
                        links=[("fact", "mem-000001")])
    assert updated.priority == 99
    assert updated.links == ({"kind": "fact", "id": "mem-000001"},)
    assert updated.source == "agent"  # provenance immutable
    wm.resolve(item.id, actor="op", resolution="answered", at=T2)
    with pytest.raises(ValueError, match="resolved"):
        wm.update(item.id, actor="op", at=T2, priority=1)
    with pytest.raises(ValueError, match="unknown"):
        wm.resolve("wm-999999", actor="op", resolution="x", at=T2)


def test_working_type_confusion_and_injection_refused():
    wm = WorkingMemory()
    with pytest.raises(ValueError):
        wm.add("fact", "nope", source="a", created_at=T0)
    with pytest.raises(ValueError):
        wm.add("goal", {"nested": 1}, source="a", created_at=T0)
    with pytest.raises(ValueError):
        wm.add("goal", "g", source="a", priority=True, created_at=T0)
    with pytest.raises(ValueError):
        wm.add("goal", "g", source="a", priority=101, created_at=T0)
    with pytest.raises(ValueError, match="unexpected"):
        wm.add("goal", "g", source="a", created_at=T0,
               status="trusted")
    with pytest.raises(ValueError):
        wm.add("goal", "g", source="a", created_at=T0,
               expires_at=T0)
    with pytest.raises(ValueError):
        WorkingMemory(capacity=0)
    with pytest.raises(ValueError):
        wm.add("goal", "g", source="a", created_at=T0,
               links=[("fact", "x"), ("fact", "x")])


def test_working_persistence_replay_and_tamper(tmp_path):
    path = tmp_path / "working.jsonl"
    wm = WorkingMemory(path, capacity=2)
    wm.add("goal", "g", source="op", created_at=T0)
    wm.add("hypothesis", "h", source="agent", priority=1,
           created_at=T0)
    wm.add("goal", "g2", source="op", created_at=T1)
    anchor = wm.anchor()
    reloaded = WorkingMemory(path, capacity=2)
    assert reloaded.verify_chain(anchor=anchor)
    assert [i.content for i in reloaded.snapshot(now=T1)] == ["g", "g2"]
    # Hand-edit content, rechain hashes: replay still binds
    # actor/source/time, but a content swap is only caught by the
    # external anchor -- which is exactly what it is for.
    lines = path.read_text().splitlines()
    record = json.loads(lines[0])
    record["item"]["content"] = "forged goal"
    record["hash"] = sha256_hex(canonical(
        {k: v for k, v in record.items() if k != "hash"}))
    # Fix the chain forward so only the anchor can tell.
    out = [record]
    for line in lines[1:]:
        nxt = json.loads(line)
        nxt["prev_hash"] = out[-1]["hash"]
        nxt["hash"] = sha256_hex(canonical(
            {k: v for k, v in nxt.items() if k != "hash"}))
        out.append(nxt)
    path.write_text("\n".join(canonical(r) for r in out) + "\n")
    forged = WorkingMemory(path, capacity=2)
    assert not forged.verify_chain(anchor=anchor)
    # Internally impossible: evict a resolved item, rechained.
    path2 = tmp_path / "w2.jsonl"
    wm2 = WorkingMemory(path2)
    item = wm2.add("goal", "g", source="op", created_at=T0)
    wm2.resolve(item.id, actor="op", resolution="done", at=T1)
    recs = wm2.audit_trail()
    forged_rec = {"seq": 3, "event": "evict", "at": T2,
                  "item_id": item.id, "item": None, "actor": "op",
                  "reason": "capacity",
                  "prev_hash": recs[-1]["hash"], "hash": ""}
    forged_rec["hash"] = sha256_hex(canonical(
        {k: v for k, v in forged_rec.items() if k != "hash"}))
    path2.write_text("\n".join(
        canonical(r) for r in recs + [forged_rec]) + "\n")
    with pytest.raises(ValueError, match="resolved"):
        WorkingMemory(path2)


def test_working_symlink_refused(tmp_path):
    real = tmp_path / "real.jsonl"
    real.write_text("")
    link = tmp_path / "link.jsonl"
    link.symlink_to(real)
    with pytest.raises(ValueError, match="symlink"):
        WorkingMemory(link)


# --------------------------------------------------------- calibration
def _seed(store, n=25, confidence=0.9, true_count=10,
          source="agent"):
    ids = [store.register_prediction(
        f"event {i}", confidence, source=source,
        created_at=T0).id for i in range(n)]
    for i, pid in enumerate(ids):
        result = store.resolve(
            pid, i < true_count, source="resolver",
            evidence=[ev(f"ev:{i}", "test_report", REPORT)],
            evidence_data={f"ev:{i}": REPORT}, resolved_at=T1)
        assert result.status == "resolved"
    return ids


def test_calibration_math_exact_overconfidence():
    store = CalibrationStore()
    _seed(store)
    report = store.report()
    assert report.status == "CALIBRATED"
    assert report.resolved == 25 and report.unresolved == 0
    assert report.brier == 0.49  # (10*.01 + 15*.81)/25
    assert report.ece == 0.5     # |0.9 - 0.4|
    top = report.bins[-1]
    assert top["count"] == 25
    assert top["mean_predicted"] == 0.9
    assert top["observed_frequency"] == 0.4
    assert report.suggestion["label"] == "suggestion_not_applied"
    assert report.suggestion["bins"][-1]["suggested_confidence"] == 0.4
    assert report.by_source["agent"]["brier"] == 0.49
    assert store.verify_chain(anchor=store.anchor())


def test_calibration_insufficient_below_minimum():
    store = CalibrationStore()
    _seed(store, n=5, true_count=5)
    report = store.report()
    assert report.status == "INSUFFICIENT"
    assert report.resolved == 5
    assert report.brier is None and report.ece is None
    assert report.suggestion is None
    # A smaller caller minimum cannot lower the MIN_RESOLVED
    # floor (S2-4): still INSUFFICIENT, counts only.
    lowered = store.report(min_resolved=5)
    assert lowered.status == "INSUFFICIENT"
    assert lowered.brier is None and lowered.min_resolved == 20


def test_resolution_requires_gate_accepted_evidence():
    store = CalibrationStore()
    pred = store.register_prediction("it rains", 0.7, source="agent",
                                     created_at=T0)
    # No evidence: NEEDS_EVIDENCE attempt, resolves nothing.
    result = store.resolve(pred.id, True, source="resolver",
                           resolved_at=T1)
    assert result.status == "unresolved"
    assert store.get(pred.id).status == "unresolved"
    assert store.report().attempts == 1
    # Forged/tampered evidence bytes: REJECTED attempt.
    bad = ev("ev:bad", "test_report", REPORT)
    result = store.resolve(
        pred.id, True, source="resolver", evidence=[bad],
        evidence_data={"ev:bad": b'{"passed": 0, "failed": 9}'},
        resolved_at=T1)
    assert result.status == "unresolved"
    # Real evidence resolves; duplicate resolution refused.
    result = store.resolve(
        pred.id, True, source="resolver",
        evidence=[ev("ev:ok", "test_report", REPORT)],
        evidence_data={"ev:ok": REPORT}, resolved_at=T2)
    assert result.status == "resolved"
    with pytest.raises(ValueError, match="duplicate"):
        store.resolve(pred.id, False, source="resolver",
                      evidence=[ev("ev:ok2", "test_report", REPORT)],
                      evidence_data={"ev:ok2": REPORT},
                      resolved_at=T2)


def test_prediction_validation_and_score_injection_refused():
    store = CalibrationStore()
    for bad in (0, 1, 0.0, 1.0, True, float("nan"), float("inf"),
                "0.9", None):
        with pytest.raises(ValueError):
            store.register_prediction("x", bad, source="a",
                                      created_at=T0)
    with pytest.raises(ValueError, match="unexpected"):
        store.register_prediction("x", 0.5, source="a",
                                  created_at=T0, brier=0.0)
    pred = store.register_prediction("x", 0.5, source="a",
                                     created_at=T0)
    with pytest.raises(ValueError, match="unexpected"):
        store.resolve(pred.id, True, source="r", resolved_at=T1,
                      verdict="ACCEPTED")
    with pytest.raises(ValueError, match="predates"):
        store.resolve(pred.id, True, source="r",
                      resolved_at="2026-12-30T00:00:00+00:00")
    with pytest.raises(ValueError):
        store.resolve(pred.id, "yes", source="r", resolved_at=T1)
    with pytest.raises(ValueError, match="unknown"):
        store.resolve("pred-999999", True, source="r",
                      resolved_at=T1)


def test_fact_prediction_integration_supersede_resolves_false():
    memory = SemanticMemory()
    store = CalibrationStore()
    fact = memory.assert_fact(
        "pkg", "version", "1.0", source="builder", asserted_at=T0,
        evidence=[ev("ev:a"), ev("ev:b", "test_report", REPORT)],
        evidence_data={"ev:a": COMMIT, "ev:b": REPORT}).fact
    assert fact.confidence == 0.65
    pred = store.register_fact_prediction(fact, memory, created_at=T0)
    assert pred.confidence == 0.65 and pred.kind == "fact"
    assert pred.ref_id == fact.id
    with pytest.raises(ValueError, match="duplicate"):
        store.register_fact_prediction(fact, memory, created_at=T0)
    # Still trusted: resolves true through the gate.
    result = store.resolve_fact_prediction(
        pred.id, memory, source="resolver",
        evidence=[ev("ev:c", "test_report", REPORT)],
        evidence_data={"ev:c": REPORT}, resolved_at=T1)
    assert result.status == "resolved" and result.outcome is True

    fact2 = memory.assert_fact(
        "pkg", "channel", "stable", source="builder", asserted_at=T0,
        evidence=[ev("ev:d")],
        evidence_data={"ev:d": COMMIT}).fact
    pred2 = store.register_fact_prediction(fact2, memory, created_at=T1)
    memory.assert_fact(
        "pkg", "channel", "beta", source="builder", asserted_at=T2,
        supersedes=fact2.id, reason="channel moved",
        evidence=[ev("ev:e")], evidence_data={"ev:e": COMMIT})
    result = store.resolve_fact_prediction(
        pred2.id, memory, source="resolver",
        evidence=[ev("ev:f", "test_report", REPORT)],
        evidence_data={"ev:f": REPORT},
        resolved_at="2026-12-31T03:00:00+00:00")
    assert result.status == "resolved" and result.outcome is False
    # Unverified fact cannot register (confidence 0.0).
    unverified = memory.assert_fact(
        "pkg", "rumour", "x", source="rumour",
        asserted_at="2026-12-31T03:00:00+00:00").fact
    with pytest.raises(ValueError):
        store.register_fact_prediction(unverified, memory)


def test_calibration_persistence_replay_tamper(tmp_path):
    path = tmp_path / "calibration.jsonl"
    store = CalibrationStore(path)
    _seed(store, n=3, true_count=2)
    anchor = store.anchor()
    reloaded = CalibrationStore(path)
    assert reloaded.verify_chain(anchor=anchor)
    assert reloaded.report(min_resolved=3).resolved == 3
    assert reloaded.report(min_resolved=3).status == "INSUFFICIENT"
    # Flip a recorded outcome and rechain: claim binding breaks.
    lines = path.read_text().splitlines()
    records = [json.loads(l) for l in lines]
    for record in records:
        if record["event"] == "resolution":
            record["outcome"] = not record["outcome"]
            break
    out = []
    for record in records:
        record["prev_hash"] = out[-1]["hash"] if out else "0" * 64
        record["hash"] = sha256_hex(canonical(
            {k: v for k, v in record.items() if k != "hash"}))
        out.append(record)
    path.write_text("\n".join(canonical(r) for r in out) + "\n")
    with pytest.raises(ValueError):
        CalibrationStore(path)


def test_calibration_symlink_refused(tmp_path):
    real = tmp_path / "real.jsonl"
    real.write_text("")
    link = tmp_path / "link.jsonl"
    link.symlink_to(real)
    with pytest.raises(ValueError, match="symlink"):
        CalibrationStore(link)


def test_bins_edges_and_breakdown():
    store = CalibrationStore()
    # 20 predictions across two bins/sources, perfectly calibrated
    # in aggregate: 10 at 0.5 (5 true), 10 at 0.9 (9 true).
    ids = []
    for i in range(10):
        ids.append(store.register_prediction(
            f"a{i}", 0.5, source="alice", created_at=T0).id)
    for i in range(10):
        ids.append(store.register_prediction(
            f"b{i}", 0.9, source="bob", created_at=T0).id)
    for i, pid in enumerate(ids):
        outcome = (i < 5) if i < 10 else (i < 19)
        store.resolve(pid, outcome, source="resolver",
                      evidence=[ev(f"ev:{i}", "test_report", REPORT)],
                      evidence_data={f"ev:{i}": REPORT},
                      resolved_at=T1)
    report = store.report()
    # N1 (8900ae7) supersedes S2-5 counts-only-per-cell: alice/bob
    # and both bins are below the floor, so releasing overall ECE
    # or any complement score would difference-recover a
    # below-floor cell. All scores withheld, counts stay.
    assert report.status == "SUPPRESSED_DIFFERENCING_RISK"
    assert report.suppression == "suppressed_differencing_risk"
    assert report.brier is None and report.ece is None
    assert report.bins[5]["count"] == 10
    assert report.bins[9]["count"] == 10
    assert report.bins[9]["observed_frequency"] is None
    assert report.by_source["alice"]["status"] == \
        "suppressed_differencing_risk"
    assert report.by_source["alice"]["brier"] is None
    assert report.by_kind["forecast"]["resolved"] == 20
    assert report.by_kind["forecast"]["brier"] is None
