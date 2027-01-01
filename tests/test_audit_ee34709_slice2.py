"""Audit ee34709 slice2 regressions S2-1..S2-7: promote bound to
the item's declared claim/source, expired-unswept mutation refused
(recorded sweep, replay included), promote atomicity, min-n floor
that cannot be lowered, subgroup/bin counts-only below the floor,
fact-prediction registration time/status, and exact fact binding
with no generic-resolve bypass."""
import dataclasses
import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from evidence_runtime.calibration import MIN_RESOLVED, CalibrationStore
from evidence_runtime.memory import MemoryFact, SemanticMemory
from evidence_runtime.schema import EvidenceRef, canonical, sha256_hex
from evidence_runtime.working_memory import WorkingMemory

T0 = "2026-12-31T00:00:00+00:00"
T1 = "2026-12-31T01:00:00+00:00"
T2 = "2026-12-31T02:00:00+00:00"
T3 = "2026-12-31T03:00:00+00:00"
COMMIT = b"9f2c4a1b8e7d6c5a4b3a291807f6e5d4c3b2a190"
REPORT = b'{"passed": 10, "failed": 0, "total": 10}'


def ev(eid="ev:1", kind="commit", blob=COMMIT):
    return EvidenceRef.from_bytes(
        id=eid, kind=kind, source="github:example", data=blob,
        captured_at=T1)


def _hyp(wm, claim=("disk", "bottleneck", "slow"), **kw):
    return wm.add("hypothesis", "disk is slow", source="agent",
                  created_at=T0, claim=claim, **kw)


def _seed(store, specs):
    """specs: list of (confidence, outcome, source)."""
    ids = [store.register_prediction(
        f"event {i}", conf, source=source, created_at=T0).id
        for i, (conf, _o, source) in enumerate(specs)]
    for i, (pid, (_c, outcome, _s)) in enumerate(zip(ids, specs)):
        result = store.resolve(
            pid, outcome, source="resolver",
            evidence=[ev(f"ev:{i}", "test_report", REPORT)],
            evidence_data={f"ev:{i}": REPORT}, resolved_at=T1)
        assert result.status == "resolved"
    return ids


def _fact(memory, subject="pkg", predicate="version", value="1.0",
          source="builder", at=T0, eid="ev:a"):
    return memory.assert_fact(
        subject, predicate, value, source=source, asserted_at=at,
        evidence=[ev(eid)], evidence_data={eid: COMMIT}).fact


# --------------------------------------------------------------- S2-1
def test_s2_1_promote_bound_to_declared_claim_and_source():
    wm, memory = WorkingMemory(), SemanticMemory()
    item = _hyp(wm)
    # The audit PoC shape: a different triple under another source.
    with pytest.raises(ValueError, match="does not match"):
        wm.promote(item.id, memory, "moon", "made_of", "cheese",
                   source="mallory", evidence=[ev()],
                   evidence_data={"ev:1": COMMIT}, at=T1)
    # Matching triple, wrong source: also refused.
    with pytest.raises(ValueError, match="source does not match"):
        wm.promote(item.id, memory, "disk", "bottleneck", "slow",
                   source="mallory", evidence=[ev()],
                   evidence_data={"ev:1": COMMIT}, at=T1)
    # claim= form mismatch, partial triple, both forms at once.
    with pytest.raises(ValueError, match="does not match"):
        wm.promote(item.id, memory, claim=("disk", "bottleneck",
                                           "fast"), at=T1)
    with pytest.raises(ValueError, match="complete or omitted"):
        wm.promote(item.id, memory, "disk", at=T1)
    with pytest.raises(ValueError, match="once"):
        wm.promote(item.id, memory, "disk", "bottleneck", "slow",
                   claim=("disk", "bottleneck", "slow"), at=T1)
    # Nothing landed in semantic memory; item still active.
    assert memory.audit_trail() == []
    assert wm.get(item.id, now=T1).status == "active"
    # Evidence-only promote files the declared claim/source.
    result = wm.promote(item.id, memory, evidence=[ev()],
                        evidence_data={"ev:1": COMMIT}, at=T1)
    assert result.status == "trusted"
    assert (result.fact.subject, result.fact.predicate,
            result.fact.value, result.fact.source) == (
                "disk", "bottleneck", "slow", "agent")
    resolved = wm.get(item.id, now=T1)
    assert resolved.status == "resolved"
    assert resolved.reason == f"promoted:{result.fact.id}"
    assert resolved.claim == {"subject": "disk",
                              "predicate": "bottleneck",
                              "value": "slow"}


def test_s2_1_no_declared_claim_cannot_promote():
    wm, memory = WorkingMemory(), SemanticMemory()
    item = wm.add("hypothesis", "disk is slow", source="agent",
                  created_at=T0)
    with pytest.raises(ValueError, match="no claim"):
        wm.promote(item.id, memory, "disk", "bottleneck", "slow",
                   source="agent", evidence=[ev()],
                   evidence_data={"ev:1": COMMIT}, at=T1)
    assert memory.audit_trail() == []
    assert wm.get(item.id, now=T1).status == "active"
    # Claim is immutable: update cannot declare/rewrite it later.
    with pytest.raises(ValueError, match="immutable"):
        wm.update(item.id, actor="agent", at=T1,
                  claim=("disk", "bottleneck", "slow"))
    # A caller cannot forge a promoted: resolution either.
    with pytest.raises(ValueError, match="reserved"):
        wm.resolve(item.id, actor="agent",
                   resolution="promoted:mem-000001", at=T1)


def test_s2_1_claim_validation_and_legacy_log():
    wm = WorkingMemory()
    for bad in (("disk", "bottleneck"), ("", "b", "slow"),
                {"subject": "disk", "predicate": "b"},
                ("disk", "bottleneck", {"nested": 1}), "disk"):
        with pytest.raises(ValueError):
            wm.add("hypothesis", "h", source="agent", created_at=T0,
                   claim=bad)
    assert wm.snapshot(now=T0) == []


def test_s2_1_legacy_item_without_claim_key_loads_but_cannot_promote(
        tmp_path):
    path = tmp_path / "working.jsonl"
    wm = WorkingMemory(path)
    item = _hyp(wm)
    records = wm.audit_trail()
    del records[0]["item"]["claim"]  # pre-binding log shape
    records[0]["hash"] = sha256_hex(canonical(
        {k: v for k, v in records[0].items() if k != "hash"}))
    path.write_text(canonical(records[0]) + "\n")
    reloaded = WorkingMemory(path)
    assert reloaded.get(item.id, now=T0).claim is None
    with pytest.raises(ValueError, match="no claim"):
        reloaded.promote(item.id, SemanticMemory(), at=T1)


def test_s2_1_contested_promotion_stays_active_not_resolved():
    wm, memory = WorkingMemory(), SemanticMemory()
    memory.assert_fact("disk", "bottleneck", "fast", source="other",
                       asserted_at=T0, evidence=[ev("ev:r")],
                       evidence_data={"ev:r": COMMIT})
    item = _hyp(wm)
    result = wm.promote(item.id, memory, evidence=[ev()],
                        evidence_data={"ev:1": COMMIT}, at=T1)
    assert result.fact.status == "contested"
    assert memory.query("disk", "bottleneck") == []
    # Not resolved as promoted-trusted; still on the desk.
    assert wm.get(item.id, now=T1).status == "active"
    # Retry does not inflate: same bound source, cap holds.
    again = wm.promote(item.id, memory, evidence=[ev("ev:2")],
                       evidence_data={"ev:2": COMMIT}, at=T2)
    assert again.fact.status == "contested"
    assert again.fact.confidence == 0.40
    assert wm.get(item.id, now=T2).status == "active"
    # Once the rival is superseded by the item's value, a retry
    # lands trusted and only then resolves the item.
    rival = memory.query("disk", "bottleneck",
                         include_contested=True)
    rival_id = [f.id for f in rival if f.value == "fast"][0]
    memory.assert_fact("disk", "bottleneck", "slow", source="agent",
                       asserted_at=T2, supersedes=rival_id,
                       reason="measured", evidence=[ev("ev:s")],
                       evidence_data={"ev:s": COMMIT})
    final = wm.promote(item.id, memory, evidence=[ev("ev:3")],
                       evidence_data={"ev:3": COMMIT}, at=T3)
    assert final.fact.status == "trusted"
    assert wm.get(item.id, now=T3).status == "resolved"


# --------------------------------------------------------------- S2-2
def _due_item(wm):
    return wm.add("hypothesis", "temp", source="agent",
                  created_at=T0, expires_at=T1,
                  claim=("disk", "bottleneck", "slow"))


@pytest.mark.parametrize("verb", ["promote", "update", "clear",
                                  "extend", "resolve"])
def test_s2_2_expired_unswept_mutations_refused_and_recorded(verb):
    wm, memory = WorkingMemory(), SemanticMemory()
    item = _due_item(wm)
    assert wm.snapshot(now=T2) == []
    assert wm.get(item.id, now=T2).status == "expired"
    with pytest.raises(ValueError, match="expired"):
        if verb == "promote":
            wm.promote(item.id, memory, evidence=[ev()],
                       evidence_data={"ev:1": COMMIT}, at=T2)
        elif verb == "update":
            wm.update(item.id, actor="mallory", at=T2,
                      content="rewritten", priority=100)
        elif verb == "clear":
            wm.update(item.id, actor="mallory", at=T2,
                      clear_expiry=True)
        elif verb == "extend":
            wm.update(item.id, actor="mallory", at=T2, expires_at=T3)
        else:
            wm.resolve(item.id, actor="mallory", resolution="done",
                       at=T2)
    # The sweep was recorded by the attempt; nothing resurrected,
    # and promotion earned no fact.
    assert [r["event"] for r in wm.audit_trail()] == ["add", "expire"]
    assert wm.get(item.id, now=T2).status == "expired"
    assert wm.snapshot(now=T2) == []
    assert memory.audit_trail() == []
    # Exactly at expiry is already due.
    wm2 = WorkingMemory()
    item2 = _due_item(wm2)
    with pytest.raises(ValueError, match="expired"):
        wm2.resolve(item2.id, actor="agent", resolution="x", at=T1)


def test_s2_2_update_expiry_at_or_before_operation_refused():
    wm = WorkingMemory()
    item = wm.add("goal", "g", source="op", created_at=T0)
    with pytest.raises(ValueError, match="after the update time"):
        wm.update(item.id, actor="op", at=T2, expires_at=T1)
    with pytest.raises(ValueError, match="after the update time"):
        wm.update(item.id, actor="op", at=T2, expires_at=T2)
    assert wm.get(item.id, now=T2).status == "active"
    assert [r["event"] for r in wm.audit_trail()] == ["add"]


def _forge_append(path, record):
    record["hash"] = sha256_hex(canonical(
        {k: v for k, v in record.items() if k != "hash"}))
    with open(path, "a") as fh:
        fh.write(canonical(record) + "\n")


@pytest.mark.parametrize("event", ["update", "resolve", "evict"])
def test_s2_2_replay_refuses_mutation_after_expiry(tmp_path, event):
    path = tmp_path / "working.jsonl"
    wm = WorkingMemory(path)
    item = _due_item(wm)
    last = wm.audit_trail()[-1]
    forged_item = dict(last["item"], content="resurrected",
                       expires_at=None)
    _forge_append(path, {
        "seq": 2, "event": event, "at": T2, "item_id": item.id,
        "item": forged_item if event == "update" else None,
        "actor": "mallory",
        "reason": None if event == "update" else (
            "capacity" if event == "evict" else "done"),
        "prev_hash": last["hash"], "hash": ""})
    with pytest.raises(ValueError, match="expired"):
        WorkingMemory(path)


def test_s2_2_replay_refuses_promoted_resolution_without_claim(
        tmp_path):
    path = tmp_path / "working.jsonl"
    wm = WorkingMemory(path)
    item = wm.add("hypothesis", "h", source="agent", created_at=T0)
    last = wm.audit_trail()[-1]
    _forge_append(path, {
        "seq": 2, "event": "resolve", "at": T1, "item_id": item.id,
        "item": None, "actor": "agent",
        "reason": "promoted:mem-000001",
        "prev_hash": last["hash"], "hash": ""})
    with pytest.raises(ValueError, match="no declared claim"):
        WorkingMemory(path)


# --------------------------------------------------------------- S2-3
def test_s2_3_failed_promote_leaves_memory_unchanged_retry_clean():
    wm, memory = WorkingMemory(), SemanticMemory()
    item = _hyp(wm)
    wm.add("goal", "later", source="op", created_at=T2)
    # Backdated promote (the audit trigger): raises before assert.
    with pytest.raises(ValueError, match="non-decreasing"):
        wm.promote(item.id, memory, evidence=[ev()],
                   evidence_data={"ev:1": COMMIT}, at=T1)
    assert memory.audit_trail() == []
    assert memory.query("disk", "bottleneck") == []
    assert wm.get(item.id, now=T2).status == "active"
    # Retry is the FIRST promotion: trusted at base confidence,
    # not corroboration of a leaked fact.
    result = wm.promote(item.id, memory, evidence=[ev()],
                        evidence_data={"ev:1": COMMIT}, at=T2)
    assert result.status == "trusted"
    assert result.fact.confidence == 0.5
    assert result.fact.corroborating_sources == ()
    # Second promote of the resolved item is refused, no inflation.
    before = memory.audit_trail()
    with pytest.raises(ValueError, match="resolved"):
        wm.promote(item.id, memory, evidence=[ev("ev:2")],
                   evidence_data={"ev:2": COMMIT}, at=T3)
    assert memory.audit_trail() == before
    assert memory.get(result.fact.id).confidence == 0.5


def test_s2_3_invalid_evidence_shape_refused_before_assert():
    wm, memory = WorkingMemory(), SemanticMemory()
    item = _hyp(wm)
    with pytest.raises(ValueError, match="EvidenceRef"):
        wm.promote(item.id, memory, evidence=["not-a-ref"], at=T1)
    with pytest.raises(ValueError, match="plan_report"):
        wm.promote(item.id, memory,
                   evidence=[ev("ev:p", "plan_report", REPORT)],
                   evidence_data={"ev:p": REPORT}, at=T1)
    with pytest.raises(ValueError, match="evidence_data"):
        wm.promote(item.id, memory, evidence=[ev()],
                   evidence_data={"ev:1": "not-bytes"}, at=T1)
    with pytest.raises(ValueError, match="SemanticMemory"):
        wm.promote(item.id, SimpleNamespace(), at=T1)
    assert memory.audit_trail() == []
    assert wm.get(item.id, now=T1).status == "active"


# --------------------------------------------------------------- S2-4
@pytest.mark.parametrize("n", [1, 5, MIN_RESOLVED - 1])
def test_s2_4_min_resolved_cannot_be_lowered(n):
    store = CalibrationStore()
    _seed(store, [(0.9, True, "agent")] * n)
    for lowered in (1, 5, n):
        report = store.report(min_resolved=lowered)
        assert report.status == "INSUFFICIENT"
        assert report.resolved == n
        assert report.brier is None and report.ece is None
        assert report.bins == () and report.by_source == {}
        assert report.suggestion is None
        assert report.min_resolved == MIN_RESOLVED


def test_s2_4_min_resolved_can_still_raise():
    store = CalibrationStore()
    _seed(store, [(0.9, True, "agent")] * 25)
    assert store.report(min_resolved=30).status == "INSUFFICIENT"
    assert store.report(min_resolved=30).min_resolved == 30
    assert store.report(min_resolved=25).status == "CALIBRATED"
    assert store.report().status == "CALIBRATED"
    for bad in (0, -1, True, 1.5, "20", None):
        with pytest.raises(ValueError):
            store.report(min_resolved=bad)


# --------------------------------------------------------------- S2-5
def test_s2_5_subgroup_below_floor_counts_only():
    store = CalibrationStore()
    _seed(store, [(0.9, False, "alice")] * 19
          + [(0.9, False, "bob")])
    report = store.report()
    # N1 (8900ae7) supersedes S2-5: below-floor alice/bob cells
    # suppress ALL score aggregates (overall and the at-floor
    # kind complement included), counts only.
    assert report.status == "SUPPRESSED_DIFFERENCING_RISK"
    assert report.suppression == "suppressed_differencing_risk"
    assert report.brier is None and report.ece is None
    for group in (report.by_source["alice"],
                  report.by_source["bob"]):
        assert group["status"] == "suppressed_differencing_risk"
        assert group["brier"] is None and group["ece"] is None
    assert report.by_source["alice"]["resolved"] == 19
    assert report.by_source["bob"]["resolved"] == 1
    assert report.by_kind["forecast"]["resolved"] == 20
    assert report.by_kind["forecast"]["brier"] is None


def test_s2_5_bins_below_floor_counts_only_suggestion_aligned():
    store = CalibrationStore()
    _seed(store, [(0.1, True, "agent")]
          + [(0.9, True, "agent")] * 19)
    report = store.report()
    # N1 (8900ae7): below-floor bins suppress every score
    # aggregate, not just the small bins.
    assert report.status == "SUPPRESSED_DIFFERENCING_RISK"
    assert report.brier is None and report.ece is None
    for b in report.bins:
        if b["count"] < MIN_RESOLVED:
            assert b["mean_predicted"] is None
            assert b["observed_frequency"] is None
            assert b["gap"] is None
    assert report.bins[1]["count"] == 1
    assert report.bins[9]["count"] == 19
    assert all(b["suggested_confidence"] is None
               for b in report.suggestion["bins"])
    # A bin at/above the floor still shows its observed frequency.
    store2 = CalibrationStore()
    _seed(store2, [(0.9, i < 10, "agent") for i in range(25)])
    top = store2.report().bins[-1]
    assert top["count"] == 25
    assert top["observed_frequency"] == 0.4
    assert store2.report().suggestion["bins"][-1][
        "suggested_confidence"] == 0.4


# --------------------------------------------------------------- S2-6
def test_s2_6_registration_time_is_creation_not_asserted_at():
    memory, store = SemanticMemory(), CalibrationStore()
    fact = _fact(memory)  # asserted T0, in the past
    before = datetime.now(timezone.utc)
    pred = store.register_fact_prediction(fact, memory)
    created = datetime.fromisoformat(pred.created_at)
    assert created >= before
    assert pred.created_at != fact.asserted_at
    assert pred.fact_asserted_at == fact.asserted_at
    assert pred.to_dict()["fact_asserted_at"] == T0


def test_s2_6_already_decided_and_capped_facts_refuse():
    memory, store = SemanticMemory(), CalibrationStore()
    fact = _fact(memory)
    memory.assert_fact("pkg", "version", "2.0", source="builder",
                       asserted_at=T2, supersedes=fact.id,
                       reason="released", evidence=[ev("ev:b")],
                       evidence_data={"ev:b": COMMIT})
    superseded = memory.get(fact.id)
    assert superseded.status == "superseded"
    with pytest.raises(ValueError, match="superseded"):
        store.register_fact_prediction(superseded, memory)
    with pytest.raises(ValueError, match="superseded"):
        store.register_fact_prediction(
            superseded, memory, created_at=T0)  # backdate attempt
    # Contested: capped confidence is not a belief; refused too.
    memory.assert_fact("pkg", "channel", "stable", source="a",
                       asserted_at=T0, evidence=[ev("ev:c")],
                       evidence_data={"ev:c": COMMIT})
    contested = memory.assert_fact(
        "pkg", "channel", "beta", source="b", asserted_at=T1,
        evidence=[ev("ev:d")], evidence_data={"ev:d": COMMIT}).fact
    assert contested.status == "contested"
    with pytest.raises(ValueError, match="contested"):
        store.register_fact_prediction(contested, memory)
    # Unverified likewise; nothing was recorded by any refusal.
    unverified = memory.assert_fact(
        "pkg", "rumour", "x", source="r", asserted_at=T1).fact
    with pytest.raises(ValueError, match="unverified"):
        store.register_fact_prediction(unverified, memory)
    assert store.predictions() == []


def test_s2_6_explicit_created_at_before_assertion_refused():
    memory, store = SemanticMemory(), CalibrationStore()
    fact = _fact(memory, at=T1)
    with pytest.raises(ValueError, match="before the fact"):
        store.register_fact_prediction(fact, memory, created_at=T0)
    pred = store.register_fact_prediction(fact, memory,
                                          created_at=T1)
    assert pred.created_at == T1
    assert pred.fact_asserted_at == T1


# --------------------------------------------------------------- S2-7
def test_s2_7_duck_and_tampered_facts_refused():
    memory, store = SemanticMemory(), CalibrationStore()
    fake = SimpleNamespace(
        subject="moon", predicate="made_of", value="cheese",
        confidence=0.99, source="mallory", id="mem-999999",
        asserted_at=T0, status="trusted")
    with pytest.raises(ValueError, match="MemoryFact"):
        store.register_fact_prediction(fake, memory)
    fact = _fact(memory)
    # No memory, wrong-type memory, fabricated id, tampered fields.
    with pytest.raises(ValueError, match="SemanticMemory"):
        store.register_fact_prediction(fact)
    with pytest.raises(ValueError, match="SemanticMemory"):
        store.register_fact_prediction(fact, SimpleNamespace())
    ghost = dataclasses.replace(fact, id="mem-999999")
    with pytest.raises(ValueError, match="not in semantic memory"):
        store.register_fact_prediction(ghost, memory)
    for tampered in (
            dataclasses.replace(fact, confidence=0.99),
            dataclasses.replace(fact, value="9.9"),
            dataclasses.replace(fact, source="mallory"),
            dataclasses.replace(fact, status="contested")):
        with pytest.raises(ValueError, match="does not match"):
            store.register_fact_prediction(tampered, memory)

    class FactSubclass(MemoryFact):
        pass

    subclassed = FactSubclass(**dataclasses.asdict(fact))
    with pytest.raises(ValueError, match="MemoryFact"):
        store.register_fact_prediction(subclassed, memory)
    # A different memory reusing the id for a different fact.
    other = SemanticMemory()
    _fact(other, value="other", eid="ev:o")
    with pytest.raises(ValueError, match="does not match"):
        store.register_fact_prediction(fact, other)
    assert store.predictions() == []
    # The real binding registers at derived confidence.
    pred = store.register_fact_prediction(fact, memory,
                                          created_at=T1)
    assert pred.confidence == fact.confidence == 0.5
    assert pred.kind == "fact" and pred.ref_id == fact.id


def test_s2_7_generic_paths_cannot_bypass_fact_binding():
    memory, store = SemanticMemory(), CalibrationStore()
    fact = _fact(memory)
    # Generic registration cannot mint a fact prediction.
    with pytest.raises(ValueError, match="register_fact_prediction"):
        store.register_prediction("pkg version is '1.0'", 0.99,
                                  source="mallory", kind="fact",
                                  ref_id=fact.id, created_at=T0)
    pred = store.register_fact_prediction(fact, memory,
                                          created_at=T1)
    # Generic resolve refuses even while trusted...
    with pytest.raises(ValueError, match="resolve_fact_prediction"):
        store.resolve(pred.id, True, source="resolver",
                      evidence=[ev("ev:x", "test_report", REPORT)],
                      evidence_data={"ev:x": REPORT},
                      resolved_at=T2)
    # ...and after the fact becomes contested, both paths refuse.
    memory.assert_fact("pkg", "version", "2.0", source="other",
                       asserted_at=T2, evidence=[ev("ev:y")],
                       evidence_data={"ev:y": COMMIT})
    assert memory.get(fact.id).status == "contested"
    with pytest.raises(ValueError, match="resolve_fact_prediction"):
        store.resolve(pred.id, True, source="resolver",
                      evidence=[ev("ev:x", "test_report", REPORT)],
                      evidence_data={"ev:x": REPORT},
                      resolved_at=T3)
    with pytest.raises(ValueError, match="not known yet"):
        store.resolve_fact_prediction(
            pred.id, memory, source="resolver",
            evidence=[ev("ev:x", "test_report", REPORT)],
            evidence_data={"ev:x": REPORT}, resolved_at=T3)
    assert store.get(pred.id).status == "unresolved"
    # Wrong-memory resolution is refused on the binding.
    other = SemanticMemory()
    _fact(other, value="other", eid="ev:o")
    with pytest.raises(ValueError, match="does not match"):
        store.resolve_fact_prediction(
            pred.id, other, source="resolver", resolved_at=T3)


def test_s2_7_alias_and_kind_switched_refs_dedupe():
    memory, store = SemanticMemory(), CalibrationStore()
    fact = _fact(memory)
    store.register_fact_prediction(fact, memory, created_at=T1)
    for alias in (f" {fact.id} ", fact.id.upper()):
        with pytest.raises(ValueError, match="duplicate"):
            store.register_prediction(
                "same fact again", 0.95, source="mallory",
                kind="forecast", ref_id=alias, created_at=T1)
    # Alias dedupe applies to generic refs too.
    store.register_prediction("a", 0.5, source="s", kind="verdict",
                              ref_id="Ref-1", created_at=T1)
    with pytest.raises(ValueError, match="duplicate"):
        store.register_prediction("b", 0.5, source="s",
                                  kind="forecast", ref_id=" ref-1 ",
                                  created_at=T1)
    assert len(store.predictions()) == 2


def test_s2_7_replay_refuses_alias_duplicate_ref(tmp_path):
    path = tmp_path / "calibration.jsonl"
    store = CalibrationStore(path)
    store.register_prediction("a", 0.5, source="s", ref_id="mem-1",
                              created_at=T0)
    last = store.audit_trail()[-1]
    forged = {
        "seq": 2, "event": "prediction", "at": T1,
        "prediction_id": "pred-000002",
        "prediction": {
            "id": "pred-000002", "statement": "b",
            "confidence": 0.95, "source": "mallory",
            "kind": "forecast", "ref_id": " MEM-1 ",
            "created_at": T1, "fact_asserted_at": None},
        "outcome": None, "claim": None, "verdict": None,
        "receipt": None, "prev_hash": last["hash"], "hash": ""}
    _forge_append(path, forged)
    with pytest.raises(ValueError, match="duplicate"):
        CalibrationStore(path)


def test_s2_6_7_fact_prediction_persistence_roundtrip(tmp_path):
    path = tmp_path / "calibration.jsonl"
    memory, store = SemanticMemory(), CalibrationStore(path)
    fact = _fact(memory)
    pred = store.register_fact_prediction(fact, memory,
                                          created_at=T1)
    reloaded = CalibrationStore(path)
    got = reloaded.get(pred.id)
    assert got.fact_asserted_at == T0
    assert got.created_at == T1
    result = reloaded.resolve_fact_prediction(
        pred.id, memory, source="resolver",
        evidence=[ev("ev:z", "test_report", REPORT)],
        evidence_data={"ev:z": REPORT}, resolved_at=T2)
    assert result.status == "resolved" and result.outcome is True
    assert json.loads(json.dumps(got.to_dict()))["kind"] == "fact"
