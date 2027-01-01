"""Audit ff5dd38 slice B regressions C1/C3 (promote rollback).

C1: promote rollback excised an identical concurrent fact when
the promote's own assert raised before landing (tuple-match
fallback with result is None). Rollback must never delete a
record not provably its own: only the record whose id + hash +
exact bytes were captured as created by this promote may be
excised; an assert that raised before landing deletes nothing.

C3: rollback parsed the store file through a symlinked parent
before the symlink guard, so a planted invalid file raised
JSONDecodeError and left the promoted fact in memory. The
parent/file symlink guard must run before any parse/read in
the rollback path; failure is loud, planted content is never
parsed or written, and in-memory state is rolled back.
"""
import os

import pytest

from evidence_runtime.memory import SemanticMemory
from evidence_runtime.schema import EvidenceRef
from evidence_runtime.working_memory import WorkingMemory

T0 = "2026-12-31T00:00:00+00:00"
T1 = "2026-12-31T01:00:00+00:00"
T2 = "2026-12-31T02:00:00+00:00"
T3 = "2026-12-31T03:00:00+00:00"
COMMIT = b"9f2c4a1b8e7d6c5a4b3a291807f6e5d4c3b2a190"


def ev(eid="ev:1"):
    return EvidenceRef.from_bytes(
        id=eid, kind="commit", source="github:example",
        data=COMMIT, captured_at=T1)


def _file_pair(tmp_path):
    wm = WorkingMemory(tmp_path / "working.jsonl")
    memory = SemanticMemory(tmp_path / "semantic.jsonl")
    item = wm.add("hypothesis", "disk is slow", source="agent",
                  created_at=T0,
                  claim=("disk", "bottleneck", "slow"))
    return wm, memory, item


def _promote(wm, item_id, memory, at=T1):
    return wm.promote(item_id, memory, evidence=[ev()],
                      evidence_data={"ev:1": COMMIT}, at=at)


def _assert_identical(memory, at=T1):
    """The exact fact promote would file: same triple, source,
    asserted_at, and evidence."""
    return memory.assert_fact(
        "disk", "bottleneck", "slow", source="agent",
        asserted_at=at, evidence=[ev()],
        evidence_data={"ev:1": COMMIT})


# ---------------------------------------------------------------- C1
def test_c1_identical_concurrent_other_instance_survives(
        tmp_path):
    wm, memory, item = _file_pair(tmp_path)
    other = SemanticMemory(tmp_path / "semantic.jsonl")

    def assert_raises_before_landing(*args, **kwargs):
        # Identical fact lands via another instance; this
        # promote's own assert then raises before landing.
        _assert_identical(other)
        raise RuntimeError("assert failed (simulated)")

    memory.assert_fact = assert_raises_before_landing
    with pytest.raises(RuntimeError, match="assert failed"):
        _promote(wm, item.id, memory)
    del memory.assert_fact
    concurrent_hash = other.audit_trail()[0]["hash"]
    # The identical concurrent fact survives in memory and on
    # disk, byte-identical; the item stays active.
    assert [f.value for f in memory.query("disk", "bottleneck")] \
        == ["slow"]
    assert memory.audit_trail()[0]["hash"] == concurrent_hash
    reloaded = SemanticMemory(tmp_path / "semantic.jsonl")
    assert [f.value for f in reloaded.query("disk", "bottleneck")] \
        == ["slow"]
    assert len(reloaded.audit_trail()) == 1
    assert reloaded.audit_trail()[0]["hash"] == concurrent_hash
    assert reloaded.verify_chain()
    assert wm.get(item.id, now=T2).status == "active"


def test_c1_identical_concurrent_same_object_survives(tmp_path):
    wm, memory, item = _file_pair(tmp_path)
    real_assert = memory.assert_fact

    def assert_raises_before_landing(*args, **kwargs):
        real_assert(
            "disk", "bottleneck", "slow", source="agent",
            asserted_at=T1, evidence=[ev()],
            evidence_data={"ev:1": COMMIT})
        raise RuntimeError("assert failed (simulated)")

    memory.assert_fact = assert_raises_before_landing
    with pytest.raises(RuntimeError, match="assert failed"):
        _promote(wm, item.id, memory)
    memory.assert_fact = real_assert
    assert [f.value for f in memory.query("disk", "bottleneck")] \
        == ["slow"]
    reloaded = SemanticMemory(tmp_path / "semantic.jsonl")
    assert [f.value for f in reloaded.query("disk", "bottleneck")] \
        == ["slow"]
    assert len(reloaded.audit_trail()) == 1
    assert wm.get(item.id, now=T2).status == "active"


def test_c1_different_value_concurrent_control_survives(tmp_path):
    wm, memory, item = _file_pair(tmp_path)
    other = SemanticMemory(tmp_path / "semantic.jsonl")

    def assert_raises_before_landing(*args, **kwargs):
        other.assert_fact(
            "disk", "bottleneck", "fast", source="agent",
            asserted_at=T1, evidence=[ev()],
            evidence_data={"ev:1": COMMIT})
        raise RuntimeError("assert failed (simulated)")

    memory.assert_fact = assert_raises_before_landing
    with pytest.raises(RuntimeError, match="assert failed"):
        _promote(wm, item.id, memory)
    del memory.assert_fact
    assert [f.value for f in memory.query("disk", "bottleneck")] \
        == ["fast"]
    reloaded = SemanticMemory(tmp_path / "semantic.jsonl")
    assert [f.value for f in reloaded.query("disk", "bottleneck")] \
        == ["fast"]
    assert wm.get(item.id, now=T2).status == "active"


def test_c1_own_landed_fact_still_rolled_back(tmp_path):
    wm, memory, item = _file_pair(tmp_path)

    def failing_close(*args, **kwargs):
        raise RuntimeError("resolution failed (simulated)")

    wm._close = failing_close
    with pytest.raises(RuntimeError, match="resolution failed"):
        _promote(wm, item.id, memory)
    del wm._close
    # Own landed fact excised from memory and disk; item
    # active; retry is the first promotion.
    assert memory.query("disk", "bottleneck") == []
    assert memory.audit_trail() == []
    assert not (tmp_path / "semantic.jsonl").exists()
    assert wm.get(item.id, now=T2).status == "active"
    result = _promote(wm, item.id, memory, at=T3)
    assert result.status == "trusted"
    assert result.fact.id == "mem-000001"


def test_c1_own_resolve_landed_then_raised_rolled_back(tmp_path):
    wm, memory, item = _file_pair(tmp_path)
    real_close = wm._close

    def close_then_raise(*args, **kwargs):
        real_close(*args, **kwargs)
        raise RuntimeError("post-resolution failure (simulated)")

    wm._close = close_then_raise
    with pytest.raises(RuntimeError, match="post-resolution"):
        _promote(wm, item.id, memory)
    del wm._close
    assert memory.query("disk", "bottleneck") == []
    assert wm.get(item.id, now=T2).status == "active"
    reloaded_wm = WorkingMemory(tmp_path / "working.jsonl")
    assert reloaded_wm.get(item.id, now=T2).status == "active"
    result = _promote(wm, item.id, memory, at=T3)
    assert result.status == "trusted"


def test_c1_mutated_own_record_not_deleted_loud(tmp_path):
    wm, memory, item = _file_pair(tmp_path)

    def mutating_close(*args, **kwargs):
        # Own record's bytes no longer match the identity
        # captured at assert time: rollback must delete
        # nothing and fail loudly, not excise by id alone.
        memory._records[-1]["value"] = "tampered"
        raise RuntimeError("resolution failed (simulated)")

    wm._close = mutating_close
    with pytest.raises(ValueError, match="rollback also failed"):
        _promote(wm, item.id, memory)
    del wm._close
    assert len(memory.audit_trail()) == 1
    assert memory.audit_trail()[0]["value"] == "tampered"
    assert wm.get(item.id, now=T2).status == "active"


# ---------------------------------------------------------------- C3
def test_c3_symlink_parent_planted_invalid_not_parsed(tmp_path):
    sem_dir = tmp_path / "sem"
    sem_dir.mkdir()
    wm = WorkingMemory(tmp_path / "working.jsonl")
    memory = SemanticMemory(sem_dir / "semantic.jsonl")
    memory.assert_fact("pkg", "version", "1.0", source="builder",
                       asserted_at=T0, evidence=[ev("ev:legit")],
                       evidence_data={"ev:legit": COMMIT})
    planted = tmp_path / "planted"
    planted.mkdir()
    planted_bytes = b"this is not json\n"
    (planted / "semantic.jsonl").write_bytes(planted_bytes)
    item = wm.add("hypothesis", "disk is slow", source="agent",
                  created_at=T0,
                  claim=("disk", "bottleneck", "slow"))

    def close_with_parent_swap(*args, **kwargs):
        os.rename(sem_dir, tmp_path / "sem-real")
        os.symlink(planted, sem_dir)
        raise RuntimeError("resolution failed (simulated)")

    wm._close = close_with_parent_swap
    # Loud symlinked-dir rollback failure, never a
    # JSONDecodeError from parsing the planted file.
    with pytest.raises(ValueError, match="symlinked dir"):
        _promote(wm, item.id, memory)
    del wm._close
    # Planted content untouched; promoted fact excised from
    # memory, legit fact preserved, item active.
    assert (planted / "semantic.jsonl").read_bytes() \
        == planted_bytes
    assert memory.query("disk", "bottleneck") == []
    assert [f.value for f in memory.query("pkg", "version")] \
        == ["1.0"]
    assert wm.get(item.id, now=T2).status == "active"
    # Disk rollback could not run through the symlink, which
    # the loud error labels: the real store still holds the
    # promoted fact for operator inspection.
    real_bytes = (tmp_path / "sem-real" / "semantic.jsonl") \
        .read_bytes()
    assert b"bottleneck" in real_bytes


def test_c3_symlink_parent_with_survivor_not_parsed(tmp_path):
    sem_dir = tmp_path / "sem"
    sem_dir.mkdir()
    wm = WorkingMemory(tmp_path / "working.jsonl")
    memory = SemanticMemory(sem_dir / "semantic.jsonl")
    planted = tmp_path / "planted"
    planted.mkdir()
    planted_bytes = b"{invalid planted\n"
    (planted / "semantic.jsonl").write_bytes(planted_bytes)
    item = wm.add("hypothesis", "disk is slow", source="agent",
                  created_at=T0,
                  claim=("disk", "bottleneck", "slow"))

    def close_with_concurrent_and_swap(*args, **kwargs):
        memory.assert_fact(
            "pkg", "version", "1.0", source="builder",
            asserted_at=T2, evidence=[ev("ev:legit")],
            evidence_data={"ev:legit": COMMIT})
        os.rename(sem_dir, tmp_path / "sem-real")
        os.symlink(planted, sem_dir)
        raise RuntimeError("resolution failed (simulated)")

    wm._close = close_with_concurrent_and_swap
    with pytest.raises(ValueError, match="symlinked dir"):
        _promote(wm, item.id, memory)
    del wm._close
    assert (planted / "semantic.jsonl").read_bytes() \
        == planted_bytes
    # In-memory rollback still applied: own fact excised,
    # concurrent survivor preserved.
    assert memory.query("disk", "bottleneck") == []
    assert [f.value for f in memory.query("pkg", "version")] \
        == ["1.0"]
    assert wm.get(item.id, now=T2).status == "active"


def test_c3_working_symlink_parent_planted_invalid(tmp_path):
    wm_dir = tmp_path / "wm"
    wm_dir.mkdir()
    wm = WorkingMemory(wm_dir / "working.jsonl")
    memory = SemanticMemory(tmp_path / "semantic.jsonl")
    planted = tmp_path / "planted"
    planted.mkdir()
    planted_bytes = b"not json either\n"
    (planted / "working.jsonl").write_bytes(planted_bytes)
    item = wm.add("hypothesis", "disk is slow", source="agent",
                  created_at=T0,
                  claim=("disk", "bottleneck", "slow"))

    def close_with_parent_swap(*args, **kwargs):
        os.rename(wm_dir, tmp_path / "wm-real")
        os.symlink(planted, wm_dir)
        raise RuntimeError("resolution failed (simulated)")

    wm._close = close_with_parent_swap
    # Semantic rollback succeeds; working rollback must not
    # parse the planted file through the symlinked parent.
    with pytest.raises(RuntimeError, match="resolution failed"):
        _promote(wm, item.id, memory)
    del wm._close
    assert (planted / "working.jsonl").read_bytes() \
        == planted_bytes
    assert memory.query("disk", "bottleneck") == []
    assert not (tmp_path / "semantic.jsonl").exists()
    assert wm.get(item.id, now=T2).status == "active"
