"""Audit ff5dd38 C2/N3 regression: multi-process whole-file clobber.

Eight barrier-started writer processes, each holding a stale
in-memory snapshot of the same store file, append concurrently.
Before the store-lock fix every writer reported success and the
final store held 1 record. Now writers serialise on the
cross-process flock, refresh/rebase under it, and all 8 land with
a valid chain -- for every whole-file store: semantic memory,
EventLog (working/calibration/cadence state), planning, identity,
the file-backed receipt ledger, and the skills registry merge.
"""
import hashlib
import json
import multiprocessing as mp
import os
import threading

import pytest

from evidence_runtime import (Action, Claim, EvidenceRef, Planner,
                              ReceiptLedger, SemanticMemory, evaluate)
from evidence_runtime._eventlog import EventLog, check_chain_record
from evidence_runtime._store_lock import (StoreLockTimeout,
                                          lock_path_for, store_lock)
from evidence_runtime.checkpoint import (LocalFileAnchorProvider,
                                         create_checkpoint)
from evidence_runtime.identity import IdentityRegistry, KeyPair
from evidence_runtime.schema import GENESIS, canonical, sha256_hex
from evidence_runtime.self_improve import SkillRegistry

T0 = "2026-12-30T00:00:00+00:00"
WRITERS = 8
COMMIT = b"a" * 40


# -- spawn workers (top-level so spawn can pickle them) -------------

def _run(barrier, queue, index, fn):
    try:
        store = fn()          # construct stale snapshot first
        barrier.wait(timeout=60)
        store()               # then mutate concurrently
        queue.put(("ok", index, ""))
    except BaseException as exc:  # noqa: BLE001 - report to parent
        queue.put(("err", index, f"{type(exc).__name__}: {exc}"))


def _memory_worker(path, index, barrier, queue):
    def make():
        memory = SemanticMemory(path)
        ref = EvidenceRef.from_bytes(
            id=f"e{index}", kind="commit", source="gh:example",
            data=COMMIT, captured_at=T0)
        return lambda: memory.assert_fact(
            f"subject-{index}", "version", "1.0",
            source=f"agent-{index}", evidence=[ref],
            evidence_data={f"e{index}": COMMIT}, asserted_at=T0)
    _run(barrier, queue, index, make)


def _replay_notes(records):
    prev = GENESIS
    for i, record in enumerate(records, start=1):
        check_chain_record(record, i, prev,
                           {"seq", "prev_hash", "hash", "note"},
                           "notes")
        prev = record["hash"]
    return records


def _eventlog_worker(path, index, barrier, queue):
    def make():
        log = EventLog(path, label="notes", replay=_replay_notes)
        return lambda: log.append({"note": f"w{index}"})
    _run(barrier, queue, index, make)


def _planning_worker(path, index, barrier, queue):
    def make():
        planner = Planner(path)
        return lambda: planner.create_plan(
            f"PLAN-{index}", "ship it",
            [{"id": "a", "description": "do a",
              "claim_type": "action_done", "required_evidence": [],
              "depends_on": [], "actor": "agent"}],
            created_by="agent", created_at=T0)
    _run(barrier, queue, index, make)


def _identity_worker(path, index, barrier, queue):
    def make():
        registry = IdentityRegistry(path)
        keypair = KeyPair.from_seed(bytes([index + 2]) * 32)
        return lambda: registry.register(
            f"agent-{index}", keypair, role="agent", scopes=[],
            timestamp=T0)
    _run(barrier, queue, index, make)


def _ledger_worker(path, index, barrier, queue):
    def make():
        ledger = ReceiptLedger(path=path)
        ref = EvidenceRef.from_bytes(
            id=f"e{index}", kind="commit", source="gh:example",
            data=COMMIT, captured_at=T0)
        claim = Claim(
            id=f"CLM-{index}",
            action=Action(id=f"ACT-{index}", actor="agent",
                          kind="code_change", metadata={}),
            claim_type="tests_pass", statement="done",
            required_evidence=("commit",), evidence=[ref],
            created_at=T0)
        verdict = evaluate(claim, {f"e{index}": COMMIT},
                           decided_at=T0)
        return lambda: ledger.append(verdict, recorded_at=T0)
    _run(barrier, queue, index, make)


def _skills_worker(root, index, barrier, queue):
    def make():
        registry = SkillRegistry(root)

        def bump():
            registry.get(f"skill-{index}").version = "0.1.1"
            registry.save()
        return bump
    _run(barrier, queue, index, make)


def _anchor_worker(path, checkpoint, index, barrier, queue):
    def make():
        provider = LocalFileAnchorProvider(path)
        return lambda: provider.publish(checkpoint)
    _run(barrier, queue, index, make)


def _spawn_writers(worker, arg_for_index, count=WRITERS):
    ctx = mp.get_context("spawn")
    barrier = ctx.Barrier(count)
    queue = ctx.Queue()
    procs = [ctx.Process(target=worker,
                         args=(arg_for_index(i), i, barrier, queue))
             for i in range(count)]
    for proc in procs:
        proc.start()
    results = [queue.get(timeout=120) for _ in range(count)]
    for proc in procs:
        proc.join(timeout=60)
        assert proc.exitcode == 0
    return sorted(results)


def _assert_all_landed(results):
    assert [r[0] for r in results] == ["ok"] * len(results), results


# -- 8-writer barrier tests, one per store ---------------------------

def test_semantic_memory_eight_writers_all_land(tmp_path):
    path = str(tmp_path / "memory.jsonl")
    _assert_all_landed(_spawn_writers(_memory_worker, lambda i: path))
    memory = SemanticMemory(path)
    assert memory.anchor()[0] == WRITERS
    assert memory.verify_chain()
    subjects = {r["subject"] for r in memory.audit_trail()}
    assert subjects == {f"subject-{i}" for i in range(WRITERS)}


def test_eventlog_eight_writers_all_land(tmp_path):
    path = str(tmp_path / "notes.jsonl")
    _assert_all_landed(
        _spawn_writers(_eventlog_worker, lambda i: path))
    log = EventLog(path, label="notes", replay=_replay_notes)
    assert log.anchor()[0] == WRITERS
    assert log.verify_chain()
    assert {r["note"] for r in log.records} == \
        {f"w{i}" for i in range(WRITERS)}


def test_planning_eight_writers_all_land(tmp_path):
    path = str(tmp_path / "plans.jsonl")
    _assert_all_landed(
        _spawn_writers(_planning_worker, lambda i: path))
    planner = Planner(path)
    assert planner.anchor()[0] == WRITERS
    assert planner.verify_chain()
    assert {p.id for p in planner.list_plans()} == \
        {f"PLAN-{i}" for i in range(WRITERS)}


def test_identity_eight_writers_all_land(tmp_path):
    path = tmp_path / "identities.jsonl"
    registry = IdentityRegistry(path)
    registry.register("operator", KeyPair.from_seed(b"\x01" * 32),
                      role="human", scopes=[], timestamp=T0,
                      genesis=True)
    _assert_all_landed(
        _spawn_writers(_identity_worker, lambda i: str(path)))
    reloaded = IdentityRegistry(path)
    assert reloaded.anchor()[0] == WRITERS + 1
    assert reloaded.verify_chain()
    assert {i.id for i in reloaded.identities()} == \
        {"operator"} | {f"agent-{i}" for i in range(WRITERS)}


def test_ledger_eight_writers_all_land(tmp_path):
    path = str(tmp_path / "receipts.jsonl")
    _assert_all_landed(_spawn_writers(_ledger_worker, lambda i: path))
    ledger = ReceiptLedger(path=path)
    assert ledger.anchor()[0] == WRITERS
    assert ledger.verify_chain()
    assert {r.claim_id for r in ledger.receipts} == \
        {f"CLM-{i}" for i in range(WRITERS)}
    assert ledger.provenance == ["unverified-loaded"] * WRITERS


def test_skills_registry_eight_writers_merge(tmp_path):
    root = tmp_path / "skills"
    entries = []
    for i in range(WRITERS):
        skill_dir = root / f"skill-{i}"
        skill_dir.mkdir(parents=True)
        body = f"# skill {i}\n"
        (skill_dir / "SKILL.md").write_text(body, encoding="utf-8")
        entries.append({
            "name": f"skill-{i}", "version": "0.1.0",
            "path": f"skill-{i}/SKILL.md",
            "sha256": hashlib.sha256(body.encode()).hexdigest(),
            "provenance": "own", "status": "active"})
    (root / "registry.json").write_text(
        json.dumps({"skills": entries}), encoding="utf-8")
    _assert_all_landed(
        _spawn_writers(_skills_worker, lambda i: str(root)))
    reloaded = SkillRegistry(root)
    assert {name: e.version
            for name, e in reloaded.entries.items()} == \
        {f"skill-{i}": "0.1.1" for i in range(WRITERS)}


def _records(notes):
    out, prev = [], GENESIS
    for i, note in enumerate(notes, start=1):
        rec = {"seq": i, "store": "receipts", "note": note,
               "recorded_at": T0, "prev_hash": prev}
        rec["hash"] = sha256_hex(canonical(rec))
        out.append(rec)
        prev = rec["hash"]
    return out


def test_anchor_publish_conflict_loser_fails_loudly(tmp_path):
    path = str(tmp_path / "anchors.jsonl")
    checkpoints = [
        create_checkpoint({"receipts": _records([note])}, seq=1,
                          created_at=T0)
        for note in ("a", "b")]
    assert checkpoints[0]["hash"] != checkpoints[1]["hash"]
    ctx = mp.get_context("spawn")
    barrier, queue = ctx.Barrier(2), ctx.Queue()
    procs = [ctx.Process(target=_anchor_worker,
                         args=(path, checkpoints[i], i, barrier,
                               queue))
             for i in range(2)]
    for proc in procs:
        proc.start()
    results = sorted(queue.get(timeout=120) for _ in range(2))
    for proc in procs:
        proc.join(timeout=60)
        assert proc.exitcode == 0
    assert [r[0] for r in results] == ["err", "ok"], results
    assert "conflicting" in results[0][2]
    lines = (tmp_path / "anchors.jsonl").read_text().splitlines()
    assert len(lines) == 1
    winner = json.loads(lines[0])["checkpoint_hash"]
    assert LocalFileAnchorProvider(path).fetch(1) == winner


# -- lock helper semantics --------------------------------------------

def test_store_lock_timeout_fails_loudly(tmp_path):
    path = tmp_path / "store.jsonl"
    held = threading.Event()
    release = threading.Event()

    def holder():
        with store_lock(path, label="test"):
            held.set()
            release.wait(timeout=30)

    thread = threading.Thread(target=holder)
    thread.start()
    try:
        assert held.wait(timeout=30)
        with pytest.raises(StoreLockTimeout, match="held by another"):
            with store_lock(path, timeout=0.3, label="test"):
                pass
    finally:
        release.set()
        thread.join(timeout=30)
    with store_lock(path, timeout=5, label="test"):
        pass


def test_store_lock_reentrant_same_thread(tmp_path):
    path = tmp_path / "store.jsonl"
    with store_lock(path, label="test"):
        with store_lock(path, timeout=0, label="test"):
            pass
        # Outer hold still in force after inner release.
        with pytest.raises(StoreLockTimeout):
            _acquire_in_thread(path)
    with store_lock(path, timeout=5, label="test"):
        pass


def _acquire_in_thread(path):
    errors = []

    def attempt():
        try:
            with store_lock(path, timeout=0.3, label="test"):
                pass
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    thread = threading.Thread(target=attempt)
    thread.start()
    thread.join(timeout=30)
    if errors:
        raise errors[0]


def test_store_lock_symlinked_lockfile_refused(tmp_path):
    path = tmp_path / "store.jsonl"
    target = tmp_path / "elsewhere.lock"
    target.write_text("", encoding="utf-8")
    lock_path_for(path).symlink_to(target)
    with pytest.raises(ValueError, match="symlinked store lockfile"):
        with store_lock(path, label="test"):
            pass


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
def test_store_lock_fork_child_neither_holds_nor_steals(tmp_path):
    path = tmp_path / "store.jsonl"
    with store_lock(path, label="test"):
        pid = os.fork()
        if pid == 0:  # child: inherited fd is not ownership
            try:
                with store_lock(path, timeout=0.3, label="test"):
                    os._exit(3)   # stole the parent's lock
            except StoreLockTimeout:
                os._exit(0)
            except BaseException:  # noqa: BLE001
                os._exit(4)
        _, status = os.waitpid(pid, 0)
        assert os.waitstatus_to_exitcode(status) == 0
        # Child exit (closing its inherited fd) did not release
        # the parent's lock.
        with pytest.raises(StoreLockTimeout):
            _acquire_in_thread(path)


# -- stale-instance / merge semantics ----------------------------------

def test_eventlog_callable_body_derives_after_rebase(tmp_path):
    path = tmp_path / "notes.jsonl"
    first = EventLog(path, label="notes", replay=_replay_notes)
    stale = EventLog(path, label="notes", replay=_replay_notes)
    first.append({"note": "w0"})
    record = stale.append(
        lambda records: {"note": f"after-{len(records)}"})
    assert record["seq"] == 2
    assert record["note"] == "after-1"
    assert EventLog(path, label="notes",
                    replay=_replay_notes).verify_chain()


def test_ledger_adopted_receipts_labelled_unverified(tmp_path):
    path = tmp_path / "receipts.jsonl"
    first = ReceiptLedger(path=path)
    stale = ReceiptLedger(path=path)

    def verdict_for(index):
        ref = EvidenceRef.from_bytes(
            id=f"e{index}", kind="commit", source="gh:example",
            data=COMMIT, captured_at=T0)
        claim = Claim(
            id=f"CLM-{index}",
            action=Action(id=f"ACT-{index}", actor="agent",
                          kind="code_change", metadata={}),
            claim_type="tests_pass", statement="done",
            required_evidence=("commit",), evidence=[ref],
            created_at=T0)
        return evaluate(claim, {f"e{index}": COMMIT}, decided_at=T0)

    first.append(verdict_for(0), recorded_at=T0)
    stale.append(verdict_for(1), recorded_at=T0)
    assert [r.claim_id for r in stale.receipts] == ["CLM-0", "CLM-1"]
    assert stale.provenance == ["unverified-loaded", "legacy-hmac"]
    assert stale.verify_chain()
    with pytest.raises(ValueError, match="from_jsonl"):
        ReceiptLedger.from_jsonl("", path=path)


def test_skills_registry_same_entry_conflict_fails_loudly(tmp_path):
    root = tmp_path / "skills"
    skill_dir = root / "demo"
    skill_dir.mkdir(parents=True)
    body = "# demo\n"
    (skill_dir / "SKILL.md").write_text(body, encoding="utf-8")
    (root / "registry.json").write_text(json.dumps({"skills": [{
        "name": "demo", "version": "0.1.0", "path": "demo/SKILL.md",
        "sha256": hashlib.sha256(body.encode()).hexdigest(),
        "provenance": "own", "status": "active"}]}),
        encoding="utf-8")
    first = SkillRegistry(root)
    stale = SkillRegistry(root)
    first.get("demo").version = "0.1.1"
    first.save()
    stale.get("demo").version = "0.2.0"
    with pytest.raises(ValueError, match="refusing to clobber"):
        stale.save()
    assert SkillRegistry(root).get("demo").version == "0.1.1"
