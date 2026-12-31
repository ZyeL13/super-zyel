"""Cadence runner: due logic, anchor retry, crash
reconciliation, locking, tamper fail-closed (residual M8)."""
import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from evidence_runtime.cadence import CadencePolicy, CadenceRunner
from evidence_runtime.checkpoint import checkpoint_workspace
from evidence_runtime.cli import main, run_cadence_demo
from evidence_runtime.identity import KeyPair
from evidence_runtime.schema import GENESIS, canonical, sha256_hex

BASE = datetime(2027, 1, 1, tzinfo=timezone.utc)


def at(seconds):
    return BASE + timedelta(seconds=seconds)


def write_receipts(root: Path, count: int) -> None:
    records, prev = [], GENESIS
    for i in range(1, count + 1):
        rec = {"seq": i, "store": "receipts", "note": f"claim {i}",
               "recorded_at": BASE.isoformat(), "prev_hash": prev}
        rec["hash"] = sha256_hex(canonical(rec))
        records.append(rec)
        prev = rec["hash"]
    (root / "receipts.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n"
                for r in records))


class MockAnchor:
    def __init__(self, fail_seqs=()):
        self.calls = []
        self.fail_seqs = set(fail_seqs)

    def publish(self, checkpoint):
        self.calls.append(checkpoint["seq"])
        if checkpoint["seq"] in self.fail_seqs:
            self.fail_seqs.discard(checkpoint["seq"])
            raise RuntimeError("endpoint down")
        return checkpoint["hash"]


def runner(root, policy, provider=None, **kwargs):
    return CadenceRunner(root, policy, anchor_provider=provider,
                         **kwargs)


def test_policy_validation():
    with pytest.raises(ValueError):
        CadencePolicy()
    with pytest.raises(ValueError):
        CadencePolicy(every_n_records=0)
    with pytest.raises(ValueError):
        CadencePolicy(every_n_records=True)
    with pytest.raises(ValueError):
        CadencePolicy(every_seconds=-5)
    with pytest.raises(ValueError):
        CadencePolicy(every_seconds=float("nan"))
    with pytest.raises(ValueError):
        CadencePolicy(every_n_records=1, anchor="yes")


def test_anchor_policy_without_provider_refused(tmp_path):
    write_receipts(tmp_path, 1)
    with pytest.raises(ValueError, match="anchor_provider"):
        CadenceRunner(tmp_path,
                      CadencePolicy(every_n_records=1, anchor=True))
    with pytest.raises(ValueError, match="silently ignore"):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      anchor_provider=MockAnchor())


def test_growth_due_exact_and_idempotent_skip(tmp_path):
    write_receipts(tmp_path, 2)
    provider = MockAnchor()
    r = runner(tmp_path,
               CadencePolicy(every_n_records=3, anchor=True),
               provider)
    assert r.tick(at(0)).outcome == "skipped"
    write_receipts(tmp_path, 3)
    result = r.tick(at(10))
    assert (result.outcome, result.checkpoint_seq,
            result.reason) == ("checkpointed", 1, "growth")
    # Same state again: no growth, no second checkpoint/anchor.
    assert r.tick(at(20)).outcome == "skipped"
    assert r.tick(at(30)).outcome == "skipped"
    assert provider.calls == [1]
    assert (tmp_path / "checkpoints"
            / "checkpoint-000001.json").is_file()
    assert not (tmp_path / "checkpoints"
                / "checkpoint-000002.json").exists()


def test_time_due_heartbeat_and_frequent_ticks_do_not_postpone(
        tmp_path):
    write_receipts(tmp_path, 1)
    r = runner(tmp_path, CadencePolicy(every_seconds=3600))
    assert r.tick(at(0)).outcome == "skipped"  # first observed
    assert r.tick(at(1800)).outcome == "skipped"
    # Elapsed measured from first observation / last checkpoint,
    # not from the previous tick.
    result = r.tick(at(3600))
    # First checkpoint ever: stores changed vs no baseline, so
    # this is a real checkpoint, not a heartbeat.
    assert (result.outcome, result.reason) == \
        ("checkpointed", "time")
    assert r.tick(at(5400)).outcome == "skipped"
    result = r.tick(at(7200))
    assert (result.outcome, result.checkpoint_seq) == \
        ("heartbeat", 2)
    history = r.run_history()
    assert [h["outcome"] for h in history] == [
        "skipped", "skipped", "checkpointed", "skipped",
        "heartbeat"]


def test_time_due_with_small_change_is_checkpoint_not_heartbeat(
        tmp_path):
    write_receipts(tmp_path, 5)
    r = runner(tmp_path, CadencePolicy(every_n_records=100,
                                       every_seconds=60))
    assert r.tick(at(0)).outcome == "skipped"
    result = r.tick(at(60))
    assert result.outcome == "checkpointed"  # initial, changed
    write_receipts(tmp_path, 6)  # growth 1 < 100
    result = r.tick(at(120))
    assert (result.outcome, result.reason, result.growth) == \
        ("checkpointed", "time", 1)


def test_anchor_failure_recorded_and_retried_once(tmp_path):
    write_receipts(tmp_path, 3)
    provider = MockAnchor(fail_seqs={1})
    r = runner(tmp_path,
               CadencePolicy(every_n_records=3, anchor=True),
               provider)
    result = r.tick(at(0))
    assert result.outcome == "checkpointed_anchor_failed"
    assert result.checkpoint_seq == 1  # checkpoint not lost
    result = r.tick(at(10))
    assert (result.outcome, result.checkpoint_seq,
            result.anchor_status) == ("anchor_retry", 1,
                                      "published")
    assert r.tick(at(20)).outcome == "skipped"
    assert provider.calls == [1, 1]  # failure + one retry, no more


def test_anchor_failure_does_not_block_next_checkpoint(tmp_path):
    write_receipts(tmp_path, 3)
    provider = MockAnchor(fail_seqs={1, 1})
    provider.fail_seqs = {1}
    r = runner(tmp_path,
               CadencePolicy(every_n_records=3, anchor=True),
               provider)
    assert r.tick(at(0)).outcome == "checkpointed_anchor_failed"
    write_receipts(tmp_path, 6)
    result = r.tick(at(10))
    # Pending seq 1 retried first, then seq 2 minted + anchored.
    assert (result.outcome, result.checkpoint_seq) == \
        ("checkpointed", 2)
    assert provider.calls == [1, 1, 2]


def test_publish_record_unconfirmed_stays_pending(tmp_path):
    write_receipts(tmp_path, 1)

    class Unconfirmed:
        def __init__(self):
            self.calls = 0

        def publish_record(self, checkpoint):
            self.calls += 1
            status = "submitted-unconfirmed" \
                if self.calls == 1 else "anchored"
            return {"seq": checkpoint["seq"],
                    "checkpoint_hash": checkpoint["hash"],
                    "status": status,
                    "tx_signature": "sig", "cluster": "devnet"}

    provider = Unconfirmed()
    r = runner(tmp_path,
               CadencePolicy(every_n_records=1, anchor=True),
               provider)
    result = r.tick(at(0))
    assert result.outcome == "checkpointed_anchor_failed"
    assert result.anchor_status == "submitted-unconfirmed"
    result = r.tick(at(10))
    assert (result.outcome, result.anchor_status) == \
        ("anchor_retry", "anchored")


def test_crash_reconciliation_adopts_orphan_no_duplicate(tmp_path):
    write_receipts(tmp_path, 3)
    provider = MockAnchor()
    policy = CadencePolicy(every_n_records=3, anchor=True)
    operator = KeyPair.generate()
    r = runner(tmp_path, policy, provider,
               signer_keypair=operator, signer_id="operator")
    assert r.tick(at(0)).checkpoint_seq == 1
    # Simulate crash: checkpoint file for seq 2 exists, the
    # state event recording it was never saved.
    write_receipts(tmp_path, 6)
    from evidence_runtime.checkpoint import load_checkpoint
    prev = load_checkpoint(
        tmp_path / "checkpoints" / "checkpoint-000001.json")
    orphan, _ = checkpoint_workspace(
        tmp_path, seq=2, prev_checkpoint=prev,
        signer_keypair=operator, signer_id="operator",
        created_at=at(100).isoformat())
    (tmp_path / "checkpoints" / "checkpoint-000002.json").write_text(
        canonical(orphan))
    restarted = runner(tmp_path, policy, provider,
                       signer_keypair=operator,
                       signer_id="operator")
    result = restarted.tick(at(200))
    assert (result.outcome, result.checkpoint_seq,
            result.reconciled_seq) == ("reconciled", 2, 2)
    assert provider.calls == [1, 2]
    # Growth baseline is the adopted checkpoint: no re-mint.
    assert restarted.tick(at(300)).outcome == "skipped"


def test_state_ahead_of_files_fails_closed(tmp_path):
    write_receipts(tmp_path, 1)
    r = runner(tmp_path, CadencePolicy(every_n_records=1))
    assert r.tick(at(0)).checkpoint_seq == 1
    (tmp_path / "checkpoints" / "checkpoint-000001.json").unlink()
    with pytest.raises(ValueError, match="duplicate seq"):
        r.tick(at(10))


def test_state_tamper_fails_closed(tmp_path):
    write_receipts(tmp_path, 1)
    r = runner(tmp_path, CadencePolicy(every_n_records=1))
    r.tick(at(0))
    state = tmp_path / "cadence-state.jsonl"
    lines = state.read_text().splitlines()
    record = json.loads(lines[0])
    record["growth"] = 999  # hash no longer recomputes
    state.write_text(json.dumps(record, sort_keys=True) + "\n")
    with pytest.raises(ValueError):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1))


def test_checkpoint_file_tamper_fails_closed(tmp_path):
    write_receipts(tmp_path, 1)
    r = runner(tmp_path, CadencePolicy(every_n_records=1))
    r.tick(at(0))
    path = tmp_path / "checkpoints" / "checkpoint-000001.json"
    checkpoint = json.loads(path.read_text())
    checkpoint["created_at"] = at(9999).isoformat()
    path.write_text(canonical(checkpoint))
    with pytest.raises(ValueError, match="hash does not recompute"):
        r.tick(at(10))


def test_backdated_tick_refused(tmp_path):
    write_receipts(tmp_path, 1)
    r = runner(tmp_path, CadencePolicy(every_n_records=1))
    r.tick(at(100))
    with pytest.raises(ValueError, match="monotonic"):
        r.tick(at(50))


def test_concurrent_ticks_one_winner(tmp_path):
    write_receipts(tmp_path, 1)
    entered = threading.Event()
    release = threading.Event()

    class SlowAnchor:
        def publish(self, checkpoint):
            entered.set()
            assert release.wait(timeout=10)
            return checkpoint["hash"]

    policy = CadencePolicy(every_n_records=1, anchor=True)
    first = runner(tmp_path, policy, SlowAnchor())
    second = runner(tmp_path, policy, MockAnchor())
    results = {}
    thread = threading.Thread(
        target=lambda: results.setdefault("first", first.tick(at(0))))
    thread.start()
    assert entered.wait(timeout=10)
    loser = second.tick(at(0))
    assert loser.outcome == "locked"
    release.set()
    thread.join(timeout=10)
    assert results["first"].outcome == "checkpointed"
    # Exactly one run recorded a checkpoint; loser recorded none
    # at tick time (its later tick is a plain skip).
    assert second.tick(at(10)).outcome == "skipped"
    outcomes = [h["outcome"] for h in second.run_history()]
    assert outcomes == ["checkpointed", "skipped"]


def test_unsigned_checkpoint_labelled(tmp_path):
    write_receipts(tmp_path, 1)
    r = runner(tmp_path, CadencePolicy(every_n_records=1))
    result = r.tick(at(0))
    assert "UNSIGNED" in result.detail
    assert result.anchor_status == "disabled"


def test_clock_injection_and_iso_tick(tmp_path):
    write_receipts(tmp_path, 1)
    r = CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      clock=lambda: at(0))
    assert r.tick().outcome == "checkpointed"
    assert r.tick(at(10).isoformat()).outcome == "skipped"
    with pytest.raises(ValueError):
        r.tick("not-a-timestamp")
    with pytest.raises(ValueError):
        r.tick(datetime(2027, 1, 1))  # naive


def test_cadence_demo_and_extra_args(capsys):
    assert run_cadence_demo() == 0
    out = capsys.readouterr().out
    assert "heartbeat" in out and "reconciles" in out
    assert main(["cadence-demo", "extra"]) == 2
