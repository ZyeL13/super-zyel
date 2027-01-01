"""Cadence runner: due logic, anchor retry, crash
reconciliation, locking, tamper fail-closed (residual M8)."""
import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from evidence_runtime.cadence import (CadencePolicy, CadenceRunner,
                                      _TickLock, _replay)
from evidence_runtime.checkpoint import (checkpoint_hash,
                                         checkpoint_workspace,
                                         load_checkpoint)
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
    # F3 (8900ae7 audit): a duck-typed publish_record claiming
    # "anchored" earns no anchored credit; it is recorded
    # published_unverified and stays pending.
    result = r.tick(at(10))
    assert (result.outcome, result.anchor_status) == \
        ("anchor_retry_failed", "published_unverified")
    history = r.run_history()
    assert history[-1]["anchor_results"][0]["status"] == \
        "published_unverified"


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


# -- 8900ae7 REJECT audit regressions F1-F15 -------------------------

def plant_orphan(root, seq, *, signer=None, signer_id=None,
                 created=100, mutate=None, rotation_prev=None):
    prev = load_checkpoint(
        root / "checkpoints" / f"checkpoint-{seq - 1:06d}.json") \
        if seq > 1 else None
    kwargs = {}
    if signer is not None:
        kwargs = {"signer_keypair": signer,
                  "signer_id": signer_id or "operator",
                  "rotation_prev_keypair": rotation_prev}
    orphan, _ = checkpoint_workspace(
        root, seq=seq, prev_checkpoint=prev,
        created_at=at(created).isoformat(), **kwargs)
    if mutate is not None:
        orphan = mutate(orphan)
        orphan["hash"] = checkpoint_hash(orphan)
    (root / "checkpoints").mkdir(exist_ok=True)
    (root / "checkpoints" / f"checkpoint-{seq:06d}.json").write_text(
        canonical(orphan))
    return orphan


def signed_runner(root, policy, provider, operator, **kwargs):
    return runner(root, policy, provider,
                  signer_keypair=operator, signer_id="operator",
                  **kwargs)


def test_f1_unsigned_orphan_refused_signed_runner(tmp_path):
    write_receipts(tmp_path, 3)
    provider = MockAnchor()
    operator = KeyPair.generate()
    policy = CadencePolicy(every_n_records=3, anchor=True)
    r = signed_runner(tmp_path, policy, provider, operator)
    assert r.tick(at(0)).checkpoint_seq == 1
    write_receipts(tmp_path, 6)
    plant_orphan(tmp_path, 2)  # unsigned
    with pytest.raises(ValueError, match="UNSIGNED"):
        r.tick(at(200))
    assert provider.calls == [1]  # never anchored
    assert r.run_history()[-1]["checkpoint_seq"] == 1  # no baseline


def test_f1_wrong_signer_and_fabricated_orphans_refused(tmp_path):
    write_receipts(tmp_path, 3)
    provider = MockAnchor()
    operator = KeyPair.generate()
    policy = CadencePolicy(every_n_records=3, anchor=True)
    r = signed_runner(tmp_path, policy, provider, operator)
    r.tick(at(0))
    write_receipts(tmp_path, 6)
    plant_orphan(tmp_path, 2, signer=KeyPair.generate(),
                 rotation_prev=operator)
    with pytest.raises(ValueError, match="does not match"):
        r.tick(at(200))
    assert provider.calls == [1]
    # Fabricated stores (length 999) even under the opt-in.
    def fabricate(orphan):
        orphan = dict(orphan)
        orphan["signer"] = None
        orphan["signature"] = None
        stores = dict(orphan["stores"])
        stores["receipts"] = {"length": 999, "head_hash": "a" * 64,
                              "merkle_root": "b" * 64,
                              "absent": False}
        orphan["stores"] = stores
        return orphan
    plant_orphan(tmp_path, 2, mutate=fabricate)
    r2 = signed_runner(tmp_path, policy, provider, operator,
                       accept_unsigned_orphans=True)
    with pytest.raises(ValueError, match="beyond the workspace"):
        r2.tick(at(200))
    assert provider.calls == [1]


def test_f1_unsigned_runner_refuses_orphans_unless_opt_in(tmp_path):
    write_receipts(tmp_path, 3)
    provider = MockAnchor()
    policy = CadencePolicy(every_n_records=3, anchor=True)
    r = runner(tmp_path, policy, provider)
    r.tick(at(0))
    write_receipts(tmp_path, 6)
    plant_orphan(tmp_path, 2)
    with pytest.raises(ValueError, match="UNSIGNED"):
        r.tick(at(200))
    assert provider.calls == [1]
    opted = runner(tmp_path, policy, provider,
                   accept_unsigned_orphans=True)
    result = opted.tick(at(200))
    assert result.outcome == "reconciled"
    assert "UNSIGNED orphan accepted by explicit" in result.detail
    assert provider.calls == [1, 2]
    assert "accept_unsigned_orphans" in \
        opted.run_history()[-2]["detail"]


def test_f1_signed_orphan_refused_without_configured_signer(
        tmp_path):
    write_receipts(tmp_path, 3)
    provider = MockAnchor()
    policy = CadencePolicy(every_n_records=3, anchor=True)
    r = runner(tmp_path, policy, provider,
               accept_unsigned_orphans=True)
    r.tick(at(0))
    write_receipts(tmp_path, 6)
    plant_orphan(tmp_path, 2, signer=KeyPair.generate())
    with pytest.raises(ValueError, match="no signer is configured"):
        r.tick(at(200))
    assert provider.calls == [1]


def test_f1_signed_orphan_workspace_prefix_mismatch_refused(
        tmp_path):
    write_receipts(tmp_path, 3)
    provider = MockAnchor()
    operator = KeyPair.generate()
    policy = CadencePolicy(every_n_records=3, anchor=True)
    r = signed_runner(tmp_path, policy, provider, operator)
    r.tick(at(0))
    write_receipts(tmp_path, 6)
    plant_orphan(tmp_path, 2, signer=operator)
    # Rewrite the workspace with different records (valid chain,
    # different heads): the orphan no longer prefixes it.
    records, prev = [], GENESIS
    for i in range(1, 7):
        rec = {"seq": i, "store": "receipts", "note": f"other {i}",
               "recorded_at": BASE.isoformat(), "prev_hash": prev}
        rec["hash"] = sha256_hex(canonical(rec))
        records.append(rec)
        prev = rec["hash"]
    (tmp_path / "receipts.jsonl").write_text(
        "".join(json.dumps(x, sort_keys=True) + "\n"
                for x in records))
    with pytest.raises(ValueError, match="workspace prefix"):
        r.tick(at(200))
    assert provider.calls == [1]


def test_f1_orphan_truncation_vs_prev_refused(tmp_path):
    write_receipts(tmp_path, 6)
    provider = MockAnchor()
    policy = CadencePolicy(every_n_records=3, anchor=True)
    r = runner(tmp_path, policy, provider,
               accept_unsigned_orphans=True)
    r.tick(at(0))  # seq1 commits length 6
    def truncate(orphan):
        orphan = dict(orphan)
        stores = dict(orphan["stores"])
        # Prefix of current workspace, but regresses vs prev.
        stores["receipts"] = dict(stores["receipts"], length=3)
        orphan["stores"] = stores
        return orphan
    # Length 3 head is the seq1 prefix head only if crafted so;
    # continuity check fires before workspace prefix check.
    plant_orphan(tmp_path, 2, mutate=truncate)
    with pytest.raises(ValueError, match="regresses|workspace"):
        r.tick(at(200))
    assert provider.calls == [1]


def test_f2_f9_bounded_publishes_and_enable_late_queue(tmp_path):
    write_receipts(tmp_path, 1)
    r = runner(tmp_path, CadencePolicy(every_n_records=1))
    for i in (1, 2, 3):
        write_receipts(tmp_path, i)
        assert r.tick(at(i * 10)).checkpoint_seq == i
    provider = MockAnchor()
    enabled = runner(
        tmp_path,
        CadencePolicy(every_n_records=100, anchor=True,
                      max_publishes_per_tick=2),
        provider)
    result = enabled.tick(at(100))
    assert provider.calls == [1, 2]  # bounded, seq order
    assert result.queued_anchor_seqs == (3,)
    assert "queued" in result.detail
    result = enabled.tick(at(110))
    assert provider.calls == [1, 2, 3]  # remainder next tick
    assert result.queued_anchor_seqs == ()


def test_f2_mint_anchor_queued_when_cap_consumed(tmp_path):
    write_receipts(tmp_path, 3)
    provider = MockAnchor(fail_seqs={1})
    policy = CadencePolicy(every_n_records=3, anchor=True,
                           max_publishes_per_tick=1)
    r = runner(tmp_path, policy, provider)
    assert r.tick(at(0)).outcome == "checkpointed_anchor_failed"
    write_receipts(tmp_path, 6)
    result = r.tick(at(10))  # retry seq1 uses the one publish
    assert result.checkpoint_seq == 2
    assert result.queued_anchor_seqs == (2,)
    assert provider.calls == [1, 1]
    assert r.tick(at(20)).outcome == "anchor_retry"
    assert provider.calls == [1, 1, 2]


def test_f3_duck_anchored_claim_unverified_stays_pending(tmp_path):
    write_receipts(tmp_path, 1)

    class Duck:
        def __init__(self):
            self.calls = []

        def publish_record(self, checkpoint):
            self.calls.append(checkpoint["seq"])
            return {"seq": checkpoint["seq"],
                    "checkpoint_hash": checkpoint["hash"],
                    "status": "anchored"}

    provider = Duck()
    r = runner(tmp_path,
               CadencePolicy(every_n_records=1, anchor=True),
               provider)
    result = r.tick(at(0))
    assert result.anchor_status == "published_unverified"
    assert result.outcome == "checkpointed_anchor_failed"
    result = r.tick(at(10))  # still pending, retried
    assert provider.calls == [1, 1]
    assert result.anchor_attempts == {1: 2}


def test_f3_recognised_provider_without_evidence_unverified(
        tmp_path):
    from evidence_runtime.solana_anchor import SolanaAnchorProvider
    write_receipts(tmp_path, 1)
    provider = SolanaAnchorProvider(
        keypair=KeyPair.generate(),
        transport=lambda url, payload: {})
    provider.publish_record = lambda checkpoint: {
        "seq": checkpoint["seq"],
        "checkpoint_hash": checkpoint["hash"],
        "status": "anchored", "tx_signature": "sig",
        "cluster": "devnet"}
    provider.fetch_record = lambda seq: None
    r = runner(tmp_path,
               CadencePolicy(every_n_records=1, anchor=True),
               provider)
    result = r.tick(at(0))
    assert result.anchor_status == "published_unverified"
    assert "evidence did not verify" in \
        r.run_history()[-1]["anchor_results"][0]["detail"]


def _forge_anchored_state(root):
    state = root / "cadence-state.jsonl"
    records = [json.loads(line)
               for line in state.read_text().splitlines()]
    rec = records[0]
    rec["anchor_status"] = "anchored"
    rec["anchor_results"] = [{
        "seq": 1, "checkpoint_hash": rec["checkpoint_hash"],
        "status": "anchored", "detail": "confirmed"}]
    prev = GENESIS
    out = []
    for i, record in enumerate(records, start=1):
        record["seq"] = i
        record["prev_hash"] = prev
        body = {k: v for k, v in record.items() if k != "hash"}
        record["hash"] = sha256_hex(canonical(body))
        prev = record["hash"]
        out.append(json.dumps(record, sort_keys=True))
    state.write_text("\n".join(out) + "\n")


def test_f4_forged_anchored_state_does_not_suppress_retry(
        tmp_path):
    write_receipts(tmp_path, 1)
    r = runner(tmp_path, CadencePolicy(every_n_records=1))
    r.tick(at(0))  # minted unanchored
    _forge_anchored_state(tmp_path)

    class Fetching(MockAnchor):
        def fetch(self, seq):
            return None  # proves no anchor exists

    provider = Fetching()
    enabled = runner(
        tmp_path, CadencePolicy(every_n_records=100, anchor=True),
        provider)
    result = enabled.tick(at(10))
    assert provider.calls == [1]  # retry not suppressed
    assert "state-claimed" in result.detail
    assert "re-queued" in result.detail


def test_f4_state_claimed_labelled_without_fetch(tmp_path):
    write_receipts(tmp_path, 1)
    provider = MockAnchor()
    r = runner(tmp_path,
               CadencePolicy(every_n_records=1, anchor=True),
               provider)
    r.tick(at(0))
    result = r.tick(at(10))
    assert result.outcome == "skipped"
    assert result.state_claimed_anchored_seqs == (1,)
    assert "state-claimed" in result.detail
    assert provider.calls == [1]


def test_f4_fetch_inconclusive_labelled_no_spend(tmp_path):
    write_receipts(tmp_path, 1)
    r = runner(tmp_path, CadencePolicy(every_n_records=1))
    r.tick(at(0))
    _forge_anchored_state(tmp_path)

    class BrokenFetch(MockAnchor):
        def fetch(self, seq):
            raise RuntimeError("rpc down")

    provider = BrokenFetch()
    enabled = runner(
        tmp_path, CadencePolicy(every_n_records=100, anchor=True),
        provider)
    result = enabled.tick(at(10))
    assert provider.calls == []  # inconclusive: no spend
    assert "inconclusive" in result.detail
    assert result.state_claimed_anchored_seqs == (1,)


def test_f5_retry_result_persisted_before_mint_failure(tmp_path):
    write_receipts(tmp_path, 3)
    provider = MockAnchor(fail_seqs={1})
    operator = KeyPair.generate()
    policy = CadencePolicy(every_n_records=3, anchor=True)
    r = signed_runner(tmp_path, policy, provider, operator)
    assert r.tick(at(0)).outcome == "checkpointed_anchor_failed"
    write_receipts(tmp_path, 6)
    # Mint will fail (signer changed, no rotation proof) after
    # the pending retry succeeds.
    rotated = signed_runner(tmp_path, policy, provider,
                            KeyPair.generate())
    with pytest.raises(ValueError, match="rotation"):
        rotated.tick(at(10))
    assert provider.calls == [1, 1]
    # Retry success was durable: no republish next tick.
    result = r.tick(at(20))
    assert result.checkpoint_seq == 2
    assert provider.calls == [1, 1, 2]


def test_f6_state_cap_refuses_before_publish(tmp_path, monkeypatch):
    write_receipts(tmp_path, 1)
    provider = MockAnchor(fail_seqs={1})
    policy = CadencePolicy(every_n_records=1, anchor=True)
    r = runner(tmp_path, policy, provider)
    r.tick(at(0))
    assert provider.calls == [1]
    import evidence_runtime.cadence as cadence_mod
    real_log = cadence_mod.EventLog

    def capped_log(path, **kwargs):
        return real_log(path, max_entries=1, **kwargs)

    monkeypatch.setattr(cadence_mod, "EventLog", capped_log)
    with pytest.raises(ValueError, match="state cap"):
        r.tick(at(10))
    assert provider.calls == [1]  # no spend at the cap


def test_f7_poisoned_pending_does_not_starve_later(tmp_path):
    write_receipts(tmp_path, 3)

    class Poison(MockAnchor):
        def publish(self, checkpoint):
            self.calls.append(checkpoint["seq"])
            if checkpoint["seq"] == 1:
                raise RuntimeError("permanently down for seq1")
            return checkpoint["hash"]

    provider = Poison()
    r = runner(tmp_path,
               CadencePolicy(every_n_records=3, anchor=True),
               provider)
    assert r.tick(at(0)).outcome == "checkpointed_anchor_failed"
    write_receipts(tmp_path, 6)
    result = r.tick(at(10))
    assert result.checkpoint_seq == 2
    assert provider.calls == [1, 1, 2]  # seq2 not starved
    assert result.anchor_attempts[1] == 2


def test_f7_attempts_bounded_and_backoff_labelled(tmp_path):
    write_receipts(tmp_path, 1)
    provider = MockAnchor()
    provider.fail_seqs = {1, 1}
    # fail every time:
    class AlwaysFail(MockAnchor):
        def publish(self, checkpoint):
            self.calls.append(checkpoint["seq"])
            raise RuntimeError("down")

    provider = AlwaysFail()
    policy = CadencePolicy(every_n_records=1, anchor=True,
                           max_anchor_attempts=2,
                           anchor_retry_backoff_seconds=100)
    r = runner(tmp_path, policy, provider)
    r.tick(at(0))
    result = r.tick(at(10))  # inside backoff: no retry
    assert provider.calls == [1]
    assert "backoff" in result.detail
    result = r.tick(at(200))  # attempt 2 -> exhausted
    assert provider.calls == [1, 1]
    assert result.exhausted_anchor_seqs == (1,)
    result = r.tick(at(400))  # bounded: no more retries
    assert provider.calls == [1, 1]
    assert "exhausted" in result.detail


def test_f8_seq_order_and_adoption_keeps_time_baseline(tmp_path):
    write_receipts(tmp_path, 3)
    provider = MockAnchor(fail_seqs={1})
    operator = KeyPair.generate()
    policy = CadencePolicy(every_n_records=100, every_seconds=60,
                           anchor=True)
    r = signed_runner(tmp_path, policy, provider, operator)
    # growth 3 < 100, no baseline time yet: skipped first tick
    assert r.tick(at(0)).outcome == "skipped"
    r2 = signed_runner(
        tmp_path,
        CadencePolicy(every_n_records=3, every_seconds=60,
                      anchor=True),
        provider, operator)
    assert r2.tick(at(0)).outcome == \
        "checkpointed_anchor_failed"  # seq1 pending
    write_receipts(tmp_path, 6)
    plant_orphan(tmp_path, 2, signer=operator, created=50)
    result = r2.tick(at(100))
    assert result.outcome == "reconciled"
    assert provider.calls == [1, 1, 2]  # seq order, not [1, 2, 1]
    # Elapsed from orphan creation (50), not adoption (100):
    # at 110 the 60s trigger fires a heartbeat.
    result = r2.tick(at(110))
    assert (result.outcome, result.checkpoint_seq) == \
        ("heartbeat", 3)


def test_f10_config_options_refused_not_ignored(tmp_path):
    write_receipts(tmp_path, 1)
    key = KeyPair.generate()
    with pytest.raises(ValueError, match="anchor_keypair"):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      anchor_keypair=key)
    with pytest.raises(ValueError, match="both"):
        CadenceRunner(
            tmp_path,
            CadencePolicy(every_n_records=1, anchor=True),
            anchor_provider=MockAnchor(), anchor_keypair=key)
    with pytest.raises(ValueError, match="signer_id"):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      signer_id="operator")
    with pytest.raises(ValueError, match="identity_registry"):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      identity_registry=object())
    with pytest.raises(ValueError, match="identity pin"):
        CadenceRunner(
            tmp_path, CadencePolicy(every_n_records=1),
            expected_genesis_fingerprint="a" * 64)
    with pytest.raises(ValueError, match="rotation_prev"):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      rotation_prev_keypair=key)
    with pytest.raises(ValueError, match="retire_stores"):
        CadenceRunner(tmp_path, CadencePolicy(every_n_records=1),
                      retire_stores=("memory", "memory"))
    with pytest.raises(ValueError, match="no publish"):
        CadenceRunner(
            tmp_path,
            CadencePolicy(every_n_records=1, anchor=True),
            anchor_provider=object())
    with pytest.raises(ValueError, match="max_publishes"):
        CadencePolicy(every_n_records=1, max_publishes_per_tick=0)


def test_f11_lock_release_cannot_delete_successor(tmp_path):
    lock_path = tmp_path / "state.jsonl.lock"
    first = _TickLock(lock_path, stale_seconds=600)
    assert first.acquire()
    # Successor takes over the path (steal shape).
    lock_path.write_text(canonical(
        {"token": "successor", "pid": 1,
         "acquired_at": at(0).isoformat()}))
    first.release()
    assert json.loads(lock_path.read_text())["token"] == \
        "successor"


def test_f11_lock_release_pause_seam(tmp_path, monkeypatch):
    lock_path = tmp_path / "state.jsonl.lock"
    first = _TickLock(lock_path, stale_seconds=600)
    assert first.acquire()
    real_rename = os.rename
    swapped = []

    def pausing_rename(src, dst):
        if not swapped:
            swapped.append(True)
            # Pause window: successor replaces the lock before
            # our release rename lands.
            Path(src).write_text(canonical(
                {"token": "successor", "pid": 1,
                 "acquired_at": at(0).isoformat()}))
        return real_rename(src, dst)

    monkeypatch.setattr(os, "rename", pausing_rename)
    first.release()
    monkeypatch.undo()
    assert json.loads(lock_path.read_text())["token"] == \
        "successor"


def test_f12_stale_unparseable_lock_stealable(tmp_path):
    write_receipts(tmp_path, 1)
    lock_path = tmp_path / "cadence-state.jsonl.lock"
    lock_path.write_bytes(b"")  # crash during create
    old = time.time() - 10_000
    os.utime(lock_path, (old, old))
    r = runner(tmp_path, CadencePolicy(every_n_records=1),
               lock_stale_seconds=60)
    assert r.tick(at(0)).outcome == "checkpointed"
    # A fresh corrupt lock still blocks (not stolen early).
    lock_path.write_bytes(b"garbage")
    assert r.tick(at(10)).outcome == "locked"
    lock_path.unlink()


def test_f13_future_tick_refused_and_skipped_cannot_poison(
        tmp_path):
    write_receipts(tmp_path, 1)
    r = runner(tmp_path, CadencePolicy(every_n_records=100))
    assert r.tick(at(0)).outcome == "skipped"
    with pytest.raises(ValueError, match="future-tick"):
        r.tick(at(10 * 365 * 86400))
    assert r.tick(at(10)).outcome == "skipped"  # baseline intact
    # A skipped tick far ahead (within skew allowance) does not
    # poison the monotonic baseline for normal ticks.
    write_receipts(tmp_path, 2)
    r2 = runner(tmp_path, CadencePolicy(every_n_records=2))
    assert r2.tick(at(20)).checkpoint_seq == 1
    assert r2.tick(at(5000)).outcome == "skipped"
    assert r2.tick(at(30)).outcome == "skipped"


def test_f14_retire_stores_and_rotation_passthrough(tmp_path):
    write_receipts(tmp_path, 3)
    operator = KeyPair.generate()
    policy = CadencePolicy(every_n_records=3)
    r = signed_runner(tmp_path, policy, None, operator,
                      expected_stores=("receipts", "memory"))
    assert r.tick(at(0)).checkpoint_seq == 1
    write_receipts(tmp_path, 6)
    retired = signed_runner(
        tmp_path, policy, None, operator,
        expected_stores=("receipts",), retire_stores=("memory",))
    result = retired.tick(at(10))
    assert result.checkpoint_seq == 2
    cp2 = load_checkpoint(
        tmp_path / "checkpoints" / "checkpoint-000002.json")
    assert cp2["coverage"] == ["receipts"]
    assert cp2["retired_stores"][0]["store"] == "memory"
    # Signer rotation through cadence.
    write_receipts(tmp_path, 9)
    new_signer = KeyPair.generate()
    rotated = runner(
        tmp_path, policy, signer_keypair=new_signer,
        signer_id="operator", expected_stores=("receipts",),
        rotation_prev_keypair=operator)
    assert rotated.tick(at(20)).checkpoint_seq == 3
    cp3 = load_checkpoint(
        tmp_path / "checkpoints" / "checkpoint-000003.json")
    assert cp3["signer"]["fingerprint"] == new_signer.fingerprint
    assert cp3["signer_rotation"] is not None


def test_f14_coverage_expansion_fails_loudly(tmp_path):
    write_receipts(tmp_path, 3)
    r = runner(tmp_path, CadencePolicy(every_n_records=3),
               expected_stores=("receipts",))
    r.tick(at(0))
    write_receipts(tmp_path, 6)
    expanded = runner(
        tmp_path, CadencePolicy(every_n_records=3),
        expected_stores=("receipts", "memory"))
    with pytest.raises(ValueError, match="coverage expansion"):
        expanded.tick(at(10))


def test_f15_replay_type_errors_are_value_errors(tmp_path):
    write_receipts(tmp_path, 1)
    r = runner(tmp_path, CadencePolicy(every_n_records=1))
    r.tick(at(0))
    template = r.run_history()[0]
    mutations = [
        {"outcome": []}, {"outcome": {}}, {"reason": []},
        {"anchor_status": {}}, {"checkpoint_seq": "1"},
        {"checkpoint_seq": []}, {"growth": "x"},
        {"elapsed_seconds": "x"}, {"stores": []},
        {"anchor_results": {}},
        {"anchor_results": [{"seq": [], "checkpoint_hash": "x",
                             "status": "anchored",
                             "detail": "d"}]},
        {"anchor_results": [{"seq": 1,
                             "checkpoint_hash":
                                 template["checkpoint_hash"],
                             "status": [], "detail": "d"}]},
        {"detail": []}, {"checkpoint_created_at": []},
        {"type": []}, {"at": []}, {"reconciled_seq": "x"},
    ]
    for mutation in mutations:
        record = dict(template, **mutation)
        body = {k: v for k, v in record.items() if k != "hash"}
        record["hash"] = sha256_hex(canonical(body))
        with pytest.raises(ValueError):
            _replay([record])


def test_old_format_state_still_replays(tmp_path):
    # Pre-F1-F15 state events lack detail/checkpoint_created_at
    # and anchor results lack attempt/evidence_verified.
    write_receipts(tmp_path, 1)
    provider = MockAnchor()
    r = runner(tmp_path,
               CadencePolicy(every_n_records=1, anchor=True),
               provider)
    r.tick(at(0))
    records = r.run_history()
    for record in records:
        record.pop("detail", None)
        record.pop("checkpoint_created_at", None)
        for result in record["anchor_results"]:
            result.pop("attempt", None)
            result.pop("evidence_verified", None)
    prev = GENESIS
    lines = []
    for i, record in enumerate(records, start=1):
        record["seq"] = i
        record["prev_hash"] = prev
        body = {k: v for k, v in record.items() if k != "hash"}
        record["hash"] = sha256_hex(canonical(body))
        prev = record["hash"]
        lines.append(json.dumps(record, sort_keys=True))
    (tmp_path / "cadence-state.jsonl").write_text(
        "\n".join(lines) + "\n")
    restarted = runner(
        tmp_path, CadencePolicy(every_n_records=1, anchor=True),
        provider)
    assert restarted.tick(at(10)).outcome == "skipped"
    assert provider.calls == [1]


def test_f12_stale_parseable_lock_stolen_fresh_kept(tmp_path):
    lock_path = tmp_path / "state.jsonl.lock"
    lock_path.write_text(canonical(
        {"token": "dead", "pid": 1,
         "acquired_at": at(0).isoformat()}))
    fresh = _TickLock(lock_path, stale_seconds=600)
    assert not fresh.acquire()
    old = time.time() - 10_000
    os.utime(lock_path, (old, old))
    stealer = _TickLock(lock_path, stale_seconds=600)
    assert stealer.acquire()
    assert stealer.still_owned()
    stealer.release()
    assert not lock_path.exists()
