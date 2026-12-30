"""Plan-as-claims: steps are gate-judged claims, done is earned,
status/progress are derived, history replays or fails."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from evidence_runtime import (Check, EvidenceRef, Outcome, Planner,
                              Step, Verdict)
from evidence_runtime.cli import main
from evidence_runtime.schema import canonical, sha256_hex

ROOT = Path(__file__).resolve().parent.parent
T0 = "2026-12-30T00:00:00+00:00"
COMMIT = b"a" * 40
REPORT = b'{"passed": 10, "failed": 0, "total": 10}'
FAILED_REPORT = b'{"passed": 9, "failed": 1, "total": 10}'


def ev(eid="e1", kind="commit", blob=COMMIT):
    ref = EvidenceRef.from_bytes(id=eid, kind=kind, source="gh:example",
                                 data=blob, captured_at=T0)
    return [ref], {eid: blob}


def step(sid, claim_type="action_done", deps=(), required=()):
    return {"id": sid, "description": f"do {sid}",
            "claim_type": claim_type,
            "required_evidence": list(required),
            "depends_on": list(deps), "actor": "agent-a"}


def make_plan(planner, plan_id="PLAN-1", steps=None, **kw):
    return planner.create_plan(
        plan_id, "ship the thing",
        steps if steps is not None else [
            step("a", required=["commit"]),
            step("b", "bug_fixed", deps=["a"]),
            step("c", "shipped", deps=["b"]),
        ], created_by="agent-a", created_at=T0, **kw)


def claim_ok(planner, step_id, plan_id="PLAN-1"):
    if step_id == "b":
        evidence, data = ev("e-b1")
        evidence2, data2 = ev("e-b2", "test_report", REPORT)
        return planner.claim_step(
            plan_id, step_id, claimed_at=T0,
            evidence=evidence + evidence2,
            evidence_data={**data, **data2})
    evidence, data = ev(f"e-{step_id}")
    return planner.claim_step(plan_id, step_id, claimed_at=T0,
                              evidence=evidence, evidence_data=data)


# --- plan validation ---------------------------------------------------

def test_plan_created_not_started_progress_derived():
    planner = Planner()
    state = make_plan(planner)
    assert state.status == "not_started"
    assert state.progress == (0, 3)
    assert [s.status for s in state.steps] == [
        "ready", "pending", "pending"]


def test_cycle_in_dependencies_refused():
    planner = Planner()
    with pytest.raises(ValueError, match="cycle"):
        make_plan(planner, steps=[step("a", deps=["b"]),
                                  step("b", deps=["a"])])


def test_self_dependency_refused():
    with pytest.raises(ValueError, match="itself"):
        make_plan(Planner(), steps=[step("a", deps=["a"])])


def test_unknown_dependency_refused():
    with pytest.raises(ValueError, match="unknown step"):
        make_plan(Planner(), steps=[step("a", deps=["ghost"])])


def test_duplicate_step_id_refused():
    with pytest.raises(ValueError, match="duplicate step"):
        make_plan(Planner(), steps=[step("a"), step("a")])


def test_duplicate_plan_id_refused():
    planner = Planner()
    make_plan(planner)
    with pytest.raises(ValueError, match="duplicate plan"):
        make_plan(planner)


def test_unknown_claim_type_refused():
    with pytest.raises(ValueError, match="claim_type"):
        make_plan(Planner(), steps=[step("a", "skill_improvement")])
    with pytest.raises(ValueError, match="claim_type"):
        make_plan(Planner(), steps=[step("a", "banana")])


def test_unrecognised_required_evidence_refused():
    with pytest.raises(ValueError, match="unrecognised"):
        make_plan(Planner(), steps=[step("a", required=["banana"])])


def test_empty_steps_and_caps_refused():
    with pytest.raises(ValueError):
        make_plan(Planner(), steps=[])
    with pytest.raises(ValueError, match="steps"):
        make_plan(Planner(), steps=[step(f"s{i}") for i in range(201)])


@pytest.mark.parametrize("bad", [
    None, 42, "plan", [], {"id": "x"},
    {"id": 1, "goal": "g", "created_by": "a", "created_at": T0,
     "supersedes": None, "steps": [step("a")]},
])
def test_plan_type_confusion_is_value_error(bad):
    from evidence_runtime import validate_plan
    with pytest.raises(ValueError):
        validate_plan(bad)


@pytest.mark.parametrize("mutate", [
    lambda s: s.update(id=42),
    lambda s: s.update(description=None),
    lambda s: s.update(depends_on="a"),
    lambda s: s.update(depends_on=[42]),
    lambda s: s.update(required_evidence="commit"),
    lambda s: s.update(actor=""),
    lambda s: s.update(extra="x"),
    lambda s: s.pop("actor"),
])
def test_step_type_confusion_is_value_error(mutate):
    bad = step("a")
    mutate(bad)
    with pytest.raises(ValueError):
        make_plan(Planner(), steps=[bad])


def test_step_dataclass_accepted():
    planner = Planner()
    state = planner.create_plan(
        "P", "goal", [Step(id="a", description="do a",
                           claim_type="shipped", actor="agent-a")],
        created_by="agent-a", created_at=T0)
    assert state.progress == (0, 1)


# --- state machine -----------------------------------------------------

def test_evidence_free_step_is_blocked_never_done():
    planner = Planner()
    make_plan(planner)
    result = planner.claim_step("PLAN-1", "a", claimed_at=T0)
    assert result.outcome is Outcome.NEEDS_EVIDENCE
    assert result.step_status == "blocked_on_evidence"
    assert result.plan_status == "blocked"
    state = planner.get_plan("PLAN-1")
    assert state.progress == (0, 3)
    assert state.step("b").status == "pending"


def test_blocked_step_can_be_reclaimed_with_evidence():
    planner = Planner()
    make_plan(planner)
    planner.claim_step("PLAN-1", "a", claimed_at=T0)
    result = claim_ok(planner, "a")
    assert result.outcome is Outcome.ACCEPTED
    assert result.step_status == "done"
    assert planner.get_plan("PLAN-1").step("a").attempts == 2


def test_out_of_order_claim_refused_no_event():
    planner = Planner()
    make_plan(planner)
    evidence, data = ev()
    with pytest.raises(ValueError, match="before dependencies"):
        planner.claim_step("PLAN-1", "b", claimed_at=T0,
                           evidence=evidence, evidence_data=data)
    assert len(planner.audit_trail()) == 1  # only plan_created
    assert planner.get_plan("PLAN-1").status == "not_started"


def test_done_step_cannot_be_reclaimed():
    planner = Planner()
    make_plan(planner)
    claim_ok(planner, "a")
    with pytest.raises(ValueError, match="already done"):
        claim_ok(planner, "a")


def test_tampered_evidence_rejected_and_blocks_dependents():
    planner = Planner()
    make_plan(planner)
    evidence, _ = ev()
    result = planner.claim_step(
        "PLAN-1", "a", claimed_at=T0, evidence=evidence,
        evidence_data={"e1": b"b" * 40})  # bytes != hash commitment
    assert result.outcome is Outcome.REJECTED
    assert result.step_status == "failed"
    assert result.plan_status == "failed"
    # Dependents blocked permanently in this plan version.
    with pytest.raises(ValueError, match="before dependencies"):
        claim_ok(planner, "b")
    # Failed step itself is terminal.
    with pytest.raises(ValueError, match="already failed"):
        claim_ok(planner, "a")


def test_failed_test_report_is_rejected_not_done():
    planner = Planner()
    make_plan(planner)
    claim_ok(planner, "a")
    evidence, data = ev("e1")
    evidence2, data2 = ev("e2", "test_report", FAILED_REPORT)
    result = planner.claim_step(
        "PLAN-1", "b", claimed_at=T0, evidence=evidence + evidence2,
        evidence_data={**data, **data2})
    assert result.outcome is Outcome.REJECTED
    assert planner.get_plan("PLAN-1").status == "failed"


def test_canonical_bar_cannot_be_lowered_by_step():
    # bug_fixed canonically needs commit + test_report even though
    # the step declares no required_evidence of its own.
    planner = Planner()
    make_plan(planner)
    claim_ok(planner, "a")
    evidence, data = ev()
    result = planner.claim_step("PLAN-1", "b", claimed_at=T0,
                                evidence=evidence, evidence_data=data)
    assert result.outcome is Outcome.NEEDS_EVIDENCE
    assert result.step_status == "blocked_on_evidence"


def test_diamond_dependencies():
    planner = Planner()
    make_plan(planner, steps=[
        step("a", required=["commit"]),
        step("b", deps=["a"], required=["commit"]),
        step("c", deps=["a"], required=["commit"]),
        step("d", deps=["b", "c"], required=["commit"]),
    ])
    claim_ok(planner, "a")
    state = planner.get_plan("PLAN-1")
    assert state.step("b").status == "ready"
    assert state.step("c").status == "ready"
    assert state.step("d").status == "pending"
    claim_ok(planner, "b")
    assert planner.get_plan("PLAN-1").step("d").status == "pending"
    claim_ok(planner, "c")
    assert planner.get_plan("PLAN-1").step("d").status == "ready"
    claim_ok(planner, "d")
    assert planner.get_plan("PLAN-1").status == "completed"
    assert planner.get_plan("PLAN-1").progress == (4, 4)


def test_forged_verdict_cannot_complete_step():
    planner = Planner()
    make_plan(planner)
    forged = Verdict(outcome=Outcome.ACCEPTED, claim_id="PLAN-1:a:2",
                     claim_hash="a" * 64,
                     checks=[Check("evidence:commit", "pass")],
                     rationale="trust me", decided_at=T0)
    with pytest.raises(ValueError, match="never caller-supplied"):
        planner.claim_step("PLAN-1", "a", claimed_at=T0,
                           verdict=forged)
    assert planner.get_plan("PLAN-1").step("a").status == "ready"


@pytest.mark.parametrize("kwargs", [
    {"status": "done"}, {"progress": (3, 3)}, {"done": True},
    {"confidence": 1.0},
])
def test_progress_and_status_cannot_be_self_reported(kwargs):
    planner = Planner()
    make_plan(planner)
    with pytest.raises(ValueError, match="never caller-supplied"):
        planner.claim_step("PLAN-1", "a", claimed_at=T0, **kwargs)
    with pytest.raises(ValueError, match="never caller-supplied"):
        planner.create_plan("PLAN-2", "g", [step("a")],
                            created_at=T0, **kwargs)


def test_no_mark_done_api():
    planner = Planner()
    for name in ("mark_done", "complete_step", "set_status",
                 "set_progress"):
        assert not hasattr(planner, name)


def test_unknown_plan_and_step_refused():
    planner = Planner()
    make_plan(planner)
    with pytest.raises(ValueError, match="unknown plan"):
        planner.claim_step("NOPE", "a", claimed_at=T0)
    with pytest.raises(ValueError, match="unknown step"):
        planner.claim_step("PLAN-1", "ghost", claimed_at=T0)
    with pytest.raises(ValueError, match="unknown plan"):
        planner.get_plan("NOPE")


# --- completion ---------------------------------------------------------

def test_completion_accepted_only_when_all_steps_accepted():
    planner = Planner()
    make_plan(planner)
    early = planner.file_completion("PLAN-1", filed_at=T0)
    assert early.outcome is Outcome.NEEDS_EVIDENCE
    assert planner.get_plan("PLAN-1").status == "not_started"
    claim_ok(planner, "a")
    mid = planner.file_completion("PLAN-1", filed_at=T0)
    assert mid.outcome is Outcome.NEEDS_EVIDENCE
    claim_ok(planner, "b")
    claim_ok(planner, "c")
    done = planner.file_completion("PLAN-1", filed_at=T0)
    assert done.outcome is Outcome.ACCEPTED
    assert done.plan_status == "completed"
    assert planner.get_plan("PLAN-1").completion_filed is True
    with pytest.raises(ValueError, match="already filed"):
        planner.file_completion("PLAN-1", filed_at=T0)


def test_completion_rejected_when_step_failed():
    planner = Planner()
    make_plan(planner)
    evidence, _ = ev()
    planner.claim_step("PLAN-1", "a", claimed_at=T0,
                       evidence=evidence,
                       evidence_data={"e1": b"b" * 40})
    result = planner.file_completion("PLAN-1", filed_at=T0)
    assert result.outcome is Outcome.REJECTED
    assert result.plan_status == "failed"


def test_completion_report_is_derived_not_supplied():
    planner = Planner()
    make_plan(planner)
    with pytest.raises(ValueError, match="never"):
        planner.file_completion("PLAN-1", filed_at=T0,
                                report={"plan_id": "PLAN-1",
                                        "steps": []})
    result = planner.file_completion("PLAN-1", filed_at=T0)
    assert [s["outcome"] for s in result.report["steps"]] == [
        "PENDING", "PENDING", "PENDING"]


def test_plan_report_content_schema_at_gate():
    from evidence_runtime import Action, Claim, evaluate
    blob = canonical({"plan_id": "P", "steps": [
        {"step_id": "a", "outcome": "ACCEPTED",
         "verdict_hash": "a" * 64}]}).encode()
    ref = EvidenceRef.from_bytes(id="r", kind="plan_report",
                                 source="planner", data=blob,
                                 captured_at=T0)
    claim = Claim(id="C1", action=Action(id="A1", actor="x",
                                         kind="plan_completion"),
                  claim_type="plan_completed", statement="done",
                  required_evidence=("plan_report",), evidence=[ref],
                  created_at=T0)
    verdict = evaluate(claim, evidence_data={"r": blob},
                       known_types=("plan_completed",), decided_at=T0)
    assert verdict.outcome is Outcome.ACCEPTED
    # Semantically empty / duplicate / pending-with-hash all fail.
    for bad in (b"{}", b'{"plan_id":"P","steps":[]}',
                canonical({"plan_id": "P", "steps": [
                    {"step_id": "a", "outcome": "PENDING",
                     "verdict_hash": "a" * 64}]}).encode()):
        ref = EvidenceRef.from_bytes(id="r", kind="plan_report",
                                     source="planner", data=bad,
                                     captured_at=T0)
        claim.evidence = [ref]
        verdict = evaluate(claim, evidence_data={"r": bad},
                           known_types=("plan_completed",),
                           decided_at=T0)
        assert verdict.outcome is Outcome.REJECTED


# --- revision -----------------------------------------------------------

def test_revision_supersedes_never_mutates_history():
    planner = Planner()
    make_plan(planner)
    evidence, _ = ev()
    planner.claim_step("PLAN-1", "a", claimed_at=T0,
                       evidence=evidence,
                       evidence_data={"e1": b"b" * 40})
    assert planner.get_plan("PLAN-1").status == "failed"
    revised = make_plan(planner, plan_id="PLAN-2",
                        supersedes="PLAN-1")
    assert revised.supersedes == "PLAN-1"
    assert revised.status == "not_started"
    # Old plan untouched, still failed.
    assert planner.get_plan("PLAN-1").status == "failed"
    for sid in ("a", "b", "c"):
        claim_ok(planner, sid, plan_id="PLAN-2")
    assert planner.get_plan("PLAN-2").status == "completed"
    assert planner.file_completion(
        "PLAN-2", filed_at=T0).outcome is Outcome.ACCEPTED


def test_supersedes_unknown_plan_refused():
    with pytest.raises(ValueError, match="supersedes unknown"):
        make_plan(Planner(), supersedes="ghost")


# --- persistence / replay ------------------------------------------------

def test_persistence_replay_reproduces_state(tmp_path):
    path = tmp_path / "plans.jsonl"
    planner = Planner(path)
    make_plan(planner)
    planner.claim_step("PLAN-1", "a", claimed_at=T0)  # blocked
    claim_ok(planner, "a")
    claim_ok(planner, "b")
    before = planner.get_plan("PLAN-1").to_dict()
    anchor = planner.anchor()
    reloaded = Planner(path)
    assert reloaded.get_plan("PLAN-1").to_dict() == before
    assert reloaded.verify_chain(anchor=anchor)
    assert [p.id for p in reloaded.list_plans()] == ["PLAN-1"]


def test_tampered_event_log_detected(tmp_path):
    path = tmp_path / "plans.jsonl"
    planner = Planner(path)
    make_plan(planner)
    claim_ok(planner, "a")
    lines = path.read_text().splitlines()
    event = json.loads(lines[1])
    event["verdict"]["outcome"] = "REJECTED"  # flip history
    lines[1] = json.dumps(event, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    with pytest.raises(ValueError):
        Planner(path)


def test_semantically_impossible_log_detected(tmp_path):
    # A hand-assembled log claiming step b before a was ACCEPTED,
    # with all hashes recomputed, still fails replay.
    path = tmp_path / "plans.jsonl"
    planner = Planner(path)
    make_plan(planner)
    claim_ok(planner, "a")
    claim_ok(planner, "b")
    events = [json.loads(line)
              for line in path.read_text().splitlines()]
    # Swap the two step claims and re-chain hashes.
    events[1], events[2] = events[2], events[1]
    from evidence_runtime.planning import _event_hash
    from evidence_runtime.schema import GENESIS
    prev = GENESIS
    for i, event in enumerate(events, start=1):
        event["seq"] = i
        event["id"] = f"evt-{i:06d}"
        event["prev_hash"] = prev
        event["hash"] = _event_hash(event)
        prev = event["hash"]
    path.write_text("".join(
        json.dumps(e, sort_keys=True) + "\n" for e in events))
    with pytest.raises(ValueError):
        Planner(path)


def test_truncation_detected_with_anchor(tmp_path):
    path = tmp_path / "plans.jsonl"
    planner = Planner(path)
    make_plan(planner)
    claim_ok(planner, "a")
    anchor = planner.anchor()
    lines = path.read_text().splitlines()
    path.write_text(lines[0] + "\n")  # truncate to a valid prefix
    truncated = Planner(path)
    assert truncated.verify_chain() is True  # prefix is consistent
    assert truncated.verify_chain(anchor=anchor) is False


def test_duplicate_keys_and_nan_rejected_on_load(tmp_path):
    path = tmp_path / "plans.jsonl"
    path.write_text('{"seq": 1, "seq": 1}\n')
    with pytest.raises(ValueError):
        Planner(path)
    path.write_text('{"seq": NaN}\n')
    with pytest.raises(ValueError):
        Planner(path)


def test_symlink_store_refused(tmp_path):
    target = tmp_path / "real.jsonl"
    target.write_text("")
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        Planner(link)


def test_save_failure_rolls_back(tmp_path, monkeypatch):
    path = tmp_path / "plans.jsonl"
    planner = Planner(path)
    make_plan(planner)
    before = path.read_bytes()
    import evidence_runtime.planning as planning

    def boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(planning, "_atomic_write", boom)
    evidence, data = ev()
    with pytest.raises(OSError):
        planner.claim_step("PLAN-1", "a", claimed_at=T0,
                           evidence=evidence, evidence_data=data)
    assert planner.get_plan("PLAN-1").step("a").status == "ready"
    assert planner.ledger.receipts == []
    assert path.read_bytes() == before


@pytest.mark.parametrize("kwargs", [
    {"evidence": "commit"},
    {"evidence": [object()]},
    {"evidence_data": []},
    {"evidence_data": {"e1": "not-bytes"}},
    {"actor": 42},
    {"claimed_at": "garbage"},
    {"claimed_at": 42},
])
def test_claim_type_confusion_is_value_error(kwargs):
    planner = Planner()
    make_plan(planner)
    with pytest.raises(ValueError):
        planner.claim_step("PLAN-1", "a", **kwargs)


def test_audit_trail_is_copy():
    planner = Planner()
    make_plan(planner)
    trail = planner.audit_trail()
    trail[0]["plan"]["goal"] = "mutated"
    assert planner.get_plan("PLAN-1").goal == "ship the thing"


# --- CLI ------------------------------------------------------------------

def test_plan_demo_cli_exit_zero():
    proc = subprocess.run(
        [sys.executable, "-m", "evidence_runtime", "plan-demo"],
        cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "blocked_on_evidence" in proc.stdout
    assert "completed" in proc.stdout


def test_plan_demo_extra_args_usage_error():
    assert main(["plan-demo", "extra"]) == 2


# --- replay re-derivation (M9/L12): forged hash-chained logs -----------
# The forge helper recomputes every hash (claim, verdict, receipt,
# event chain) exactly as the audit triggers did, so only semantic
# re-derivation on load can catch these logs.

def _rechain_events(events):
    import copy as _copy  # noqa: F401  (events are already copies)
    from evidence_runtime.planning import _event_hash
    from evidence_runtime.schema import GENESIS
    prev = GENESIS
    receipt_prev = GENESIS
    receipt_seq = 0
    for i, event in enumerate(events, start=1):
        event["seq"] = i
        event["id"] = f"evt-{i:06d}"
        event["prev_hash"] = prev
        if event["claim"] is not None:
            receipt_seq += 1
            claim, verdict, receipt = (event["claim"],
                                       event["verdict"],
                                       event["receipt"])
            verdict["claim_id"] = claim["id"]
            verdict["claim_hash"] = sha256_hex(canonical(
                {k: v for k, v in claim.items() if k != "created_at"}))
            receipt["seq"] = receipt_seq
            receipt["claim_id"] = claim["id"]
            receipt["outcome"] = verdict["outcome"]
            receipt["prev_hash"] = receipt_prev
            receipt["verdict_hash"] = sha256_hex(canonical(
                {k: v for k, v in verdict.items()
                 if k != "decided_at"}))
            receipt["hash"] = sha256_hex(canonical(
                {k: receipt[k] for k in
                 ("seq", "claim_id", "outcome", "verdict_hash",
                  "prev_hash", "recorded_at")}))
            receipt_prev = receipt["hash"]
        event["hash"] = _event_hash(event)
        prev = event["hash"]
    return events


def _forge_plan_log(tmp_path, planner, mutate):
    import copy
    events = copy.deepcopy(planner.audit_trail())
    mutate(events)
    _rechain_events(events)
    path = tmp_path / "forged-plans.jsonl"
    path.write_text("".join(
        json.dumps(e, sort_keys=True) + "\n" for e in events))
    return path


def _pass_checks(*names):
    return [{"name": n, "status": "pass", "detail": "forged"}
            for n in names]


def test_forged_zero_evidence_accepted_step_fails_load(tmp_path):
    planner = Planner()
    make_plan(planner)
    planner.claim_step("PLAN-1", "a", claimed_at=T0)  # NEEDS_EVIDENCE

    def mutate(events):
        verdict = events[1]["verdict"]
        verdict["outcome"] = "ACCEPTED"
        verdict["checks"] = _pass_checks("evidence:commit")
        verdict["rationale"] = "action_done: all deterministic checks pass"

    with pytest.raises(ValueError, match="no evidence"):
        Planner(_forge_plan_log(tmp_path, planner, mutate))


def test_forged_accepted_missing_canonical_kind_fails_load(tmp_path):
    planner = Planner()
    make_plan(planner)
    claim_ok(planner, "a")
    evidence, data = ev("e-b1")  # commit only; bug_fixed also needs
    planner.claim_step("PLAN-1", "b", claimed_at=T0,  # test_report
                       evidence=evidence, evidence_data=data)

    def mutate(events):
        verdict = events[2]["verdict"]
        verdict["outcome"] = "ACCEPTED"
        verdict["checks"] = _pass_checks(
            "evidence:commit", "evidence:test_report",
            "integrity:e-b1", "content:commit")
        verdict["rationale"] = "bug_fixed: all deterministic checks pass"

    with pytest.raises(ValueError, match="canonical/required"):
        Planner(_forge_plan_log(tmp_path, planner, mutate))


def test_forged_accepted_unrecognised_kind_fails_load(tmp_path):
    planner = Planner()
    make_plan(planner, steps=[step("a")])
    evidence, data = ev("e1", "banana", b"banana")
    planner.claim_step("PLAN-1", "a", claimed_at=T0,
                       evidence=evidence, evidence_data=data)

    def mutate(events):
        verdict = events[1]["verdict"]
        verdict["outcome"] = "ACCEPTED"
        verdict["checks"] = _pass_checks(
            "evidence:any", "integrity:e1", "content:banana")
        verdict["rationale"] = "action_done: all deterministic checks pass"

    with pytest.raises(ValueError, match="unrecognised"):
        Planner(_forge_plan_log(tmp_path, planner, mutate))


def test_forged_completion_accepted_over_pending_fails_load(tmp_path):
    planner = Planner()
    make_plan(planner)
    planner.file_completion("PLAN-1", filed_at=T0)  # NEEDS, all PENDING

    def mutate(events):
        verdict = events[1]["verdict"]
        verdict["outcome"] = "ACCEPTED"
        verdict["checks"] = _pass_checks(
            "evidence:plan_report", "integrity:plan:PLAN-1:report",
            "content:plan_report")
        verdict["rationale"] = \
            "plan_completed: all deterministic checks pass"

    with pytest.raises(ValueError, match="does not re-derive"):
        Planner(_forge_plan_log(tmp_path, planner, mutate))


def test_forged_completion_report_all_accepted_fails_load(tmp_path):
    planner = Planner()
    make_plan(planner)
    planner.file_completion("PLAN-1", filed_at=T0)

    def mutate(events):
        event = events[1]
        for s in event["report"]["steps"]:
            s["outcome"] = "ACCEPTED"
            s["verdict_hash"] = "a" * 64
        blob = canonical(event["report"]).encode()
        ref = event["claim"]["evidence"][0]
        ref["sha256"] = sha256_hex(blob)
        ref["size_bytes"] = len(blob)
        verdict = event["verdict"]
        verdict["outcome"] = "ACCEPTED"
        verdict["checks"] = _pass_checks(
            "evidence:plan_report", "integrity:plan:PLAN-1:report",
            "content:plan_report")
        verdict["rationale"] = \
            "plan_completed: all deterministic checks pass"

    with pytest.raises(ValueError, match="does not match replayed"):
        Planner(_forge_plan_log(tmp_path, planner, mutate))


@pytest.mark.parametrize("outcome,why", [
    ("NEEDS_EVIDENCE", "evidence is missing or unverifiable"),
    ("REJECTED", "a deterministic check failed"),
])
def test_forged_outcome_check_mismatch_fails_load(tmp_path, outcome,
                                                  why):
    planner = Planner()
    make_plan(planner)
    claim_ok(planner, "a")  # legit ACCEPTED, all checks pass

    def mutate(events):
        verdict = events[1]["verdict"]
        verdict["outcome"] = outcome
        verdict["rationale"] = f"action_done: {why}"

    with pytest.raises(ValueError, match="does not re-derive"):
        Planner(_forge_plan_log(tmp_path, planner, mutate))


def test_forged_completion_after_accepted_fails_load(tmp_path):
    import copy
    planner = Planner()
    make_plan(planner, steps=[step("a", required=["commit"])])
    claim_ok(planner, "a")
    planner.file_completion("PLAN-1", filed_at=T0)

    def mutate(events):
        extra = copy.deepcopy(events[-1])
        seq = len(events) + 1
        extra["claim"]["id"] = f"PLAN-1:completion:{seq}"
        extra["claim"]["action"]["id"] = f"act-{seq:06d}"
        events.append(extra)

    with pytest.raises(ValueError, match="after ACCEPTED"):
        Planner(_forge_plan_log(tmp_path, planner, mutate))


def test_forged_actor_mismatch_fails_load(tmp_path):
    planner = Planner()
    make_plan(planner)
    claim_ok(planner, "a")

    def mutate(events):
        events[1]["actor"] = "mallory"  # claim actor stays agent-a

    with pytest.raises(ValueError, match="do not re-derive"):
        Planner(_forge_plan_log(tmp_path, planner, mutate))


def test_plan_report_step_evidence_refused_live_and_replay(tmp_path):
    from evidence_runtime import validate_plan
    planner = Planner()
    make_plan(planner, steps=[step("a")])
    blob = canonical({"plan_id": "P", "steps": [
        {"step_id": "a", "outcome": "ACCEPTED",
         "verdict_hash": "a" * 64}]}).encode()
    evidence, data = ev("r1", "plan_report", blob)
    with pytest.raises(ValueError, match="plan_report"):
        planner.claim_step("PLAN-1", "a", claimed_at=T0,
                           evidence=evidence, evidence_data=data)
    assert len(planner.audit_trail()) == 1  # no event recorded
    with pytest.raises(ValueError, match="plan_report"):
        validate_plan({"id": "P", "goal": "g", "created_by": "a",
                       "created_at": T0, "supersedes": None,
                       "steps": [step("a", required=["plan_report"])]})

    claim_ok(planner, "a")

    def mutate(events):
        events[1]["claim"]["evidence"][0]["kind"] = "plan_report"
        for check in events[1]["verdict"]["checks"]:
            if check["name"] == "content:commit":
                check["name"] = "content:plan_report"

    with pytest.raises(ValueError, match="plan_report"):
        Planner(_forge_plan_log(tmp_path, planner, mutate))


def test_legit_mixed_log_reloads_and_verifies(tmp_path):
    path = tmp_path / "plans.jsonl"
    planner = Planner(path)
    make_plan(planner)
    assert planner.file_completion(
        "PLAN-1", filed_at=T0).outcome is Outcome.NEEDS_EVIDENCE
    planner.claim_step("PLAN-1", "a", claimed_at=T0)  # blocked
    claim_ok(planner, "a")
    claim_ok(planner, "b")
    claim_ok(planner, "c")
    assert planner.file_completion(
        "PLAN-1", filed_at=T0).outcome is Outcome.ACCEPTED
    anchor = planner.anchor()
    reloaded = Planner(path)
    assert reloaded.verify_chain(anchor=anchor)
    assert reloaded.get_plan("PLAN-1").status == "completed"
    assert reloaded.get_plan("PLAN-1").completion_filed is True

    # Rejected step + REJECTED completion also replay cleanly.
    path2 = tmp_path / "plans2.jsonl"
    planner2 = Planner(path2)
    make_plan(planner2)
    evidence, _ = ev()
    planner2.claim_step("PLAN-1", "a", claimed_at=T0,
                        evidence=evidence,
                        evidence_data={"e1": b"b" * 40})
    assert planner2.file_completion(
        "PLAN-1", filed_at=T0).outcome is Outcome.REJECTED
    reloaded2 = Planner(path2)
    assert reloaded2.verify_chain()
    assert reloaded2.get_plan("PLAN-1").status == "failed"
