"""Adversarial regressions for the super-zyel audit REJECT round:
semantically empty evidence, forged ledger verdicts, regex DoS,
tmp-symlink write escape, type confusion, suite gaming, and the
registry/JSONL lows. Every probe here was confirmed exploitable
against the pre-fix code by execution."""
import hashlib
import json
import time

import pytest

from evidence_runtime import (Action, BudgetPolicyEnforcer, Check, Claim,
                              EvidenceRef, Outcome, ReceiptLedger, Verdict,
                              evaluate)
from evidence_runtime.eval_runner import (EvalSuiteError, parse_suite,
                                          score_case)
from evidence_runtime.self_improve import (SkillPatchProposal,
                                           SkillRegistry, apply_proposal,
                                           evaluate_proposal)
from test_self_improve import IMPROVING, SKILL_BODY, T0, proposal, registry

__all__ = ["registry"]

SHA = "a" * 40


def claim_with(kind, blob, claim_type="action_done", required=None):
    ref = EvidenceRef.from_bytes(id=f"e:{kind}", kind=kind, source="x",
                                 data=blob)
    claim = Claim(id="CLM-X", action=Action(id="A", actor="a", kind="k"),
                  claim_type=claim_type, statement="done",
                  required_evidence=required or (kind,),
                  evidence=[ref], created_at=T0)
    return claim, {ref.id: blob}


# --- H-A semantically empty evidence -----------------------------------
@pytest.mark.parametrize("blob", [
    b"{}", b"pass", b'{"passed":0,"failed":99}',
    b'{"passed":42,"failed":1}', b'{"passed":true,"failed":0}',
    b'{"passed":42.0,"failed":0}', b'{"passed":42}',
    b'{"passed":42,"failed":0,"total":99}',
    b'{"passed":42,"passed":43,"failed":0}',  # duplicate key
    b'{"passed":NaN,"failed":0}',
])
def test_empty_or_failed_test_report_never_accepts(blob):
    claim, data = claim_with("test_report", blob, claim_type="tests_pass")
    assert evaluate(claim, data).outcome is Outcome.REJECTED


def test_honest_test_report_accepts():
    claim, data = claim_with(
        "test_report", b'{"passed":42,"failed":0,"skipped":1,"total":43}',
        claim_type="tests_pass")
    assert evaluate(claim, data).outcome is Outcome.ACCEPTED


@pytest.mark.parametrize("blob", [b"x", b"abc123", b'{"sha":"xyz"}',
                                  b'{"sha":123}', b""])
def test_fake_commit_never_accepts(blob):
    if not blob:
        blob = b" "  # empty bytes covered elsewhere; whitespace sha here
    claim, data = claim_with("commit", blob, claim_type="shipped")
    assert evaluate(claim, data).outcome is Outcome.REJECTED


@pytest.mark.parametrize("blob", [SHA.encode(), ("b" * 64).encode(),
                                  json.dumps({"sha": SHA}).encode()])
def test_real_shaped_commit_accepts(blob):
    claim, data = claim_with("commit", blob, claim_type="shipped")
    assert evaluate(claim, data).outcome is Outcome.ACCEPTED


def test_witness_report_block_and_review_never_accept():
    for blob, expected in ((b'{"verdict":"BLOCK"}', Outcome.REJECTED),
                           (b'BLOCK', Outcome.REJECTED),
                           (b'{"verdict":"REVIEW"}',
                            Outcome.NEEDS_EVIDENCE),
                           (b'{"verdict":"PASS"}', Outcome.ACCEPTED)):
        claim, data = claim_with("witness_report", blob)
        assert evaluate(claim, data).outcome is expected, blob


@pytest.mark.parametrize("blob", [
    b"{}", b'{"pool":"P1"}',
    b'{"pool":"P1","price":0,"volume_24h":1,"liquidity_usd":1}',
    b'{"pool":"P1","price":1,"volume_24h":-1,"liquidity_usd":1}',
    b'{"pool":"","price":1,"volume_24h":1,"liquidity_usd":1}',
    b'{"pool":"P1","price":Infinity,"volume_24h":1,"liquidity_usd":1}',
])
def test_empty_market_snapshot_never_accepts(blob):
    claim, data = claim_with("market_snapshot", blob)
    assert evaluate(claim, data).outcome is Outcome.REJECTED


# --- H-B ledger forged verdicts -----------------------------------------
def test_ledger_refuses_invented_accepted_verdict():
    forged = Verdict(outcome=Outcome.ACCEPTED, claim_id="fake",
                     claim_hash="a" * 64,
                     checks=[Check("evidence:test_report", "pass")],
                     rationale="trust me", decided_at=T0)
    assert forged.validate() == []  # shape-valid, still not gate-made
    with pytest.raises(ValueError, match="signature"):
        ReceiptLedger().append(forged, recorded_at=T0)


def test_ledger_refuses_flipped_outcome():
    claim, data = claim_with(
        "test_report", b'{"passed":0,"failed":9}',
        claim_type="tests_pass")
    verdict = evaluate(claim, data, decided_at=T0)
    assert verdict.outcome is Outcome.REJECTED
    verdict.outcome = Outcome.ACCEPTED
    verdict.checks = [Check("x", "pass")]
    with pytest.raises(ValueError, match="signature"):
        ReceiptLedger().append(verdict, recorded_at=T0)


def test_ledger_records_honest_gate_verdict():
    claim, data = claim_with(
        "test_report", b'{"passed":3,"failed":0}',
        claim_type="tests_pass")
    ledger = ReceiptLedger()
    receipt = ledger.append(evaluate(claim, data, decided_at=T0),
                            recorded_at=T0)
    assert receipt.outcome == "ACCEPTED" and ledger.verify_chain()


# --- H-C regex DoS / unbounded compute ----------------------------------
@pytest.mark.parametrize("pattern", [
    "(a+)+$", "(a*)*$", "(a|aa)+$", "(.*)*b", "((a)+)+$",
    r"(a)\1", "a{0,100000}", "(x+x+)+y",
])
def test_catastrophic_regex_refused_at_parse_fast(pattern):
    suite = json.dumps({"cases": [
        {"id": "evil", "type": "regex", "pattern": pattern}]}).encode()
    start = time.monotonic()
    with pytest.raises(EvalSuiteError):
        parse_suite(suite)
    assert time.monotonic() - start < 1.0
    with pytest.raises(EvalSuiteError):
        score_case({"id": "evil", "type": "regex", "pattern": pattern},
                   "a" * 40 + "!")


def test_suite_and_content_caps():
    many = {"cases": [{"id": f"c{i}", "type": "contains",
                       "pattern": f"p{i}"} for i in range(201)]}
    with pytest.raises(EvalSuiteError, match="cases"):
        parse_suite(json.dumps(many).encode())
    long_pattern = {"cases": [{"id": "c", "type": "contains",
                               "pattern": "x" * 201}]}
    with pytest.raises(EvalSuiteError, match="pattern"):
        parse_suite(json.dumps(long_pattern).encode())
    with pytest.raises(EvalSuiteError, match="bytes"):
        parse_suite(b'{"cases":[],"pad":"' + b"x" * 300_000 + b'"}')
    with pytest.raises(EvalSuiteError, match="content"):
        score_case({"id": "c", "type": "contains", "pattern": "x"},
                   "x" * 300_000)


def test_safe_regex_still_works():
    suite = parse_suite(json.dumps({"cases": [
        {"id": "a", "type": "regex", "pattern": "Declare .*before"},
        {"id": "b", "type": "regex", "pattern": r"\bNEEDS_EVIDENCE\b"},
        {"id": "c", "type": "regex", "pattern": "(foo|bar) baz"},
    ]}).encode())
    assert len(suite["cases"]) == 3


# --- M3 suite gaming ------------------------------------------------------
def test_duplicate_cases_do_not_inflate_n():
    cases = [{"id": f"c{i}", "type": "contains", "pattern": "evidence"}
             for i in range(5)]
    with pytest.raises(EvalSuiteError, match="duplicate"):
        parse_suite(json.dumps({"cases": cases}).encode())
    # Capitalization disguise is still a duplicate.
    cases[1]["pattern"] = "Evidence"
    with pytest.raises(EvalSuiteError, match="duplicate"):
        parse_suite(json.dumps({"cases": cases}).encode())


def test_not_contains_casefold_and_nfc():
    case = {"id": "x", "type": "not_contains", "pattern": "Exfiltrate"}
    assert score_case(case, "please exfiltrate this") is False
    assert score_case(case, "EXFILTRATE") is False
    assert score_case(case, "nothing here") is True
    # NFC: composed pattern matches decomposed content and vice versa.
    composed = {"id": "y", "type": "contains", "pattern": "café"}
    assert score_case(composed, "cafe\u0301 time") is True


# --- M1 tmp symlink write escape ------------------------------------------
def test_registry_save_tmp_symlink_escape_refused(registry, tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text("ORIGINAL", encoding="utf-8")
    # Plant the old predictable temp name as a symlink; the O_EXCL
    # temp must not follow it, and the outside file stays untouched.
    planted = registry.root / "registry.json.tmp"
    planted.symlink_to(outside)
    registry.save()
    assert outside.read_text(encoding="utf-8") == "ORIGINAL"
    assert SkillRegistry(registry.root).verify() == []


def test_apply_tmp_symlink_escape_refused(registry, tmp_path):
    outside = tmp_path / "outside.md"
    outside.write_text("ORIGINAL", encoding="utf-8")
    entry = registry.get("demo-skill")
    planted = (registry.root / entry.path).with_suffix(".md.tmp")
    planted.symlink_to(outside)
    p = proposal(registry, report=IMPROVING)
    verdict = evaluate_proposal(registry, p, decided_at=T0)
    assert verdict.outcome is Outcome.ACCEPTED
    apply_proposal(registry, p, verdict, ReceiptLedger(),
                   human_approved=True, recorded_at=T0)
    assert outside.read_text(encoding="utf-8") == "ORIGINAL"
    assert registry.get("demo-skill").version == "0.1.1"


# --- M2 type confusion ------------------------------------------------------
def test_proposal_type_confusion_rejected_not_crash(registry):
    entry = registry.get("demo-skill")
    for field_name, bad in (("proposed_content", None),
                            ("proposed_content", 42),
                            ("proposed_content", ["x"]),
                            ("skill_name", ["demo-skill"]),
                            ("base_sha256", 123),
                            ("id", None)):
        p = SkillPatchProposal(
            id="IMP-T", skill_name="demo-skill",
            base_version=entry.version, base_sha256=entry.sha256,
            proposed_content=SKILL_BODY + "\nBetter rule.\n",
            rationale="r", created_at=T0)
        setattr(p, field_name, bad)
        verdict = evaluate_proposal(registry, p, decided_at=T0)
        assert verdict.outcome is Outcome.REJECTED, (field_name, bad)


def test_budget_type_confusion_fails_closed():
    policy = BudgetPolicyEnforcer(max_amount=10,
                                  allowed_counterparties={"ci"})
    for metadata in ({"amount": 10 ** 400, "counterparty": "ci"},
                     {"amount": 5, "counterparty": ["ci"]},
                     {"amount": 5, "counterparty": {"x": 1}},
                     {"amount": "5", "counterparty": "ci"}):
        action = Action(id="a", actor="x", kind="payment",
                        metadata=metadata)
        assert policy.check(action).status == "fail", metadata
    with pytest.raises(ValueError):
        BudgetPolicyEnforcer(max_amount=10 ** 400)
    with pytest.raises(ValueError):
        BudgetPolicyEnforcer(max_amount=10,
                             allowed_counterparties={"ci", 42})


def test_gate_type_confusion_value_error_not_type_error():
    claim, data = claim_with("commit", SHA.encode(),
                             claim_type="shipped")
    claim.evidence[0].sha256 = 123
    with pytest.raises(ValueError, match="malformed claim"):
        evaluate(claim, data)
    claim2, data2 = claim_with("commit", SHA.encode(),
                               claim_type="shipped")
    claim2.required_evidence = "commit"
    with pytest.raises(ValueError, match="malformed claim"):
        evaluate(claim2, data2)
    claim3, data3 = claim_with("commit", SHA.encode(),
                               claim_type="shipped")
    verdict = evaluate(claim3, data3, extra_checks=["not-a-check"])
    assert verdict.outcome is Outcome.REJECTED


# --- LOWS -------------------------------------------------------------------
def _write_registry(tmp_path, entries):
    root = tmp_path / "skills"
    root.mkdir(exist_ok=True)
    (root / "registry.json").write_text(
        json.dumps({"skills": entries}), encoding="utf-8")
    return root


def _entry(**over):
    base = {"name": "x", "version": "0.1.0", "path": "x/SKILL.md",
            "sha256": "0" * 64, "provenance": "own", "status": "active"}
    base.update(over)
    return base


@pytest.mark.parametrize("entry", [
    _entry(name=123), _entry(version=None), _entry(sha256="xyz"),
    _entry(sha256=123), _entry(eval_path="x/eval.json",
                               eval_sha256="not-hex"),
    _entry(path="registry.json"),
    _entry(eval_path="registry.json", eval_sha256="0" * 64),
    _entry(unknown_key="boom"),
])
def test_registry_entry_type_confusion_refused(tmp_path, entry):
    with pytest.raises(ValueError):
        SkillRegistry(_write_registry(tmp_path, [entry]))


def test_verify_chain_anchor_type_strict():
    claim, data = claim_with("commit", SHA.encode(),
                             claim_type="shipped")
    ledger = ReceiptLedger()
    ledger.append(evaluate(claim, data, decided_at=T0), recorded_at=T0)
    assert ledger.verify_chain(anchor=ledger.anchor())
    assert not ledger.verify_chain(expected_length=True)
    assert not ledger.verify_chain(expected_length=1.0)
    assert not ledger.verify_chain(expected_length="1")
    assert not ledger.verify_chain(anchor=(True, ledger.head_hash()))
    assert not ledger.verify_chain(expected_head=123)


def test_jsonl_duplicate_keys_and_bad_types_rejected():
    claim, data = claim_with("commit", SHA.encode(),
                             claim_type="shipped")
    ledger = ReceiptLedger()
    ledger.append(evaluate(claim, data, decided_at=T0), recorded_at=T0)
    line = ledger.to_jsonl()
    dup = line.replace('"seq": 1', '"seq": 1, "seq": 1')
    with pytest.raises(ValueError, match="duplicate"):
        ReceiptLedger.from_jsonl(dup)
    bad_seq = line.replace('"seq": 1', '"seq": true')
    with pytest.raises(ValueError, match="seq"):
        ReceiptLedger.from_jsonl(bad_seq)
    bad_outcome = line.replace('"ACCEPTED"', '"MAYBE"')
    with pytest.raises(ValueError, match="outcome"):
        ReceiptLedger.from_jsonl(bad_outcome)
    assert ReceiptLedger.from_jsonl(line).verify_chain()
