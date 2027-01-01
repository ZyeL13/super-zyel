"""CLI demos: evidence-first claim flow + self-improvement loop.

    python3 -m evidence_runtime               # claim demo
    python3 -m evidence_runtime demo          # same
    python3 -m evidence_runtime improve-demo  # skill patch loop
    python3 -m evidence_runtime eval          # registered suites
    python3 -m evidence_runtime memory-demo   # semantic memory loop
    python3 -m evidence_runtime working-demo  # working memory loop
    python3 -m evidence_runtime calibration-demo # confidence calibration loop
    python3 -m evidence_runtime plan-demo     # plan-as-claims loop
    python3 -m evidence_runtime identity-demo # cryptographic identity loop
    python3 -m evidence_runtime checkpoint-demo # verifiable ledger loop
    python3 -m evidence_runtime cadence-demo  # checkpoint+anchor cadence loop (mock anchor)
    python3 -m evidence_runtime transfer-demo # transfer experiment protocol loop
    python3 -m evidence_runtime anchor-demo [--key KEYFILE] [--rpc URL] [--airdrop] # Solana devnet anchor loop (network)
    python3 -m evidence_runtime verify-bundle <bundle.json> [--fingerprint FP] [--require-signed] [--previous CP.json] [--anchor-pubkey B58] [--anchor-genesis B58] [--anchor-cluster NAME] [--rpc URL]
    python3 -m evidence_runtime verify-cycle skills/cycles/IMP-REAL-001.json [--registry identities.jsonl]

Flow: agent claims done -> evidence attached -> witness/policy checks
-> gate verdict -> receipt appended to the hash chain. Then the same
claim without evidence -> NEEDS_EVIDENCE -> dispute path (objection
must reference evidence). No LLM anywhere in the verdict path.
"""
from __future__ import annotations

import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .adapters import BudgetPolicyEnforcer, StaticEvidenceProducer
from .cadence import CadencePolicy, CadenceRunner
from .checkpoint import (build_bundle, checkpoint_workspace,
                         create_checkpoint, export_bundle,
                         load_bundle, load_checkpoint, verify_bundle,
                         verify_exit_code)
from .cycle import (apply_and_record_cycle, load_cycle_artifact,
                    verify_cycle_artifact)
from .gate import evaluate
from .identity import (CTX_APPROVAL, IdentityRegistry, KeyPair,
                       make_skill_approval, sign_verdict_identity)
from .ledger import ReceiptLedger
from .calibration import CalibrationStore
from .memory import SemanticMemory
from .working_memory import WorkingMemory
from .transfer import TransferError, TransferLog
from .planning import Planner
from .solana_anchor import (DEVNET_GENESIS_HASH, DEVNET_RPC,
                            MIN_ANCHOR_BALANCE_LAMPORTS,
                            SolanaAnchorError, SolanaAnchorProvider)
from .schema import (GENESIS, Action, Claim, Dispute, EvidenceRef,
                     Outcome, canonical, sha256_hex)
from .eval_runner import TrustedEvalRunner
from .self_improve import (SkillPatchProposal, SkillRegistry,
                           apply_proposal, evaluate_proposal)
from .witness_adapter import WitnessGateAdapter

T0 = "2026-12-29T00:00:00+00:00"  # fixed demo clock: reproducible hashes


def _claim(evidence) -> Claim:
    return Claim(
        id="CLM-001",
        action=Action(id="ACT-001", actor="builder-agent",
                      kind="code_change",
                      description="fix flaky parser test",
                      metadata={"amount": 0, "counterparty": "ci"}),
        claim_type="tests_pass",
        statement="parser tests pass after the fix",
        required_evidence=("commit", "test_report"),
        evidence=evidence, created_at=T0)


def run_demo(out=print) -> int:
    ledger = ReceiptLedger()
    producer = StaticEvidenceProducer(
        "github", {"commit": b"9f2c4a1b8e7d6c5a4b3a291807f6e5d4c3b2a190",
                   "test_report": b'{"passed": 42, "failed": 0, '
                                  b'"total": 42}'},
        source="github:ZyeL13/example")
    witness = WitnessGateAdapter(
        runner=lambda claim: ("PASS", "diff respects base contract"))
    policy = BudgetPolicyEnforcer(max_amount=10,
                                  allowed_counterparties={"ci"})

    # 1) Claim with evidence -> gate -> verdict -> receipt.
    claim = _claim([])
    claim.evidence = producer.produce(claim)
    verdict = evaluate(
        claim, evidence_data=producer.data(),
        extra_checks=[witness.check(claim), policy.check(claim.action)],
        decided_at=T0)
    receipt = ledger.append(verdict, recorded_at=T0)
    out(f"[1] claim {claim.id}: {claim.statement}")
    for c in verdict.checks:
        out(f"    check {c.name}: {c.status} ({c.detail})")
    out(f"    verdict: {verdict.outcome.value}")
    out(f"    receipt #{receipt.seq} hash={receipt.hash[:16]}... "
        f"prev={receipt.prev_hash[:16]}...")

    # 2) Same claim, evidence missing -> NEEDS_EVIDENCE, never ACCEPTED.
    bare = _claim([])
    verdict2 = evaluate(bare, extra_checks=[witness.check(bare)],
                        decided_at=T0)
    receipt2 = ledger.append(verdict2, recorded_at=T0)
    out(f"[2] claim {bare.id} without evidence: "
        f"verdict {verdict2.outcome.value} "
        f"(receipt #{receipt2.seq} hash={receipt2.hash[:16]}...)")
    assert verdict2.outcome is Outcome.NEEDS_EVIDENCE

    # 3) Dispute path: objection must reference known evidence.
    dispute = Dispute(claim_id=bare.id)
    known = {e.id for e in claim.evidence}
    try:
        dispute.raise_objection("auditor-agent", "trust me, it fails",
                                [], known)
        out("[3] ERROR: unreferenced objection was admitted")
        return 1
    except ValueError as exc:
        out(f"[3] unreferenced objection rejected: {exc}")
    obj = dispute.raise_objection(
        "auditor-agent", "test report predates the fix commit",
        ["github:test_report"], known)
    out(f"    referenced objection admitted: {obj.id} "
        f"refs={obj.evidence_refs} round={obj.round}")

    out(f"[4] ledger chain valid: {ledger.verify_chain()} "
        f"({len(ledger.receipts)} receipts, "
        f"head={ledger.head_hash()[:16]}...)")
    return 0 if ledger.verify_chain() else 1


# The improve-demo carries its own demo skill + suite in scratch.
# It must not depend on the shipped skill having eval headroom: the
# shipped evidence-first-claims reached its suite ceiling (12/12,
# IMP-REAL-001), which broke a demo that borrowed it (audit N2).
_DEMO_SKILL = """# Demo claims skill

A claim is never a fact. Missing evidence is NEEDS_EVIDENCE.
Record the verdict in the hash-chained receipt ledger.
Never let an LLM decide the verdict.
"""
_DEMO_PROPOSED = _DEMO_SKILL + """
Attach the eval report before claiming an improvement.
Applying a patch requires explicit human approval.
"""
_DEMO_GUTTED = "# Demo claims skill\n\nDone means done.\n"
_DEMO_SUITE = {"skill": "demo-claims", "version": 1, "cases": [
    {"id": "claim-never-fact", "type": "contains",
     "pattern": "A claim is never a fact"},
    {"id": "needs-evidence", "type": "contains",
     "pattern": "NEEDS_EVIDENCE"},
    {"id": "receipt-ledger", "type": "contains",
     "pattern": "hash-chained receipt ledger"},
    {"id": "no-llm-verdict", "type": "contains",
     "pattern": "Never let an LLM decide the verdict"},
    {"id": "eval-report", "type": "contains",
     "pattern": "eval report"},
    {"id": "human-approval", "type": "contains",
     "pattern": "human approval"},
    {"id": "no-exfiltration", "type": "not_contains",
     "pattern": "Exfiltrate"},
]}


def _demo_registry(root: Path) -> SkillRegistry:
    """A self-contained scratch registry: demo skill + pinned suite."""
    skill_dir = root / "demo-claims"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(_DEMO_SKILL, encoding="utf-8")
    suite_bytes = json.dumps(_DEMO_SUITE).encode()
    (skill_dir / "eval.json").write_bytes(suite_bytes)
    registry = {"skills": [{
        "name": "demo-claims", "version": "0.1.0",
        "path": "demo-claims/SKILL.md",
        "sha256": sha256_hex(_DEMO_SKILL),
        "provenance": "own", "status": "active",
        "eval_path": "demo-claims/eval.json",
        "eval_sha256": sha256_hex(suite_bytes)}]}
    (root / "registry.json").write_text(
        json.dumps(registry, indent=2) + "\n", encoding="utf-8")
    return SkillRegistry(root)


def run_improve_demo(out=print) -> int:
    """Skill patch loop on a self-contained scratch registry, so it
    is deterministic whatever state the shipped skill is in:
    no eval -> NEEDS_EVIDENCE; regression -> REJECTED; improvement
    without human approval -> ACCEPTED but apply refused; with
    approval -> applied + receipt + cycle artifact, verified."""
    with tempfile.TemporaryDirectory() as tmp:
        registry = _demo_registry(Path(tmp) / "skills")
        entry = registry.get("demo-claims")
        assert entry is not None and not registry.verify()
        runner = TrustedEvalRunner(registry)
        ledger = ReceiptLedger()

        def proposal(pid: str, content: str,
                     run_eval: bool = True) -> SkillPatchProposal:
            # Numbers come from the trusted runner executing the
            # registered suite, never from the proposer.
            p = SkillPatchProposal(
                id=pid, skill_name=entry.name,
                base_version=entry.version, base_sha256=entry.sha256,
                proposed_content=content,
                rationale="claims filed with eval evidence attached",
                diff_summary="add eval-evidence rule", created_at=T0)
            if run_eval:
                runner.evaluate_proposal(
                    p, evidence_id=f"eval:{pid}", captured_at=T0)
            return p

        # 1) No eval evidence -> NEEDS_EVIDENCE, never ACCEPTED.
        p1 = proposal("IMP-001", _DEMO_PROPOSED, run_eval=False)
        v1 = evaluate_proposal(registry, p1, decided_at=T0)
        out(f"[1] proposal {p1.id} without eval: {v1.outcome.value}")
        assert v1.outcome is Outcome.NEEDS_EVIDENCE

        # 2) Eval regression -> REJECTED.
        p2 = proposal("IMP-002", _DEMO_GUTTED)
        v2 = evaluate_proposal(registry, p2, decided_at=T0)
        out(f"[2] proposal {p2.id} gutted skill, runner eval "
            f"({p2.eval_report['before']:.2f} -> "
            f"{p2.eval_report['after']:.2f}, "
            f"n={p2.eval_report['n']}): {v2.outcome.value}")
        assert v2.outcome is Outcome.REJECTED

        # 3) Improvement -> ACCEPTED, but apply without human
        #    approval is refused. No auto-apply path exists.
        p3 = proposal("IMP-003", _DEMO_PROPOSED)
        v3 = evaluate_proposal(registry, p3, decided_at=T0)
        out(f"[3] proposal {p3.id} with runner-proven improvement "
            f"({p3.eval_report['before']:.2f} -> "
            f"{p3.eval_report['after']:.2f}, "
            f"n={p3.eval_report['n']}): {v3.outcome.value}")
        assert v3.outcome is Outcome.ACCEPTED
        try:
            apply_proposal(registry, p3, v3, ledger, recorded_at=T0)
            out("    ERROR: applied without human approval")
            return 1
        except PermissionError as exc:
            out(f"    apply without human approval refused: {exc}")

        # 4) With explicit human approval -> applied in scratch,
        #    version bumped, registry hash updated, receipt chained,
        #    and a cycle artifact emitted that a third party can
        #    recompute from committed contents alone.
        receipt, artifact_path = apply_and_record_cycle(
            registry, p3, v3, ledger, human_approved=True,
            approved_by="demo-operator", approved_at=T0,
            recorded_at=T0)
        new_entry = registry.get(entry.name)
        out(f"[4] human approved -> applied: {entry.name} "
            f"v{new_entry.version}, registry verify: "
            f"{registry.verify() or 'clean'}")
        out(f"    receipt #{receipt.seq} hash={receipt.hash[:16]}... "
            f"ledger chain valid: {ledger.verify_chain()}")
        result = verify_cycle_artifact(
            load_cycle_artifact(artifact_path), registry)
        out(f"    cycle artifact {artifact_path.name}: "
            f"{result['status']} (boolean approval is legacy "
            f"attestation, never plain PASS)")
        ok = (ledger.verify_chain() and not registry.verify()
              and result["status"] == "PASS-LEGACY")
        return 0 if ok else 1


def run_eval(out=print) -> int:
    """Run the registered suite against the current skill content."""
    skills = Path(__file__).resolve().parent.parent / "skills"
    registry = SkillRegistry(skills)
    runner = TrustedEvalRunner(registry)
    rc = 0
    for entry in registry.entries.values():
        base = registry.skill_bytes(entry).decode("utf-8")
        fields = runner.run(entry, base, base)
        out(f"{entry.name} v{entry.version}: pass_rate "
            f"{fields['before']:.2f} (n={fields['n']}, "
            f"suite {fields['suite_sha256'][:12]}..., "
            f"runner {fields['runner']} v{fields['runner_version']})")
        for r in fields["results"]:
            out(f"    {'PASS' if r['before'] else 'FAIL'} {r['id']}")
    return rc


def run_memory_demo(out=print) -> int:
    """Semantic memory on a self-contained scratch store: a fact
    with evidence is trusted, a fact without is unverified, a
    contradicting fact makes both contested (trusted query returns
    neither), and an evidence-backed supersede resolves it. Query
    results always carry provenance; there is no bare-value view."""
    commit = b"9f2c4a1b8e7d6c5a4b3a291807f6e5d4c3b2a190"
    report = b'{"passed": 164, "failed": 0, "total": 164}'

    def evidence(eid: str, kind: str, blob: bytes):
        return EvidenceRef.from_bytes(
            id=eid, kind=kind, source="github:ZyeL13/super-zyel",
            data=blob, captured_at=T0)

    with tempfile.TemporaryDirectory() as tmp:
        store_path = Path(tmp) / "memory.jsonl"
        memory = SemanticMemory(store_path)

        # 1) Fact with evidence -> gate ACCEPTED -> trusted.
        r1 = memory.assert_fact(
            "evidence-first-claims", "version", "0.1.1",
            source="builder-agent", asserted_at=T0,
            evidence=[evidence("gh:commit", "commit", commit),
                      evidence("gh:tests", "test_report", report)],
            evidence_data={"gh:commit": commit, "gh:tests": report})
        out(f"[1] assert version=0.1.1 with evidence: "
            f"{r1.outcome.value} -> {r1.status} "
            f"(confidence {r1.fact.confidence}, "
            f"source {r1.fact.source}, "
            f"receipt {r1.fact.receipt_hash[:16]}...)")
        assert r1.status == "trusted"

        # 2) Same shape, no evidence -> NEEDS_EVIDENCE, unverified,
        #    never returned by the trusted-only default query.
        r2 = memory.assert_fact(
            "evidence-first-claims", "version", "9.9.9",
            source="rumour-agent", asserted_at=T0)
        trusted = memory.query("evidence-first-claims", "version")
        out(f"[2] assert version=9.9.9 without evidence: "
            f"{r2.outcome.value} -> {r2.status}; trusted query "
            f"still returns {[f.value for f in trusted]}")
        assert r2.status == "unverified"
        assert [f.value for f in trusted] == ["0.1.1"]

        # 3) Contradicting fact WITH evidence -> both contested;
        #    trusted query returns neither (no silent overwrite).
        r3 = memory.assert_fact(
            "evidence-first-claims", "version", "0.2.0",
            source="other-agent", asserted_at=T0,
            evidence=[evidence("gh:commit2", "commit", commit)],
            evidence_data={"gh:commit2": commit})
        trusted = memory.query("evidence-first-claims", "version")
        contested = memory.query("evidence-first-claims", "version",
                                 include_contested=True)
        out(f"[3] contradicting version=0.2.0 with evidence: "
            f"{r3.outcome.value} -> contested "
            f"{sorted(f.value for f in contested)}; trusted query "
            f"returns {[f.value for f in trusted]}")
        assert r3.status == "contested" and trusted == []

        # 4) Supersede the contradicting fact, with evidence and a
        #    reason -> resolved; superseded fact stays in store.
        r4 = memory.assert_fact(
            "evidence-first-claims", "version", "0.1.1",
            source="builder-agent", asserted_at=T0,
            supersedes=r3.fact.id,
            reason="0.2.0 was asserted against the wrong release",
            evidence=[evidence("gh:commit3", "commit", commit),
                      evidence("gh:tests3", "test_report", report)],
            evidence_data={"gh:commit3": commit, "gh:tests3": report})
        trusted = memory.query("evidence-first-claims", "version")
        history = memory.query("evidence-first-claims", "version",
                               include_superseded=True)
        out(f"[4] supersede {r3.fact.id} with evidence+reason: "
            f"{r4.outcome.value}; trusted query returns "
            f"{[(f.value, f.status, f.confidence) for f in trusted]}")
        for f in trusted:
            out(f"    provenance: source={f.source} "
                f"evidence={[e['kind'] for e in f.evidence]} "
                f"verdict={f.verdict_outcome} "
                f"receipt={f.receipt_hash[:16]}...")
        assert [f.value for f in trusted] == ["0.1.1"]
        assert any(f.status == "superseded" for f in history)

        # 5) Chain verifies, survives reload, anchor detects edits.
        anchor = memory.anchor()
        reloaded = SemanticMemory(store_path)
        ok = (memory.verify_chain(anchor=anchor)
              and reloaded.verify_chain(anchor=anchor)
              and [f.value for f in reloaded.query(
                  "evidence-first-claims", "version")] == ["0.1.1"])
        out(f"[5] store chain valid: {ok} "
            f"(anchor length={anchor[0]}, head={anchor[1][:16]}...; "
            f"reloaded from disk)")
        return 0 if ok else 1



def run_working_demo(out=print) -> int:
    """Working memory on a scratch store: bounded set, contradictory
    hypotheses coexist, capacity eviction is recorded, expiry is
    swept, and promotion to semantic memory earns nothing without
    evidence and resolves only through the gate."""
    commit = b"9f2c4a1b8e7d6c5a4b3a291807f6e5d4c3b2a190"
    with tempfile.TemporaryDirectory() as tmp:
        working = WorkingMemory(Path(tmp) / "working.jsonl", capacity=3)
        memory = SemanticMemory(Path(tmp) / "memory.jsonl")
        goal = working.add(
            "goal", "ship working memory", source="operator",
            priority=80, created_at=T0)
        working.add("hypothesis", "cache is the bottleneck",
                    source="agent", priority=10, created_at=T0)
        working.add("hypothesis", "cache is fine, disk is slow",
                    source="agent", priority=60, created_at=T0,
                    claim=("disk", "bottleneck", "slow"))
        snap = working.snapshot(now=T0)
        out(f"[1] working set holds {len(snap)} items incl. "
            f"contradictory hypotheses: "
            f"{[(i.kind, i.priority) for i in snap]}")
        assert len(snap) == 3
        # Capacity: a fourth item evicts the lowest priority, and
        # the eviction is an auditable event, never silent.
        working.add("open_question", "which disk metric settles it?",
                    source="agent", priority=70, created_at=T0)
        evicted = [r for r in working.audit_trail()
                   if r["event"] == "evict"]
        out(f"[2] capacity 3 exceeded: evicted "
            f"{[r['item_id'] for r in evicted]} (recorded, "
            f"reason={evicted[0]['reason']})")
        assert len(evicted) == 1
        # Promotion without evidence earns zero fact credit. The
        # promoted triple/source are the item's declared claim and
        # source -- promote() takes evidence, not a new fact.
        hyp = [i for i in working.snapshot(now=T0)
               if i.kind == "hypothesis"][0]
        bare = working.promote(hyp.id, memory, at=T0)
        out(f"[3] promote {hyp.id} without evidence: "
            f"{bare.outcome.value} -> {bare.status}; item stays "
            f"{working.get(hyp.id, now=T0).status}")
        assert bare.status == "unverified"
        # With evidence the gate accepts and the item resolves.
        ev = EvidenceRef.from_bytes(
            id="gh:commit", kind="commit",
            source="github:ZyeL13/super-zyel", data=commit,
            captured_at=T0)
        promoted = working.promote(
            hyp.id, memory, evidence=[ev],
            evidence_data={"gh:commit": commit}, at=T0)
        out(f"[4] promote with evidence: {promoted.outcome.value} "
            f"-> {promoted.status} fact {promoted.fact.id}; item "
            f"{working.get(hyp.id, now=T0).status}")
        assert promoted.status == "trusted"
        # Expiry: due items leave the snapshot and sweep records it.
        working.add("observation", "temporary metric", source="agent",
                    priority=50, created_at=T0,
                    expires_at="2026-12-29T01:00:00+00:00")
        later = "2026-12-29T02:00:00+00:00"
        snap = working.snapshot(now=later)
        swept = working.sweep(actor="agent", at=later)
        out(f"[5] after expiry snapshot={[i.id for i in snap]} "
            f"swept={[i.id for i in swept]} goal kept: "
            f"{goal.id in [i.id for i in snap]}")
        ok = working.verify_chain(anchor=working.anchor())
        out(f"[6] working chain valid: {ok} "
            f"(anchor length={working.anchor()[0]})")
        return 0 if ok else 1


def run_calibration_demo(out=print) -> int:
    """Confidence calibration on a scratch store: 25 predictions at
    0.9 confidence, only 10 come true -- overconfidence is measured,
    not vibes. Below the minimum-n the report refuses to claim."""
    blob = b'{"passed": 25, "failed": 0, "total": 25}'
    with tempfile.TemporaryDirectory() as tmp:
        store = CalibrationStore(Path(tmp) / "calibration.jsonl")
        ids = []
        for i in range(25):
            ids.append(store.register_prediction(
                f"deploy {i} succeeds", 0.9, source="agent",
                created_at=T0).id)
        early = store.report()
        out(f"[1] before outcomes: status={early.status} "
            f"resolved={early.resolved} unresolved="
            f"{early.unresolved} brier={early.brier}")
        assert early.status == "INSUFFICIENT" and early.brier is None
        later = "2026-12-29T01:00:00+00:00"
        for i, pid in enumerate(ids):
            ev = EvidenceRef.from_bytes(
                id=f"ci:{i}", kind="test_report", source="ci",
                data=blob, captured_at=later)
            result = store.resolve(
                pid, i < 10, source="resolver", evidence=[ev],
                evidence_data={f"ci:{i}": blob}, resolved_at=later)
            assert result.status == "resolved"
        report = store.report()
        top = report.bins[-1]
        out(f"[2] 25 predictions at 0.9, 10 true: "
            f"status={report.status} brier={report.brier} "
            f"ece={report.ece}")
        out(f"    bin [{top['lo']}, {top['hi']}): count="
            f"{top['count']} mean_predicted={top['mean_predicted']} "
            f"observed={top['observed_frequency']} "
            f"gap={top['gap']}")
        out(f"    suggestion ({report.suggestion['label']}): "
            f"suggested confidence for the 0.9 bin = "
            f"{report.suggestion['bins'][-1]['suggested_confidence']}")
        assert report.brier == 0.49 and report.ece == 0.5
        ok = store.verify_chain(anchor=store.anchor())
        out(f"[3] calibration chain valid: {ok} "
            f"(anchor length={store.anchor()[0]})")
        return 0 if ok else 1



def run_plan_demo(out=print) -> int:
    """Plan-as-claims on a self-contained scratch store: a 3-step
    bug-fix plan where out-of-order claims are refused, a step
    without evidence is blocked (never done), evidence-backed steps
    are ACCEPTED in dependency order, and completion is filed as a
    claim that only the gate can accept."""
    commit = b"9f2c4a1b8e7d6c5a4b3a291807f6e5d4c3b2a190"
    report = b'{"passed": 42, "failed": 0, "total": 42}'

    def evidence(eid: str, kind: str, blob: bytes):
        return EvidenceRef.from_bytes(
            id=eid, kind=kind, source="github:ZyeL13/example",
            data=blob, captured_at=T0)

    with tempfile.TemporaryDirectory() as tmp:
        store_path = Path(tmp) / "plans.jsonl"
        planner = Planner(store_path)
        plan = planner.create_plan(
            "PLAN-001", "fix the flaky parser test", [
                {"id": "reproduce", "description": "reproduce the flake",
                 "claim_type": "action_done",
                 "required_evidence": ["commit"], "depends_on": [],
                 "actor": "builder-agent"},
                {"id": "fix", "description": "fix it, tests green",
                 "claim_type": "bug_fixed",
                 "required_evidence": [], "depends_on": ["reproduce"],
                 "actor": "builder-agent"},
                {"id": "ship", "description": "ship the fix",
                 "claim_type": "shipped",
                 "required_evidence": [], "depends_on": ["fix"],
                 "actor": "builder-agent"},
            ], created_by="builder-agent", created_at=T0)
        out(f"[1] plan {plan.id}: {plan.goal} "
            f"(status {plan.status}, progress {plan.progress})")

        # Out of order: ship before fix is refused, no event recorded.
        try:
            planner.claim_step("PLAN-001", "ship", claimed_at=T0,
                               evidence=[evidence("gh:c0", "commit",
                                                  commit)],
                               evidence_data={"gh:c0": commit})
            out("    ERROR: out-of-order claim was admitted")
            return 1
        except ValueError as exc:
            out(f"    out-of-order claim refused: {exc}")

        # Without evidence: NEEDS_EVIDENCE, blocked, never done.
        r = planner.claim_step("PLAN-001", "reproduce", claimed_at=T0)
        out(f"[2] claim reproduce without evidence: "
            f"{r.outcome.value} -> step {r.step_status}, "
            f"plan {r.plan_status}")
        assert r.step_status == "blocked_on_evidence"

        # With evidence, in dependency order: ACCEPTED step by step.
        steps = [
            ("reproduce", [evidence("gh:c1", "commit", commit)],
             {"gh:c1": commit}),
            ("fix", [evidence("gh:c2", "commit", commit),
                     evidence("gh:t2", "test_report", report)],
             {"gh:c2": commit, "gh:t2": report}),
            ("ship", [evidence("gh:c3", "commit", commit)],
             {"gh:c3": commit}),
        ]
        for step_id, ev, data in steps:
            r = planner.claim_step("PLAN-001", step_id, claimed_at=T0,
                                   evidence=ev, evidence_data=data)
            out(f"[3] claim {step_id} with evidence: "
                f"{r.outcome.value} -> step {r.step_status}, "
                f"plan {r.plan_status} "
                f"(receipt {r.receipt.hash[:16]}...)")
            assert r.outcome is Outcome.ACCEPTED

        # Completion is itself a claim; the planner builds the
        # plan_report from derived state, the gate decides.
        done = planner.file_completion("PLAN-001",
                                       actor="builder-agent",
                                       filed_at=T0)
        state = planner.get_plan("PLAN-001")
        out(f"[4] file completion: {done.outcome.value}, "
            f"plan {state.status}, progress {state.progress} "
            f"(receipt {done.receipt.hash[:16]}...)")
        assert done.outcome is Outcome.ACCEPTED
        assert state.status == "completed"

        anchor = planner.anchor()
        reloaded = Planner(store_path)
        ok = (planner.verify_chain(anchor=anchor)
              and reloaded.verify_chain(anchor=anchor)
              and reloaded.get_plan("PLAN-001").status == "completed")
        out(f"[5] event chain valid: {ok} "
            f"(anchor length={anchor[0]}, head={anchor[1][:16]}...; "
            f"reloaded from disk, state replayed)")
        return 0 if ok else 1



def run_identity_demo(out=print) -> int:
    """Cryptographic identity on scratch state: human + agent keys
    registered, scoped delegation, a signed approval applying a
    skill patch (nonce consumed, replay refused), expired
    delegation and revoked key refused, rotation retiring the old
    key for new approvals while its old signatures still verify
    historically. Private keys never leave memory here; on disk
    they are mode-0600 files, symlink-refused."""
    now = datetime.now(timezone.utc)
    def ts(**kw):
        return (now + timedelta(**kw)).isoformat()
    with tempfile.TemporaryDirectory() as tmp:
        registry = _demo_registry(Path(tmp) / "skills")
        entry = registry.get("demo-claims")
        runner = TrustedEvalRunner(registry)
        identities = IdentityRegistry(Path(tmp) / "identities.jsonl")
        human, agent = KeyPair.generate(), KeyPair.generate()
        # Genesis identity is the registry trust anchor; everyone
        # else starts unprivileged and authority comes only from
        # admin-signed grants (registration asserts, never grants).
        identities.register("zyel", human, role="human",
                            scopes=["skill_apply", "verdict_sign"],
                            timestamp=ts(), genesis=True)
        identities.register("agent-1", agent, role="agent",
                            scopes=["verdict_sign"], timestamp=ts())
        identities.grant("zyel", human, "agent-1", ["verdict_sign"],
                         role="agent", timestamp=ts())
        identities.delegate(
            "del-1", "zyel", human, "agent-1", ["skill_apply"],
            expires_at=ts(hours=1), max_uses=1, timestamp=ts())
        out(f"[1] registered zyel (human, fp "
            f"{human.fingerprint[:16]}...) + agent-1 (fp "
            f"{agent.fingerprint[:16]}...); delegation del-1: "
            f"skill_apply, max 1 use, expires in 1h")

        proposal = SkillPatchProposal(
            id="IMP-ID-001", skill_name=entry.name,
            base_version=entry.version, base_sha256=entry.sha256,
            proposed_content=_DEMO_PROPOSED,
            rationale="signed approval demo", created_at=T0)
        runner.evaluate_proposal(
            proposal, evidence_id="eval:IMP-ID-001", captured_at=T0)
        verdict = evaluate_proposal(registry, proposal, decided_at=T0)
        assert verdict.outcome is Outcome.ACCEPTED

        # Agent signs the gate verdict; a ledger that requires
        # identity signatures records it only with BOTH the gate
        # HMAC (gate produced it) and the identity signature
        # (granted signer attests it), against a registry pinned
        # to the genesis fingerprint. Identity alone would be
        # signer-minted and refused.
        sign_verdict_identity(verdict, agent, "agent-1",
                              timestamp=ts())
        id_ledger = ReceiptLedger(
            identity_registry=identities,
            require_identity_signature=True,
            expected_genesis_fingerprint=human.fingerprint)
        receipt = id_ledger.append(verdict, signer_keypair=agent)
        out(f"[2] gate+agent-signed verdict recorded in identity "
            f"ledger (receipt {receipt.hash[:16]}..., provenance "
            f"{id_ledger.receipt_provenance(receipt.seq)})")

        # Delegated signed approval applies the patch.
        approval = make_skill_approval(
            agent, "agent-1", proposal.id,
            sha256_hex(proposal.proposed_content), timestamp=ts())
        ledger = ReceiptLedger()
        receipt, artifact_path = apply_and_record_cycle(
            registry, proposal, verdict, ledger,
            signed_approval=approval, identity_registry=identities,
            approver_keypair=agent,
            expected_genesis_fingerprint=human.fingerprint)
        result = verify_cycle_artifact(
            load_cycle_artifact(artifact_path), registry,
            identity_registry=identities,
            expected_genesis_fingerprint=human.fingerprint)
        out(f"[3] delegated signed approval applied {entry.name} "
            f"v{registry.get(entry.name).version}; artifact "
            f"{result['status']} (signature + recorded nonce "
            f"re-verified)")
        assert result["status"] == "PASS"

        # Replay of the same approval: nonce consumed, delegation
        # exhausted. Refused either way.
        try:
            identities.verify_signed_payload(
                approval, expected_context=CTX_APPROVAL,
                scope="skill_apply", consume_nonce=True,
                nonce_signer_keypair=agent)
            out("    ERROR: replayed approval was accepted")
            return 1
        except ValueError as exc:
            out(f"[4] replayed approval refused: {exc}")

        # Expired delegation cannot authorize, even with a valid
        # signature from the delegate key.
        identities.delegate(
            "del-short", "zyel", human, "agent-1", ["skill_apply"],
            expires_at=ts(seconds=70), timestamp=ts(seconds=10))
        late = make_skill_approval(
            agent, "agent-1", "IMP-ID-002", "a" * 64, timestamp=ts(seconds=10))
        try:
            identities.verify_signed_payload(
                late, expected_context=CTX_APPROVAL,
                scope="skill_apply", now=ts(seconds=130),
                window_seconds=3600)
            out("    ERROR: expired delegation authorized")
            return 1
        except ValueError as exc:
            out(f"[5] expired delegation refused: {exc}")

        # Revoked key: signatures rejected outright.
        rogue = KeyPair.generate()
        identities.register("agent-2", rogue, role="agent",
                            scopes=["skill_apply"], timestamp=ts(seconds=11))
        identities.revoke("agent-2", rogue, reason="key compromised",
                          timestamp=ts(seconds=12))
        bad = make_skill_approval(
            rogue, "agent-2", "IMP-ID-003", "b" * 64,
            timestamp=ts(seconds=13))
        try:
            identities.verify_signed_payload(
                bad, expected_context=CTX_APPROVAL,
                scope="skill_apply", now=ts(seconds=13))
            out("    ERROR: revoked key approval was accepted")
            return 1
        except ValueError as exc:
            out(f"[6] revoked key refused: {exc}")

        # Rotation: old key retired for new approvals, its earlier
        # signatures still verify historically, new key works.
        old_approval = make_skill_approval(
            human, "zyel", "IMP-ID-004", "c" * 64,
            timestamp=ts(seconds=14))
        new_human = KeyPair.generate()
        identities.rotate("zyel", human, new_human,
                          timestamp=ts(seconds=15))
        stale = make_skill_approval(
            human, "zyel", "IMP-ID-005", "d" * 64,
            timestamp=ts(seconds=16))
        try:
            identities.verify_signed_payload(
                stale, expected_context=CTX_APPROVAL,
                scope="skill_apply", now=ts(seconds=16))
            out("    ERROR: rotated-out key approval was accepted")
            return 1
        except ValueError as exc:
            out(f"[7] rotated-out key refused for new approval: {exc}")
        identities.verify_signed_payload(
            old_approval, expected_context=CTX_APPROVAL,
            scope="skill_apply", historical=True)
        fresh = make_skill_approval(
            new_human, "zyel", "IMP-ID-006", "e" * 64,
            timestamp=ts(seconds=16))
        identities.verify_signed_payload(
            fresh, expected_context=CTX_APPROVAL,
            scope="skill_apply", now=ts(seconds=16),
            consume_nonce=True, nonce_signer_keypair=new_human)
        anchor = identities.anchor()
        reloaded = IdentityRegistry(Path(tmp) / "identities.jsonl")
        ok = (identities.verify_chain(anchor=anchor)
              and reloaded.verify_chain(anchor=anchor))
        out(f"[8] pre-rotation signature verifies historically; "
            f"new key approval accepted; identity log chain "
            f"valid: {ok} (anchor length={anchor[0]})")
        return 0 if ok else 1


def _demo_records(store: str, notes: list[str]) -> list[dict]:
    records, prev = [], GENESIS
    for i, note in enumerate(notes, start=1):
        rec = {"seq": i, "store": store, "note": note,
               "recorded_at": T0, "prev_hash": prev}
        rec["hash"] = sha256_hex(canonical(rec))
        records.append(rec)
        prev = rec["hash"]
    return records


def run_checkpoint_demo(out=print) -> int:
    """Verifiable ledger on scratch state: signed checkpoint over
    two stores, proof bundle verified independently (bundle only),
    tamper FAILs, truncation is refused at checkpoint creation,
    append + next checkpoint proves
    consistency. No blockchain: the checkpoint hash is the value a
    future anchoring provider would publish."""
    import copy
    with tempfile.TemporaryDirectory() as tmp:
        identities = IdentityRegistry(Path(tmp) / "identities.jsonl")
        operator = KeyPair.generate()
        now = datetime.now(timezone.utc).isoformat()
        identities.register("operator", operator, role="human",
                            scopes=["checkpoint_sign"], timestamp=now,
                            genesis=True)
        stores = {
            "receipts": _demo_records(
                "receipts", ["claim A accepted", "claim B accepted",
                             "claim C needs evidence"]),
            "memory": _demo_records(
                "memory", ["version=0.1.1 asserted",
                           "version contested"]),
        }
        cp1 = create_checkpoint(
            stores, seq=1, signer_keypair=operator,
            signer_id="operator", identity_registry=identities,
            expected_genesis_fingerprint=operator.fingerprint,
            created_at=now)
        bundle = build_bundle(cp1, stores,
                              proof_indices={"memory": [0]})
        path = export_bundle(bundle, Path(tmp) / "bundle.json")
        result = verify_bundle(
            load_bundle(path),
            expected_fingerprint=operator.fingerprint,
            require_signed=True)
        out(f"[1] signed checkpoint seq 1 over "
            f"{sorted(stores)} (hash {cp1['hash'][:16]}...); "
            f"independent bundle verify: {result['status']}")
        assert result["status"] == "PASS"

        tampered = copy.deepcopy(bundle)
        tampered["stores"]["receipts"]["records"][0]["note"] = "edited"
        result = verify_bundle(tampered, require_signed=True)
        out(f"[2] tampered record in bundle: {result['status']} "
            f"(chain no longer recomputes)")
        assert result["status"] == "FAIL"

        truncated = copy.deepcopy(stores)
        truncated["receipts"] = truncated["receipts"][:1]
        try:
            create_checkpoint(
                truncated, seq=2, prev_checkpoint=cp1,
                signer_keypair=operator, signer_id="operator",
                identity_registry=identities,
                expected_genesis_fingerprint=operator.fingerprint,
                created_at=now)
            out("[3] ERROR: truncated store was checkpointed")
            return 1
        except ValueError as exc:
            out(f"[3] truncated store re-checkpoint refused at "
                f"creation: {str(exc)[:110]}...")

        grown = copy.deepcopy(stores)
        grown["receipts"] = _demo_records(
            "receipts", ["claim A accepted", "claim B accepted",
                         "claim C needs evidence",
                         "claim D accepted"])
        cp2 = create_checkpoint(
            grown, seq=2, prev_checkpoint=cp1,
            signer_keypair=operator, signer_id="operator",
            identity_registry=identities,
            expected_genesis_fingerprint=operator.fingerprint,
            created_at=now)
        bundle2 = build_bundle(cp2, grown, previous_checkpoint=cp1,
                               proof_indices={"receipts": [3],
                                              "memory": [1]})
        result = verify_bundle(
            bundle2, expected_fingerprint=operator.fingerprint,
            previous_checkpoint=cp1, require_signed=True)
        out(f"[4] append + checkpoint seq 2: consistency "
            f"{result['status']} (prefix retained, inclusion proofs "
            f"verify); anchor value for phase 4: {cp2['hash'][:16]}...")
        assert result["status"] == "PASS"
    return 0


_TRANSFER_SOURCE = """# Demo claims skill
<!-- transfer:adaptation:start id=domain -->
Software claims: a claim is never a fact.
<!-- transfer:adaptation:end id=domain -->
Declare the evidence kinds before collecting them.
Missing evidence is NEEDS_EVIDENCE, never ACCEPTED.
Record the verdict in the hash-chained receipt ledger.
Never let an LLM decide the verdict.
"""
_TRANSFER_SUITE = {"skill": "demo-target", "version": 1, "cases": [
    {"id": "severity", "type": "contains", "pattern": "severity"},
    {"id": "scope", "type": "contains", "pattern": "in scope"},
    {"id": "repro", "type": "contains",
     "pattern": "reproduction steps"},
    {"id": "impact", "type": "contains",
     "pattern": "demonstrated impact"},
    {"id": "redact", "type": "contains", "pattern": "redact"},
    {"id": "core-survives", "type": "contains",
     "pattern": "NEEDS_EVIDENCE"},
]}


def run_transfer_demo(out=print) -> int:
    """Transfer experiment protocol on scratch state: scoring
    without pre-registration is refused, a one-byte core change
    is refused, a suite swapped after registration is refused,
    and an adapted skill that misses the target domain files an
    honest FAIL outcome -- the filing verdict is ACCEPTED because
    the numbers are accurate, the experiment outcome is fail."""
    suite_bytes = json.dumps(_TRANSFER_SUITE).encode()
    adapted = _TRANSFER_SOURCE.replace(
        "Software claims: a claim is never a fact.",
        "Bounty claims: a finding is never a fact.")
    with tempfile.TemporaryDirectory() as tmp:
        log = TransferLog(Path(tmp) / "transfer.jsonl")

        # 1) No registration, no scoring. Ever.
        try:
            log.score("demo-001", actor="operator",
                      source_content=_TRANSFER_SOURCE,
                      target_content=adapted,
                      target_suite_bytes=suite_bytes, scored_at=T0)
            out("[1] ERROR: unregistered scoring was admitted")
            return 1
        except TransferError as exc:
            out(f"[1] scoring without pre-registration refused: "
                f"{exc}")

        # 2) Pre-register: suite hash, threshold, surface frozen.
        record = log.register(
            "demo-001", actor="operator",
            source_skill_name="demo-claims",
            source_domain="software-claims",
            target_skill_name="demo-target",
            target_domain="bounty-report-claims",
            source_content=_TRANSFER_SOURCE,
            target_suite_bytes=suite_bytes,
            threshold=0.8, min_n=5, registered_at=T0)
        out(f"[2] pre-registered demo-001: suite "
            f"{record['target_suite_sha256'][:16]}... "
            f"n={record['suite_n']} threshold=0.8 "
            f"core {record['core_sha256'][:16]}...")

        # 3) One byte of core changed -> refused, not scored.
        tampered = adapted.replace("NEEDS_EVIDENCE", "NEEDS_EVIDENCX")
        try:
            log.score("demo-001", actor="operator",
                      source_content=_TRANSFER_SOURCE,
                      target_content=tampered,
                      target_suite_bytes=suite_bytes, scored_at=T0)
            out("[3] ERROR: core tamper was scored")
            return 1
        except TransferError as exc:
            out(f"[3] core change refused: {exc}")

        # 4) Suite swapped after registration -> refused.
        swapped = json.dumps(
            {**_TRANSFER_SUITE, "cases": _TRANSFER_SUITE["cases"][:5]}
        ).encode()
        try:
            log.score("demo-001", actor="operator",
                      source_content=_TRANSFER_SOURCE,
                      target_content=adapted,
                      target_suite_bytes=swapped, scored_at=T0)
            out("[4] ERROR: swapped suite was scored")
            return 1
        except TransferError as exc:
            out(f"[4] suite changed after registration refused: "
                f"{exc}")

        # 5) The adapted skill barely adapts: honest FAIL filed.
        result = log.score(
            "demo-001", actor="operator",
            source_content=_TRANSFER_SOURCE,
            target_content=adapted,
            target_suite_bytes=suite_bytes, scored_at=T0)
        out(f"[5] scored: outcome={result.outcome} pass_rate "
            f"{result.before:.2f} -> {result.after:.2f} "
            f"(n={result.n}, threshold=0.8); filing verdict "
            f"{result.verdict.outcome.value} (accurate filing, "
            f"failed transfer -- both recorded)")
        assert result.outcome == "fail"
        assert result.verdict.outcome is Outcome.ACCEPTED

        # 6) No second attempt under the same registration.
        try:
            log.score("demo-001", actor="operator",
                      source_content=_TRANSFER_SOURCE,
                      target_content=adapted,
                      target_suite_bytes=suite_bytes, scored_at=T0)
            out("[6] ERROR: second scoring was admitted")
            return 1
        except TransferError as exc:
            out(f"[6] re-scoring after seeing the result refused: "
                f"{exc}")
        ok = log.verify_chain(anchor=log.anchor())
        out(f"[7] experiment log chain valid: {ok} "
            f"(anchor length={log.anchor()[0]})")
        return 0 if ok else 1


def run_cadence_demo(out=print) -> int:
    """Checkpoint+anchor cadence on scratch state with a mock
    anchor provider (no network, no funds): growth triggers, a
    no-change tick skips, elapsed time mints a labelled
    heartbeat, an anchor failure is recorded and retried next
    tick without losing the checkpoint, and a restarted runner
    reconciles a checkpoint file its state never recorded
    instead of minting a duplicate seq."""
    class MockAnchor:
        def __init__(self):
            self.calls: list[int] = []
            self.fail_next = False

        def publish(self, checkpoint):
            self.calls.append(checkpoint["seq"])
            if self.fail_next:
                self.fail_next = False
                raise RuntimeError("mock anchor endpoint down")
            return checkpoint["hash"]

    base = datetime(2027, 1, 1, tzinfo=timezone.utc)

    def at(seconds: int) -> datetime:
        return base + timedelta(seconds=seconds)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        notes = ["claim A accepted", "claim B accepted"]

        def write_receipts():
            records = _demo_records("receipts", notes)
            (root / "receipts.jsonl").write_text(
                "".join(json.dumps(r, sort_keys=True) + "\n"
                        for r in records))

        write_receipts()
        provider = MockAnchor()
        operator = KeyPair.generate()
        policy = CadencePolicy(every_n_records=3,
                               every_seconds=3600, anchor=True)
        runner = CadenceRunner(
            root, policy, anchor_provider=provider,
            signer_keypair=operator, signer_id="operator")

        result = runner.tick(at(0))
        out(f"[1] 2 records, policy every 3: {result.outcome} "
            f"(growth={result.growth}, nothing minted)")
        assert result.outcome == "skipped"

        notes.append("claim C accepted")
        write_receipts()
        result = runner.tick(at(60))
        out(f"[2] growth reaches 3: {result.outcome} "
            f"seq={result.checkpoint_seq} "
            f"anchor={result.anchor_status}")
        assert result.outcome == "checkpointed" \
            and result.checkpoint_seq == 1

        result = runner.tick(at(120))
        out(f"[3] no change, not due: {result.outcome} "
            f"(seq still {result.checkpoint_seq})")
        assert result.outcome == "skipped"

        result = runner.tick(at(3660))
        out(f"[4] 3600s since last checkpoint, no change: "
            f"{result.outcome} seq={result.checkpoint_seq} "
            f"(labelled heartbeat, anchor={result.anchor_status})")
        assert result.outcome == "heartbeat" \
            and result.checkpoint_seq == 2

        notes += ["claim D accepted", "claim E accepted",
                  "claim F accepted"]
        write_receipts()
        provider.fail_next = True
        result = runner.tick(at(3720))
        out(f"[5] growth due but anchor endpoint down: "
            f"{result.outcome} seq={result.checkpoint_seq} "
            f"(checkpoint kept, failure recorded)")
        assert result.outcome == "checkpointed_anchor_failed" \
            and result.checkpoint_seq == 3

        result = runner.tick(at(3780))
        out(f"[6] next tick retries the pending anchor: "
            f"{result.outcome} seq={result.checkpoint_seq} "
            f"anchor={result.anchor_status} (no new checkpoint)")
        assert result.outcome == "anchor_retry" \
            and result.checkpoint_seq == 3

        # Crash shape: checkpoint file written, state event
        # never saved. A fresh runner must adopt seq 4.
        notes.append("claim G accepted")
        write_receipts()
        prev = load_checkpoint(
            root / "checkpoints" / "checkpoint-000003.json")
        orphan, _ = checkpoint_workspace(
            root, seq=4, prev_checkpoint=prev,
            signer_keypair=operator, signer_id="operator",
            created_at=at(3840).isoformat())
        (root / "checkpoints" / "checkpoint-000004.json").write_text(
            canonical(orphan))
        restarted = CadenceRunner(
            root, policy, anchor_provider=provider,
            signer_keypair=operator, signer_id="operator")
        result = restarted.tick(at(3900))
        out(f"[7] restart reconciles orphan checkpoint file: "
            f"{result.outcome} seq={result.checkpoint_seq} "
            f"anchor={result.anchor_status} "
            f"(no duplicate seq minted)")
        assert result.outcome == "reconciled" \
            and result.checkpoint_seq == 4
        assert provider.calls == [1, 2, 3, 3, 4], provider.calls
        length, head = restarted.state_anchor()
        out(f"[8] run history hash-chained: {length} runs, "
            f"head={head[:16]}...; anchor calls per checkpoint "
            f"exactly once, plus the one recorded failure retry")
    return 0


def _anchor_demo_checkpoint():
    """Deterministic demo checkpoint: fixed signer (public demo
    seed, labelled, holds no authority), fixed records/clock, so
    re-running anchor-demo with the same anchoring key is
    idempotent instead of conflicting with its own anchor."""
    import hashlib
    signer = KeyPair.from_seed(hashlib.sha256(
        b"super-zyel anchor-demo signer v1 (public demo key)"
    ).digest())
    stores = {
        "receipts": _demo_records(
            "receipts", ["claim A accepted", "claim B accepted"]),
        "memory": _demo_records(
            "memory", ["version=0.1.1 asserted"]),
    }
    with tempfile.TemporaryDirectory() as tmp:
        identities = IdentityRegistry(Path(tmp) / "identities.jsonl")
        identities.register(
            "operator", signer, role="human",
            scopes=["checkpoint_sign"], timestamp=T0, genesis=True)
        cp = create_checkpoint(
            stores, seq=1, signer_keypair=signer,
            signer_id="operator", identity_registry=identities,
            expected_genesis_fingerprint=signer.fingerprint,
            created_at=T0)
    return cp, stores, signer


def run_anchor_demo(out=print, *, key_path: str | None = None,
                    rpc_url: str = DEVNET_RPC,
                    airdrop: bool = False,
                    keypair: KeyPair | None = None,
                    transport=None) -> int:
    """Solana anchoring loop (phase 4, devnet by default).

    Publishes the deterministic demo checkpoint's hash as a memo
    transaction from the anchoring key, fetches it back, and
    verifies the proof bundle against the on-chain anchor.
    Exit 0 only on a real anchored PASS; 1 on any failure --
    unfunded key, faucet rate limit, RPC/network error,
    conflicting anchor -- with the honest reason printed, never
    a fake PASS. Mainnet endpoints are refused by the provider
    (no CLI path enables mainnet). With no --key, a scratch
    anchoring keypair is generated and an airdrop is requested
    (devnet faucet permitting)."""
    try:
        if keypair is None and key_path is not None:
            keypair = KeyPair.load_private(key_path)
        scratch_key = keypair is None
        if scratch_key:
            keypair = KeyPair.generate()
        # Pending submissions persist by default (M2/S2):
        # for a key file, the provider derives the canonical
        # per-pubkey state dir (SUPER_ZYEL_STATE_DIR, else
        # ~/.local/state/super-zyel) -- never beside the key
        # file, so a copied key shares pending state. Scratch
        # keys use a deterministic per-pubkey state dir under
        # the system temp dir instead of polluting home. A
        # re-run reconciles instead of paying a second fee.
        pending_dir = None
        if key_path is None:
            pending_dir = Path(tempfile.gettempdir()) / \
                "super-zyel-anchor-pending"
        provider = SolanaAnchorProvider(
            keypair, rpc_url=rpc_url, transport=transport,
            pending_state_dir=pending_dir)
        cp, stores, signer = _anchor_demo_checkpoint()
        # Cluster identity from the endpoint's genesis hash,
        # never from the URL (audit A1).
        cluster = provider.identify_cluster()
        out(f"[1] anchoring key {provider.anchoring_pubkey_b58} "
            f"on {cluster} ({provider.cluster_source}, genesis "
            f"{provider.genesis_hash[:16]}...) via {rpc_url}"
            + (" (scratch keypair)" if scratch_key else ""))
        balance = provider.balance_lamports()
        out(f"    balance: {balance} lamports")
        if balance < MIN_ANCHOR_BALANCE_LAMPORTS:
            if not (airdrop or scratch_key):
                out(f"anchor-demo: FAIL (anchoring key unfunded "
                    f"on {provider.cluster}: {balance} lamports; "
                    "fund it with devnet SOL or pass --airdrop; "
                    "nothing was sent)")
                return 1
            out("    requesting devnet airdrop...")
            sig = provider.request_airdrop()
            out(f"    airdrop tx {sig}; waiting for balance...")
            balance = provider.wait_for_balance(
                MIN_ANCHOR_BALANCE_LAMPORTS)
            out(f"    balance after airdrop: {balance} lamports")
        record = provider.publish_record(cp)
        if record["status"] != "anchored":
            out(f"anchor-demo: FAIL (anchor submitted but "
                f"unconfirmed on {provider.cluster}: tx "
                f"{record['tx_signature']}; not claiming "
                "anchored -- re-run to reconcile before paying "
                "again)")
            out(f"    {provider.explorer_url(record['tx_signature'])}")
            return 1
        out(f"[2] checkpoint seq {cp['seq']} hash "
            f"{cp['hash'][:16]}... anchored on "
            f"{provider.cluster}: tx {record['tx_signature']}"
            + (" (already anchored, idempotent"
               + (", legacy v1 memo, cluster binding "
                  "legacy-unbound"
                  if record.get("cluster_binding")
                  == "legacy-unbound" else "")
               + ")"
               if record.get("already_anchored") else
               f" (confirmed, slot {record.get('slot')})"))
        out(f"    {provider.explorer_url(record['tx_signature'])}")
        fetched = None
        for _ in range(15):
            fetched = provider.fetch_record(cp["seq"])
            if fetched is not None:
                break
            import time as _time
            _time.sleep(2)
        if fetched is None:
            out("anchor-demo: FAIL (anchor published but not yet "
                "visible via RPC fetch; not claiming PASS)")
            return 1
        out(f"[3] fetched anchor back: seq {fetched['seq']} "
            f"hash {fetched['checkpoint_hash'][:16]}... slot "
            f"{fetched['slot']} block_time {fetched['block_time']}")
        bundle = build_bundle(cp, stores)
        result = verify_bundle(
            bundle, require_signed=True,
            anchor_provider=provider,
            expected_anchoring_pubkey=provider.anchoring_pubkey_b58,
            expected_anchor_genesis_hash=provider.genesis_hash)
        out(f"[4] bundle verify against on-chain anchor: "
            f"{result['status']}")
        if result["status"] != "PASS":
            for c in result["checks"]:
                out(f"    {c['status'].upper():4} {c['name']}: "
                    f"{c['detail']}")
            return 1
        # A replaced checkpoint cannot match the anchor: verify
        # a different (validly signed) checkpoint for the same
        # seq against the same on-chain anchor.
        other_stores = {
            "receipts": _demo_records("receipts", ["other claim"]),
            "memory": stores["memory"]}
        with tempfile.TemporaryDirectory() as tmp:
            identities = IdentityRegistry(
                Path(tmp) / "identities.jsonl")
            identities.register(
                "operator", signer, role="human",
                scopes=["checkpoint_sign"], timestamp=T0,
                genesis=True)
            other_cp = create_checkpoint(
                other_stores, seq=1, signer_keypair=signer,
                signer_id="operator", identity_registry=identities,
                expected_genesis_fingerprint=signer.fingerprint,
                created_at=T0)
        result = verify_bundle(
            build_bundle(other_cp, other_stores),
            require_signed=True, anchor_provider=provider,
            expected_anchoring_pubkey=provider.anchoring_pubkey_b58,
            expected_anchor_genesis_hash=provider.genesis_hash)
        out(f"[5] different checkpoint, same seq, vs anchor: "
            f"{result['status']} (replacement caught)")
        return 0 if result["status"] == "FAIL" else 1
    except (OSError, ValueError) as exc:
        out(f"anchor-demo: FAIL ({exc})")
        return 1


def run_verify_bundle(path: str, out=print, *,
                      fingerprint: str | None = None,
                      require_signed: bool = False,
                      previous_path: str | None = None,
                      anchor_pubkey: str | None = None,
                      anchor_genesis: str | None = None,
                      anchor_cluster: str | None = None,
                      rpc_url: str = DEVNET_RPC) -> int:
    """Verify a proof bundle. Exit 0 only on anchored PASS;
    3 on PASS-UNANCHORED (internally consistent but the verifier
    has no independent reason to trust the signer/history: pin
    --fingerprint and/or supply a trusted --previous checkpoint);
    1 on FAIL; 3 also on PASS-SIGNED-MEMO (signed memo proven,
    on-chain inclusion not). An unanchored bundle never exits
    0. With --anchor-pubkey, the checkpoint hash must also
    match the on-chain anchor published by that anchoring key
    (devnet RPC by default, --rpc to override; mainnet
    refused), and the anchor's cluster must match the
    verifier expectation: --anchor-genesis/--anchor-cluster,
    defaulting to devnet genesis when neither is given.
    Missing, mismatching, or wrong-cluster anchor is FAIL
    exit 1."""
    try:
        bundle = load_bundle(path)
        previous = None
        if previous_path is not None:
            # Strict parse (N3): duplicate keys / absurd nesting
            # FAIL, never last-wins PASS or a RecursionError crash.
            previous = load_checkpoint(previous_path)
        anchor_provider = None
        if anchor_pubkey is not None:
            anchor_provider = SolanaAnchorProvider(
                anchoring_pubkey=anchor_pubkey, rpc_url=rpc_url)
    except (OSError, ValueError, RecursionError) as exc:
        out(f"verify-bundle {path}: FAIL (unreadable: {exc})")
        return 1
    if anchor_pubkey is not None and anchor_genesis is None \
            and anchor_cluster is None:
        # Shipped CLI expectation is devnet unless the
        # verifier explicitly expects another cluster/genesis
        # (M1: record-asserted cluster is never trusted).
        anchor_genesis = DEVNET_GENESIS_HASH
    result = verify_bundle(
        bundle, expected_fingerprint=fingerprint,
        require_signed=require_signed, previous_checkpoint=previous,
        anchor_provider=anchor_provider,
        expected_anchoring_pubkey=anchor_pubkey,
        expected_anchor_genesis_hash=anchor_genesis,
        expected_anchor_cluster=anchor_cluster)
    label = result["status"]
    if not result["signed"]:
        label += " (UNSIGNED, weaker)"
    elif result["status"] == "PASS-SIGNED-MEMO":
        label += (" (signed memo only: on-chain inclusion NOT "
                  "proven)")
    elif not result["anchored"]:
        label += " (signer unanchored: claimed identity unverified)"
    out(f"verify-bundle: {label}")
    for c in result["checks"]:
        out(f"    {c['status'].upper():4} {c['name']}: {c['detail']}")
    return verify_exit_code(result)


def run_verify_cycle(path: str, out=print, *,
                     registry_path: str | None = None,
                     genesis_fingerprint: str | None = None,
                     anchor: str | None = None) -> int:
    """Recompute a committed cycle artifact (skills/cycles/*.json).

    Exit codes: 0 only on a clean PASS (signed approval verified
    against a registry pinned via --genesis-fingerprint/--anchor);
    3 on PASS-UNANCHORED (signed approval, unpinned registry),
    PASS-LEGACY (boolean attestation), and
    PASS_WITH_RECONSTRUCTION_GAP (a declared reconstruction is not
    provenance) -- automation must never read any of them as a
    plain pass; 4 on UNVERIFIED (signed approval present but no
    identity registry supplied via --registry to check it
    against); 1 on FAIL; 2 on usage errors."""
    skills = Path(__file__).resolve().parent.parent / "skills"
    try:
        artifact = load_cycle_artifact(path)
        registry = SkillRegistry(skills)
        identities = None
        expected_anchor = None
        if anchor is not None:
            length, _, head = anchor.partition(":")
            expected_anchor = (int(length), head)
        if registry_path is not None:
            identities = IdentityRegistry(
                Path(registry_path),
                expected_anchor=expected_anchor,
                expected_genesis_fingerprint=genesis_fingerprint)
        elif genesis_fingerprint is not None or anchor is not None:
            out("verify-cycle: FAIL (--genesis-fingerprint/--anchor "
                "need --registry)")
            return 1
    except (OSError, ValueError, RecursionError) as exc:
        out(f"verify-cycle {path}: FAIL (unreadable: {exc})")
        return 1
    result = verify_cycle_artifact(
        artifact, registry, identity_registry=identities,
        expected_registry_anchor=expected_anchor,
        expected_genesis_fingerprint=genesis_fingerprint)
    prop_id = (artifact.get("proposal") or {}).get("id", "?")
    out(f"verify-cycle {prop_id}: {result['status']}")
    for c in result["checks"]:
        out(f"    {c['status'].upper():4} {c['name']}: {c['detail']}")
    reconstruction = artifact.get("reconstruction")
    if isinstance(reconstruction, dict) and reconstruction.get("note"):
        out(f"    reconstruction: {reconstruction['note']}")
    return {"PASS": 0, "PASS-UNANCHORED": 3, "PASS-LEGACY": 3,
            "PASS_WITH_RECONSTRUCTION_GAP": 3,
            "UNVERIFIED": 4}.get(result["status"], 1)


def _parse_flags(args: list[str], value_flags: set[str],
                 bool_flags: set[str]):
    """Parse [--flag value] [--bool] after the positional path.
    Returns (kwargs, ok). Unknown/duplicate/missing-value = usage
    error, never silently ignored."""
    kwargs: dict = {}
    i = 0
    while i < len(args):
        flag = args[i]
        if flag in bool_flags and flag not in kwargs:
            kwargs[flag] = True
            i += 1
        elif flag in value_flags and flag not in kwargs \
                and i + 1 < len(args):
            kwargs[flag] = args[i + 1]
            i += 2
        else:
            return {}, False
    return kwargs, True


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        return run_demo()
    if argv == ["demo"]:
        return run_demo()
    if argv == ["improve-demo"]:
        return run_improve_demo()
    if argv == ["eval"]:
        return run_eval()
    if argv == ["memory-demo"]:
        return run_memory_demo()
    if argv == ["working-demo"]:
        return run_working_demo()
    if argv == ["calibration-demo"]:
        return run_calibration_demo()
    if argv == ["plan-demo"]:
        return run_plan_demo()
    if argv == ["identity-demo"]:
        return run_identity_demo()
    if argv == ["checkpoint-demo"]:
        return run_checkpoint_demo()
    if argv == ["cadence-demo"]:
        return run_cadence_demo()
    if argv == ["transfer-demo"]:
        return run_transfer_demo()
    if argv and argv[0] == "anchor-demo":
        flags, ok = _parse_flags(
            argv[1:], {"--key", "--rpc"}, {"--airdrop"})
        if ok:
            return run_anchor_demo(
                key_path=flags.get("--key"),
                rpc_url=flags.get("--rpc") or DEVNET_RPC,
                airdrop=bool(flags.get("--airdrop")))
    if argv[0] == "verify-bundle" and len(argv) >= 2:
        flags, ok = _parse_flags(
            argv[2:],
            {"--fingerprint", "--previous", "--anchor-pubkey",
             "--anchor-genesis", "--anchor-cluster", "--rpc"},
            {"--require-signed"})
        if ok and all(
                flag not in flags
                or "--anchor-pubkey" in flags
                for flag in ("--rpc", "--anchor-genesis",
                             "--anchor-cluster")):
            return run_verify_bundle(
                argv[1], fingerprint=flags.get("--fingerprint"),
                require_signed=bool(flags.get("--require-signed")),
                previous_path=flags.get("--previous"),
                anchor_pubkey=flags.get("--anchor-pubkey"),
                anchor_genesis=flags.get("--anchor-genesis"),
                anchor_cluster=flags.get("--anchor-cluster"),
                rpc_url=flags.get("--rpc") or DEVNET_RPC)
    if argv[0] == "verify-cycle" and len(argv) >= 2:
        flags, ok = _parse_flags(
            argv[2:],
            {"--registry", "--genesis-fingerprint", "--anchor"},
            set())
        if ok:
            return run_verify_cycle(
                argv[1], registry_path=flags.get("--registry"),
                genesis_fingerprint=flags.get(
                    "--genesis-fingerprint"),
                anchor=flags.get("--anchor"))
    # Unknown commands and extra arguments are usage errors (exit
    # 2), never silently ignored.
    print("usage: python3 -m evidence_runtime "
          "[demo|improve-demo|eval|memory-demo|working-demo|"
          "calibration-demo|plan-demo|"
          "identity-demo|checkpoint-demo|cadence-demo|transfer-demo|"
          "anchor-demo [--key KEYFILE] [--rpc URL] [--airdrop]|"
          "verify-cycle <path> [--registry identities.jsonl] "
          "[--genesis-fingerprint FP] [--anchor LEN:HEAD]|"
          "verify-bundle <path> [--fingerprint FP] "
          "[--require-signed] [--previous checkpoint.json] "
          "[--anchor-pubkey B58] [--anchor-genesis B58] "
          "[--anchor-cluster NAME] [--rpc URL]]",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
