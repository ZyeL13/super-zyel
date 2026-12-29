"""Cycle artifacts: a receipt alone proves nothing, so commit the cycle.

Audit d97dafb N1: the first real self-improvement cycle committed a
receipt whose ``verdict_hash`` was opaque from repo contents alone --
no proposal, eval report, verdict, or approval artifact was in the
repo, so a hand-forged receipt verified identically to the real one.
A hash chain proves a record was not edited after the fact; it does
not prove the record's contents were ever true.

Fix: every applied cycle emits ``skills/cycles/<proposal-id>.json``
carrying everything a third party needs to recompute the claim from
committed artifacts alone:

- proposal: id, skill, base version/hash, base + proposed content
  (full text, so hashes and eval re-scoring are recomputable),
  rationale, actor, created_at;
- eval evidence: the full runner report plus the EvidenceRef fields
  (id/source/captured_at) that entered the claim hash;
- verdict: outcome, claim_id, claim_hash, checks, evidence_refs,
  rationale, decided_at;
- receipt: the ledger record (seq/hash/verdict_hash/...);
- approval: ``human_approved``, ``approved_by`` label, ``approved_at``.

Honest limit, stated in every artifact: the approval record is an
attestation recorded by the operator who ran apply. It is not a
cryptographic identity proof, and nothing here can make it one --
whoever can write the artifact can write ``human_approved: true``.
What the artifact *does* close is the eval/verdict/receipt binding:
forged numbers, a swapped patch, or an invented verdict hash no
longer verify against the committed contents.

``verify_cycle_artifact`` recomputes, from the artifact alone (plus
the registry's suite pin when a registry is supplied): content
hashes, eval binding to skill/base/proposed, before/after/n from
per-case results, re-scoring base+proposed against the registered
suite, the claim hash, the verdict reproducibility hash, and that
the receipt commits to exactly that verdict. A receipt with
``verdict_hash="a"*64`` fails, however neatly its own hash recomputes.

Reconstructed artifacts (backfilled after the fact, like
IMP-REAL-001, whose original proposal metadata was not preserved)
carry a ``reconstruction`` block naming what was rebuilt and when.
If the only failing check is the receipt<->verdict binding and the
reconstruction block declares that gap, the status is
``PASS_WITH_RECONSTRUCTION_GAP`` -- never a plain PASS. The gap is
reported, not papered over.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .eval_runner import EvalSuiteError, parse_suite, pass_rates, score_suite
from .gate import strict_json
from .schema import (Check, Outcome, Receipt, Verdict, canonical, now_iso,
                     sha256_hex)
from .self_improve import (SkillPatchProposal, SkillRegistry,
                           _atomic_write, apply_proposal,
                           make_eval_evidence)

ARTIFACT_FORMAT = "super-zyel/cycle-artifact"
ARTIFACT_VERSION = 1
APPROVAL_NOTE = (
    "Approval is an attestation recorded by the operator who ran "
    "apply, not a cryptographic identity proof. This artifact proves "
    "the eval/verdict/receipt binding from committed contents; it "
    "cannot prove who approved, or the exact approval moment.")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def build_cycle_artifact(proposal: SkillPatchProposal, verdict: Verdict,
                         receipt: Receipt, *, approved_by: str,
                         approved_at: str | None = None,
                         reconstruction: dict | None = None) -> dict:
    """Assemble the committable record of one applied cycle."""
    if proposal.eval_report is None or proposal.eval_evidence is None:
        raise ValueError("cycle artifact needs the eval report + evidence")
    ref = proposal.eval_evidence
    artifact = {
        "format": ARTIFACT_FORMAT,
        "version": ARTIFACT_VERSION,
        "proposal": {
            "id": proposal.id,
            "skill_name": proposal.skill_name,
            "base_version": proposal.base_version,
            "base_sha256": proposal.base_sha256,
            "base_content": None,  # filled by caller when known
            "proposed_sha256": sha256_hex(proposal.proposed_content),
            "proposed_content": proposal.proposed_content,
            "rationale": proposal.rationale,
            "diff_summary": proposal.diff_summary,
            "actor": proposal.actor,
            "created_at": proposal.created_at,
        },
        "eval": {
            "evidence_id": ref.id,
            "evidence_source": ref.source,
            "evidence_captured_at": ref.captured_at,
            "evidence_sha256": ref.sha256,
            "report": proposal.eval_report,
        },
        "verdict": verdict.to_dict(),
        "receipt": receipt.to_dict(),
        "approval": {
            "human_approved": True,
            "approved_by": approved_by,
            "approved_at": approved_at or now_iso(),
            "note": APPROVAL_NOTE,
        },
    }
    if reconstruction is not None:
        artifact["reconstruction"] = reconstruction
    return artifact


def write_cycle_artifact(registry: SkillRegistry,
                         proposal: SkillPatchProposal, verdict: Verdict,
                         receipt: Receipt, *, base_content: str,
                         approved_by: str,
                         approved_at: str | None = None,
                         reconstruction: dict | None = None) -> Path:
    """Write skills/cycles/<proposal-id>.json next to the registry.

    The proposal id becomes a filename, so it is validated as one:
    no separators, no traversal, no leading dot."""
    if not _ID_RE.match(proposal.id or "") or ".." in proposal.id:
        raise ValueError(f"proposal id is not a safe filename: "
                         f"{proposal.id!r}")
    artifact = build_cycle_artifact(
        proposal, verdict, receipt, approved_by=approved_by,
        approved_at=approved_at, reconstruction=reconstruction)
    artifact["proposal"]["base_content"] = base_content
    cycles = registry.root / "cycles"
    if cycles.is_symlink():
        raise ValueError("cycles/ must not be a symlink")
    cycles.mkdir(exist_ok=True)
    path = cycles / f"{proposal.id}.json"
    _atomic_write(path, (json.dumps(artifact, indent=2,
                                     ensure_ascii=False) + "\n").encode())
    return path


def apply_and_record_cycle(registry: SkillRegistry,
                           proposal: SkillPatchProposal,
                           verdict: Verdict, ledger, *,
                           human_approved: bool = False,
                           approved_by: str = "operator",
                           approved_at: str | None = None,
                           recorded_at: str | None = None,
                           ) -> tuple[Receipt, Path]:
    """Apply an approved proposal and emit its cycle artifact.

    Base content is captured *before* apply overwrites it; without
    it the artifact could not be re-scored by a verifier. If the
    artifact write fails after apply, the exception propagates --
    an applied cycle without its artifact is exactly the N1 gap,
    so it must be loud, never silent."""
    entry = registry.get(proposal.skill_name)
    if entry is None:
        raise ValueError(f"unknown skill: {proposal.skill_name}")
    base_content = registry.skill_bytes(entry).decode("utf-8")
    receipt = apply_proposal(registry, proposal, verdict, ledger,
                             human_approved=human_approved,
                             recorded_at=recorded_at)
    path = write_cycle_artifact(
        registry, proposal, verdict, receipt,
        base_content=base_content, approved_by=approved_by,
        approved_at=approved_at)
    return receipt, path


def _check(name: str, ok: bool, detail: str) -> dict:
    return {"name": name, "status": "pass" if ok else "fail",
            "detail": detail}


def verify_cycle_artifact(artifact, registry: SkillRegistry | None = None,
                          ) -> dict:
    """Recompute a cycle artifact from its committed contents.

    Returns {"status": PASS | PASS_WITH_RECONSTRUCTION_GAP | FAIL,
    "checks": [{name, status, detail}]}. Never raises on malformed
    input: malformed is a FAIL with the reason named."""
    checks: list[dict] = []

    def fail(name: str, detail: str) -> dict:
        checks.append(_check(name, False, detail))
        return {"status": "FAIL", "checks": checks}

    if not isinstance(artifact, dict):
        return fail("artifact:format", "artifact is not a JSON object")
    if artifact.get("format") != ARTIFACT_FORMAT or \
            artifact.get("version") != ARTIFACT_VERSION:
        return fail("artifact:format",
                    f"unknown format/version: {artifact.get('format')!r} "
                    f"v{artifact.get('version')!r}")
    checks.append(_check("artifact:format", True,
                         f"{ARTIFACT_FORMAT} v{ARTIFACT_VERSION}"))

    prop = artifact.get("proposal") or {}
    ev = artifact.get("eval") or {}
    report = ev.get("report") or {}
    verdict_d = artifact.get("verdict") or {}
    receipt_d = artifact.get("receipt") or {}
    approval = artifact.get("approval") or {}

    # --- proposal contents hash to what they claim ---
    base_content = prop.get("base_content")
    proposed_content = prop.get("proposed_content")
    if not isinstance(base_content, str) or \
            not isinstance(proposed_content, str):
        return fail("proposal:content",
                    "base_content/proposed_content missing; hashes and "
                    "eval re-scoring are not recomputable")
    checks.append(_check(
        "proposal:base_hash",
        sha256_hex(base_content) == prop.get("base_sha256"),
        "base_content hashes to base_sha256"))
    checks.append(_check(
        "proposal:proposed_hash",
        sha256_hex(proposed_content) == prop.get("proposed_sha256"),
        "proposed_content hashes to proposed_sha256"))
    checks.append(_check(
        "proposal:change", base_content != proposed_content,
        "proposed content differs from base"))

    # --- eval report binding + recomputed numbers ---
    bound = {"skill_name": prop.get("skill_name"),
             "base_sha256": prop.get("base_sha256"),
             "proposed_sha256": prop.get("proposed_sha256")}
    checks.append(_check(
        "eval:binding",
        all(report.get(k) == v for k, v in bound.items()),
        "eval report commits to this skill/base/proposed"))
    results = report.get("results")
    if isinstance(results, list) and results and all(
            isinstance(r, dict) and set(r) == {"id", "before", "after"}
            and type(r["before"]) is bool and type(r["after"]) is bool
            for r in results):
        before, after, n = pass_rates(results)
        checks.append(_check(
            "eval:recompute",
            report.get("before") == before
            and report.get("after") == after
            and report.get("n") == n,
            f"before/after/n recompute from per-case results "
            f"({before:.4g} -> {after:.4g}, n={n})"))
        checks.append(_check(
            "eval:improvement", after > before,
            "eval improved; a regressing cycle cannot be ACCEPTED"))
    else:
        checks.append(_check("eval:recompute", False,
                             "per-case results missing/malformed"))

    # --- eval evidence hash (the bytes that entered the claim) ---
    try:
        evidence_bytes = canonical(report).encode("utf-8")
        evidence_ok = sha256_hex(evidence_bytes) == ev.get(
            "evidence_sha256")
    except (TypeError, ValueError):
        evidence_ok = False
    checks.append(_check(
        "eval:evidence_hash", evidence_ok,
        "canonical eval report hashes to the evidence commitment"))

    # --- suite pin + re-scoring, when a registry is available ---
    if registry is not None:
        entry = registry.get(prop.get("skill_name"))
        if entry is None or not entry.eval_sha256:
            checks.append(_check(
                "eval:suite_pin", False,
                "skill/suite not in the supplied registry"))
        else:
            checks.append(_check(
                "eval:suite_pin",
                report.get("suite_sha256") == entry.eval_sha256,
                "suite hash matches the registry pin"))
            try:
                suite_bytes = registry.eval_suite_bytes(entry)
                suite = parse_suite(suite_bytes)
                rescored = score_suite(suite, base_content,
                                       proposed_content)
                checks.append(_check(
                    "eval:rescore", rescored == results,
                    "re-scoring base+proposed against the registered "
                    "suite reproduces the per-case results"))
            except (ValueError, OSError, EvalSuiteError) as exc:
                checks.append(_check("eval:rescore", False,
                                     f"re-scoring failed: {exc}"))

    # --- claim hash recomputed from the proposal ---
    try:
        ref, _ = make_eval_evidence(
            report, evidence_id=ev.get("evidence_id"),
            source=ev.get("evidence_source"),
            captured_at=ev.get("evidence_captured_at"))
        rebuilt = SkillPatchProposal(
            id=prop.get("id"), skill_name=prop.get("skill_name"),
            base_version=prop.get("base_version"),
            base_sha256=prop.get("base_sha256"),
            proposed_content=proposed_content,
            rationale=prop.get("rationale"),
            diff_summary=prop.get("diff_summary") or "",
            eval_report=report, eval_evidence=ref,
            actor=prop.get("actor") or "super-zyel",
            created_at=prop.get("created_at") or "")
        claim_hash = rebuilt.to_claim().claim_hash()
    except (TypeError, ValueError) as exc:
        return fail("verdict:claim_hash",
                    f"proposal cannot be rebuilt: {exc}")
    checks.append(_check(
        "verdict:claim_hash", claim_hash == verdict_d.get("claim_hash"),
        "claim hash recomputes from the committed proposal + evidence"))

    # --- verdict shape + reproducibility hash ---
    try:
        verdict = Verdict(
            outcome=Outcome(verdict_d.get("outcome")),
            claim_id=verdict_d.get("claim_id"),
            claim_hash=verdict_d.get("claim_hash"),
            checks=[Check(c["name"], c["status"], c.get("detail", ""))
                    for c in verdict_d.get("checks") or []],
            evidence_refs=list(verdict_d.get("evidence_refs") or []),
            rationale=verdict_d.get("rationale") or "",
            decided_at=verdict_d.get("decided_at") or "")
        verdict_errors = verdict.validate()
    except (TypeError, ValueError, KeyError) as exc:
        return fail("verdict:shape", f"verdict malformed: {exc}")
    checks.append(_check(
        "verdict:accepted",
        verdict.outcome is Outcome.ACCEPTED and not verdict_errors,
        "verdict is ACCEPTED with all checks passing"
        + (f" (validate: {verdict_errors})" if verdict_errors else "")))
    checks.append(_check(
        "verdict:claim_id", verdict.claim_id == prop.get("id"),
        "verdict claim_id is the proposal id"))

    # --- receipt binds to exactly this verdict ---
    try:
        receipt = Receipt(
            seq=receipt_d.get("seq"), claim_id=receipt_d.get("claim_id"),
            outcome=receipt_d.get("outcome"),
            verdict_hash=receipt_d.get("verdict_hash"),
            prev_hash=receipt_d.get("prev_hash"),
            recorded_at=receipt_d.get("recorded_at") or "",
            hash=receipt_d.get("hash") or "")
        receipt_hash_ok = receipt.compute_hash() == receipt.hash
    except (TypeError, ValueError) as exc:
        return fail("receipt:shape", f"receipt malformed: {exc}")
    checks.append(_check(
        "receipt:hash", receipt_hash_ok,
        "receipt hash recomputes from its fields"))
    checks.append(_check(
        "receipt:claim",
        receipt.claim_id == prop.get("id")
        and receipt.outcome == verdict.outcome.value,
        "receipt names this proposal and outcome"))
    verdict_hash = verdict.reproducibility_hash()
    binding_ok = receipt.verdict_hash == verdict_hash
    checks.append(_check(
        "receipt:verdict_binding", binding_ok,
        "receipt verdict_hash is the reproducibility hash of the "
        "committed verdict"
        if binding_ok else
        f"receipt verdict_hash {str(receipt.verdict_hash)[:16]}... "
        f"!= committed verdict hash {verdict_hash[:16]}...; the "
        f"receipt does not verifiably commit to this verdict"))

    # --- approval attestation (recorded, not cryptographic) ---
    checks.append(_check(
        "approval:recorded",
        approval.get("human_approved") is True
        and isinstance(approval.get("approved_by"), str)
        and bool(approval["approved_by"].strip()),
        "human approval attested by the operator (attestation, "
        "not identity proof)"))

    failed = [c for c in checks if c["status"] != "pass"]
    if not failed:
        return {"status": "PASS", "checks": checks}
    reconstruction = artifact.get("reconstruction") or {}
    if [c["name"] for c in failed] == ["receipt:verdict_binding"] and \
            reconstruction.get("original_verdict_hash_reproducible") \
            is False:
        return {"status": "PASS_WITH_RECONSTRUCTION_GAP",
                "checks": checks}
    return {"status": "FAIL", "checks": checks}


def load_cycle_artifact(path: str | Path) -> dict:
    return strict_json(Path(path).read_bytes())
