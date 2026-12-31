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

Approval strengths are labelled in the artifact as
``approval_kind`` (``legacy-attestation`` vs ``identity-signed``)
plus ``approval_anchoring`` (``legacy-attestation`` /
``identity-anchored`` / ``identity-unanchored``): a signed approval
verified against a registry nobody pinned is identity-unanchored,
because the registry file's genesis is then asserted, not trusted
(audit eca06e3 N1). Applying on an unanchored signed approval is
refused unless the operator explicitly passes
``accept_unanchored_identity=True``; verifying one earns
``PASS-UNANCHORED`` (CLI exit 3), never plain PASS. A legacy
boolean approval earns ``PASS-LEGACY`` (exit 3), never plain PASS
either. Plain PASS is reserved for a signed approval verified
against a pinned registry.
The legacy path records a boolean
attestation by the operator who ran apply: whoever can write the
artifact can write ``human_approved: true``, and the artifact says
so. The phase-2 path (identity.py) carries a signed approval: an
Ed25519 signature by a registered human identity (or a scoped
delegate) over the proposal id + proposed content hash, with nonce
and timestamp, verified against the identity registry at apply
time (nonce consumed in the identity log, so replay is refused)
and re-verifiable from the artifact plus registry afterwards.
What either path closes is the eval/verdict/receipt binding:
forged numbers, a swapped patch, or an invented verdict hash no
longer verify against the committed contents. A signature proves
who approved what, never that the approval was correct.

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
reconstruction block is fully formed (original hash matching the
receipt, rebuilt fields named, reconstruction timestamp after the
receipt, explanatory note), the status is
``PASS_WITH_RECONSTRUCTION_GAP`` -- never a plain PASS, and the CLI
exits 3 for it, never 0. A declaration is not provenance: anyone
can write one, so a forged receipt plus a tidy declaration reaches
at most a non-zero-exit gap status that automation cannot mistake
for a pass. The gap is reported, not papered over.

Applying through ``apply_and_record_cycle`` pre-validates the
artifact target (safe proposal id, real ``cycles/`` directory, no
symlinked or pre-existing artifact file) *before* anything is
applied, and rolls the skill, registry, and ledger back if the
artifact write still fails afterwards: through this API there is
no applied cycle without its artifact. ``apply_proposal`` in
``self_improve`` remains a lower-level public API that applies
without emitting an artifact; the mandatory-artifact guarantee
covers the ``apply_and_record_cycle`` path only.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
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
SIGNED_APPROVAL_NOTE = (
    "Approval is an Ed25519 signature by a registered identity "
    "over the proposal id + proposed content hash, verified against "
    "the identity registry at apply time with its nonce consumed "
    "there. It proves which key approved this exact patch; it "
    "cannot prove the approval was correct or informed.")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_TOP_LEVEL_FIELDS = {"format", "version", "proposal", "eval",
                     "verdict", "receipt", "approval", "reconstruction"}
_RECONSTRUCTION_FIELDS = {"original_verdict_hash",
                          "original_verdict_hash_reproducible",
                          "reconstructed_fields", "reconstructed_at",
                          "note"}


def _parse_iso(value) -> datetime | None:
    """Parse an ISO-8601 timestamp; naive or malformed is refused.

    Shape check only: a parseable timestamp proves nothing about
    when anything actually happened."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def build_cycle_artifact(proposal: SkillPatchProposal, verdict: Verdict,
                         receipt: Receipt, *, approved_by: str,
                         approved_at: str | None = None,
                         reconstruction: dict | None = None,
                         signed_approval: dict | None = None,
                         approval_anchoring: str | None = None) -> dict:
    """Assemble the committable record of one applied cycle.

    approval_anchoring records how the approval was anchored at
    apply time. It defaults to the weakest honest label for the
    kind ("legacy-attestation", or "identity-unanchored" for a
    signed approval): claiming "identity-anchored" requires the
    caller to have actually pinned the registry, which
    apply_and_record_cycle computes from the pins in force."""
    if proposal.eval_report is None or proposal.eval_evidence is None:
        raise ValueError("cycle artifact needs the eval report + evidence")
    if approval_anchoring is None:
        approval_anchoring = ("identity-unanchored" if signed_approval
                              else "legacy-attestation")
    if approval_anchoring not in ("legacy-attestation",
                                  "identity-anchored",
                                  "identity-unanchored"):
        raise ValueError(
            f"unknown approval_anchoring: {approval_anchoring!r}")
    if signed_approval is None and \
            approval_anchoring != "legacy-attestation":
        raise ValueError(
            "unsigned approval cannot claim identity anchoring")
    if signed_approval is not None and \
            approval_anchoring == "legacy-attestation":
        raise ValueError(
            "signed approval cannot claim legacy anchoring")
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
            "approval_kind": "identity-signed" if signed_approval
                    else "legacy-attestation",
            "approval_anchoring": approval_anchoring,
            "approved_by": approved_by,
            "approved_at": approved_at or now_iso(),
            "note": SIGNED_APPROVAL_NOTE if signed_approval
                    else APPROVAL_NOTE,
        },
    }
    if signed_approval is not None:
        artifact["approval"]["signed_approval"] = signed_approval
        artifact["approval"]["approver_fingerprint"] = \
            signed_approval.get("fingerprint")
    if reconstruction is not None:
        artifact["reconstruction"] = reconstruction
    return artifact


def _artifact_target(registry: SkillRegistry,
                     proposal_id) -> Path:
    """Validate (and if needed create) the artifact destination.

    Everything that can refuse emission is checked here, before any
    apply: the proposal id as a filename (no separators, traversal,
    or leading dot), ``cycles/`` as a real directory (created when
    absent, refused when a symlink or a non-directory), and the
    artifact file itself (refused when symlinked, and refused when
    it already exists -- an artifact is never silently overwritten;
    a second cycle needs a new proposal id)."""
    if not isinstance(proposal_id, str) or \
            not _ID_RE.match(proposal_id) or ".." in proposal_id:
        raise ValueError(f"proposal id is not a safe filename: "
                         f"{proposal_id!r}")
    cycles = registry.root / "cycles"
    if cycles.is_symlink():
        raise ValueError("cycles/ must not be a symlink")
    if cycles.exists() and not cycles.is_dir():
        raise ValueError("cycles/ exists and is not a directory")
    cycles.mkdir(exist_ok=True)
    if cycles.is_symlink() or not cycles.is_dir():
        raise ValueError("cycles/ must be a real directory")
    path = cycles / f"{proposal_id}.json"
    if path.is_symlink():
        raise ValueError(f"cycle artifact must not be a symlink: {path}")
    if path.exists():
        raise ValueError(
            f"cycle artifact already exists, refusing to overwrite: "
            f"{path}")
    return path


def write_cycle_artifact(registry: SkillRegistry,
                         proposal: SkillPatchProposal, verdict: Verdict,
                         receipt: Receipt, *, base_content: str,
                         approved_by: str,
                         approved_at: str | None = None,
                         reconstruction: dict | None = None,
                         signed_approval: dict | None = None,
                         approval_anchoring: str | None = None) -> Path:
    """Write skills/cycles/<proposal-id>.json next to the registry."""
    path = _artifact_target(registry, proposal.id)
    artifact = build_cycle_artifact(
        proposal, verdict, receipt, approved_by=approved_by,
        approved_at=approved_at, reconstruction=reconstruction,
        signed_approval=signed_approval,
        approval_anchoring=approval_anchoring)
    artifact["proposal"]["base_content"] = base_content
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
                           signed_approval: dict | None = None,
                           identity_registry=None,
                           approver_keypair=None,
                           expected_registry_anchor=None,
                           expected_genesis_fingerprint: str | None = None,
                           accept_unanchored_identity: bool = False,
                           ) -> tuple[Receipt, Path]:
    """Apply an approved proposal and emit its cycle artifact.

    Audit M2: emission is pre-validated *before* apply (artifact
    target, approval fields, eval evidence presence, base content),
    so an unsafe proposal id or a planted ``cycles/`` symlink
    refuses with nothing applied. If the artifact write still fails
    after apply, skill file, registry entry/file, and ledger are
    rolled back to the pre-apply snapshot and the exception
    propagates: through this API there is no applied cycle without
    its artifact, and no silent half-state. Base content is
    captured before apply overwrites it; without it the artifact
    could not be re-scored by a verifier.

    Audit eca06e3 N1: a signed approval verified against an
    UNPINNED identity registry is refused by default -- whoever
    wrote that registry file chose its genesis, so its grants are
    asserted, not trusted. Pin the registry (constructor pins or
    expected_registry_anchor / expected_genesis_fingerprint), or
    explicitly pass accept_unanchored_identity=True; the artifact
    then records approval_anchoring="identity-unanchored"."""
    if type(accept_unanchored_identity) is not bool:
        raise ValueError(
            "accept_unanchored_identity must be a bool")
    entry = registry.get(proposal.skill_name)
    if entry is None:
        raise ValueError(f"unknown skill: {proposal.skill_name}")
    approval_anchoring = "legacy-attestation"
    if signed_approval is not None:
        # Phase-2 strong path: verify the signature, granted
        # scope/human-rooted authority, expiry, revocation, and
        # nonce freshness BEFORE apply; the nonce is consumed only
        # after apply succeeds (below), so a failed apply does not
        # burn the approval. Consumption records an authenticated
        # nonce_use signed by the approver key, hence
        # approver_keypair is required. A verified signed approval
        # replaces the boolean attestation.
        if identity_registry is None:
            raise ValueError(
                "signed_approval needs an identity_registry to "
                "verify against")
        if approver_keypair is None:
            raise ValueError(
                "signed_approval needs approver_keypair to record "
                "the authenticated nonce consumption")
        identity_registry.check_expected()
        if expected_registry_anchor is not None or \
                expected_genesis_fingerprint is not None:
            identity_registry.check_expected(
                expected_anchor=expected_registry_anchor,
                expected_genesis_fingerprint=
                expected_genesis_fingerprint)
        approval_anchoring = identity_registry.anchoring_label(
            expected_anchor=expected_registry_anchor,
            expected_genesis_fingerprint=
            expected_genesis_fingerprint)
        if approval_anchoring == "identity-unanchored" and \
                not accept_unanchored_identity:
            raise ValueError(
                "signed approval against an unpinned identity "
                "registry refused: pin the genesis fingerprint "
                "or a registry anchor, or pass "
                "accept_unanchored_identity=True to apply under "
                "an identity-unanchored label")
        from .identity import CTX_APPROVAL
        identity_registry.verify_signed_payload(
            signed_approval, expected_context=CTX_APPROVAL,
            expected_fields={
                "proposal_id": proposal.id,
                "proposed_sha256": sha256_hex(
                    proposal.proposed_content)},
            scope="skill_apply")
        human_approved = True
        if approved_by == "operator":
            approved_by = signed_approval["identity_id"]
        if approved_at is None:
            approved_at = signed_approval["timestamp"]
    # --- pre-validate everything artifact emission needs ---
    _artifact_target(registry, proposal.id)
    if not isinstance(approved_by, str) or not approved_by.strip():
        raise ValueError("approved_by must be a non-empty string")
    if approved_at is not None and _parse_iso(approved_at) is None:
        raise ValueError(
            f"approved_at is not an ISO timestamp: {approved_at!r}")
    if proposal.eval_report is None or proposal.eval_evidence is None:
        raise ValueError("cycle artifact needs the eval report + evidence")
    base_bytes = registry.skill_bytes(entry)
    base_content = base_bytes.decode("utf-8")
    if sha256_hex(base_bytes) != proposal.base_sha256:
        raise ValueError(
            "base hash drift: skill changed since the proposal was "
            "evaluated; re-propose against the current version")
    # --- snapshot for rollback if emission fails after apply ---
    old_version, old_sha = entry.version, entry.sha256
    old_registry_bytes = registry.registry_path.read_bytes()
    receipts_before = len(getattr(ledger, "receipts", []))
    skill_path = registry._guarded_path(entry)
    receipt = apply_proposal(registry, proposal, verdict, ledger,
                             human_approved=human_approved,
                             recorded_at=recorded_at)
    try:
        if signed_approval is not None:
            from .identity import CTX_APPROVAL
            identity_registry.verify_signed_payload(
                signed_approval, expected_context=CTX_APPROVAL,
                expected_fields={
                    "proposal_id": proposal.id,
                    "proposed_sha256": sha256_hex(
                        proposal.proposed_content)},
                scope="skill_apply", consume_nonce=True,
                nonce_signer_keypair=approver_keypair)
        path = write_cycle_artifact(
            registry, proposal, verdict, receipt,
            base_content=base_content, approved_by=approved_by,
            approved_at=approved_at, signed_approval=signed_approval,
            approval_anchoring=approval_anchoring)
    except BaseException:
        receipts = getattr(ledger, "receipts", None)
        if receipts is not None:
            del receipts[receipts_before:]
        provenance = getattr(ledger, "_provenance", None)
        if provenance is not None:
            del provenance[receipts_before:]
        entry.version, entry.sha256 = old_version, old_sha
        for target, data in ((skill_path, base_bytes),
                             (registry.registry_path,
                              old_registry_bytes)):
            try:
                _atomic_write(target, data)
            except Exception:
                pass  # best effort; original failure propagates
        raise
    return receipt, path


def _check(name: str, ok: bool, detail: str,
           status: str | None = None) -> dict:
    return {"name": name,
            "status": status or ("pass" if ok else "fail"),
            "detail": detail}


def verify_cycle_artifact(artifact, registry: SkillRegistry | None = None,
                          identity_registry=None, *,
                          expected_registry_anchor=None,
                          expected_genesis_fingerprint: str | None = None
                          ) -> dict:
    """Recompute a cycle artifact from its committed contents.

    Returns {"status": ..., "approval_anchoring": ...,
    "checks": [{name, status, detail}]}. Plain PASS is reserved
    for a signed approval verified against a PINNED identity
    registry. Weaker approvals keep their label in the status:
    signed-but-unpinned registry -> PASS-UNANCHORED, legacy
    boolean attestation -> PASS-LEGACY, signed approval with no
    registry supplied -> UNVERIFIED (check status "unverified").
    PASS_WITH_RECONSTRUCTION_GAP stands when the only failure is
    the declared receipt-binding gap; the approval checks still
    name its strength. Never raises on malformed input: malformed
    is a FAIL with the reason named."""
    checks: list[dict] = []
    approval_strength: str | None = None

    def fail(name: str, detail: str) -> dict:
        checks.append(_check(name, False, detail))
        return {"status": "FAIL",
                "approval_anchoring": approval_strength,
                "checks": checks}

    if not isinstance(artifact, dict):
        return fail("artifact:format", "artifact is not a JSON object")
    if artifact.get("format") != ARTIFACT_FORMAT or \
            type(artifact.get("version")) is not int or \
            artifact.get("version") != ARTIFACT_VERSION:
        return fail("artifact:format",
                    f"unknown format/version: {artifact.get('format')!r} "
                    f"v{artifact.get('version')!r}")
    checks.append(_check("artifact:format", True,
                         f"{ARTIFACT_FORMAT} v{ARTIFACT_VERSION}"))
    extra_fields = sorted(set(artifact) - _TOP_LEVEL_FIELDS)
    checks.append(_check(
        "artifact:fields", not extra_fields,
        "no unrecognised top-level fields"
        if not extra_fields else
        f"unrecognised top-level fields: {extra_fields}"))

    def _sub(name: str) -> dict:
        value = artifact.get(name)
        return value if isinstance(value, dict) else {}

    prop = _sub("proposal")
    ev = _sub("eval")
    report = ev.get("report") if isinstance(ev.get("report"), dict) \
        else {}
    verdict_d = _sub("verdict")
    receipt_d = _sub("receipt")
    approval = _sub("approval")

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
    seq = receipt_d.get("seq")
    shape_ok = (
        type(seq) is int and seq > 0
        and isinstance(receipt_d.get("prev_hash"), str)
        and bool(_SHA256_RE.match(receipt_d["prev_hash"]))
        and isinstance(receipt_d.get("verdict_hash"), str)
        and bool(_SHA256_RE.match(receipt_d["verdict_hash"]))
        and isinstance(receipt_d.get("hash"), str)
        and bool(_SHA256_RE.match(receipt_d["hash"])))
    checks.append(_check(
        "receipt:shape", shape_ok,
        "seq is a positive int; prev/verdict/receipt hashes are "
        "sha256-shaped (genesis prev_hash is the zero hash)"))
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

    # --- approval: legacy attestation, or signed when present.
    # Strength is tracked explicitly: plain PASS requires a
    # signed approval verified against a pinned registry (N1);
    # legacy and unanchored approvals keep their label in the
    # overall status (M5), never composing into plain PASS. ---
    signed_approval = approval.get("signed_approval")
    approval_kind = approval.get("approval_kind")
    recorded_anchoring = approval.get("approval_anchoring")
    kind_ok = approval_kind is None or approval_kind == (
        "identity-signed" if signed_approval is not None
        else "legacy-attestation")
    anchoring_ok = recorded_anchoring is None or (
        recorded_anchoring in ("identity-anchored",
                               "identity-unanchored")
        if signed_approval is not None
        else recorded_anchoring == "legacy-attestation")
    checks.append(_check(
        "approval:recorded",
        approval.get("human_approved") is True
        and isinstance(approval.get("approved_by"), str)
        and bool(approval["approved_by"].strip()) and kind_ok
        and anchoring_ok,
        "approval_kind: identity-signed; human approval signed by "
        "a registered identity (see approval:signature); "
        f"approval_anchoring recorded at apply: "
        f"{recorded_anchoring or 'not recorded (pre-anchoring artifact)'}"
        if signed_approval is not None else
        "approval_kind: legacy-attestation; boolean human approval "
        "attested by the operator (legacy attestation, not "
        "identity proof)"))
    if signed_approval is None:
        approval_strength = "legacy-attestation"
        checks.append(_check(
            "approval:anchoring", False,
            "LEGACY: approval is a boolean operator attestation, "
            "not an identity signature; overall status is "
            "PASS-LEGACY at best, never plain PASS",
            status="legacy"))
    else:
        from .identity import CTX_APPROVAL
        binding_ok = isinstance(signed_approval, dict) and \
            signed_approval.get("context") == CTX_APPROVAL and \
            signed_approval.get("fields") == {
                "proposal_id": prop.get("id"),
                "proposed_sha256": prop.get("proposed_sha256")} and \
            approval.get("approver_fingerprint") == \
            signed_approval.get("fingerprint")
        if not binding_ok:
            approval_strength = "unverified"
            checks.append(_check(
                "approval:signature", False,
                "signed approval does not commit to this proposal "
                "id + proposed content hash"))
        elif identity_registry is None:
            # An unchecked signature earns nothing: distinct
            # unverified check + overall UNVERIFIED, never PASS.
            approval_strength = "unverified"
            checks.append(_check(
                "approval:signature", False,
                "signed approval present but NOT verified: "
                "cryptographic verification needs the identity "
                "registry (not supplied)",
                status="unverified"))
            checks.append(_check(
                "approval:anchoring", False,
                "UNVERIFIED: no identity registry supplied, so "
                "neither the signature nor its anchoring can be "
                "checked",
                status="unverified"))
        else:
            try:
                identity_registry.check_expected()
                if expected_registry_anchor is not None or \
                        expected_genesis_fingerprint is not None:
                    identity_registry.check_expected(
                        expected_anchor=expected_registry_anchor,
                        expected_genesis_fingerprint=
                        expected_genesis_fingerprint)
                identity_registry.verify_signed_payload(
                    signed_approval, expected_context=CTX_APPROVAL,
                    expected_fields={
                        "proposal_id": prop.get("id"),
                        "proposed_sha256": prop.get("proposed_sha256")},
                    scope="skill_apply", historical=True,
                    recorded_nonce_ok=True)
                checks.append(_check(
                    "approval:signature", True,
                    "approval signature verifies against the "
                    "identity registry; authenticated nonce_use "
                    "recorded there for this exact payload; "
                    "authorization evaluated at the "
                    "signer-asserted signing timestamp"))
                approval_strength = \
                    identity_registry.anchoring_label(
                        expected_anchor=expected_registry_anchor,
                        expected_genesis_fingerprint=
                        expected_genesis_fingerprint)
                if approval_strength == "identity-anchored":
                    checks.append(_check(
                        "approval:anchoring", True,
                        "identity-anchored: registry genesis/anchor "
                        "pinned by the verifier, so the granting "
                        "registry is the one the verifier trusts"))
                else:
                    checks.append(_check(
                        "approval:anchoring", False,
                        "UNANCHORED: signature verifies against "
                        "the supplied registry, but nobody pinned "
                        "its genesis/anchor, so a substituted "
                        "registry would verify identically; "
                        "overall status is PASS-UNANCHORED at "
                        "best. Pin --genesis-fingerprint/--anchor "
                        "for plain PASS",
                        status="unanchored"))
            except ValueError as exc:
                approval_strength = "unverified"
                checks.append(_check(
                    "approval:signature", False,
                    f"approval signature does not verify: {exc}"))

    # --- timestamps: shape only, never provenance ---
    reconstruction = artifact.get("reconstruction")
    bad_timestamps = [
        name for name, value in (
            ("proposal.created_at", prop.get("created_at")),
            ("eval.evidence_captured_at",
             ev.get("evidence_captured_at")),
            ("verdict.decided_at", verdict_d.get("decided_at")),
            ("receipt.recorded_at", receipt_d.get("recorded_at")),
        ) if _parse_iso(value) is None]
    approved_at = approval.get("approved_at")
    if approved_at is None:
        # A missing approval time is only honest when the artifact
        # declares itself reconstructed; otherwise it is a hole.
        if not isinstance(reconstruction, dict):
            bad_timestamps.append(
                "approval.approved_at (null without reconstruction)")
    elif _parse_iso(approved_at) is None:
        bad_timestamps.append("approval.approved_at")
    checks.append(_check(
        "timestamps:iso", not bad_timestamps,
        "all timestamps ISO-parseable (shape check, not provenance)"
        if not bad_timestamps else
        f"unparseable/missing timestamps: {bad_timestamps}"))

    # --- reconstruction declaration: fully formed or it earns
    # nothing. A declaration is not provenance (anyone can write
    # one); it only ever downgrades FAIL to a gap status the CLI
    # exits non-zero for. ---
    reconstruction_valid = False
    if reconstruction is not None:
        errors = _reconstruction_errors(reconstruction, receipt_d)
        reconstruction_valid = not errors
        checks.append(_check(
            "reconstruction:declaration", reconstruction_valid,
            "reconstruction block fully formed: original hash "
            "matches receipt, rebuilt fields named, reconstructed "
            "after the receipt, gap explained"
            if reconstruction_valid else
            f"reconstruction declaration invalid: {errors}"))

    failed = [c for c in checks if c["status"] == "fail"]
    unverified = [c for c in checks if c["status"] == "unverified"]
    gap_only = [c["name"] for c in failed] == \
        ["receipt:verdict_binding"] and reconstruction_valid
    if unverified and (not failed or gap_only):
        # Only an unchecked signature (plus at most the declared
        # reconstruction gap) stands between this and PASS: that
        # is UNVERIFIED, explicitly not a PASS-family result.
        return {"status": "UNVERIFIED",
                "approval_anchoring": approval_strength,
                "checks": checks}
    if gap_only:
        # The gap status already exits non-zero; the approval
        # checks above still name legacy/unanchored strength.
        return {"status": "PASS_WITH_RECONSTRUCTION_GAP",
                "approval_anchoring": approval_strength,
                "checks": checks}
    if failed:
        return {"status": "FAIL",
                "approval_anchoring": approval_strength,
                "checks": checks}
    # Everything recomputes. The status still states the approval
    # strength: plain PASS only for identity-anchored.
    status = {"identity-anchored": "PASS",
              "identity-unanchored": "PASS-UNANCHORED",
              "legacy-attestation": "PASS-LEGACY"}.get(
                  approval_strength, "UNVERIFIED")
    return {"status": status,
            "approval_anchoring": approval_strength,
            "checks": checks}


def _reconstruction_errors(reconstruction, receipt_d: dict) -> list[str]:
    """Validate a reconstruction declaration against the receipt.

    Every field is required and checked: a bare
    ``{"original_verdict_hash_reproducible": false}`` -- the audit
    M1 forgery -- earns nothing."""
    if not isinstance(reconstruction, dict):
        return ["reconstruction is not an object"]
    errors = []
    extra = sorted(set(reconstruction) - _RECONSTRUCTION_FIELDS)
    if extra:
        errors.append(f"unrecognised fields: {extra}")
    missing = sorted(_RECONSTRUCTION_FIELDS - set(reconstruction))
    if missing:
        errors.append(f"missing fields: {missing}")
    original = reconstruction.get("original_verdict_hash")
    if not isinstance(original, str) or \
            not _SHA256_RE.match(original):
        errors.append("original_verdict_hash is not sha256-shaped")
    elif original != receipt_d.get("verdict_hash"):
        errors.append(
            "original_verdict_hash does not equal the receipt's "
            "verdict_hash")
    if reconstruction.get("original_verdict_hash_reproducible") \
            is not False:
        errors.append(
            "original_verdict_hash_reproducible must be exactly "
            "false (bool)")
    fields = reconstruction.get("reconstructed_fields")
    if not isinstance(fields, list) or not fields or any(
            not isinstance(f, str) or not f.strip() for f in fields) \
            or len(set(fields)) != len(fields):
        errors.append(
            "reconstructed_fields must be a non-empty list of "
            "unique field names")
    reconstructed_at = _parse_iso(
        reconstruction.get("reconstructed_at"))
    recorded_at = _parse_iso(receipt_d.get("recorded_at"))
    if reconstructed_at is None:
        errors.append("reconstructed_at is not an ISO timestamp")
    elif recorded_at is not None and reconstructed_at <= recorded_at:
        errors.append(
            "reconstructed_at is not after the receipt recorded_at "
            "(timeline incoherent)")
    note = reconstruction.get("note")
    if not isinstance(note, str) or not note.strip():
        errors.append("note must explain the gap")
    return errors


def load_cycle_artifact(path: str | Path) -> dict:
    return strict_json(Path(path).read_bytes())
