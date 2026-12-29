"""Self-improvement loop: a skill patch is a claim, judged by the gate.

An agent that wants to change its own skills does not get a shortcut.
It files a SkillPatchProposal; the proposal becomes a Claim in the
evidence runtime; the evidence is an eval report (metric before vs
after, hashed as an EvidenceRef); the fail-closed gate decides.
Missing eval -> NEEDS_EVIDENCE. Regression, base-hash drift, or
tampered evidence -> REJECTED. Improvement with all checks passing
-> ACCEPTED, and even then applying requires explicit human approval:
there is no auto-apply path, because skills are instructions the
agent will follow and are therefore treated like code. No LLM
anywhere in the verdict path.
"""
from __future__ import annotations

import json
import math
import os
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .gate import DEFAULT_CLAIM_TYPES, evaluate
from .ledger import ReceiptLedger
from .schema import (Action, Check, Claim, EvidenceRef, Outcome, Receipt,
                     Verdict, canonical, now_iso, sha256_hex)

CLAIM_TYPE = "skill_improvement"
EVAL_KIND = "eval_report"
MIN_EVAL_N = 5  # an eval on fewer samples proves nothing


@dataclass
class SkillEntry:
    name: str
    version: str
    path: str                # relative to the skills root
    sha256: str              # of the SKILL.md bytes
    provenance: str = "own"  # own | curated | external
    status: str = "active"

    def to_dict(self) -> dict:
        return {"name": self.name, "version": self.version,
                "path": self.path, "sha256": self.sha256,
                "provenance": self.provenance, "status": self.status}


class SkillRegistry:
    """skills/registry.json plus hash verification of every SKILL.md.

    Every path that reaches the filesystem goes through one guard:
    entry.path must be relative, contain no ".." components, resolve
    inside the resolved skills root, and no component under the root
    (parent dirs or the file itself) may be a symlink. Duplicate
    skill names or paths in the registry are an error, never a
    silent shadow. The guard runs at load and again at every
    read/write, so a forged entry object cannot escape either.
    """

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.entries: dict[str, SkillEntry] = {}
        self.load()

    @property
    def registry_path(self) -> Path:
        return self.root / "registry.json"

    def _guarded_path(self, entry: SkillEntry) -> Path:
        """Resolve entry.path inside the root or raise ValueError."""
        raw = entry.path
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError(f"skill path must be a non-empty string: "
                             f"{raw!r}")
        pure = PurePosixPath(raw.replace("\\", "/"))
        if pure.is_absolute() or Path(raw).is_absolute():
            raise ValueError(f"skill path must be relative: {raw!r}")
        if any(part in ("..", "") for part in pure.parts):
            raise ValueError(f"skill path escapes skills root: {raw!r}")
        root_resolved = self.root.resolve()
        candidate = self.root.joinpath(*pure.parts)
        # No symlink components under the root, dirs or file.
        current = self.root
        for part in pure.parts:
            current = current / part
            if current.is_symlink():
                raise ValueError(
                    f"skill path traverses a symlink: {raw!r}")
        resolved = candidate.resolve()
        if not resolved.is_relative_to(root_resolved):
            raise ValueError(f"skill path escapes skills root: {raw!r}")
        return candidate

    def _guard_registry_file(self) -> None:
        if self.registry_path.is_symlink():
            raise ValueError("registry.json must not be a symlink")

    def load(self) -> None:
        self._guard_registry_file()
        data = json.loads(self.registry_path.read_text(encoding="utf-8"))
        entries: dict[str, SkillEntry] = {}
        seen_paths: dict[Path, str] = {}
        for raw_entry in data["skills"]:
            try:
                entry = SkillEntry(**raw_entry)
            except TypeError as exc:
                raise ValueError(f"malformed registry entry: {exc}") from exc
            if entry.name in entries:
                raise ValueError(
                    f"duplicate skill name in registry: {entry.name}")
            resolved = self._guarded_path(entry).resolve()
            if resolved in seen_paths:
                raise ValueError(
                    f"duplicate skill path in registry: {entry.path} "
                    f"({seen_paths[resolved]} and {entry.name})")
            entries[entry.name] = entry
            seen_paths[resolved] = entry.name
        self.entries = entries

    def save(self) -> None:
        self._guard_registry_file()
        data = {"skills": [self.entries[k].to_dict()
                           for k in sorted(self.entries)]}
        tmp = self.registry_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data, indent=2) + "\n",
                       encoding="utf-8")
        os.replace(tmp, self.registry_path)

    def get(self, name: str) -> SkillEntry | None:
        return self.entries.get(name)

    def skill_bytes(self, entry: SkillEntry) -> bytes:
        return self._guarded_path(entry).read_bytes()

    def verify_entry(self, entry: SkillEntry) -> str | None:
        """None if the file matches its registered hash, else the error."""
        try:
            path = self._guarded_path(entry)
        except ValueError as exc:
            return str(exc)
        if not path.is_file():
            return f"skill file missing: {entry.path}"
        if sha256_hex(path.read_bytes()) != entry.sha256:
            return (f"skill file hash does not match registry "
                    f"(tampered or unregistered edit): {entry.name}")
        return None

    def verify(self) -> list[str]:
        return [err for e in self.entries.values()
                if (err := self.verify_entry(e))]


def make_eval_evidence(eval_report: dict, *, evidence_id: str,
                       source: str = "eval:local",
                       captured_at: str | None = None,
                       ) -> tuple[EvidenceRef, bytes]:
    """Hash an eval report {metric, before, after, higher_is_better, n}
    into an EvidenceRef plus the canonical bytes to re-hash against."""
    data = canonical(eval_report).encode("utf-8")
    ref = EvidenceRef.from_bytes(
        id=evidence_id, kind=EVAL_KIND, source=source, data=data,
        captured_at=captured_at, metadata={"metric": eval_report.get("metric")})
    return ref, data


def make_bound_eval_report(*, skill_name: str, base_sha256: str,
                           proposed_sha256: str, metric: str,
                           before: float, after: float,
                           higher_is_better: bool, n: int) -> dict:
    """An eval report committed to exactly one patch: this skill,
    this base, this proposed content. An eval that does not name
    what it evaluated proves nothing about a different patch."""
    return {"skill_name": skill_name, "base_sha256": base_sha256,
            "proposed_sha256": proposed_sha256, "metric": metric,
            "before": before, "after": after,
            "higher_is_better": higher_is_better, "n": n}


@dataclass
class SkillPatchProposal:
    id: str
    skill_name: str
    base_version: str
    base_sha256: str
    proposed_content: str
    rationale: str
    diff_summary: str = ""
    eval_report: dict | None = None
    eval_evidence: EvidenceRef | None = None
    eval_data: bytes | None = field(default=None, repr=False)
    actor: str = "super-zyel"
    created_at: str = field(default_factory=now_iso)

    def to_claim(self) -> Claim:
        evidence = [self.eval_evidence] if self.eval_evidence else []
        return Claim(
            id=self.id,
            action=Action(id=f"ACT-{self.id}", actor=self.actor,
                          kind="skill_patch",
                          description=self.diff_summary or self.rationale,
                          metadata={"skill": self.skill_name,
                                    "base_version": self.base_version,
                                    "base_sha256": self.base_sha256,
                                    "proposed_sha256": sha256_hex(
                                        self.proposed_content)}),
            claim_type=CLAIM_TYPE,
            statement=(f"skill {self.skill_name} improves: "
                       f"{self.rationale}"),
            required_evidence=(EVAL_KIND,),
            evidence=evidence, created_at=self.created_at)


def _eval_check(proposal: SkillPatchProposal) -> Check:
    # The report that counts is the one inside the hashed evidence
    # bytes, never the caller-supplied dict: a proposal may not claim
    # improvement in eval_report while hashing a different report as
    # its evidence. Parse eval_data, verify it against the EvidenceRef
    # commitment, and require any attached dict to match it exactly.
    if proposal.eval_evidence is None or proposal.eval_data is None:
        return Check("eval:improvement", "missing",
                     "no eval evidence attached")
    if sha256_hex(proposal.eval_data) != proposal.eval_evidence.sha256:
        return Check("eval:improvement", "fail",
                     "eval evidence bytes do not match their hash "
                     "commitment")
    try:
        report = json.loads(proposal.eval_data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return Check("eval:improvement", "fail",
                     "eval evidence is not valid JSON")
    if not isinstance(report, dict) or (
            canonical(report).encode("utf-8") != proposal.eval_data):
        return Check("eval:improvement", "fail",
                     "eval evidence is not the canonical eval report")
    if proposal.eval_report is not None and proposal.eval_report != report:
        return Check("eval:improvement", "fail",
                     "eval_report does not match the hashed eval "
                     "evidence; the hashed report is the only one "
                     "that counts")
    # The eval must commit to this exact patch (skill, base,
    # proposed content); an improving eval for anything else is
    # not evidence for this proposal.
    bound = {"skill_name": proposal.skill_name,
             "base_sha256": proposal.base_sha256,
             "proposed_sha256": sha256_hex(proposal.proposed_content)}
    for key, expected in bound.items():
        if report.get(key) != expected:
            return Check("eval:improvement", "fail",
                         f"eval report is not bound to this proposal: "
                         f"{key}={report.get(key)!r}, expected "
                         f"{expected!r}")
    try:
        before_raw, after_raw = report["before"], report["after"]
        n_raw, higher, metric = (report["n"],
                                 report["higher_is_better"],
                                 report["metric"])
        if (isinstance(before_raw, bool)
                or isinstance(after_raw, bool)
                or not isinstance(before_raw, (int, float))
                or not isinstance(after_raw, (int, float))
                or isinstance(n_raw, bool)
                or not isinstance(n_raw, int)
                or not isinstance(higher, bool)
                or not isinstance(metric, str) or not metric.strip()):
            raise ValueError("bad types")
        before, after, n = float(before_raw), float(after_raw), n_raw
    except (KeyError, TypeError, ValueError):
        return Check("eval:improvement", "fail",
                     "eval report malformed: needs metric, before, "
                     "after, higher_is_better, n")
    if not (math.isfinite(before) and math.isfinite(after)):
        return Check("eval:improvement", "fail",
                     "eval before/after must be finite numbers")
    if n < MIN_EVAL_N:
        return Check("eval:improvement", "fail",
                     f"eval sample size n={n} proves nothing "
                     f"(minimum {MIN_EVAL_N})")
    improved = after > before if higher else after < before
    if not improved:
        return Check("eval:improvement", "fail",
                     f"{metric} did not improve: {before} -> {after} "
                     f"(n={n}, higher_is_better={higher})")
    return Check("eval:improvement", "pass",
                 f"{metric} improved {before} -> {after} (n={n})")


def evaluate_proposal(registry: SkillRegistry,
                      proposal: SkillPatchProposal,
                      decided_at: str | None = None) -> Verdict:
    """Judge a skill patch through the same fail-closed gate.

    ACCEPTED means "the evidence supports this patch". It does not
    mean "applied": apply_proposal still requires human approval.
    """
    checks: list[Check] = []
    entry = registry.get(proposal.skill_name)
    if entry is None:
        checks.append(Check("skill:registered", "fail",
                            f"unknown skill: {proposal.skill_name}"))
    else:
        checks.append(Check("skill:registered", "pass",
                            f"{entry.name} v{entry.version} "
                            f"({entry.provenance})"))
        err = registry.verify_entry(entry)
        checks.append(Check(
            "skill:registry_hash", "fail" if err else "pass",
            err or "SKILL.md matches registered hash"))
        if (proposal.base_version != entry.version
                or proposal.base_sha256 != entry.sha256):
            checks.append(Check(
                "skill:base", "fail",
                f"proposal base v{proposal.base_version}/"
                f"{proposal.base_sha256[:12]}... does not match "
                f"registry v{entry.version}/{entry.sha256[:12]}... "
                f"(base drift)"))
        else:
            checks.append(Check("skill:base", "pass",
                                "proposal is based on the current "
                                "registered version"))
        if not isinstance(proposal.proposed_content, str) or \
                not proposal.proposed_content.strip():
            checks.append(Check("skill:change", "fail",
                                "proposed content is empty"))
        elif sha256_hex(proposal.proposed_content) == entry.sha256:
            checks.append(Check("skill:change", "fail",
                                "proposed content is identical to "
                                "the current skill; nothing to improve"))
        else:
            checks.append(Check("skill:change", "pass",
                                "proposed content differs from base"))
    checks.append(_eval_check(proposal))

    claim = proposal.to_claim()
    evidence_data = {}
    if proposal.eval_evidence is not None and proposal.eval_data is not None:
        evidence_data[proposal.eval_evidence.id] = proposal.eval_data
    return evaluate(
        claim, evidence_data=evidence_data, extra_checks=checks,
        known_types=DEFAULT_CLAIM_TYPES + (CLAIM_TYPE,),
        decided_at=decided_at)


def _bump_patch(version: str) -> str:
    parts = version.split(".")
    if len(parts) == 3 and all(p.isdigit() for p in parts):
        return f"{parts[0]}.{parts[1]}.{int(parts[2]) + 1}"
    return f"{version}.1"


def apply_proposal(registry: SkillRegistry,
                   proposal: SkillPatchProposal,
                   verdict: Verdict,
                   ledger: ReceiptLedger,
                   *, human_approved: bool = False,
                   recorded_at: str | None = None) -> Receipt:
    """Apply an ACCEPTED proposal. The caller-supplied verdict is
    never trusted: the proposal is re-evaluated here through the
    gate, the fresh verdict must be ACCEPTED, and the caller's
    verdict must match it (claim_id, claim_hash, outcome, check
    names+statuses, evidence refs). A forged verdict, or a real
    REJECTED verdict with its outcome flipped, therefore cannot
    apply anything. claim_hash alone authenticates nothing, since
    anyone can compute it from the proposal.

    Refuses, in order, when: human approval is not exactly True,
    either verdict is invalid/mismatched/not ACCEPTED, or the skill
    drifted from the proposal base. Apply is atomic: if the ledger
    append (or any step) fails, the skill file, registry entry and
    registry file are rolled back, so there is never an applied
    skill without a receipt or a receipt without an apply.
    """
    if type(human_approved) is not bool or human_approved is not True:
        raise PermissionError(
            "skill patches are never auto-applied; explicit human "
            "approval (exactly True) is required")
    errors = verdict.validate()
    if errors:
        raise ValueError(f"refusing invalid verdict: {errors}")
    fresh = evaluate_proposal(registry, proposal,
                              decided_at=verdict.decided_at)
    if (verdict.claim_id != fresh.claim_id
            or verdict.claim_hash != fresh.claim_hash
            or verdict.outcome is not fresh.outcome
            or [(c.name, c.status) for c in verdict.checks]
               != [(c.name, c.status) for c in fresh.checks]
            or list(verdict.evidence_refs) != list(fresh.evidence_refs)):
        raise ValueError(
            "caller verdict does not match a fresh evaluation of "
            "this proposal; forged or stale verdicts cannot apply")
    if fresh.outcome is not Outcome.ACCEPTED:
        raise PermissionError(
            f"cannot apply a {fresh.outcome.value} proposal")
    entry = registry.get(proposal.skill_name)
    if entry is None:  # unreachable after ACCEPTED, kept fail-closed
        raise ValueError(f"unknown skill: {proposal.skill_name}")
    path = registry._guarded_path(entry)
    err = registry.verify_entry(entry)
    if err:
        raise ValueError(err)
    if entry.sha256 != proposal.base_sha256:
        raise ValueError(
            "base hash drift: skill changed since the proposal was "
            "evaluated; re-propose against the current version")

    # Snapshot everything the apply touches, for rollback.
    old_bytes = path.read_bytes()
    old_version, old_sha = entry.version, entry.sha256
    old_registry_bytes = registry.registry_path.read_bytes()
    receipts_before = len(getattr(ledger, "receipts", []))
    data = proposal.proposed_content.encode("utf-8")
    try:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(data)
        os.replace(tmp, registry._guarded_path(entry))
        entry.version = _bump_patch(entry.version)
        entry.sha256 = sha256_hex(data)
        registry.save()
        return ledger.append(fresh, recorded_at=recorded_at)
    except BaseException:
        # Roll back: no applied-without-receipt, no receipt-without-apply.
        try:
            receipts = getattr(ledger, "receipts", None)
            if receipts is not None:
                del receipts[receipts_before:]
        except Exception:
            pass
        entry.version, entry.sha256 = old_version, old_sha
        try:
            path.write_bytes(old_bytes)
            registry.registry_path.write_bytes(old_registry_bytes)
        except Exception:
            pass
        raise
