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
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from ._store_lock import atomic_write, store_lock
from .eval_runner import (MAX_CONTENT_CHARS, RUNNER_ID, RUNNER_VERSION,
                          EvalSuiteError, parse_suite, pass_rates,
                          score_suite)
from .gate import DEFAULT_CLAIM_TYPES, evaluate, strict_json
from .ledger import ReceiptLedger
from .schema import (Action, Check, Claim, EvidenceRef, Outcome, Receipt,
                     Verdict, canonical, now_iso, sha256_hex)

CLAIM_TYPE = "skill_improvement"
EVAL_KIND = "eval_report"
MIN_EVAL_N = 5  # an eval on fewer samples proves nothing
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


# Re-exported for existing importers; the implementation lives in
# _store_lock alongside the cross-process store lock every
# whole-file writer must hold across read-modify-write.
_atomic_write = atomic_write


@dataclass
class SkillEntry:
    name: str
    version: str
    path: str                # relative to the skills root
    sha256: str              # of the SKILL.md bytes
    provenance: str = "own"  # own | curated | external
    status: str = "active"
    eval_path: str | None = None    # relative to skills root
    eval_sha256: str | None = None  # hash pin of the eval suite

    def to_dict(self) -> dict:
        data = {"name": self.name, "version": self.version,
                "path": self.path, "sha256": self.sha256,
                "provenance": self.provenance, "status": self.status}
        if self.eval_path is not None:
            data["eval_path"] = self.eval_path
            data["eval_sha256"] = self.eval_sha256
        return data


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
        # Snapshot of entries as last loaded/saved: the merge base
        # that lets save() tell our changes from a concurrent
        # writer's instead of clobbering theirs.
        self._base: dict[str, dict] = {}
        self.load()

    @property
    def registry_path(self) -> Path:
        return self.root / "registry.json"

    def _guarded_path(self, entry: SkillEntry) -> Path:
        return self._guarded_rel_path(entry.path)

    def _guarded_rel_path(self, raw) -> Path:
        """Resolve a registry-relative path inside the root or raise."""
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
        self._adopt_entries(self._read_entries())

    def _adopt_entries(self, new_entries: dict) -> None:
        # Preserve entry object identity for names that already
        # exist: callers (cycle rollback, apply) hold entry refs
        # across a reload and must see refreshed fields on the
        # same object, not a stale orphan.
        adopted = {}
        for name, entry in new_entries.items():
            existing = self.entries.get(name)
            if existing is not None:
                existing.version = entry.version
                existing.path = entry.path
                existing.sha256 = entry.sha256
                existing.provenance = entry.provenance
                existing.status = entry.status
                existing.eval_path = entry.eval_path
                existing.eval_sha256 = entry.eval_sha256
                adopted[name] = existing
            else:
                adopted[name] = entry
        self.entries = adopted
        self._base = {name: entry.to_dict()
                      for name, entry in adopted.items()}

    def _read_entries(self) -> dict[str, SkillEntry]:
        self._guard_registry_file()
        try:
            data = strict_json(self.registry_path.read_bytes())
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f"malformed registry.json: {exc}") from exc
        return self._validate_entries(data)

    def _validate_entries(self, data) -> dict[str, SkillEntry]:
        if not isinstance(data, dict) or not isinstance(
                data.get("skills"), list):
            raise ValueError("registry.json needs a skills list")
        entries: dict[str, SkillEntry] = {}
        seen_paths: dict[Path, str] = {}
        allowed = {"name", "version", "path", "sha256", "provenance",
                   "status", "eval_path", "eval_sha256"}
        for raw_entry in data["skills"]:
            if not isinstance(raw_entry, dict) or \
                    not set(raw_entry) <= allowed:
                raise ValueError(
                    f"malformed registry entry: {raw_entry!r}")
            try:
                entry = SkillEntry(**raw_entry)
            except TypeError as exc:
                raise ValueError(f"malformed registry entry: {exc}") from exc
            for fname in ("name", "version", "path", "sha256",
                          "provenance", "status"):
                value = getattr(entry, fname)
                if not isinstance(value, str) or not value.strip():
                    raise ValueError(
                        f"registry entry {fname} must be a non-empty "
                        f"string: {value!r}")
            if not _SHA256_RE.match(entry.sha256):
                raise ValueError(
                    f"registry sha256 must be 64-hex: {entry.name}")
            if entry.provenance not in ("own", "curated", "external"):
                raise ValueError(
                    f"registry provenance invalid: {entry.provenance!r}")
            if entry.name in entries:
                raise ValueError(
                    f"duplicate skill name in registry: {entry.name}")
            for rel in (entry.path, entry.eval_path):
                if rel is not None and PurePosixPath(
                        rel.replace("\\", "/")).as_posix() == "registry.json":
                    raise ValueError(
                        "registry path may not be registry.json itself")
            resolved = self._guarded_path(entry).resolve()
            if resolved in seen_paths:
                raise ValueError(
                    f"duplicate skill path in registry: {entry.path} "
                    f"({seen_paths[resolved]} and {entry.name})")
            seen_paths[resolved] = entry.name
            if (entry.eval_path is None) != (entry.eval_sha256 is None):
                raise ValueError(
                    f"eval_path and eval_sha256 must come together: "
                    f"{entry.name}")
            if entry.eval_path is not None:
                if not isinstance(entry.eval_path, str) or \
                        not isinstance(entry.eval_sha256, str) or \
                        not _SHA256_RE.match(entry.eval_sha256):
                    raise ValueError(
                        f"eval_path/eval_sha256 malformed: {entry.name}")
                eval_resolved = self._guarded_rel_path(
                    entry.eval_path).resolve()
                if eval_resolved in seen_paths:
                    raise ValueError(
                        f"duplicate registry path: {entry.eval_path}")
                seen_paths[eval_resolved] = entry.name
            entries[entry.name] = entry
        return entries

    def save(self) -> None:
        """Persist entries under the cross-process store lock,
        three-way merging against the on-disk registry: entries
        only we changed take our version, entries only a
        concurrent writer changed keep theirs, entries both
        changed differently fail loudly with nothing written --
        never a silent whole-file clobber (audit C2 class)."""
        with store_lock(self.registry_path,
                        label="skills registry"):
            self._guard_registry_file()
            if not self.registry_path.exists() and self._base:
                raise ValueError(
                    "skills registry.json was deleted since load; "
                    "refusing to recreate it from a stale snapshot")
            disk = self._read_entries() \
                if self.registry_path.exists() else {}
            merged: dict[str, SkillEntry] = {}
            conflicts = []
            names = set(self._base) | set(self.entries) | set(disk)
            for name in sorted(names):
                base = self._base.get(name)
                ours = self.entries.get(name)
                theirs = disk.get(name)
                ours_dict = ours.to_dict() if ours else None
                theirs_dict = theirs.to_dict() if theirs else None
                if ours_dict == base:
                    chosen = theirs
                elif theirs_dict == base or ours_dict == theirs_dict:
                    chosen = ours
                else:
                    conflicts.append(name)
                    continue
                if chosen is not None:
                    merged[name] = chosen
            if conflicts:
                raise ValueError(
                    "skills registry changed on disk for "
                    f"{conflicts} since load, and this instance "
                    "changed the same entries; refusing to "
                    "clobber either side -- reload and retry")
            data = {"skills": [merged[k].to_dict()
                               for k in sorted(merged)]}
            # Validate the merged registry (duplicate paths,
            # malformed entries) before writing anything.
            validated = self._validate_entries(data)
            _atomic_write(self.registry_path,
                          (json.dumps(data, indent=2)
                           + "\n").encode())
            self._adopt_entries(validated)

    def get(self, name) -> SkillEntry | None:
        if not isinstance(name, str):
            return None
        return self.entries.get(name)

    def skill_bytes(self, entry: SkillEntry) -> bytes:
        return self._guarded_path(entry).read_bytes()

    def eval_suite_bytes(self, entry: SkillEntry) -> bytes:
        if not entry.eval_path:
            raise ValueError(f"no eval suite registered: {entry.name}")
        return self._guarded_rel_path(entry.eval_path).read_bytes()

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
        if entry.eval_path is not None:
            try:
                suite_path = self._guarded_rel_path(entry.eval_path)
            except ValueError as exc:
                return str(exc)
            if not suite_path.is_file():
                return f"eval suite missing: {entry.eval_path}"
            if sha256_hex(suite_path.read_bytes()) != entry.eval_sha256:
                return ("eval suite hash does not match registry "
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
    if not isinstance(eval_report, dict):
        raise ValueError("eval_report must be a dict")
    data = canonical(eval_report).encode("utf-8")
    ref = EvidenceRef.from_bytes(
        id=evidence_id, kind=EVAL_KIND, source=source, data=data,
        captured_at=captured_at, metadata={"metric": eval_report.get("metric")})
    return ref, data


def make_bound_eval_report(*, skill_name: str, base_sha256: str,
                           proposed_sha256: str, metric: str,
                           before: float, after: float,
                           higher_is_better: bool, n: int,
                           runner: str | None = None,
                           runner_version: str | None = None,
                           suite_sha256: str | None = None,
                           results: list | None = None) -> dict:
    """An eval report committed to exactly one patch: this skill,
    this base, this proposed content. An eval that does not name
    what it evaluated proves nothing about a different patch.
    Runner-produced reports also carry runner id/version, the
    registered suite hash, and per-case results; the gate requires
    those and recomputes everything from them."""
    report = {"skill_name": skill_name, "base_sha256": base_sha256,
              "proposed_sha256": proposed_sha256, "metric": metric,
              "before": before, "after": after,
              "higher_is_better": higher_is_better, "n": n}
    if runner is not None:
        report.update({"runner": runner,
                       "runner_version": runner_version,
                       "suite_sha256": suite_sha256,
                       "results": results})
    return report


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


def _runner_error(registry, entry, proposal, report) -> str | None:
    """Verify the report is runner-produced against the registered
    suite, and recompute everything: metric from per-case results,
    and per-case results by re-scoring base + proposed content
    against the suite itself. Invented numbers, a fake suite hash,
    or fabricated results therefore fail here, not just look odd."""
    if entry is None or registry is None:
        return "no registered skill to verify the eval suite against"
    if not entry.eval_path or not entry.eval_sha256:
        return f"skill {entry.name} has no registered eval suite"
    if report.get("runner") != RUNNER_ID or \
            report.get("runner_version") != RUNNER_VERSION:
        return ("eval report was not produced by the trusted runner "
                f"({RUNNER_ID} v{RUNNER_VERSION})")
    if report.get("suite_sha256") != entry.eval_sha256:
        return ("eval suite hash does not match the registered suite "
                "for this skill")
    if report.get("metric") != "pass_rate" or \
            report.get("higher_is_better") is not True:
        return "runner metric must be pass_rate, higher_is_better"
    results = report.get("results")
    if not isinstance(results, list) or not results:
        return "eval report has no per-case results"
    ids = []
    for r in results:
        if not isinstance(r, dict) or set(r) != {"id", "before", "after"} \
                or not isinstance(r["id"], str) \
                or type(r["before"]) is not bool \
                or type(r["after"]) is not bool:
            return "per-case results malformed"
        ids.append(r["id"])
    if len(set(ids)) != len(ids):
        return "duplicate eval case ids in results"
    try:
        suite_bytes = registry.eval_suite_bytes(entry)
    except (ValueError, OSError) as exc:
        return f"registered eval suite unreadable: {exc}"
    if sha256_hex(suite_bytes) != entry.eval_sha256:
        return "registered eval suite hash mismatch (tampered suite)"
    try:
        suite = parse_suite(suite_bytes)
    except EvalSuiteError as exc:
        return f"registered eval suite invalid: {exc}"
    if ids != [c["id"] for c in suite["cases"]]:
        return "per-case results do not match the registered suite cases"
    before, after, n = pass_rates(results)
    if report.get("n") != n or report.get("before") != before \
            or report.get("after") != after:
        return ("reported before/after/n do not recompute from "
                "per-case results")
    try:
        base = registry.skill_bytes(entry).decode("utf-8")
        rescored = score_suite(suite, base, proposal.proposed_content)
    except (ValueError, UnicodeDecodeError, OSError) as exc:
        return f"re-scoring against registered suite failed: {exc}"
    if rescored != results:
        return ("per-case results do not match re-scoring base and "
                "proposed content against the registered suite")
    return None


def _eval_check(proposal: SkillPatchProposal, registry=None,
                entry=None) -> Check:
    # The report that counts is the one inside the hashed evidence
    # bytes, never the caller-supplied dict: a proposal may not claim
    # improvement in eval_report while hashing a different report as
    # its evidence. Parse eval_data, verify it against the EvidenceRef
    # commitment, and require any attached dict to match it exactly.
    if proposal.eval_evidence is None or proposal.eval_data is None:
        return Check("eval:improvement", "missing",
                     "no eval evidence attached")
    if not isinstance(proposal.eval_evidence, EvidenceRef) or \
            not isinstance(proposal.eval_data, (bytes, bytearray)):
        return Check("eval:improvement", "fail",
                     "eval evidence/data have wrong types")
    if sha256_hex(proposal.eval_data) != proposal.eval_evidence.sha256:
        return Check("eval:improvement", "fail",
                     "eval evidence bytes do not match their hash "
                     "commitment")
    try:
        report = strict_json(bytes(proposal.eval_data))
    except (ValueError, UnicodeDecodeError):
        return Check("eval:improvement", "fail",
                     "eval evidence is not valid JSON")
    try:
        canonical_bytes = canonical(report).encode("utf-8")
    except (TypeError, ValueError):
        canonical_bytes = None
    if not isinstance(report, dict) or canonical_bytes != bytes(
            proposal.eval_data):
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
                or (type(before_raw) is int
                    and abs(before_raw) > 10 ** 308)
                or (type(after_raw) is int
                    and abs(after_raw) > 10 ** 308)
                or isinstance(n_raw, bool)
                or not isinstance(n_raw, int)
                or not isinstance(higher, bool)
                or not isinstance(metric, str) or not metric.strip()):
            raise ValueError("bad types")
        before, after, n = float(before_raw), float(after_raw), n_raw
    except (KeyError, TypeError, ValueError, OverflowError):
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
    runner_err = _runner_error(registry, entry, proposal, report)
    if runner_err:
        return Check("eval:improvement", "fail", runner_err)
    improved = after > before if higher else after < before
    if not improved:
        return Check("eval:improvement", "fail",
                     f"{metric} did not improve: {before} -> {after} "
                     f"(n={n}, higher_is_better={higher})")
    return Check("eval:improvement", "pass",
                 f"{metric} improved {before} -> {after} (n={n})")


def _proposal_type_errors(proposal) -> list[str]:
    errors = []
    if not isinstance(proposal, SkillPatchProposal):
        return [f"proposal must be SkillPatchProposal, got "
                f"{type(proposal).__name__}"]
    for fname in ("id", "skill_name", "base_version", "base_sha256",
                  "proposed_content", "rationale", "diff_summary",
                  "actor", "created_at"):
        if not isinstance(getattr(proposal, fname), str):
            errors.append(f"proposal.{fname} must be a string")
    if isinstance(proposal.proposed_content, str) and \
            len(proposal.proposed_content) > MAX_CONTENT_CHARS:
        errors.append(
            f"proposed_content exceeds {MAX_CONTENT_CHARS} chars")
    if proposal.eval_report is not None and \
            not isinstance(proposal.eval_report, dict):
        errors.append("proposal.eval_report must be a dict or None")
    if proposal.eval_evidence is not None and \
            not isinstance(proposal.eval_evidence, EvidenceRef):
        errors.append("proposal.eval_evidence must be EvidenceRef or None")
    if proposal.eval_data is not None and \
            not isinstance(proposal.eval_data, (bytes, bytearray)):
        errors.append("proposal.eval_data must be bytes or None")
    return errors


def evaluate_proposal(registry: SkillRegistry,
                      proposal: SkillPatchProposal,
                      decided_at: str | None = None) -> Verdict:
    """Judge a skill patch through the same fail-closed gate.

    ACCEPTED means "the evidence supports this patch". It does not
    mean "applied": apply_proposal still requires human approval.
    """
    checks: list[Check] = []
    type_errors = _proposal_type_errors(proposal)
    if type_errors:
        # Fail closed with a REJECTED verdict, never a TypeError from
        # deep inside hashing/comparison. The synthetic claim carries
        # only stringified identifiers.
        claim = Claim(
            id=str(getattr(proposal, "id", "invalid"))[:100],
            action=Action(id="ACT-invalid", actor="super-zyel",
                          kind="skill_patch",
                          description="malformed proposal"),
            claim_type=CLAIM_TYPE,
            statement="malformed skill patch proposal",
            required_evidence=(EVAL_KIND,), evidence=[],
            created_at=decided_at or now_iso())
        return evaluate(
            claim, extra_checks=[Check(
                "proposal:types", "fail", "; ".join(type_errors))],
            known_types=DEFAULT_CLAIM_TYPES + (CLAIM_TYPE,),
            decided_at=decided_at)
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
    checks.append(_eval_check(proposal, registry, entry))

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
    if type(human_approved) is not bool or human_approved is not True:
        raise PermissionError(
            "skill patches are never auto-applied; explicit human "
            "approval (exactly True) is required")
    with store_lock(registry.registry_path,
                    label="skills registry"):
        # Refresh under the lock: a concurrent apply's landed
        # version/hash is the base the fresh evaluation must see,
        # so drift is refused instead of overwritten.
        registry.load()
        return _apply_proposal_locked(
            registry, proposal, verdict, ledger,
            human_approved=human_approved,
            recorded_at=recorded_at)


def _apply_proposal_locked(registry: SkillRegistry,
                           proposal: SkillPatchProposal,
                           verdict: Verdict,
                           ledger: ReceiptLedger,
                           *, human_approved: bool = False,
                           recorded_at: str | None = None
                           ) -> Receipt:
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
        _atomic_write(registry._guarded_path(entry), data)
        entry.version = _bump_patch(entry.version)
        entry.sha256 = sha256_hex(data)
        registry.save()
        return ledger.append(fresh, recorded_at=recorded_at)
    except BaseException:
        # Roll back: no applied-without-receipt, no
        # receipt-without-apply. Runs under the registry store
        # lock, so restoring whole files cannot clobber a
        # lock-respecting concurrent writer. Only a receipt this
        # apply itself added is truncated; receipts a path-backed
        # ledger adopted from a concurrent writer stay.
        try:
            receipts = getattr(ledger, "receipts", None)
            if receipts is not None and \
                    len(receipts) == receipts_before + 1:
                del receipts[receipts_before:]
                provenance = getattr(ledger, "_provenance", None)
                if provenance is not None and \
                        len(provenance) > receipts_before:
                    del provenance[receipts_before:]
        except Exception:
            pass
        entry.version, entry.sha256 = old_version, old_sha
        try:
            _atomic_write(path, old_bytes)
            _atomic_write(registry.registry_path, old_registry_bytes)
            registry.load()
        except Exception:
            pass
        raise
