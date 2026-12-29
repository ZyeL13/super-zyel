"""Trusted eval runner: numbers are produced, never reported.

The proposer does not get to state before/after values. A registered
eval suite (deterministic cases, hash-pinned in the skills registry)
is executed by this runner against the base skill content and the
proposed content, case by case. The emitted report carries the
per-case results, and the gate recomputes the metric from them and
re-scores both contents against the registered suite, so invented
numbers, cherry-picked n, or fabricated per-case results are
REJECTED.

Trust boundary, plainly: this runner is trusted code in this repo,
same as the gate. An attacker who can modify the runner, the suite,
or the registry is inside the boundary. What this closes: a proposer
inventing numbers, reporting an unregistered suite, or claiming an
eval that never ran. What it does not close: suite quality (cases
can be weak or gamed by writing to the test) and runner compromise.
Checks are data: contains / not_contains / regex over skill text.
Nothing from skill or suite content is ever executed.
"""
from __future__ import annotations

import json
import re

from .schema import sha256_hex

RUNNER_ID = "trusted-eval-runner"
RUNNER_VERSION = "1"
CHECK_TYPES = ("contains", "not_contains", "regex")


class EvalSuiteError(ValueError):
    """Invalid or unverifiable eval suite; always fail closed."""


def parse_suite(data: bytes) -> dict:
    """Parse + validate suite bytes. Any defect raises EvalSuiteError."""
    try:
        suite = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EvalSuiteError(f"eval suite is not valid JSON: {exc}") from exc
    if not isinstance(suite, dict):
        raise EvalSuiteError("eval suite must be a JSON object")
    cases = suite.get("cases")
    if not isinstance(cases, list) or not cases:
        raise EvalSuiteError("eval suite needs a non-empty cases list")
    seen: set[str] = set()
    for case in cases:
        if not isinstance(case, dict):
            raise EvalSuiteError("eval case must be an object")
        cid, ctype, pattern = (case.get("id"), case.get("type"),
                               case.get("pattern"))
        if not isinstance(cid, str) or not cid.strip():
            raise EvalSuiteError("eval case needs a non-empty id")
        if cid in seen:
            raise EvalSuiteError(f"duplicate eval case id: {cid}")
        seen.add(cid)
        if ctype not in CHECK_TYPES:
            raise EvalSuiteError(
                f"eval case {cid}: unknown check type {ctype!r}")
        if not isinstance(pattern, str) or not pattern:
            raise EvalSuiteError(
                f"eval case {cid}: pattern must be a non-empty string")
        if ctype == "regex":
            try:
                re.compile(pattern)
            except re.error as exc:
                raise EvalSuiteError(
                    f"eval case {cid}: invalid regex: {exc}") from exc
    return suite


def score_case(case: dict, content: str) -> bool:
    pattern = case["pattern"]
    if case["type"] == "contains":
        return pattern in content
    if case["type"] == "not_contains":
        return pattern not in content
    return re.search(pattern, content) is not None  # regex, pre-validated


def score_suite(suite: dict, base_content: str,
                proposed_content: str) -> list[dict]:
    return [{"id": case["id"],
             "before": score_case(case, base_content),
             "after": score_case(case, proposed_content)}
            for case in suite["cases"]]


def pass_rates(results: list[dict]) -> tuple[float, float, int]:
    n = len(results)
    before = sum(1 for r in results if r["before"]) / n
    after = sum(1 for r in results if r["after"]) / n
    return before, after, n


class TrustedEvalRunner:
    """Executes the registered suite; the proposer supplies only the
    proposed content, never any number in the report."""

    runner_id = RUNNER_ID
    runner_version = RUNNER_VERSION

    def __init__(self, registry):
        self.registry = registry

    def load_suite(self, entry) -> tuple[dict, str]:
        """Verified suite for an entry: guarded path + hash pin."""
        if not getattr(entry, "eval_path", None) or \
                not getattr(entry, "eval_sha256", None):
            raise EvalSuiteError(
                f"skill {entry.name} has no registered eval suite")
        data = self.registry.eval_suite_bytes(entry)  # guarded read
        digest = sha256_hex(data)
        if digest != entry.eval_sha256:
            raise EvalSuiteError(
                "eval suite bytes do not match registered hash "
                "(tampered or unregistered edit)")
        suite = parse_suite(data)
        if suite.get("skill") not in (None, entry.name):
            raise EvalSuiteError(
                f"eval suite is for {suite.get('skill')!r}, "
                f"not {entry.name!r}")
        return suite, digest

    def run(self, entry, base_content: str,
            proposed_content: str) -> dict:
        """Score base vs proposed; returns report fields (unbound)."""
        suite, digest = self.load_suite(entry)
        results = score_suite(suite, base_content, proposed_content)
        before, after, n = pass_rates(results)
        return {"metric": "pass_rate", "before": before, "after": after,
                "higher_is_better": True, "n": n,
                "runner": self.runner_id,
                "runner_version": self.runner_version,
                "suite_sha256": digest, "results": results}

    def evaluate_proposal(self, proposal, *, evidence_id: str,
                          captured_at: str | None = None):
        """Run the suite for a proposal and attach bound evidence.

        Base content is read from the registry (hash-verified), never
        supplied by the proposer. Returns (report, ref, data)."""
        from .self_improve import make_bound_eval_report, make_eval_evidence
        entry = self.registry.get(proposal.skill_name)
        if entry is None:
            raise EvalSuiteError(f"unknown skill: {proposal.skill_name}")
        err = self.registry.verify_entry(entry)
        if err:
            raise EvalSuiteError(err)
        base = self.registry.skill_bytes(entry).decode("utf-8")
        fields = self.run(entry, base, proposal.proposed_content)
        report = make_bound_eval_report(
            skill_name=entry.name, base_sha256=entry.sha256,
            proposed_sha256=sha256_hex(proposal.proposed_content),
            **fields)
        ref, data = make_eval_evidence(
            report, evidence_id=evidence_id, source="eval:trusted-runner",
            captured_at=captured_at)
        proposal.eval_report, proposal.eval_evidence = report, ref
        proposal.eval_data = data
        return report, ref, data
