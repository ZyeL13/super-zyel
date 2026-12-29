"""Trusted eval runner: numbers are produced, never reported.

The proposer does not get to state before/after values. A registered
eval suite (deterministic cases, hash-pinned in the skills registry)
is executed by this runner against the base skill content and the
proposed content, case by case. The emitted report carries the
per-case results, and the gate recomputes the metric from them and
re-scores both contents against the registered suite, so invented
numbers, cherry-picked n, or fabricated per-case results are
REJECTED.

Compute is bounded by construction. Python's ``re`` has no timeout,
so catastrophic patterns are refused at suite parse time by a
conservative static check (quantified groups containing quantifiers
or alternation, backreferences, oversized repetitions), and suite
size, case count, pattern length, and scored content size are all
capped. A pattern like ``(a+)+$`` is rejected in microseconds, never
executed. The static check is deliberately conservative: some safe
patterns are refused, which is the correct direction to err.

Matching for contains/not_contains is Unicode-normalized (NFC) and
casefolded, so capitalization or composition variants cannot bypass
a not_contains rule. Regex patterns match against NFC-normalized
content; use ``(?i)`` in the pattern for case-insensitive regex.

Duplicate cases do not inflate n: cases are deduplicated by
(type, normalized pattern) at parse time and duplicates make the
suite invalid, so five copies of one check are one check, not an
eval.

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

import re
import unicodedata

from .gate import strict_json
from .schema import sha256_hex

RUNNER_ID = "trusted-eval-runner"
RUNNER_VERSION = "1"
CHECK_TYPES = ("contains", "not_contains", "regex")

MAX_SUITE_BYTES = 262_144       # 256 KiB suite file
MAX_CASES = 200
MAX_PATTERN_CHARS = 200
MAX_CASE_ID_CHARS = 100
MAX_CONTENT_CHARS = 262_144     # scored skill content cap
MAX_REPETITION = 1000           # {m,n} bounds in regex patterns


class EvalSuiteError(ValueError):
    """Invalid or unverifiable eval suite; always fail closed."""


def _normalize(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def _normalize_match(text: str) -> str:
    return _normalize(text).casefold()


def _regex_safety_error(pattern: str) -> str | None:
    """Conservative static rejection of catastrophic regex shapes.

    Python re is a backtracking engine with no timeout, so the only
    safe place to stop ReDoS is before execution. Refused: backrefs,
    quantified groups whose body contains a quantifier or an
    alternation (the (a+)+ / (a|aa)+ family), repetitions over
    MAX_REPETITION, and nested quantifier stacks. Some safe patterns
    are refused too; suites can be rewritten, hangs cannot be undone.
    """
    if re.search(r"\\[1-9]", pattern):
        return "backreferences are not allowed in eval regex"
    for m in re.finditer(r"\{(\d+)(?:,(\d*))?\}", pattern):
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        if lo > MAX_REPETITION or hi > MAX_REPETITION:
            return f"repetition bound exceeds {MAX_REPETITION}"
    # Find groups and check whether a quantified group's body itself
    # contains a quantifier or alternation. Escaped parens and
    # character classes are skipped approximately; erring toward
    # refusal is intended.
    i, n = 0, len(pattern)
    stack: list[int] = []
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            end = pattern.find("]", i + 1)
            i = n if end == -1 else end + 1
            continue
        if ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            start = stack.pop()
            body = pattern[start + 1:i]
            rest = pattern[i + 1:i + 2]
            quantified = rest in ("+", "*", "?") or (
                rest == "{" and re.match(r"\{\d", pattern[i + 1:]))
            if quantified:
                inner = re.sub(r"\\.", "", body)
                inner = re.sub(r"\[[^\]]*\]", "", inner)
                # Group prefixes (?: (?= (?! (?<= (?<! (?flags: are
                # syntax, not quantifiers; lazy markers (+? *?) are
                # not nested quantifiers either.
                inner = re.sub(r"\(\?[a-zA-Z]*(?::|=|!|<=|<!)", "(", inner)
                inner = re.sub(r"^\?[a-zA-Z]*(?::|=|!|<=|<!)", "", inner)
                inner = re.sub(r"([+*])\?", r"\1", inner)
                if re.search(r"[+*?]|\{\d", inner) or "|" in inner:
                    return ("quantified group containing a quantifier "
                            "or alternation (catastrophic-backtracking "
                            "shape) is not allowed in eval regex")
        i += 1
    if re.search(r"[+*?]\s*[+*]", pattern.replace("\\+", "")):
        return "stacked quantifiers are not allowed in eval regex"
    return None


def parse_suite(data: bytes) -> dict:
    """Parse + validate suite bytes. Any defect raises EvalSuiteError."""
    if not isinstance(data, (bytes, bytearray)):
        raise EvalSuiteError("eval suite must be bytes")
    if len(data) > MAX_SUITE_BYTES:
        raise EvalSuiteError(
            f"eval suite exceeds {MAX_SUITE_BYTES} bytes")
    try:
        suite = strict_json(bytes(data))
    except (ValueError, UnicodeDecodeError) as exc:
        raise EvalSuiteError(f"eval suite is not valid JSON: {exc}") from exc
    if not isinstance(suite, dict):
        raise EvalSuiteError("eval suite must be a JSON object")
    if "skill" in suite and not isinstance(suite["skill"], str):
        raise EvalSuiteError("eval suite skill must be a string")
    cases = suite.get("cases")
    if not isinstance(cases, list) or not cases:
        raise EvalSuiteError("eval suite needs a non-empty cases list")
    if len(cases) > MAX_CASES:
        raise EvalSuiteError(f"eval suite exceeds {MAX_CASES} cases")
    seen_ids: set[str] = set()
    seen_checks: set[tuple[str, str]] = set()
    for case in cases:
        if not isinstance(case, dict):
            raise EvalSuiteError("eval case must be an object")
        cid, ctype, pattern = (case.get("id"), case.get("type"),
                               case.get("pattern"))
        if not isinstance(cid, str) or not cid.strip() \
                or len(cid) > MAX_CASE_ID_CHARS:
            raise EvalSuiteError("eval case needs a non-empty id")
        if cid in seen_ids:
            raise EvalSuiteError(f"duplicate eval case id: {cid}")
        seen_ids.add(cid)
        if ctype not in CHECK_TYPES:
            raise EvalSuiteError(
                f"eval case {cid}: unknown check type {ctype!r}")
        if not isinstance(pattern, str) or not pattern:
            raise EvalSuiteError(
                f"eval case {cid}: pattern must be a non-empty string")
        if len(pattern) > MAX_PATTERN_CHARS:
            raise EvalSuiteError(
                f"eval case {cid}: pattern exceeds "
                f"{MAX_PATTERN_CHARS} chars")
        # Duplicate checks do not count twice toward n, whatever
        # capitalization/composition disguise they wear.
        dedupe_key = (ctype, _normalize_match(pattern)
                      if ctype in ("contains", "not_contains")
                      else _normalize(pattern))
        if dedupe_key in seen_checks:
            raise EvalSuiteError(
                f"duplicate eval check (same type and normalized "
                f"pattern): {cid}")
        seen_checks.add(dedupe_key)
        if ctype == "regex":
            safety = _regex_safety_error(pattern)
            if safety:
                raise EvalSuiteError(f"eval case {cid}: {safety}")
            try:
                re.compile(pattern)
            except re.error as exc:
                raise EvalSuiteError(
                    f"eval case {cid}: invalid regex: {exc}") from exc
    return suite


def _check_content(content, label: str) -> str:
    if not isinstance(content, str):
        raise EvalSuiteError(f"{label} content must be a string")
    if len(content) > MAX_CONTENT_CHARS:
        raise EvalSuiteError(
            f"{label} content exceeds {MAX_CONTENT_CHARS} chars; "
            f"refusing to score unbounded input")
    return content


def score_case(case: dict, content: str) -> bool:
    if not isinstance(case, dict):
        raise EvalSuiteError("eval case must be an object")
    _check_content(content, "scored")
    pattern = case.get("pattern")
    ctype = case.get("type")
    if not isinstance(pattern, str) or not pattern \
            or len(pattern) > MAX_PATTERN_CHARS:
        raise EvalSuiteError("eval case pattern invalid or too long")
    if ctype == "contains":
        return _normalize_match(pattern) in _normalize_match(content)
    if ctype == "not_contains":
        return _normalize_match(pattern) not in _normalize_match(content)
    if ctype == "regex":
        safety = _regex_safety_error(pattern)
        if safety:
            raise EvalSuiteError(safety)
        return re.search(pattern, _normalize(content)) is not None
    raise EvalSuiteError(f"unknown check type {ctype!r}")


def score_suite(suite: dict, base_content: str,
                proposed_content: str) -> list[dict]:
    if not isinstance(suite, dict) or not isinstance(
            suite.get("cases"), list):
        raise EvalSuiteError("eval suite malformed")
    if len(suite["cases"]) > MAX_CASES:
        raise EvalSuiteError(f"eval suite exceeds {MAX_CASES} cases")
    _check_content(base_content, "base")
    _check_content(proposed_content, "proposed")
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
        data = self.registry.eval_suite_bytes(entry)
        if len(data) > MAX_SUITE_BYTES:
            raise EvalSuiteError(
                f"eval suite exceeds {MAX_SUITE_BYTES} bytes")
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
        if not isinstance(getattr(proposal, "skill_name", None), str) \
                or not isinstance(
                    getattr(proposal, "proposed_content", None), str):
            raise EvalSuiteError(
                "proposal skill_name/proposed_content must be strings")
        _check_content(proposal.proposed_content, "proposed")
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
