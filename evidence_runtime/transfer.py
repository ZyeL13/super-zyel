"""Transfer experiments: one capability, another domain, no theatre.

ARCHITECTURE.md's closing experiment: learn one capability in one
domain, transfer it unchanged in structure to another domain,
measure on an eval set not tuned on, file the result as a claim.
This module makes that protocol enforceable instead of aspirational:

- A capability is a skill plus its eval suite in a source domain.
- Transfer means the target skill keeps the source skill's CORE
  byte-identical. Only declared adaptation regions may change.
  Regions are delimited in the target skill by markers::

      <!-- transfer:adaptation:start id=domain-framing -->
      ...adapted text...
      <!-- transfer:adaptation:end id=domain-framing -->

  Everything outside the markers must match the source core
  segments exactly, in order. The source skill either carries the
  same markers itself, or registration declares the adaptable
  surface as exact substrings of the source (each occurring exactly
  once); the core is what remains when those substrings are removed.
  A core change of one byte is refused, not scored.
- Pre-registration: the experiment (source hash, core hash,
  adaptation surface, target suite hash, threshold, minimum n,
  maximum adaptation fraction) is appended to a hash-chained log
  BEFORE any scoring. Scoring an unregistered experiment, scoring
  twice under one registration, or scoring against a suite whose
  bytes no longer match the registered hash are all refused. The
  suite therefore cannot be tuned after seeing the score without
  leaving the chain.
- Scoring reuses the trusted eval runner's machinery
  (``parse_suite`` / ``score_suite``): the source skill is the
  "before", the adapted target skill is the "after", per-case
  results are recorded, and the gate re-scores both contents as an
  extra check when the result is filed.
- The result is filed as a ``transfer_result`` claim with the bound
  eval report as evidence. The claim being judged is "this
  experiment's outcome is X, with these numbers" -- so a negative
  result files as ACCEPTED (the filing is accurate) with outcome
  ``fail``. A failed transfer is a valid, recorded outcome, never
  suppressed and never dressed up as a pass. Outcome is derived
  from the pre-declared threshold, never asserted:

      n < min_n                                  -> insufficient
      after >= threshold and after > before      -> pass
      after >= threshold and after == before     -> insufficient
          (source already at/above threshold: ceiling, transfer
          not isolated by this suite)
      otherwise                                  -> fail

Honest limits: eval cases are deterministic text checks over skill
content, not behavioural evals of an agent using the skill; one
experiment is one data point, not proof of general transfer; the
adaptation surface is declared by the experimenter, not discovered
by the system; pre-registration prevents post-score tuning, it does
not prevent a weak or gamed suite (same trust boundary as the eval
runner). Without an externally stored anchor, a full log rewrite
is undetectable from the file alone, exactly like every other
store here.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime
from fractions import Fraction

from ._eventlog import EventLog, check_chain_record
from .eval_runner import (MAX_CONTENT_CHARS, RUNNER_ID, RUNNER_VERSION,
                          parse_suite, score_suite)
from .gate import DEFAULT_CLAIM_TYPES, evaluate
from .schema import (GENESIS, Action, Check, Claim, EvidenceRef,
                     canonical, now_iso, sha256_hex)
from .self_improve import make_bound_eval_report, make_eval_evidence

CLAIM_TYPE = "transfer_result"
MIN_N_FLOOR = 5          # gate eval_report floor; below proves nothing
MAX_SUITE_CASES = 100    # scoring record stays bounded in the log
MAX_ID_CHARS = 100
MAX_DOMAIN_CHARS = 100
MAX_ACTOR_CHARS = 100
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_REGION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_MARKER_RE = re.compile(
    r"<!-- transfer:adaptation:(start|end) id=([a-z0-9][a-z0-9_-]*) -->")

OUTCOMES = ("pass", "fail", "insufficient")


class TransferError(ValueError):
    """Protocol violation; always fail closed, never scored."""


def _check_text(value, label: str, cap: int) -> str:
    if not isinstance(value, str) or not value.strip() \
            or len(value) > cap:
        raise TransferError(
            f"{label} must be a non-empty string of at most "
            f"{cap} chars")
    return value


def _check_content(content, label: str) -> str:
    if not isinstance(content, str) or not content:
        raise TransferError(f"{label} content must be a non-empty string")
    if len(content) > MAX_CONTENT_CHARS:
        raise TransferError(
            f"{label} content exceeds {MAX_CONTENT_CHARS} chars")
    return content


def _parse_ts(value, label: str) -> datetime:
    if not isinstance(value, str):
        raise TransferError(f"{label} must be an ISO timestamp string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise TransferError(
            f"{label} is not an ISO timestamp: {value!r}") from None
    if parsed.tzinfo is None:
        raise TransferError(f"{label} must carry a timezone")
    return parsed


def split_adaptation(content: str):
    """Split marked content into (core_segments, adaptations).

    adaptations is a list of (region_id, inner_text) in order;
    core_segments is the text outside the markers, len ==
    len(adaptations) + 1. Markers are tokens, paired, non-nested,
    ids unique; a marker that occupies its own line consumes that
    line's newline, so line-delimited regions and inline regions
    both reconstruct exact core segments. A marker-like comment
    that does not parse is refused, never silently core. Content
    without markers is one core segment and no adaptations."""
    _check_content(content, "skill")
    markers = list(_MARKER_RE.finditer(content))
    if content.count("transfer:adaptation:") != len(markers):
        raise TransferError(
            "malformed adaptation marker (marker-like comment "
            "does not parse)")

    def own_line(m) -> bool:
        return m.start() == 0 or content[m.start() - 1] == "\n"

    segments: list[str] = []
    adaptations: list[tuple[str, str]] = []
    pos = 0
    open_id: str | None = None
    inner_start = 0
    for m in markers:
        kind, region_id = m.group(1), m.group(2)
        if not _REGION_ID_RE.match(region_id):
            raise TransferError(f"invalid adaptation region id: "
                                f"{region_id!r}")
        if kind == "start":
            if open_id is not None:
                raise TransferError(
                    "nested adaptation regions are not allowed")
            segments.append(content[pos:m.start()])
            open_id = region_id
            inner_start = m.end()
            if own_line(m) and content[inner_start:inner_start + 1] \
                    == "\n":
                inner_start += 1
        else:
            if open_id is None:
                raise TransferError(
                    "adaptation end marker without a start marker")
            if region_id != open_id:
                raise TransferError(
                    f"adaptation end id {region_id!r} does not "
                    f"match start id {open_id!r}")
            inner_end = m.start()
            if own_line(m) and inner_end > inner_start \
                    and content[inner_end - 1] == "\n":
                inner_end -= 1
            adaptations.append((region_id,
                                content[inner_start:inner_end]))
            open_id = None
            pos = m.end()
            if own_line(m) and content[pos:pos + 1] == "\n":
                pos += 1
    if open_id is not None:
        raise TransferError(
            f"adaptation region {open_id!r} is never closed")
    segments.append(content[pos:])
    ids = [rid for rid, _ in adaptations]
    if len(set(ids)) != len(ids):
        raise TransferError("duplicate adaptation region ids")
    return segments, adaptations


def core_hash(segments: list[str]) -> str:
    """Commitment to the exact core segments, boundaries included
    (canonical JSON list, so segment splits cannot be shifted)."""
    return sha256_hex(canonical(segments))


def _derive_source_core(source_content: str, adaptation_surface):
    """(segments, [(id, source_inner)]) for the source skill.

    With no declared surface the source must carry markers itself.
    With a declared surface -- a list of {"id", "source_text"} --
    each source_text must occur exactly once, regions must not
    overlap, and the core is the source minus those substrings."""
    if adaptation_surface is None:
        segments, adaptations = split_adaptation(source_content)
        if not adaptations:
            raise TransferError(
                "source skill carries no adaptation markers and no "
                "adaptation surface was declared; there is nothing "
                "declared adaptable, so any target change would be "
                "a core change")
        return segments, adaptations
    if not isinstance(adaptation_surface, (list, tuple)) \
            or not adaptation_surface:
        raise TransferError(
            "adaptation_surface must be a non-empty list of "
            "{id, source_text}")
    spans = []
    seen_ids = set()
    for item in adaptation_surface:
        if not isinstance(item, dict) \
                or set(item) != {"id", "source_text"}:
            raise TransferError(
                "adaptation surface entries must be "
                "{id, source_text}")
        region_id = item["id"]
        if not isinstance(region_id, str) \
                or not _REGION_ID_RE.match(region_id):
            raise TransferError(
                f"invalid adaptation region id: {region_id!r}")
        if region_id in seen_ids:
            raise TransferError(
                f"duplicate adaptation region id: {region_id}")
        seen_ids.add(region_id)
        text = item["source_text"]
        if not isinstance(text, str) or not text:
            raise TransferError(
                f"adaptation region {region_id}: source_text must "
                "be a non-empty string")
        first = source_content.find(text)
        if first == -1:
            raise TransferError(
                f"adaptation region {region_id}: source_text not "
                "found in source skill")
        if source_content.find(text, first + 1) != -1:
            raise TransferError(
                f"adaptation region {region_id}: source_text "
                "occurs more than once; the adaptable span is "
                "ambiguous")
        spans.append((first, first + len(text), region_id, text))
    spans.sort()
    for (_, prev_end, prev_id, _), (start, _, region_id, _) in \
            zip(spans, spans[1:]):
        if start < prev_end:
            raise TransferError(
                f"adaptation regions {prev_id} and {region_id} "
                "overlap")
    segments, adaptations, pos = [], [], 0
    for start, end, region_id, text in spans:
        segments.append(source_content[pos:start])
        adaptations.append((region_id, text))
        pos = end
    segments.append(source_content[pos:])
    return segments, adaptations


def derive_outcome(before_count: int, after_count: int, n: int, *,
                   threshold: float, min_n: int) -> str:
    """Pre-declared threshold rule, exact rational comparison so
    11/14 vs 0.8 and 12/15 vs 0.8 are decided by arithmetic, not
    float noise."""
    if n < min_n:
        return "insufficient"
    bar = Fraction(str(threshold))
    after_ok = Fraction(after_count, n) >= bar
    if after_ok and after_count > before_count:
        return "pass"
    if after_ok and after_count == before_count:
        return "insufficient"
    return "fail"


@dataclass
class TransferResult:
    experiment_id: str
    outcome: str               # pass | fail | insufficient
    before: float
    after: float
    n: int
    threshold: float
    adaptation_diff: dict
    report: dict
    claim: Claim
    verdict: object            # schema.Verdict
    record: dict               # the scoring event as logged


_REG_KEYS = {
    "event", "experiment_id", "actor", "registered_at",
    "source_skill_name", "source_domain", "target_skill_name",
    "target_domain", "source_sha256", "core_sha256",
    "core_segments", "adaptation_surface", "target_suite_sha256",
    "suite_n", "threshold", "min_n", "max_adaptation_fraction",
    "seq", "prev_hash", "hash"}
_SCORE_KEYS = {
    "event", "experiment_id", "actor", "scored_at",
    "target_sha256", "target_core_sha256", "adaptation_diff",
    "report", "outcome", "claim", "verdict",
    "seq", "prev_hash", "hash"}


def _is_hash(value) -> bool:
    return isinstance(value, str) and bool(_HASH_RE.match(value))


def _check_threshold(value) -> float:
    if type(value) is bool or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or not (0 < value <= 1):
        raise TransferError("threshold must be a finite number in (0, 1]")
    return float(value)


def _check_fraction(value, label: str) -> float:
    if type(value) is bool or not isinstance(value, (int, float)) \
            or not math.isfinite(value) or not (0 < value <= 1):
        raise TransferError(f"{label} must be a finite number in (0, 1]")
    return float(value)


class TransferLog:
    """Hash-chained experiment log: registration events must
    precede scoring events, one scoring per registration, replay
    re-derives every outcome and cross-checks every hash binding."""

    def __init__(self, path=None):
        self._log = EventLog(
            path, label="transfer", replay=self._replay,
            max_entry_bytes=262_144)

    # -- replay ---------------------------------------------------
    @staticmethod
    def _replay(records: list[dict]) -> dict:
        experiments: dict[str, dict] = {}
        prev_hash = GENESIS
        last_ts: datetime | None = None
        for seq, record in enumerate(records, start=1):
            if not isinstance(record, dict):
                raise ValueError("transfer record must be an object")
            event = record.get("event")
            if event == "registered":
                check_chain_record(record, seq, prev_hash,
                                   _REG_KEYS, "transfer")
                TransferLog._validate_registration(record)
                exp_id = record["experiment_id"]
                if exp_id in experiments:
                    raise ValueError(
                        f"duplicate experiment registration: {exp_id}")
                experiments[exp_id] = {"registration": record,
                                       "scoring": None}
                ts = _parse_ts(record["registered_at"],
                               "registered_at")
            elif event == "scored":
                check_chain_record(record, seq, prev_hash,
                                   _SCORE_KEYS, "transfer")
                exp = experiments.get(record.get("experiment_id"))
                if exp is None:
                    raise ValueError(
                        "scoring event without a prior registration "
                        f"for {record.get('experiment_id')!r} "
                        "(pre-registration violated)")
                if exp["scoring"] is not None:
                    raise ValueError(
                        "experiment scored twice under one "
                        "registration; a second attempt needs a new "
                        "registration")
                TransferLog._validate_scoring(
                    record, exp["registration"])
                exp["scoring"] = record
                ts = _parse_ts(record["scored_at"], "scored_at")
            else:
                raise ValueError(
                    f"unknown transfer event: {event!r}")
            if last_ts is not None and ts < last_ts:
                raise ValueError(
                    "transfer log timestamps must be non-decreasing")
            last_ts = ts
            prev_hash = record["hash"]
        return experiments

    @staticmethod
    def _validate_registration(record: dict) -> None:
        _check_text(record["experiment_id"], "experiment_id",
                    MAX_ID_CHARS)
        _check_text(record["actor"], "actor", MAX_ACTOR_CHARS)
        for field in ("source_skill_name", "target_skill_name"):
            _check_text(record[field], field, MAX_ID_CHARS)
        for field in ("source_domain", "target_domain"):
            _check_text(record[field], field, MAX_DOMAIN_CHARS)
        if record["source_domain"] == record["target_domain"]:
            raise ValueError(
                "source and target domains must differ; same-domain "
                "is not a transfer")
        for field in ("source_sha256", "core_sha256",
                      "target_suite_sha256"):
            if not _is_hash(record[field]):
                raise ValueError(f"{field} must be a sha256 hex digest")
        if type(record["core_segments"]) is not int \
                or record["core_segments"] < 2:
            raise ValueError("core_segments must be an int >= 2")
        surface = record["adaptation_surface"]
        if not isinstance(surface, list) or not surface:
            raise ValueError("adaptation_surface must be a non-empty list")
        ids = []
        for item in surface:
            if not isinstance(item, dict) or set(item) != {
                    "id", "source_sha256", "source_bytes"}:
                raise ValueError(
                    "adaptation surface entries must be "
                    "{id, source_sha256, source_bytes}")
            if not isinstance(item["id"], str) \
                    or not _REGION_ID_RE.match(item["id"]):
                raise ValueError("invalid adaptation region id")
            if not _is_hash(item["source_sha256"]):
                raise ValueError("surface source_sha256 malformed")
            if type(item["source_bytes"]) is not int \
                    or item["source_bytes"] < 0:
                raise ValueError("surface source_bytes must be int >= 0")
            ids.append(item["id"])
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate adaptation region ids")
        if record["core_segments"] != len(surface) + 1:
            raise ValueError(
                "core_segments inconsistent with adaptation surface")
        if type(record["suite_n"]) is not int \
                or not (1 <= record["suite_n"] <= MAX_SUITE_CASES):
            raise ValueError("suite_n out of bounds")
        _check_threshold(record["threshold"])
        if type(record["min_n"]) is not int \
                or record["min_n"] < MIN_N_FLOOR:
            raise ValueError(f"min_n must be an int >= {MIN_N_FLOOR}")
        _check_fraction(record["max_adaptation_fraction"],
                        "max_adaptation_fraction")

    @staticmethod
    def _validate_scoring(record: dict, reg: dict) -> None:
        _check_text(record["actor"], "actor", MAX_ACTOR_CHARS)
        for field in ("target_sha256", "target_core_sha256"):
            if not _is_hash(record[field]):
                raise ValueError(f"{field} must be a sha256 hex digest")
        if record["target_core_sha256"] != reg["core_sha256"]:
            raise ValueError(
                "scored target core does not match the registered "
                "core hash (core was changed)")
        report = record["report"]
        if not isinstance(report, dict):
            raise ValueError("scoring report must be an object")
        if report.get("skill_name") != reg["target_skill_name"] \
                or report.get("base_sha256") != reg["source_sha256"] \
                or report.get("proposed_sha256") \
                != record["target_sha256"] \
                or report.get("suite_sha256") \
                != reg["target_suite_sha256"] \
                or report.get("runner") != RUNNER_ID \
                or report.get("runner_version") != RUNNER_VERSION \
                or report.get("metric") != "pass_rate" \
                or report.get("higher_is_better") is not True:
            raise ValueError(
                "eval report is not bound to this registration "
                "(skill/source/target/suite/runner mismatch)")
        results = report.get("results")
        n = report.get("n")
        if not isinstance(results, list) or type(n) is not int \
                or n != len(results) or n != reg["suite_n"]:
            raise ValueError("report n/results inconsistent with "
                             "the registered suite")
        before_count = after_count = 0
        seen_ids = set()
        for r in results:
            if not isinstance(r, dict) or set(r) != {
                    "id", "before", "after"} \
                    or not isinstance(r["id"], str) \
                    or type(r["before"]) is not bool \
                    or type(r["after"]) is not bool:
                raise ValueError("malformed per-case result")
            if r["id"] in seen_ids:
                raise ValueError("duplicate per-case result id")
            seen_ids.add(r["id"])
            before_count += r["before"]
            after_count += r["after"]
        if report.get("before") != before_count / n \
                or report.get("after") != after_count / n:
            raise ValueError(
                "report before/after do not recompute from "
                "per-case results")
        outcome = derive_outcome(
            before_count, after_count, n,
            threshold=reg["threshold"], min_n=reg["min_n"])
        if record["outcome"] != outcome:
            raise ValueError(
                f"recorded outcome {record['outcome']!r} does not "
                f"derive from the pre-declared threshold "
                f"({outcome!r})")
        diff = record["adaptation_diff"]
        if not isinstance(diff, dict) or set(diff) != {
                "regions", "total_target_adaptation_bytes",
                "adaptation_fraction"}:
            raise ValueError("malformed adaptation_diff")
        regions = diff["regions"]
        surface = reg["adaptation_surface"]
        if not isinstance(regions, list) \
                or [r.get("id") if isinstance(r, dict) else None
                    for r in regions] != [s["id"] for s in surface]:
            raise ValueError(
                "adaptation diff regions do not match the "
                "registered surface")
        total = 0
        for region, declared in zip(regions, surface):
            if set(region) != {"id", "source_bytes", "target_bytes"} \
                    or region["source_bytes"] \
                    != declared["source_bytes"] \
                    or type(region["target_bytes"]) is not int \
                    or region["target_bytes"] < 0:
                raise ValueError("malformed adaptation diff region")
            total += region["target_bytes"]
        if diff["total_target_adaptation_bytes"] != total:
            raise ValueError("adaptation diff total does not recompute")
        fraction = diff["adaptation_fraction"]
        if type(fraction) is bool \
                or not isinstance(fraction, (int, float)) \
                or not math.isfinite(fraction) \
                or not (0 <= fraction <= 1) \
                or fraction > reg["max_adaptation_fraction"]:
            raise ValueError(
                "adaptation fraction exceeds the pre-declared "
                "maximum or is malformed")
        claim = record["claim"]
        verdict = record["verdict"]
        if not isinstance(claim, dict) or not isinstance(verdict, dict):
            raise ValueError("scoring claim/verdict must be objects")
        if claim.get("claim_type") != CLAIM_TYPE \
                or verdict.get("claim_id") != claim.get("id") \
                or verdict.get("outcome") not in (
                    "ACCEPTED", "REJECTED", "NEEDS_EVIDENCE"):
            raise ValueError("scoring claim/verdict binding malformed")
        # Claim and verdict hashes recompute from the stored dicts
        # (created_at/decided_at excluded, as in schema.py), so a
        # rewritten statement or outcome breaks the binding.
        claim_body = {k: v for k, v in claim.items()
                      if k != "created_at"}
        if verdict.get("claim_hash") != sha256_hex(
                canonical(claim_body)):
            raise ValueError("verdict claim_hash does not recompute")
        evidence = claim.get("evidence")
        if not isinstance(evidence, list) or len(evidence) != 1 \
                or not isinstance(evidence[0], dict) \
                or evidence[0].get("kind") != "eval_report" \
                or evidence[0].get("sha256") != sha256_hex(
                    canonical(report)):
            raise ValueError(
                "claim evidence is not the bound eval report")

    # -- live API ---------------------------------------------------
    def experiments(self) -> dict:
        return self._replay(self._log.records)

    def get(self, experiment_id: str) -> dict | None:
        return self.experiments().get(experiment_id)

    def anchor(self) -> tuple[int, str]:
        return self._log.anchor()

    def verify_chain(self, *, anchor=None) -> bool:
        return self._log.verify_chain(anchor=anchor)

    def audit_trail(self) -> list[dict]:
        return self._log.audit_trail()

    def register(self, experiment_id: str, *, actor: str,
                 source_skill_name: str, source_domain: str,
                 target_skill_name: str, target_domain: str,
                 source_content: str, target_suite_bytes: bytes,
                 threshold: float, min_n: int = 12,
                 max_adaptation_fraction: float = 0.5,
                 adaptation_surface=None,
                 registered_at: str | None = None) -> dict:
        """Pre-register an experiment. The target suite is parsed
        and hash-pinned here, before any target skill is scored;
        the threshold and adaptation surface are frozen with it."""
        _check_text(experiment_id, "experiment_id", MAX_ID_CHARS)
        _check_text(actor, "actor", MAX_ACTOR_CHARS)
        _check_text(source_skill_name, "source_skill_name",
                    MAX_ID_CHARS)
        _check_text(target_skill_name, "target_skill_name",
                    MAX_ID_CHARS)
        _check_text(source_domain, "source_domain", MAX_DOMAIN_CHARS)
        _check_text(target_domain, "target_domain", MAX_DOMAIN_CHARS)
        if source_domain == target_domain:
            raise TransferError(
                "source and target domains must differ; "
                "same-domain is not a transfer")
        _check_content(source_content, "source skill")
        threshold = _check_threshold(threshold)
        if type(min_n) is not int or min_n < MIN_N_FLOOR:
            raise TransferError(
                f"min_n must be an int >= {MIN_N_FLOOR}")
        max_adaptation_fraction = _check_fraction(
            max_adaptation_fraction, "max_adaptation_fraction")
        if not isinstance(target_suite_bytes, (bytes, bytearray)):
            raise TransferError("target suite must be bytes")
        suite = parse_suite(bytes(target_suite_bytes))
        if suite.get("skill") not in (None, target_skill_name):
            raise TransferError(
                f"target suite is for {suite.get('skill')!r}, "
                f"not {target_skill_name!r}")
        if len(suite["cases"]) > MAX_SUITE_CASES:
            raise TransferError(
                f"target suite exceeds {MAX_SUITE_CASES} cases")
        segments, adaptations = _derive_source_core(
            source_content, adaptation_surface)
        registered_at = registered_at or now_iso()
        _parse_ts(registered_at, "registered_at")
        body = {
            "event": "registered",
            "experiment_id": experiment_id,
            "actor": actor,
            "registered_at": registered_at,
            "source_skill_name": source_skill_name,
            "source_domain": source_domain,
            "target_skill_name": target_skill_name,
            "target_domain": target_domain,
            "source_sha256": sha256_hex(source_content),
            "core_sha256": core_hash(segments),
            "core_segments": len(segments),
            "adaptation_surface": [
                {"id": rid,
                 "source_sha256": sha256_hex(inner),
                 "source_bytes": len(inner.encode("utf-8"))}
                for rid, inner in adaptations],
            "target_suite_sha256": sha256_hex(
                bytes(target_suite_bytes)),
            "suite_n": len(suite["cases"]),
            "threshold": threshold,
            "min_n": min_n,
            "max_adaptation_fraction": max_adaptation_fraction,
        }
        with self._log.locked():
            self._log.refresh()
            if experiment_id in self.experiments():
                raise TransferError(
                    f"experiment already registered: {experiment_id}")
            return self._log.append(body)

    def score(self, experiment_id: str, *, actor: str,
              source_content: str, target_content: str,
              target_suite_bytes: bytes,
              scored_at: str | None = None) -> TransferResult:
        """Score the adapted target skill exactly once, against the
        pre-registered suite and core. Every protocol violation is
        refused before scoring; a below-threshold score is filed
        as outcome=fail, never suppressed."""
        _check_text(actor, "actor", MAX_ACTOR_CHARS)
        _check_content(source_content, "source skill")
        _check_content(target_content, "target skill")
        if not isinstance(target_suite_bytes, (bytes, bytearray)):
            raise TransferError("target suite must be bytes")
        scored_at = scored_at or now_iso()
        scored_ts = _parse_ts(scored_at, "scored_at")
        with self._log.locked():
            self._log.refresh()
            exp = self.experiments().get(experiment_id)
            if exp is None:
                raise TransferError(
                    f"experiment {experiment_id!r} was never "
                    "registered; scoring without pre-registration "
                    "is refused")
            if exp["scoring"] is not None:
                raise TransferError(
                    f"experiment {experiment_id!r} already scored "
                    "under this registration; a second attempt "
                    "needs a new registration (no tuning on the "
                    "score)")
            reg = exp["registration"]
            if scored_ts < _parse_ts(reg["registered_at"],
                                     "registered_at"):
                raise TransferError(
                    "scored_at precedes registered_at; "
                    "pre-registration order violated")
            if sha256_hex(source_content) != reg["source_sha256"]:
                raise TransferError(
                    "source skill bytes do not match the "
                    "registered source hash")
            if sha256_hex(bytes(target_suite_bytes)) \
                    != reg["target_suite_sha256"]:
                raise TransferError(
                    "target suite bytes do not match the "
                    "pre-registered suite hash (suite changed "
                    "after registration)")
            segments, adaptations = split_adaptation(target_content)
            declared_ids = [s["id"]
                            for s in reg["adaptation_surface"]]
            if [rid for rid, _ in adaptations] != declared_ids:
                raise TransferError(
                    "target adaptation regions "
                    f"{[rid for rid, _ in adaptations]} do not "
                    f"match the declared surface {declared_ids}")
            target_core = core_hash(segments)
            if target_core != reg["core_sha256"]:
                raise TransferError(
                    "target core differs from the registered "
                    "source core; only declared adaptation regions "
                    "may change (core tamper refused, not scored)")
            regions = []
            total_adaptation = 0
            for (rid, inner), declared in zip(
                    adaptations, reg["adaptation_surface"]):
                target_bytes = len(inner.encode("utf-8"))
                total_adaptation += target_bytes
                regions.append({
                    "id": rid,
                    "source_bytes": declared["source_bytes"],
                    "target_bytes": target_bytes})
            fraction = total_adaptation / len(
                target_content.encode("utf-8"))
            if fraction > reg["max_adaptation_fraction"]:
                raise TransferError(
                    f"adaptation fraction {fraction:.3f} exceeds "
                    f"the pre-declared maximum "
                    f"{reg['max_adaptation_fraction']}; the core "
                    "would no longer be the capability being "
                    "transferred")
            adaptation_diff = {
                "regions": regions,
                "total_target_adaptation_bytes": total_adaptation,
                "adaptation_fraction": fraction}
            suite = parse_suite(bytes(target_suite_bytes))
            results = score_suite(suite, source_content,
                                  target_content)
            n = len(results)
            before_count = sum(1 for r in results if r["before"])
            after_count = sum(1 for r in results if r["after"])
            before, after = before_count / n, after_count / n
            outcome = derive_outcome(
                before_count, after_count, n,
                threshold=reg["threshold"], min_n=reg["min_n"])
            report = make_bound_eval_report(
                skill_name=reg["target_skill_name"],
                base_sha256=reg["source_sha256"],
                proposed_sha256=sha256_hex(target_content),
                metric="pass_rate", before=before, after=after,
                higher_is_better=True, n=n,
                runner=RUNNER_ID, runner_version=RUNNER_VERSION,
                suite_sha256=reg["target_suite_sha256"],
                results=results)
            ref, data = make_eval_evidence(
                report, evidence_id=f"eval:{experiment_id}",
                source="eval:trusted-runner",
                captured_at=scored_at)
            claim = Claim(
                id=f"transfer:{experiment_id}",
                action=Action(
                    id=f"transfer-action:{experiment_id}",
                    actor=actor, kind="transfer_experiment",
                    description=(
                        f"{reg['source_skill_name']} "
                        f"({reg['source_domain']}) -> "
                        f"{reg['target_skill_name']} "
                        f"({reg['target_domain']})"),
                    metadata={"experiment_id": experiment_id}),
                claim_type=CLAIM_TYPE,
                statement=(
                    f"transfer experiment {experiment_id} outcome "
                    f"is {outcome}: pass_rate {before:.4f} -> "
                    f"{after:.4f} (n={n}, pre-declared threshold "
                    f"{reg['threshold']})"),
                required_evidence=("eval_report",),
                evidence=[ref], created_at=scored_at)
            # The gate re-scores both contents against the
            # pre-registered suite and re-derives the outcome;
            # the filed numbers cannot drift from the contents.
            rescored = score_suite(suite, source_content,
                                   target_content)
            extra = [
                Check("transfer:core_preserved", "pass",
                      f"target core hash matches registered core "
                      f"{target_core[:16]}..."),
                Check("transfer:pre_registered", "pass",
                      "registration precedes scoring in the "
                      "hash-chained log; suite hash matches"),
                Check("transfer:rescore",
                      "pass" if rescored == results else "fail",
                      "gate re-scored source and target against "
                      "the pre-registered suite"),
                Check("transfer:outcome_derived",
                      "pass" if derive_outcome(
                          before_count, after_count, n,
                          threshold=reg["threshold"],
                          min_n=reg["min_n"]) == outcome else "fail",
                      f"outcome {outcome} derived from the "
                      f"pre-declared threshold "
                      f"{reg['threshold']}"),
            ]
            verdict = evaluate(
                claim, evidence_data={ref.id: data},
                extra_checks=extra,
                known_types=DEFAULT_CLAIM_TYPES + (CLAIM_TYPE,),
                decided_at=scored_at)
            body = {
                "event": "scored",
                "experiment_id": experiment_id,
                "actor": actor,
                "scored_at": scored_at,
                "target_sha256": sha256_hex(target_content),
                "target_core_sha256": target_core,
                "adaptation_diff": adaptation_diff,
                "report": report,
                "outcome": outcome,
                "claim": claim.to_dict(),
                "verdict": verdict.to_dict(),
            }
            record = self._log.append(body)
            return TransferResult(
                experiment_id=experiment_id, outcome=outcome,
                before=before, after=after, n=n,
                threshold=reg["threshold"],
                adaptation_diff=adaptation_diff, report=report,
                claim=claim, verdict=verdict, record=record)
