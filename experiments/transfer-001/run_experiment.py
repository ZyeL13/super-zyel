#!/usr/bin/env python3
"""transfer-001 runner: two phases, deliberately separate.

    python3 experiments/transfer-001/run_experiment.py register
    # ... adapted target-skill.md is written only after this ...
    python3 experiments/transfer-001/run_experiment.py score

Registration pre-commits the target suite hash, threshold,
minimum n, maximum adaptation fraction, and the declared
adaptation surface into transfer-log.jsonl (hash-chained).
Scoring refuses a changed suite, a changed core, or a second
attempt under the same registration. The result is filed as a
transfer_result claim whatever the outcome; result.json is a
readable summary of the scoring event in the log.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from evidence_runtime.schema import sha256_hex  # noqa: E402
from evidence_runtime.transfer import TransferLog  # noqa: E402

EXPERIMENT_ID = "transfer-001"
SOURCE_SKILL = ROOT / "skills" / "evidence-first-claims" / "SKILL.md"
REGISTRY = ROOT / "skills" / "registry.json"
SUITE = HERE / "target-eval.json"
TARGET_SKILL = HERE / "target-skill.md"
LOG = HERE / "transfer-log.jsonl"
RESULT = HERE / "result.json"

THRESHOLD = 0.8
MIN_N = 12
MAX_ADAPTATION_FRACTION = 0.5


def source_content() -> str:
    """Source skill bytes, verified against the skills registry
    hash pin -- the capability being transferred is the registered
    skill, not whatever happens to be on disk."""
    data = SOURCE_SKILL.read_bytes()
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    entry = next(e for e in registry["skills"]
                 if e["name"] == "evidence-first-claims")
    if sha256_hex(data) != entry["sha256"]:
        raise SystemExit(
            "source skill does not match its registry hash pin")
    return data.decode("utf-8")


def adaptation_surface(source: str) -> list[dict]:
    """Declared adaptable spans of the source skill. Everything
    else -- procedure steps 3-6, the rules, the self-improvement
    section -- is core and must survive byte-identical."""
    framing_end = source.index("## Procedure")
    return [
        {"id": "domain-framing",
         "source_text": source[:framing_end]},
        {"id": "claim-types",
         "source_text": "(`tests_pass`, `bug_fixed`, `shipped`, "
                        "`action_done`)"},
        {"id": "evidence-kinds",
         "source_text": "(e.g. `commit`, `test_report`)"},
    ]


def register() -> int:
    source = source_content()
    log = TransferLog(LOG)
    record = log.register(
        EXPERIMENT_ID, actor="operator",
        source_skill_name="evidence-first-claims",
        source_domain="software-claims",
        target_skill_name="evidence-first-bounty-reports",
        target_domain="bounty-report-claims",
        source_content=source,
        target_suite_bytes=SUITE.read_bytes(),
        threshold=THRESHOLD, min_n=MIN_N,
        max_adaptation_fraction=MAX_ADAPTATION_FRACTION,
        adaptation_surface=adaptation_surface(source))
    print(f"registered {EXPERIMENT_ID} at {record['registered_at']}")
    print(f"  source sha256 {record['source_sha256']}")
    print(f"  core sha256   {record['core_sha256']}")
    print(f"  suite sha256  {record['target_suite_sha256']} "
          f"(n={record['suite_n']}, threshold={record['threshold']}, "
          f"min_n={record['min_n']}, max adaptation fraction="
          f"{record['max_adaptation_fraction']})")
    print(f"  log anchor {log.anchor()}")
    return 0


def score() -> int:
    source = source_content()
    target = TARGET_SKILL.read_text(encoding="utf-8")
    log = TransferLog(LOG)
    result = log.score(
        EXPERIMENT_ID, actor="operator",
        source_content=source, target_content=target,
        target_suite_bytes=SUITE.read_bytes())
    summary = {
        "experiment_id": EXPERIMENT_ID,
        "outcome": result.outcome,
        "before": result.before,
        "after": result.after,
        "n": result.n,
        "threshold": result.threshold,
        "adaptation_diff": result.adaptation_diff,
        "report": result.report,
        "claim_id": result.claim.id,
        "verdict": result.verdict.outcome.value,
        "log_anchor": list(log.anchor()),
        "note": ("verdict ACCEPTED means the result filing is "
                 "accurate; the experiment outcome is the "
                 "'outcome' field, pass/fail/insufficient by the "
                 "pre-declared threshold"),
    }
    RESULT.write_text(json.dumps(summary, indent=2) + "\n",
                      encoding="utf-8")
    print(f"scored {EXPERIMENT_ID}: outcome={result.outcome} "
          f"pass_rate {result.before:.4f} -> {result.after:.4f} "
          f"(n={result.n}, threshold={result.threshold})")
    print(f"  verdict on filing: {result.verdict.outcome.value}")
    print(f"  adaptation fraction "
          f"{result.adaptation_diff['adaptation_fraction']:.3f}")
    print(f"  log anchor {log.anchor()}")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["register"]:
        raise SystemExit(register())
    if sys.argv[1:] == ["score"]:
        raise SystemExit(score())
    print(__doc__, file=sys.stderr)
    raise SystemExit(2)
