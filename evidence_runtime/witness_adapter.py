"""Witness adapter: how the witness PR gate plugs into the runtime.

Witness (~/workspace/witness, MIT) is a deterministic, fail-closed PR
integrity gate: PASS / REVIEW / BLOCK, exit codes 0 / 2 / 1, and infra
or policy errors are BLOCK, never PASS. This adapter is deliberately
thin for v0: it maps a witness result onto a runtime Check and defines
the interface a real subprocess integration must satisfy. It does not
copy witness code and does not import it.

Real integration (post-v0): run
    witness verify --base <sha> --head <sha> --report <path>
in the target repo, parse the canonical report, and feed
report["verdict"] + report digest in as the check + an EvidenceRef of
kind "witness_report". Pre-action use: gate a proposed diff before an
agent applies it. Post-action use: verify the diff the agent produced
against the base contract before its claim can be ACCEPTED.
"""
from __future__ import annotations

from typing import Callable

from .schema import Check

# witness verdict -> runtime check status. REVIEW is not a pass:
# uncertainty becomes NEEDS_EVIDENCE, never fabricated certainty.
_WITNESS_MAP = {"PASS": "pass", "REVIEW": "missing", "BLOCK": "fail"}
_WITNESS_EXIT = {0: "PASS", 2: "REVIEW", 1: "BLOCK"}


def witness_check(verdict: str | None = None,
                  exit_code: int | None = None,
                  detail: str = "") -> Check:
    """Map a witness result to a Check, fail-closed on anything odd.

    Verdict and exit code must AGREE when both are supplied: a PASS
    riding on exit_code=1 (or any mismatched/unknown combination) is
    a fail, never a pass. Neither signal overrides the other.
    """
    norm = verdict.upper() if isinstance(verdict, str) else None
    if verdict is not None and norm not in _WITNESS_MAP:
        return Check("witness", "fail",
                     f"unrecognised witness verdict {verdict!r}; "
                     f"fail-closed")
    if exit_code is not None:
        if isinstance(exit_code, bool) or not isinstance(exit_code, int) \
                or exit_code not in _WITNESS_EXIT:
            return Check("witness", "fail",
                         f"unrecognised witness exit_code "
                         f"{exit_code!r}; fail-closed")
        implied = _WITNESS_EXIT[exit_code]
        if norm is not None and norm != implied:
            return Check("witness", "fail",
                         f"witness verdict {norm} disagrees with "
                         f"exit_code {exit_code} ({implied}); "
                         f"fail-closed")
        norm = implied
    if norm is None:
        return Check("witness", "fail",
                     "no witness verdict or exit_code; fail-closed")
    return Check("witness", _WITNESS_MAP[norm],
                 detail or f"witness verdict {norm}")


class WitnessGateAdapter:
    """Interface stub: runner returns (verdict, detail) for a claim.

    runner=None means witness is not wired up yet; check() then returns
    "missing" so claims that require the witness gate cannot be
    ACCEPTED until it is. A runner that raises is a BLOCK (fail),
    mirroring witness's own infra-error-is-BLOCK rule.
    """

    name = "witness"

    def __init__(self, runner: Callable | None = None):
        self._runner = runner

    def check(self, claim) -> Check:
        if self._runner is None:
            return Check("witness", "missing",
                         "witness gate not configured")
        try:
            result = self._runner(claim)
            if isinstance(result, dict):
                return witness_check(
                    verdict=result.get("verdict"),
                    exit_code=result.get("exit_code"),
                    detail=result.get("detail", ""))
            if len(result) == 3:
                verdict, exit_code, detail = result
                return witness_check(verdict=verdict,
                                     exit_code=exit_code, detail=detail)
            verdict, detail = result
        except Exception as exc:  # infra error => BLOCK, witness rule
            return Check("witness", "fail", f"witness runner error: {exc}")
        return witness_check(verdict=verdict, detail=detail)
