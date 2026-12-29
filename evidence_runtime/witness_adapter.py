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
    """Map a witness result to a Check, fail-closed on anything odd."""
    if verdict is None and exit_code is not None:
        verdict = _WITNESS_EXIT.get(exit_code)
    status = _WITNESS_MAP.get(str(verdict).upper()) if verdict else None
    if status is None:
        return Check("witness", "fail",
                     f"unrecognised witness result "
                     f"(verdict={verdict!r}, exit_code={exit_code!r}); "
                     f"fail-closed")
    return Check("witness", status,
                 detail or f"witness verdict {str(verdict).upper()}")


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
            verdict, detail = self._runner(claim)
        except Exception as exc:  # infra error => BLOCK, witness rule
            return Check("witness", "fail", f"witness runner error: {exc}")
        return witness_check(verdict=verdict, detail=detail)
