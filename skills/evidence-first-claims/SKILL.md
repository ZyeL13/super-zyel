---
name: evidence-first-claims
description: File an agent claim so it can pass the super-zyel fail-closed gate. Use whenever reporting work as done, fixed, shipped, or tests passing.
version: 0.1.0
---

# Evidence-first claims

A claim is never a fact. "Done" without evidence is `NEEDS_EVIDENCE`,
not `ACCEPTED` — no receipt, no claim.

## Procedure

1. State the claim in one sentence, with a claim type the gate knows
   (`tests_pass`, `bug_fixed`, `shipped`, `action_done`).
2. Declare the evidence kinds the claim requires *before* collecting
   them (e.g. `commit`, `test_report`). A claim that declares no
   required evidence cannot be verified and will not be accepted.
3. Attach evidence as hashed references, not prose: each item carries
   its source, sha256, and size, so altered evidence is detected
   instead of silently trusted.
4. Run the gate. Exactly three verdicts exist: `ACCEPTED`,
   `REJECTED`, `NEEDS_EVIDENCE`. Missing or unverifiable evidence is
   `NEEDS_EVIDENCE`; contradicted or tampered evidence is `REJECTED`.
5. Record the verdict in the hash-chained receipt ledger. A verdict
   that is not in the ledger did not happen.
6. If another agent disputes the claim, objections must reference
   specific evidence. "Trust me" is not an objection.

## Rules

- Never let an LLM decide the verdict. A model may explain a verdict
  afterwards; it cannot override a deterministic check.
- Never upgrade missing evidence to a pass because the work "looks
  done". Collect the evidence or report `NEEDS_EVIDENCE`.
- If a check fails, report the failure plainly with the check name
  and detail. Do not retry silently until it passes.

## Improving this skill itself

- A skill patch is a claim too. It needs an eval report produced by
  the trusted eval runner against the registered suite, bound to the
  base and proposed content hashes. Self-reported numbers do not count.
- A patch applies only with explicit human approval, after the gate
  accepts the eval evidence. Never auto-apply a skill change.
