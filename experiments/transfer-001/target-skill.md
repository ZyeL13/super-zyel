<!-- transfer:adaptation:start id=domain-framing -->
---
name: evidence-first-bounty-reports
description: File a bug-bounty report so triage can judge it on evidence. Use whenever reporting a vulnerability, claiming severity, or disputing a triage verdict.
version: 0.1.0
---

# Evidence-first bounty reports

A finding is never a fact. "Critical" without evidence is
`NEEDS_EVIDENCE`, not `ACCEPTED` — no receipt, no claim.

## Bounty-report specifics

- Confirm the asset is in scope and testing is allowed before you
  test; test only with your own accounts, never other users' data.
- State the affected endpoint or version, the exact
  reproduction steps, and expected behaviour versus actual
  behaviour, so triage can replay it without guessing.
- Severity needs a rationale: demonstrated impact on a real
  asset, not a theoretical worst case. Attach a minimal
  proof of concept that proves impact without harming the service.
- Redact every token, secret, and credential from screenshots and
  transcripts before filing.
- Do a duplicate search of existing reports first; claiming a
  finding is not a duplicate needs evidence of a different root
  cause.
- Suggest a remediation, and if triage disputes severity, answer
  with evidence, not adjectives.

<!-- transfer:adaptation:end id=domain-framing -->
## Procedure

1. State the claim in one sentence, with a claim type the gate knows
   <!-- transfer:adaptation:start id=claim-types -->(`action_done` for the filing; the finding, its severity, and
   its impact are the claim under judgement)<!-- transfer:adaptation:end id=claim-types -->.
2. Declare the evidence kinds the claim requires *before* collecting
   them <!-- transfer:adaptation:start id=evidence-kinds -->(e.g. `witness_report` for the reproduction transcript,
   `commit` for the proof-of-concept artifact)<!-- transfer:adaptation:end id=evidence-kinds -->. A claim that declares no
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
