# transfer-001: evidence-first claims, software -> bounty reports

The first real transfer experiment for super-zyel, run under the
protocol in `evidence_runtime/transfer.py`. Status: **scored,
outcome `pass`** -- pass_rate 0.0714 (1/14, source skill on the
target suite) -> 1.0000 (14/14, adapted skill), against the
pre-declared threshold 0.8 at n=14. The result was filed as a
`transfer_result` claim; the gate verdict on the filing is
ACCEPTED (the numbers are accurate), which is distinct from the
experiment outcome. Adaptation was 42.6% of the target skill
bytes; the core survived byte-identical outside the declared
regions. Registration was committed before the adapted skill was
written, so the suite and threshold cannot have been tuned on
the score. See `result.json` and `transfer-log.jsonl`.

## Design

- **Capability**: the registered `evidence-first-claims` skill
  (v0.1.1, hash-pinned in `skills/registry.json`) -- filing a claim
  so a fail-closed gate can judge it, proven in the software-claims
  domain (tests_pass / bug_fixed / shipped).
- **Target domain**: bounty-report claims -- a vulnerability report
  is a claim (severity, scope, impact) that triage judges against
  evidence (reproduction, proof of concept). Different vocabulary,
  same structure: declare evidence first, missing evidence is
  `NEEDS_EVIDENCE`, verdicts are deterministic, receipts are kept.
- **Adaptation surface** (declared at registration, the only spans
  allowed to change):
  - `domain-framing`: frontmatter, title, and intro paragraph.
  - `claim-types`: the example claim-type list in procedure step 1.
  - `evidence-kinds`: the example evidence kinds in step 2.
  Everything else -- procedure steps 3-6, the rules, the
  self-improvement section -- is core and must survive
  byte-identical outside the adaptation markers.
- **Target eval suite**: `target-eval.json`, 14 deterministic
  cases over bounty-report requirements (scope, own accounts,
  severity rationale, affected target, reproduction steps,
  expected vs actual, demonstrated impact, proof of concept,
  redaction, duplicate check, other users' data, remediation,
  triage, no payout promises). Written and hash-pinned at
  registration, before the adapted skill exists.
- **Pre-declared bar**: outcome `pass` iff after >= 0.8 and
  after > before, with n >= 12; `insufficient` below minimum n or
  at ceiling; otherwise `fail`. Adaptation may be at most 50% of
  the target skill bytes. One scoring attempt under this
  registration; a second attempt needs a new registration.
- **Before** is the source skill scored on the target suite;
  **after** is the adapted skill. The result is filed as a
  `transfer_result` claim with the bound eval report as evidence,
  whatever the outcome.

## Process

```bash
python3 experiments/transfer-001/run_experiment.py register
# adapted target-skill.md written after registration
python3 experiments/transfer-001/run_experiment.py score
```

`transfer-log.jsonl` is the hash-chained record: registration
event first, scoring event second. `result.json` (after scoring)
summarises the scoring event.

## Honest limits

Deterministic text checks over skill content, not a behavioural
eval of an agent using the skill. One experiment, one data point --
not proof of general transfer. The adaptation surface and the
suite were declared by the same author who writes the adaptation;
pre-registration prevents tuning after seeing the score, it does
not prevent a weak suite. The suite cases are domain requirements
any competent bounty-report skill should cover, checked leniently
(contains/regex), which is exactly the disclosed eval-runner trust
boundary.
