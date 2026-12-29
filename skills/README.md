# skills/ — curated skill library

Only curated, own skills live here. Each skill is a directory with a
`SKILL.md`, registered in `registry.json` with its version, sha256,
provenance, and status. The registry hash is verified before a skill
is trusted; a file that does not match its registered hash is treated
as tampered, not as an update.

The big archive library stays in **zskills**
(github.com/ZyeL13/zskills, 159 skills, snapshot 2 Dec 2026). It is
not imported wholesale: most of it is a shared/third-party collection
with duplicates, and skills are instructions an agent will follow, so
they are treated like code — audited before they enter here, never
auto-applied.

## Self-improvement rule

A skill change is a claim, judged by the same fail-closed gate as any
other claim (see `evidence_runtime/self_improve.py`):

1. Agent proposes a patch with a rationale.
2. Evidence is an eval report produced by the trusted runner
   (`evidence_runtime/eval_runner.py`) executing the skill's
   hash-registered `eval.json` suite against base and proposed
   content, per-case results included, hashed as an `EvidenceRef`.
   The proposer never supplies the numbers; the gate recomputes
   them and re-scores both contents against the suite.
3. Missing eval → `NEEDS_EVIDENCE`. Regression, base-hash drift, or
   tampered evidence → `REJECTED`.
4. Improvement + all checks pass → `ACCEPTED`, but applying still
   requires explicit human approval. There is no auto-apply path.
5. An applied patch bumps the version, updates the registry hash,
   and appends a hash-chained receipt.

## Cycle artifacts + suite ceiling

Every applied cycle leaves a committable artifact at
`cycles/<proposal-id>.json` (proposal with base+proposed content,
full runner eval report, verdict, receipt, approval attestation),
emitted by `apply_and_record_cycle` in `evidence_runtime/cycle.py`.
Verify one from committed contents alone:

```bash
python3 -m evidence_runtime verify-cycle skills/cycles/IMP-REAL-001.json
```

A receipt without its artifact proves nothing: a hand-forged receipt
verifies identically in the hash chain, but fails artifact
verification because its `verdict_hash` does not commit to the
committed verdict. Approval in the artifact is an operator
attestation, not a cryptographic identity proof.

First real cycle: IMP-REAL-001 took evidence-first-claims to v0.1.1
(runner eval 10/12 -> 12/12, receipt `de1de0e4` in `receipts.jsonl`).
Its artifact was backfilled after audit d97dafb N1 and declares the
reconstruction gap: the original verdict hash cannot be recomputed
because the original proposal metadata was not preserved.

Suite ceiling, honestly: evidence-first-claims now scores 12/12, so
no further patch to it can pass the eval gate until the suite gains
cases the current content fails. Growing the suite is a
human-reviewed change, never something the proposer does to make
its own patch pass.
