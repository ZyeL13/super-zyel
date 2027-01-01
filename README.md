# super-zyel

## No receipt, no claim.

Every agent eventually says "done, fixed it, tests are green" — and
sometimes there is no commit, no CI run, and no evidence behind the
sentence at all. super-zyel is the layer that refuses to take that
sentence on faith.

**super-zyel is an evidence-first agent runtime**: a deterministic,
fail-closed gate that every claim has to pass, hash-chained receipts
for every decision, memory that carries its provenance, a
self-improvement loop that cannot apply its own patches without proof
and human approval, cryptographic identity for who approved what, and
a verifiable ledger whose checkpoints can be anchored on Solana
(devnet today) so third parties can audit history without trusting
the operator.

The strategy in one line: **rent the brain, own everything around
it.** The cognitive core is whichever LLM is plugged in; it is a
commodity. What this project owns is the layer around it — memory,
verification, evidence, permissions, audit, and a learning loop that
cannot run without proof. No LLM sits in the verdict path, so swapping
the model never changes what counts as proven.

## Honest status

This is **not AGI** and does not claim to be. It is a verifiable
autonomous system in embryo: the trust and safety layer is present
and tested; memory (episodic, procedural, semantic, working),
planning, metacognition, continual learning, and grounded agency are
embryos; a cognitive architecture and a world model are absent and
rented from the LLM. [ARCHITECTURE.md](ARCHITECTURE.md) maps each
component with its honest status and the roadmap behind it.

Everything below is implemented and covered by the test suite
(730 tests passing, 1 live-devnet test skipped unless explicitly
enabled). Where a mechanism has a known limit, the limit is stated
next to the mechanism, not buried.

## Quickstart

Standard library only, Python 3.11+. No dependencies to install.

```bash
python3 -m evidence_runtime                  # claim -> gate -> receipt demo
python3 -m evidence_runtime improve-demo     # self-improvement loop demo
python3 -m evidence_runtime eval             # run registered skill eval suites
python3 -m evidence_runtime memory-demo      # semantic memory demo
python3 -m evidence_runtime working-demo     # working memory demo
python3 -m evidence_runtime calibration-demo # confidence calibration demo
python3 -m evidence_runtime plan-demo        # plan-as-claims demo
python3 -m evidence_runtime identity-demo    # cryptographic identity demo
python3 -m evidence_runtime checkpoint-demo  # checkpoint + proof bundle demo
python3 -m evidence_runtime cadence-demo     # checkpoint/anchor cadence demo (mock anchor)
python3 -m evidence_runtime transfer-demo    # transfer experiment protocol demo
python3 -m evidence_runtime anchor-demo      # anchor a checkpoint hash on Solana devnet (network)
python3 -m evidence_runtime verify-cycle skills/cycles/IMP-REAL-001.json
python3 -m evidence_runtime verify-bundle <bundle.json> --fingerprint <fp>
python3 -m evidence_runtime verify-bundle <bundle.json> --anchor-pubkey <base58>
python3 -m pytest                            # 730 tests
```

Exit codes are part of the contract, because automation will read
them: demos exit 0 on success; unknown commands and extra arguments
exit 2, never silently ignored. `verify-bundle` exits 0 only on
anchored `PASS`, 3 on `PASS-UNANCHORED` and `PASS-SIGNED-MEMO`
(internally consistent, but not success), 1 on `FAIL`.
`verify-cycle` exits 0 only on a clean `PASS`, 3 on `PASS-LEGACY`,
`PASS-UNANCHORED`, and `PASS_WITH_RECONSTRUCTION_GAP`, 4 on
`UNVERIFIED`, 1 on `FAIL`. `anchor-demo` exits 0 only when the anchor
is confirmed on devnet, 1 on honest failure (unfunded key,
unconfirmed submission), 2 on usage errors.

## How a claim flows

An agent files a **claim** ("the parser tests pass") with attached
**evidence**. The gate — deterministic code, no model judgement —
checks it:

- Evidence complete and every check passes: **ACCEPTED**.
- Evidence failed, tampered, or self-contradictory: **REJECTED**.
- Evidence missing or unverifiable: **NEEDS_EVIDENCE**. Calibrated
  ignorance is a first-class verdict. "I don't know yet" is a valid
  answer; guessing is not.

The claimant does not set the bar. Each claim type has canonical
required evidence defined by the runtime (`tests_pass` needs a
`test_report`; `bug_fixed` needs a `commit` and a `test_report`;
`shipped` needs a `commit`; `skill_improvement` needs an
`eval_report`; `action_done`, `fact_asserted`, and
`forecast_outcome` need at least one recognised kind;
`plan_completed` needs the planner-built `plan_report`, which earns
credit for no other claim type). Evidence content is schema-validated
per kind — a test report with failures is not evidence that tests
pass, a `BLOCK` witness report is not a pass, duplicate JSON keys and
NaN/Infinity are rejected — and every evidence item is bound to a
SHA-256 commitment, so swapped bytes fail integrity.

Every verdict leaves a **receipt** in a hash-chained ledger. Editing
history breaks the chain. Objections are admitted only when they
reference evidence; disputes are capped and recorded. Adapters are
the boundary to the outside world: `EvidenceProducer` and
`PolicyEnforcer` protocols (including a budget policy that rejects
NaN/infinity/boolean amounts), and a witness adapter that maps an
external PR gate's PASS/REVIEW/BLOCK onto pass/missing/fail. Consumer
systems act; super-zyel judges their claims and keeps the receipts.

## Self-improvement, with proof

The runtime may propose patches to its own skills. A proposal is a
claim like any other, and the proposer does not get to invent the
numbers: each skill has a hash-registered eval suite, a trusted
runner in this repo executes the suite against the current and
proposed content case by case, and the gate re-scores both contents
and recomputes the metric itself. Fabricated reports, unregistered
suites, and inflated case counts are rejected. No eval means
`NEEDS_EVIDENCE`; a regression means `REJECTED`; an improvement means
`ACCEPTED` — and still not applied. Skills are instructions an agent
will follow, so they are treated like code: **applying always
requires explicit human approval. There is no auto-apply path.**

The first cycle was real, not a demo: `evidence-first-claims` went
from v0.1.0 to v0.1.1 under proposal IMP-REAL-001, the runner proved
10/12 → 12/12, the gate accepted, a human approved, and the receipt
is in `skills/receipts.jsonl`. An external audit then pointed out
that a receipt alone proves little, so the official apply path
(`apply_and_record_cycle`) now leaves a complete cycle artifact in
`skills/cycles/<proposal-id>.json` — proposal, eval report, verdict,
receipt, approval — validated before applying and rolled back if the
artifact cannot be written. Anyone can recompute the bindings with
`verify-cycle`. IMP-REAL-001 itself was backfilled afterwards and
says so: its original verdict hash cannot be recomputed because the
original proposal metadata was not preserved, so it reports
`PASS_WITH_RECONSTRUCTION_GAP` (exit 3), never a clean pass. A
reconstruction declaration is not provenance, and the status
vocabulary refuses to pretend otherwise. Boolean human approval from
that era is labelled legacy attestation (`PASS-LEGACY`); signed
approval against an unpinned identity registry is `PASS-UNANCHORED`;
signed approval with no registry to check against is `UNVERIFIED`.
Plain `PASS` means signed approval verified against a pinned
registry.

Two honest limits. The eval runner is trusted code in this repo, so
whoever can modify the runner, suite, or registry is inside the trust
boundary; what is closed is the proposer inventing numbers, not weak
suite cases that can be written toward. And the one registered skill
is at its suite ceiling, 12/12: the next patch to it cannot pass the
eval gate until a human reviews and adds cases the current content
fails. That is the gate working as intended.

## Memory: semantic, working, and calibration

**Semantic memory** is a gate-judged fact store. Asserting
(subject, predicate, value) files a `fact_asserted` claim with a
source and evidence. Accepted assertions become trusted facts;
`NEEDS_EVIDENCE` assertions are stored unverified and never returned
as trusted; rejected assertions are audit trail only. Every query
result carries its provenance — source, evidence hashes, verdict,
receipt — because there is no bare-value API. When two trusted facts
contradict, both are kept and flagged contested, and trusted query
returns neither until an explicit evidence-backed supersede resolves
it; superseded facts stay in the store, marked, never deleted.
Confidence is derived from evidence kinds and distinct-source
corroboration, never self-reported. On load, every record's semantics
are re-derived, so a hand-forged record with a tidy hash chain but
impossible content fails to load. The limit, plainly: provenance
proves who asserted what with which evidence, not that the fact is
true, and conflict detection is exact subject+predicate matching,
not language understanding.

**Working memory** is the bounded desk, not the archive: goals,
hypotheses, observations, open questions, pending decisions, capacity
64 by default. Overflow expires due items first, then evicts
lowest-priority oldest — and every eviction and expiry is a recorded
event, never silent. Contradictory hypotheses coexist, labelled as
hypotheses. Working items are not facts and earn zero fact credit:
promotion to semantic memory goes through the same gate with
evidence, is bound to the claim triple and source declared when the
item entered the set, and a failed promotion leaves no trusted fact
behind. Expired-but-unswept items refuse promotion, update, and
resurrection. It is an explicit store, not an attention mechanism;
nothing decides what deserves attention.

**Calibration** closes the loop on confidence. Predictions are
recorded with stated confidence before outcomes are known; outcomes
resolve only through the gate with evidence. From the recorded pairs
the store derives Brier score, reliability bins, and expected
calibration error. The demo is deliberately overconfident — 25
predictions at 0.9, 10 correct — and the numbers say so: Brier 0.49,
ECE 0.5. Below 20 resolved predictions the status is `INSUFFICIENT`
and no score is claimed; that floor cannot be lowered by parameter.
Withholding is differencing-safe: if any subgroup or bin in a report
is below the floor, every score aggregate in that report is withheld
(counts only, status `SUPPRESSED_DIFFERENCING_RISK`), because an
overall score plus an above-floor subgroup would let anyone subtract
out the small group's score exactly. Per-bin adjustment suggestions
are reported as `suggestion_not_applied` and never applied
automatically. A semantic fact's derived confidence can register as
a prediction, bound to the real fact's assertion record,
timestamped at registration — registration backdated before the
fact's latest corroboration is refused, since the confidence then
was not the confidence now — and resolved through the fact-status
path, against that same fact record, when the fact is superseded or
confirmed.
Selection bias — only registering easy predictions — is real and
undetectable by the store; the numbers measure the predictions that
were recorded.

## Planning: plan-as-claims

A plan is a DAG of steps, and each step is a claim with canonical
evidence requirements and dependencies. A step is done only when the
gate accepts its evidence; there is no mark-done API and caller
verdicts are never trusted. Claiming a step before its dependencies
are accepted is refused outright. A step claimed without evidence is
`blocked_on_evidence`, not done, and its dependents wait. A rejected
step fails that plan version and blocks its dependents permanently;
the way out is a revised plan that supersedes the old one, never an
edited history. Plan status and progress are derived from step
verdicts, and completion is filed as its own `plan_completed` claim
whose report the planner builds from derived state. The planner
judges step claims; it does not generate plans or execute steps —
that remains the LLM's and other systems' work. Dependencies are a
plain DAG: no conditional branches, no replanning intelligence yet.

## Identity: authority is granted, never asserted

Approvals used to be a boolean an operator recorded. Now there is
cryptographic identity: Ed25519 keys for humans and agents, a
hash-chained identity registry, and approvals as signatures over the
exact proposal id and proposed-content hash — approving patch A can
never apply patch B. Nonces are consumed into the identity log at
apply time, so replayed approvals are refused. Verdicts can be
identity-signed for third-party verification; gate HMAC and identity
signature prove different things (the gate produced this verdict vs.
a scope holder endorsed it) and are never conflated. A verdict the
gate never produced, signed by a `verdict_sign` holder, is refused by
default and labelled `signer-minted` when explicitly allowed.

The lifecycle is complete: self-signed registration
(proof of possession), rotation signed by the old key plus proof of
the new one (old signatures verify historically, new approvals from
a rotated-out key are refused), revocation by the key itself or a
live designated recovery identity, expiry, and scoped, expiring,
use-limited delegation whose full chain is re-validated at every use
and which can never exceed the delegator's authority, in scope or in
time.

The load-bearing rule, learned from an external audit that rejected
an earlier version: **registration confers no authority.** A new
identity starts with nothing it can use; asserted roles and scopes
are inert. Authority arrives only via grants signed by an
`identity_admin` holder, and the sole initial admin is the
explicitly marked genesis identity — the first event of an empty
registry. Anchoring is always stated: results against a registry
pinned by genesis fingerprint or anchor are `identity-anchored`,
against an unpinned registry `identity-unanchored`, and signed apply
against an unpinned registry is refused unless explicitly accepted
under that label. Legacy boolean approval and per-process HMAC paths
remain, labelled `PASS-LEGACY` and `legacy-hmac` in their statuses,
not in fine print.

Limits, stated plainly: the Ed25519 implementation is pure Python
(the runtime is standard-library only) and is **not side-channel
resistant**; do not use it where an attacker can measure the signing
process on the same machine. Key custody is the operator's problem —
mode-0600 key files, symlinks refused, no hardware keys, no
passphrase encryption. A signature proves which key approved what,
never that the approval was correct or informed. Binding an identity
id to a real human is out-of-band; registration is first-come.

## Verifiable ledger: checkpoints and proof bundles

Every store in the runtime — receipts, semantic and working memory,
calibration, planning, identity, skill receipts, cycle receipts — is
an append-only hash-chained log. A **checkpoint** is a signed
statement committing to all of them at once: each store's length,
head hash, and store-name-bound Merkle root, or an explicit absent
marker for a known store whose file is missing, so deleting a store
file is visible in the next checkpoint instead of clean.
Checkpoints are themselves hash-chained by sequence number and
previous-checkpoint hash, coverage is recorded explicitly, and a
store may leave coverage only via a signed retirement record.
Creating a checkpoint that its own verifier would fail — truncated
store, rewritten prefix, absurd timestamp — is refused at creation,
not published and caught later. Prefix consistency is a real
RFC 6962 consistency proof, not a retained head hash.

From a checkpoint you export a **proof bundle**: full records, or
Merkle inclusion proofs for selected records plus the consistency
proof. Anyone can verify it with `verify-bundle`, no server of ours
involved. But "without trusting us" has a condition, and the status
vocabulary enforces it: a plain `PASS` (exit 0) requires a trust
anchor the verifier supplies — a pinned signer fingerprint and/or a
trusted previous checkpoint, or a matching on-chain anchor (below).
Without one, an internally consistent bundle is `PASS-UNANCHORED`
(exit 3), because a fabricated history signed by a key created a
minute ago is also internally consistent. Against an anchor, edited
records, truncated or dropped stores, replayed checkpoints, forged
signatures, and signer changes without a rotation proof all `FAIL`.
Unsigned checkpoints exist and are labelled weaker, never dressed as
signed.

A checkpoint proves consistency with the heads it commits to, never
the truth of the records. Without external publication an operator
can still withhold or wholesale-replace a checkpoint; the verifier
catches inconsistency against what it already trusts. Closing that
gap is what anchoring is for.

## Solana anchoring (devnet)

Phase 4 publishes the checkpoint hash as a Solana memo transaction
from a dedicated anchoring key whose only job is paying memo fees.
What goes on-chain is the hash, the checkpoint sequence number, the
signer fingerprint, and the cluster genesis hash — no records, no
memory, no chain-of-thought. The blockchain is a notary, not a
database. Status today is **devnet, proven live**; mainnet is
deliberately not enabled, no shipped CLI path enables it, and the
provider refuses a mainnet genesis without an explicit double
acknowledgement. That decision is the operator's to revisit; the
mechanism is cluster-agnostic and already tested.

Cluster identity comes from the endpoint's own genesis hash, never
its URL — a generic mainnet endpoint cannot pass as "custom", and a
userinfo trick cannot impersonate devnet. An unrecognised genesis
publishes only under an explicit operator declaration recorded as
`declared-not-verified`. Publish is conflict-refusing (a different
hash for the same sequence is refused before any fee), idempotent
for the identical checkpoint, balance-checked, and reports
`anchored` only after the transaction is observed confirmed; before
that it is `submitted-unconfirmed`. The pending submission is
persisted before sending, in the safe shape by default: the pending
path is derived from the anchoring pubkey in a canonical state
directory, not from the key file's location, so a copied key shares
reconciliation state instead of double-paying. Publish with no
derivable pending path is refused unless explicitly accepted under a
`none-accepted-no-reconciliation` label. Corrupted or tampered
pending state fails closed before any fee. Publishing is serialised
per anchoring key — in-process lock plus an ownership-token,
heartbeat-refreshed lockfile — with ownership re-validated
immediately before sending, so parallel conflicting publishes cannot
both anchor and poison a sequence number.

Verification is symmetric. `verify-bundle --anchor-pubkey <base58>`
fetches the anchor from chain (devnet RPC by default, devnet genesis
expected unless the verifier says otherwise) and matches it against
the bundle. Anchored credit requires on-chain inclusion established
by the recognised Solana provider — recognised by exact class
identity, not spoofable name strings — with the record's evidence
re-verified, checked against the verifier's expected genesis/cluster.
Record-asserted cluster, status, and slot fields are never trusted.
Evidence carried by an unrecognised provider — a signed transaction
message and memo — proves the anchoring key signed that memo, not
that it ever landed on-chain, so it earns `PASS-SIGNED-MEMO`
(exit 3, `anchored` false), and a memo bound to another cluster's
genesis earns nothing for the claimed cluster. Fetch pins the
anchoring pubkey (anyone can memo anything), paginates the key's
whole visible history with an explicit search-incomplete failure at
the bound, trusts no listing hints, and re-verifies the transaction
signature locally, so a lying RPC cannot invent an anchor without
the private key.

Limits: an anchor proves the hash existed by a slot and was
published by that key — not record truth, not ledger completeness.
Fetch trusts the RPC endpoint's view of history unless cross-checked
against another endpoint or explorer. Devnet can reset, so a devnet
anchor is proof of mechanism, not a durable record. Anchoring-key
custody is the operator's: mode-0600 file outside the repo, never
committed.

One decision is locked: **the ledger stays chain-agnostic.** Solana
is one anchoring provider behind an interface. If anchoring moves,
the cognitive core and trust engine do not move with it.

## Cadence: checkpoints without remembering

Checkpointing used to be a manual act, which meant the verifiable
ledger lived only when the operator remembered. `CadenceRunner`
closes that with a policy — checkpoint every N new records and/or
every T seconds, optionally anchor each checkpoint — invoked by an
external scheduler:

```python
from evidence_runtime.cadence import CadencePolicy, CadenceRunner

runner = CadenceRunner(
    "/path/to/workspace",
    CadencePolicy(every_n_records=50, every_seconds=3600,
                  anchor=False),
    signer_keypair=operator_key, signer_id="operator")
result = runner.tick()   # decides due / skipped / heartbeat
```

```cron
# Tick every 10 minutes; the runner decides if anything is due,
# so over-ticking is harmless.
*/10 * * * * cd /path/to/workspace && python3 -c "from evidence_runtime.cadence import CadencePolicy, CadenceRunner; CadenceRunner('.', CadencePolicy(every_n_records=50, every_seconds=3600)).tick()"
```

Due by growth means covered stores grew by N records since the last
checkpoint; due by time means T seconds elapsed since the last
checkpoint (frequent ticks cannot postpone it — elapsed is measured
from the checkpoint, not the last tick). A time-due tick with no
store change mints a **heartbeat** checkpoint, labelled as such in
the run history, never disguised as growth. A tick that is not due
records `skipped` and mints nothing.

State is a hash-chained run history (`cadence-state.jsonl`):
every tick's outcome, reason, checkpoint seq/hash, store
lengths/heads, growth, elapsed, and anchor results, replay-validated
on load so tampering fails closed. Checkpoint files
(`checkpoints/checkpoint-NNNNNN.json`) are written before the state
event that records them, atomically and without clobbering. Crash
safety is reconciliation, but the checkpoint directory is not
trusted: an orphan checkpoint the state does not know yet is adopted
only if it is signed by the configured signer (exact fingerprint and
identity, registry-checked when a registry is configured), its store
commitments are continuous with the previous checkpoint, and they
match a prefix of the current workspace stores. An unsigned,
wrong-signer, or fabricated-store orphan is refused loudly — never
anchored, never made the baseline. A runner with no signer refuses
orphans too, unless the operator explicitly opts into
`accept_unsigned_orphans=True`, which is labelled in the tick result
and state. State claiming a checkpoint whose file is gone, a
sequence gap, or a state/file hash conflict all fail closed.

With `anchor=True`, each new checkpoint is published through the
injected provider, or through `SolanaAnchorProvider` on its devnet
default when an anchoring keypair is supplied (loaded from its key
file, so pending-anchor reconciliation derives the canonical
per-pubkey state). Publishes are bounded per tick
(`max_publishes_per_tick`, default 5) in sequence order; the
remainder stays queued and labelled. `anchored` is recorded only
from the recognised Solana provider with verified evidence; a
generic provider's claim is recorded `published_unverified` and stays
pending. Anchored status replayed from the unsigned state file is
labelled state-claimed and re-verified through the provider before
it suppresses a retry. An anchor failure never loses the checkpoint:
the failure is recorded immediately, the checkpoint joins a pending
queue with bounded attempts and backoff, and later ticks retry it —
one poisoned pending cannot starve the rest. Enabling anchoring
late queues previously unanchored checkpoints instead of silently
skipping them. Concurrent ticks are serialised by a kernel flock on the lockfile
(a paused holder cannot be stale-stolen into a double publish;
ownership is revalidated before every publish and state append);
exactly one wins, the other returns `locked` and records nothing.
Every publish first writes a durable per-sequence publish-intent
record: if the outcome is ever unknown (crash, lost result, lockfile
unlinked mid-publish), the sequence is labelled `submitted-unknown`
and never blindly republished — fetch-capable providers reconcile
it, generic providers wait for operator resolution. Timing claimed
by the unsigned state file is bounded and labelled state-claimed;
it cannot wedge ticks or force a mint from far outside the trusted
window.
Checkpoint creation is durable in state before any publish, queued
seqs are fetch-verified before republishing, and every
non-confirming outcome — including `submitted-unconfirmed` — counts
toward the attempt bound. Baseline stores and checkpoint creation
time are derived from the checkpoint file, never trusted from the
unsigned state. Retire/rotation passthrough config is idempotent
across ticks. Backdated and
far-future ticks are refused, and a skipped tick cannot poison the
monotonic baseline. Every supplied anchor/signer option either takes
effect or is refused at construction; `retire_stores` and
`rotation_prev_keypair` pass through for coverage changes and signer
rotation.

Honest limits: this is a runner, not a daemon — cron or systemd own
the clock, and a workspace nobody ticks does not checkpoint.
Cadence state is not itself a checkpointed store (it records
checkpoints; committing to it from inside one would be circular),
though its hash chain is tamper-evident against an externally stored
anchor like every store here. Devnet anchoring costs zero-value SOL;
if mainnet is ever enabled, each anchored checkpoint costs one memo
transaction fee, so anchor cadence becomes a small recurring cost to
budget for. Growth counts records, not importance: a same-length
rewrite waits for the time trigger, and checkpoint creation then
refuses it against the previous checkpoint, as it should.

## Transfer experiments: one capability, another domain

`transfer.py` runs the experiment ARCHITECTURE.md closes with: take
a capability proven in one domain, apply it unchanged in structure
to a different domain, measure on an eval set not tuned on, file
the result as a claim. The protocol is enforced, not aspirational:

- **Core preservation.** The target skill may change only declared
  adaptation regions (marker-delimited in the target; declared as
  exact source substrings at registration when the source carries
  no markers). Everything outside the markers must match the source
  core byte-for-byte, in order, or scoring is refused. Adaptation
  size is measured and capped by a pre-declared fraction.
- **Pre-registration.** Source hash, core hash, adaptation surface,
  target suite hash, threshold, and minimum n are appended to a
  hash-chained log before any scoring. Scoring unregistered,
  scoring twice under one registration, or scoring against a suite
  changed after registration are all refused — the suite cannot be
  tuned on the score without leaving the chain.
- **Honest filing.** Scoring reuses the trusted eval runner
  (source skill is "before", adapted skill is "after", per-case
  results recorded, gate re-scores). The result is filed as a
  `transfer_result` claim whose statement is the outcome and
  numbers; outcome (`pass` / `fail` / `insufficient`) is derived
  from the pre-declared threshold, never asserted. A failed
  transfer files as outcome `fail` with an ACCEPTED filing verdict
  (the numbers are accurate) — negative results are recorded, not
  suppressed. `transfer-demo` shows exactly that shape.

**First run** (`experiments/transfer-001/`): the registered
`evidence-first-claims` skill (software claims) transferred to
bounty-report claims. The 14-case target suite and threshold 0.8
were registered and committed before the adapted skill was
written. Result: pass_rate **0.0714 -> 1.0000** (n=14), outcome
`pass`, adaptation 42.6% of target bytes, core byte-identical.
Honest limits: deterministic text checks over skill content, not a
behavioural eval; one experiment is one data point, not proof of
general transfer; the adaptation surface is declared, not
discovered; suite and adaptation share an author, so
pre-registration proves no post-score tuning, not suite quality.

## Architecture at a glance

| Component | Status | Where |
|---|---|---|
| Cognitive architecture | Absent (rented LLM) | — |
| World model | Absent | — |
| Continual learning | Embryo | `self_improve.py`, `eval_runner.py`, `cycle.py` |
| Reasoning & planning | Embryo | `planning.py` (plan-as-claims) |
| Memory (episodic / procedural / semantic / working) | Embryo, 4 of 4 | `ledger.py`, `skills/`, `memory.py`, `working_memory.py` |
| Metacognition | Embryo | `NEEDS_EVIDENCE`, `calibration.py` |
| Grounded agency | Embryo | `adapters.py`, `witness_adapter.py` |
| Trust & safety layer | Present | `gate.py`, `identity.py`, `checkpoint.py`, `solana_anchor.py`, `cadence.py` |

The full map, the reasoning behind it, and the five-phase roadmap
(planning foundation → cryptographic identity → verifiable ledger →
Solana anchoring → decentralized agent network) are in
[ARCHITECTURE.md](ARCHITECTURE.md). Phases 1–3 are present in embryo,
phase 4 is present on devnet with mainnet deliberately deferred, and
phase 5 is future work that only makes sense once other people use
the earlier phases. One rule from the roadmap is absolute: **the
full memory and the agent's chain-of-thought never go on-chain** —
only hashes, metadata, signatures, and proofs; original data stays
off-chain, access-controlled.

## Concurrent writers

Every whole-file store — semantic memory, working memory,
calibration, planning, identity, the receipt ledger, cadence state,
and the skills registry — appends under a cross-process store lock
(kernel flock on a lockfile beside the store, non-inheritable fd),
re-reading and rebasing onto the true on-disk head inside the lock.
Concurrent processes therefore all land, or a writer that cannot
acquire the lock within its bound fails loudly; appends are never
silently lost to a whole-file rewrite. Promote rollback likewise
only ever excises a record provably created by that promote.

## Trust model and honest limits

What the mechanisms prove, and what they do not:

- **Consistency is not truth (the H4 gap).** Schema validation,
  hash commitments, checkpoints, and anchors prove evidence is
  well-formed, self-consistent, and existed at a point in time. A
  fabricated but well-formed test report still passes the gate.
  Producer authenticity needs trusted producers per evidence kind,
  like the eval runner; it is not solved in general.
- **A signature is not truth.** Identity signatures prove which key
  approved or asserted what. They do not prove the approval was
  correct, informed, or unmanipulated.
- **An anchor is not completeness.** It proves a hash existed by a
  slot and was published by the anchoring key. It does not prove
  the ledger behind the hash is complete or truthful, and a signed
  memo that was never submitted proves only the signature
  (`PASS-SIGNED-MEMO`, never anchored credit).
- **Unanchored is not a pass.** Internally consistent histories,
  registries, and bundles without an independent trust anchor get
  distinct non-success statuses and exit code 3. Legacy boolean/HMAC
  paths are labelled legacy wherever they appear.
- **Provenance is not truth.** Memory records who asserted a fact
  with which evidence; contested facts stay contested until resolved
  with evidence. Calibration measures recorded predictions against
  recorded outcomes; selection bias is undetectable by the store.
- **The suite ceiling is real.** `evidence-first-claims` is at
  12/12; further patches wait for human-reviewed suite growth.
  IMP-REAL-001 carries a declared reconstruction gap and reports it
  forever (`PASS_WITH_RECONSTRUCTION_GAP`, exit 3).
- **Mainnet is deferred.** Anchoring is devnet-proven; enabling
  mainnet is a separate operator decision involving funding, fee
  budgeting, cadence, and key custody. Nothing here enables it by
  default or by accident.
- **Code inside the process is inside the boundary.** Anything that
  can call the gate in-process, modify the eval runner, or read the
  key files is trusted by definition. The pure-Python Ed25519 is
  not side-channel resistant, and key custody is the operator's.

## Security model

- Deterministic, fail-closed gate; no LLM in the verdict path.
- Authority is granted, never asserted: registration confers
  nothing, grants come from `identity_admin`, the genesis identity
  is explicit, and anchoring (pinned vs unpinned) is stated in every
  result.
- Human approval is a hard gate for self-modification; skills are
  treated like code; there is no auto-apply.
- Hash-chained append-only stores everywhere, with strict JSON
  parsing (duplicate keys, NaN/Infinity, absurd nesting rejected),
  atomic writes, symlink refusal, size caps, and semantic replay on
  load.
- Evidence is hash-committed and schema-validated per kind; eval
  suites are hash-registered and compute-bounded (catastrophic regex
  shapes refused at parse time).
- Anchoring keys are separate from identity keys, mode-0600, outside
  the repo; cluster identity is genesis-derived; pending-anchor
  reconciliation is the default shape; publish is serialised per key.

## Where this came from

super-zyel is a consolidation, not a greenfield project. Three
earlier projects turned out to be pieces of the same puzzle:

- **deadlock**, an agent dispute/arbiter system — source of the
  three-way verdict and the rule that ACCEPTED is impossible when
  any check fails.
- **receipt-agent**, an agent that audits other agents' claims —
  source of the check model and the receipt ledger.
- **witness**, a fail-closed PR gate — connected through an adapter
  as a before/after action guard, not copied in.

Other modules (market data, spending policy, and similar) connect
through the small producer/enforcer interfaces instead of being
merged; different languages and repos are fine as long as the
evidence contract is the same. Deliberately separate: **sq-alpha**
stands alone as its own system, **market-atlas** remains its own
actively developed project, and **grass** is a programming language,
a different project entirely. The migration record, including what
was archived or deleted and why, is in [MIGRATION.md](MIGRATION.md).

## Development

```bash
python3 -m pytest        # 730 tests, 1 live-devnet test skipped
```

Runtime code is standard-library only, Python 3.11+. The package is
`evidence_runtime/`; tests are in `tests/`; curated skills live in
`skills/` (the large archive library stays in its own repo — only
curated skills enter here). The live devnet anchor test runs only
with `SUPER_ZYEL_LIVE_DEVNET=1` and a funded devnet anchoring key;
the default suite is fully offline. External audit findings are
treated as proposals to verify against the code, fixed by mechanism
class rather than finding-by-finding, and re-audited before the next
phase builds on them.

## License

MIT. Use it, fork it, take it apart. One request: when your agent
says "done", ask for the receipt.
