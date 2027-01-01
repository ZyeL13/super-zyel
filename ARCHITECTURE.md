# Architecture — where super-zyel sits

super-zyel is not an AGI and does not claim to be one. This document maps
the project against the seven components a general cognitive system would
need, with an honest status for each: **present**, **embryo**, or **absent**.
It exists so the direction stays locked to evidence, not to ambition.

Strategy in one line: **rent the brain, own everything around it.** The
cognitive core (a frontier LLM) is a commodity that gets cheaper every
year. What a solo builder can actually own is the layer around it: memory,
verification, evidence, permissions, audit, and a learning loop that cannot
run without proof.

## The seven components

### 1. Cognitive architecture — ABSENT (rented)

Understanding new problems, forming abstractions, reasoning across domains
without templates. super-zyel has none of this and will not grow it by
stacking Python modules. It comes from whichever LLM is plugged in, and
the runtime is deliberately model-agnostic: no LLM sits in the verdict
path, so swapping the brain never changes what counts as proven.

### 2. World model — ABSENT

A causal model of how the world works: predicting consequences, testing
predictions against reality. Not present. The closest relatives in the
wider portfolio are domain-specific evidence producers (market data,
exit sizing), which observe slices of reality deterministically but do
not model it. A general world model is out of scope until there is a
concrete experiment that needs one.

### 3. Continual learning — EMBRYO

Learning new capability without retraining from zero, without forgetting
what already works. Present in miniature: the self-improvement loop
(`evidence_runtime/self_improve.py`) with a trusted eval runner
(`evidence_runtime/eval_runner.py`). A proposed skill patch is a claim;
the numbers are produced by executing the skill's hash-registered eval
suite against base and proposed content, never reported by the
proposer, and the gate recomputes the metric from per-case results and
re-scores both contents against the suite. Regression is rejected;
nothing applies without explicit human approval; every accepted change
leaves a hash-chained receipt. Trust boundary, plainly: the runner is
trusted code in this repo, so modifying runner/suite/registry is
inside the boundary; suite quality is not guaranteed by any of this.
What is missing: automatic weakness detection, richer evals than
deterministic text checks, and any learning that is not a discrete,
human-approved patch.

### 4. Reasoning & planning — EMBRYO (planning foundation present)

Multi-step strategy, evaluating alternatives, replanning when conditions
change. The reasoning is still rented from the LLM: this runtime does
not generate plans and does not execute steps. What it now owns is the
state machine around a plan (`evidence_runtime/planning.py`,
plan-as-claims): a plan is a DAG of steps, each step is a gate-known
claim with canonical evidence requirements and dependencies, and a
step is done only when the gate ACCEPTED its evidence — there is no
mark-done API and caller verdicts are never trusted. A step claimed
without evidence is `blocked_on_evidence`, never silently done; a
REJECTED step fails the plan version and blocks its dependents until
the plan is revised (a new plan superseding the old, history never
mutates). Plan status and progress are derived from step verdicts,
and completion is itself filed as a `plan_completed` claim whose
`plan_report` evidence the planner builds from derived state.
Execution state persists as an append-only hash-chained event log
that replays or fails load. Missing, plainly: autonomous plan
generation, replanning intelligence, conditional/looping plans (DAG
only), and outcome evaluation beyond step verdicts.

### 5. Memory architecture — EMBRYO (4 of 4)

- **Episodic** — present: the hash-chained receipt ledger is an
  append-only, tamper-evident record of what was claimed, proven, and
  decided.
- **Procedural** — present: the curated skills registry (`skills/`),
  versioned and hash-verified. The big archive library stays in the
  separate `zskills` repo; only curated own skills enter here.
- **Semantic** — embryo: `evidence_runtime/memory.py` is a
  gate-judged fact store. A (subject, predicate, value) assertion is
  a `fact_asserted` claim; only ACCEPTED assertions become trusted
  facts, NEEDS_EVIDENCE assertions are stored unverified and never
  returned as trusted, REJECTED assertions are audit-trail only.
  Every fact carries immutable provenance (source, evidence hashes,
  verdict, receipt) and query never returns a bare value.
  Contradictions are kept and flagged contested, never silently
  overwritten; resolution is an explicit evidence-backed supersede,
  and superseded facts remain in the store. Confidence is derived
  from evidence kinds and distinct-source corroboration, never
  self-reported. Records are append-only hash-chained JSONL with an
  external anchor, like the ledger. Limits, plainly: provenance
  proves who asserted and what evidence was presented, not truth
  (the H4 producer-authenticity gap applies); conflict detection is
  exact subject+predicate only, no NLP entailment; evidence kinds
  are the gate's recognised kinds, no generic document kind yet.
- **Working** — embryo: `evidence_runtime/working_memory.py` is a
  bounded explicit working set (goals, hypotheses, observations,
  open questions, pending decisions; default capacity 64) over the
  same hash-chained event log shape. Eviction and expiry are
  recorded events, never silent; contradictory hypotheses coexist
  labelled; snapshot always carries provenance/age/expiry. Working
  items are not facts and earn zero fact credit: promotion goes
  through semantic memory's gate with evidence or stays
  unverified, is bound to the claim triple and source declared
  when the item entered the set (mismatch refused, contested
  landing leaves the item active), validates everything before
  asserting so a failed promotion leaves no trusted fact, and
  due-but-unswept items refuse promote/update/resolve. Limits, plainly: an explicit store, not an attention
  mechanism; nothing decides salience or binds items to a context
  window.

### 6. Metacognition — EMBRYO, and the differentiator

Knowing what you do not know. Most agents hallucinate with confidence;
this runtime has a first-class verdict for calibrated ignorance:
`NEEDS_EVIDENCE`. Missing or unverifiable evidence never becomes
`ACCEPTED`, objections must reference evidence to be admitted, and
disputes are capped and recorded. Semantic memory adds exact
subject+predicate contradiction detection (contested facts, derived
confidence) in miniature. Numeric calibration now exists in
embryo (`evidence_runtime/calibration.py`): predictions recorded
with stated confidence before outcomes are known, outcomes resolved
only through the gate with evidence, Brier/reliability-bins/ECE
derived from the recorded pairs, INSUFFICIENT below 20 resolved
with no score claimed (the floor cannot be lowered by parameter,
and subgroup/bin scores below it are withheld, counts only),
per-bin suggestion labelled suggestion_not_applied and never
auto-applied. Fact confidence can register as a prediction only
bound to a real semantic fact at its derived confidence, with
registration time as creation time, already-decided facts
refused, and fact predictions resolve only via the fact-status
path; supersede resolves it false. Missing:
contradiction detection beyond exact matching, self-critique that
feeds the learning loop automatically, and any defence against
selection bias in which predictions get registered.

### 7. Grounded agency — EMBRYO

Acting in an environment and learning from outcomes. The runtime itself
does not act; adapters are the boundary (`EvidenceProducer`,
`PolicyEnforcer`, witness gate). Consumer systems (editorial engines,
market tools, spending-policy adapters) act; super-zyel judges their
claims and records the receipts. Closing the loop — outcomes flowing
back as eval evidence for skill patches — is the next real step.

## Trust & safety layer — PRESENT

Verification, evidence, permissions, audit. This is the core that exists
today and is tested: deterministic fail-closed gate, three verdicts,
hash-chained receipts, human approval for self-modification, no LLM in
the verdict path. Evidence content is schema-validated per kind (a
failed test report or a BLOCK witness report is not evidence for the
opposite claim), verdicts are HMAC-signed by the gate and the ledger
records provenance per receipt (gate-produced vs signer-minted vs
legacy, anchored vs unanchored; identity-only verdicts are refused
unless explicitly allowed under a signer-minted label), and eval
suites are
compute-bounded (catastrophic regex shapes are refused at parse time,
since Python's ``re`` has no timeout). Everything above is built
outward from this layer, never instead of it.

Honest limits of this layer: schema validation proves evidence is
well-formed and self-consistent, not that the producer told the truth
(a fabricated but well-formed test report still passes; authenticity
needs trusted producers, like the eval runner, per kind). The HMAC
verdict signing key is per-process; phase-2 identity signatures are
the cross-process, third-party-verifiable path, and a ledger can
require them. Code that can call the gate in-process is inside the
trust boundary by definition.

## The experiment that matters

Do not chase "AGI". Run one transfer experiment and prove it with the
runtime's own gate:

1. Take one capability the system demonstrably has in one domain
   (claim verification against GitHub evidence).
2. Apply the same skill, unchanged in structure, to a different domain
   (for example bounty-report claims or market claims).
3. Measure before/after with an eval set the skill was not tuned on.
4. File the result as a claim. `ACCEPTED` only if the evidence holds.

Learning one capability, transferring it, and proving the transfer is
worth more than another agent framework. Until that experiment passes,
super-zyel is exactly what the README says: an evidence-first runtime
with a self-improvement loop — no more, and no less.

**Status: first run done, outcome `pass`, with the limits stated.**
`transfer.py` enforces the protocol (declared adaptation regions
only, core byte-identical outside them, suite + threshold
pre-registered in a hash-chained log before scoring, one scoring
attempt per registration, outcome derived from the pre-declared
threshold and filed as a `transfer_result` claim, negative results
filed not suppressed). `experiments/transfer-001/` transferred the
registered evidence-first-claims skill from software claims to
bounty-report claims: 14-case target suite and threshold 0.8
registered and committed before the adapted skill existed;
pass_rate 0.0714 -> 1.0000, adaptation 42.6% of target bytes.
That is one data point under deterministic text evals with a
declared (not discovered) adaptation surface and a suite sharing
an author with the adaptation -- evidence the protocol works and
the skill structure carries across domains, not proof of general
transfer, and not a cognitive core. The next honest step is a
second experiment in a domain the first did not touch, ideally
with a suite authored independently of the adaptation.

## Roadmap: from evidence runtime to verifiable autonomous system

Agreed 2026-12-30 after cross-checking the phase model against the
current state. Phases 1, 2, and 3 are present in embryo; phase 4
(anchoring) is present on Solana devnet, mainnet deliberately not
enabled.
Blockchain enters late, as a notary, never as the database: memory,
evidence, computation, and the model stay off-chain; only identity,
hashes, permissions, and settlement ever go on-chain. The full memory
and the agent's chain-of-thought never go on-chain — only hashes,
metadata, signatures, and proofs that need independent verification.
Original data stays off-chain, encrypted, access-controlled.

1. **Planning foundation** (present, embryo). Plan-as-claims: a
   multi-step plan split into per-step claims with dependency
   tracking, execution state, and outcome evaluation. A step
   without evidence cannot count as done.
2. **Cryptographic identity** (present, embryo). Ed25519 identity
   registry (pure-Python RFC 8032, stdlib-only; explicitly not
   side-channel resistant) with self-signed registration that
   confers NO authority by itself: scopes and role take effect
   only via grants signed by an `identity_admin` holder, and the
   sole initial admin is the explicitly marked genesis identity
   (first event of an empty registry). Rotation requires
   proof-of-possession of the new key (old signatures verify
   historically, new approvals from a rotated-out key are
   refused), revocation by self or a live designated recovery
   identity, expiry, authenticated nonce+timestamp+domain-
   separator replay protection, and scoped, expiring,
   non-escalating delegation whose full chain is re-validated at
   every use. Signed skill-apply approval and identity-signed
   verdicts are wired into the cycle artifact and the ledger
   (identity-required by default wherever a registry exists).
   Anchoring is always stated, never implied: results against a
   registry pinned by genesis fingerprint/anchor are
   identity-anchored, against an unpinned registry
   identity-unanchored; signed apply against an unpinned
   registry is refused unless explicitly accepted under that
   label, and cycle verification earns plain PASS only when
   anchored (PASS-UNANCHORED / PASS-LEGACY otherwise, distinct
   non-success statuses). A granted verdict_sign holder signing
   a verdict the gate never produced is signer-minted: refused
   by default, labelled when explicitly allowed. The boolean
   approval and HMAC paths remain as labelled legacy
   attestation, and a signed approval checked without a registry
   is UNVERIFIED, never a pass.
   A signature proves who approved what; it never proves the
   approval was correct or informed. Key custody is the operator's
   problem: mode-0600 key files, no hardware keys.
3. **Verifiable ledger** (present, embryo). Signed checkpoints commit
   to a recorded coverage set of stores (each store's length, head
   hash, store-name-bound Merkle root, or an explicit absent
   marker) and are themselves hash-chained. Checkpointing now
   has a cadence runner (`evidence_runtime/cadence.py`, closing
   the long-carried M8 residual): a policy (every N records
   and/or every T seconds, optional anchoring) invoked by an
   external scheduler — a runner, not a daemon — with a
   hash-chained run history, labelled heartbeat checkpoints on
   time-due no-change ticks, bounded seq-ordered anchor
   publishes with pending retry that never loses a checkpoint,
   and crash reconciliation that adopts a checkpoint file the
   state never recorded only when the configured signer signed
   it and its store commitments are continuous with the
   previous checkpoint and the workspace — unsigned,
   wrong-signer, or fabricated orphans are refused, never
   anchored or baselined. Anchored status is credited only
   from the recognised provider with verified evidence;
   state-replayed claims are labelled state-claimed and
   re-verified before suppressing a retry. Publishes are
   preceded by a durable per-seq publish-intent record, so an
   unknown publish outcome is labelled submitted-unknown and
   never blindly republished (fetch providers reconcile,
   generic providers wait for operator resolution), and
   state-claimed timing is bounded/labelled so forged unsigned
   state cannot wedge ticks or force a mint. All whole-file
   stores (semantic/working memory, calibration, planning,
   identity, ledger, cadence state, skills registry) append
   under a cross-process flock store lock with re-read/rebase
   onto the on-disk head inside the lock: concurrent writers
   all land or fail loudly, never silently lost.
   Cadence state is not itself a checkpointed store (it records
   checkpoints; committing to it from inside one would be
   circular). Proof bundles (full
   records, or Merkle inclusion proofs plus an RFC 6962
   consistency proof) verify from the bundle alone, but a plain
   PASS requires a trust anchor the verifier supplies (pinned
   signer fingerprint and/or a trusted previous checkpoint);
   without one the result is PASS-UNANCHORED, a distinct
   non-success status. Against an anchor, tamper, truncation,
   dropped stores, prefix rewrite, forged signature, signer
   change without rotation proof, and checkpoint replay all
   FAIL; creation itself refuses to mint a checkpoint its own
   verifier would FAIL. A hash
   anchored anywhere does not by itself prove the ledger is
   complete, and without external publication an operator can
   still withhold or wholesale-replace a checkpoint; that is
   exactly what phase 4 closes. The checkpoint hash is the exact
   value an anchoring provider publishes; `AnchorProvider` is
   the interface, with a local-file provider (not external
   publication) and the Solana provider below.
4. **Solana anchoring** (present, devnet-proven, mainnet not
   enabled). `solana_anchor.SolanaAnchorProvider` publishes the
   checkpoint hash -- plus seq, signer fingerprint, and cluster
   genesis hash metadata, nothing else -- as a memo transaction
   from a dedicated anchoring key, stdlib-only (urllib JSON-RPC,
   hand-built legacy transaction, existing Ed25519). The v2
   memo is genesis-bound; legacy v1 memos (the live devnet
   seq-1 anchor) still fetch, labelled legacy-unbound, and
   publish stays idempotent against them. Cluster identity
   comes from the endpoint's own genesis hash, never its URL
   (audit c1bbc1f A1): a mainnet genesis is refused without
   both an explicit allow flag and an environment
   acknowledgement, an unrecognised genesis publishes only
   under an explicit operator declaration recorded
   declared-not-verified, and no shipped CLI path enables
   mainnet. Publish is conflict-refusing, idempotent, and
   balance-checked before sending, and reports anchored only
   after the transaction is observed confirmed -- before that
   it is submitted-unconfirmed. The pending submission is
   persisted before sending, and the safe shape is the
   default shape (a3d4844 M2, ee34709 S2): the pending path is
   derived from the anchoring pubkey in a canonical state dir
   (explicit path/dir, else $SUPER_ZYEL_STATE_DIR /
   $XDG_STATE_HOME/super-zyel / ~/.local/state/super-zyel for
   a keypair loaded from file), never from key-file location,
   so a copied key shares pending state; relative paths are
   absolutized. Publish with no derivable path
   is refused unless explicitly accepted under a
   none-accepted-no-reconciliation label in the record, and
   corrupted/tampered pending state (implausible validity
   height or submitted_at, cluster/genesis identity
   mismatch) fails closed before any fee. Publishers sharing
   one key must share one pending path; the derived shapes
   do, and pending writes merge with on-disk state removing
   only the writer's own entries, so a holder that loses the
   lock cannot clobber the current holder's reconciliation
   state (ee34709 S3). Publish check+send is serialised per anchoring key --
   in-process lock plus a cross-process lockfile beside the
   pending state carrying an ownership token and heartbeat
   (a3d4844 M3: release removes only a lock still owned,
   stealing is rename-and-check, a live holder's heartbeat
   keeps it from going stale, ownership is re-validated
   immediately before sendTransaction) -- with a post-send
   conflict re-check, so parallel conflicting publishes
   cannot both anchor (N3); the pending entry is persisted
   before send, so a lock stealer sees the conflicting
   pending entry and refuses. A pause longer than the stale
   bound between final validation and the RPC send remains
   an irreducible window, documented in the module, with
   post-send detection surfacing a poisoned seq instead of
   reporting anchored (ee34709 S4). Fetch pins
   the anchoring pubkey (anyone can memo anything), paginates
   the key's whole visible history with an explicit
   search-incomplete failure at the bound (A3), trusts no
   listing hint (A7), fails closed on conflicting memos inside
   one transaction (A6; a v1+v2 pair for the same anchor is
   the migration shape and idempotent, L1), parses memos
   strictly, ignores
   wrong-signer/wrong-program/other-cluster memos, and
   re-verifies the anchoring key's transaction signature
   locally so a lying RPC cannot invent an anchor.
   `verify_bundle` integration (A4, 269a036 N1, a3d4844 M1):
   anchored credit requires a verifier-pinned anchoring
   pubkey AND on-chain inclusion established by the
   recognised SolanaAnchorProvider fetch (exact class identity,
   not module/qualname strings a duck can spoof, ee34709 S1;
   the record's evidence is re-verified even then), checked against
   the verifier's expected genesis/cluster when supplied
   (the shipped CLI defaults to devnet genesis);
   record-asserted cluster/genesis/status/slot fields are
   never trusted. Record-carried evidence (signed message +
   memo) from an unrecognised provider proves a signature,
   not inclusion, confirmation, or cluster: it earns
   PASS-SIGNED-MEMO (anchored False, exit 3), and a memo
   bound to another genesis earns nothing for the claimed
   cluster. A self-declared external_publication flag earns
   nothing; a record without explicit anchored status or
   cluster binding is never credited by default. An unpinned,
   local-file, or unidentified provider earns at most
   PASS-UNANCHORED and is never described as on-chain. With a
   pin and a recognised provider, an expected-but-absent,
   mismatching, wrong-cluster, or unconfirmed anchor is
   FAIL, never plain PASS; a matching confirmed anchor from
   the pinned pubkey is a trust anchor for a signed checkpoint.
   An anchor proves existence of the hash by a slot and
   publication by that key, never record truth or ledger
   completeness. Fetch trusts the RPC endpoint's view of
   history unless cross-checked; devnet history can reset, so
   a devnet anchor is proof of mechanism, not a durable
   record. Anchoring-key custody is the operator's (mode-0600
   file outside the repo). Checkpointing/anchoring cadence is
   a policy runner invoked by an external scheduler
   (`cadence.py`, phase 3 above), not a daemon: a workspace
   nobody ticks does not checkpoint or anchor. Devnet anchor
   cadence costs zero-value SOL; mainnet, if ever enabled,
   would make each anchored checkpoint cost one memo fee.
5. **Decentralized agent network.** Cross-agent verification,
   reputation, dispute, and agent economy. Only meaningful once the
   earlier phases are used by people other than the builder.

One architectural decision not to get wrong: **the ledger stays
chain-agnostic.** Solana is one anchoring provider behind an
interface, not the foundation of the system. If anchoring moves to
Ethereum, Base, or anywhere else, the cognitive core and trust
engine must not move with it.

The direction this implies: super-zyel is becoming a verifiable
autonomous system, not an AGI claim. That is the more concrete
thing to build.
