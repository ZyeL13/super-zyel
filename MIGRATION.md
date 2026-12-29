# Migration & repo cleanup plan

Status as of 2026-12-29. **Nothing here has been pushed, archived, or
deleted.** Each destructive step needs zyel's explicit go on the exact
repo list. sq-alpha stays standalone and is not part of this plan;
grass stays separate; x is a future consumer only.

## Original repos and link status

| Repo | Merged how | Judging / grant link status | Safe to delete? |
|---|---|---|---|
| receipt-agent | Core (claim audit) | Fly.io Hack-mas submitted; prizes announced **4–7 Jan 2027** — judges hold this repo link | **No** — wait until prizes are settled |
| deadlock | Core (dispute/arbiter) | Devpost (Nebius) submission **pending**, deadline **12 Mar 2027** — this repo is what will be submitted | **No** — wait until submitted + judged |
| witness | Gate adapter/interface | dev.to winners announced **12 Jan 2027** | **No** — wait until winners are out |
| market-atlas | EvidenceProducer adapter only | Still **actively upgraded** (v1.11.0, 28 Dec) | **No** — not a delete candidate at all |
| exit-protocol | EvidenceProducer style only | Superteam Long Tail closed **22 Dec 2026**, no win | Earliest candidate, after merge is verified |
| exit-capacity | EvidenceProducer style only | Superteam Long Tail closed **22 Dec 2026**, no win | Earliest candidate, after merge is verified |
| sentinel-wallet | PolicyEnforcer style only | Portfolio (Cardano DevX submission skipped) | Later, only if zyel drops the portfolio piece |
| agentmeter | PolicyEnforcer style only | Grant/challenge status unclear | Later, after status is confirmed |
| veilsignal | Not merged (optional sealed-evidence module) | T3N micro-grant under review since 2 Dec | No — wait for grant outcome |
| agentbid / moss-moon-greenhouse / afterimage-protocol | Not merged | Empty placeholder repos (0 KB) | Yes — no code, no links (separate cleanup batch) |

## Safe order

1. **Merge verified locally** — this repo builds, demo runs, tests
   green. ✅ (v0, local only)
2. **Push evidence-runtime** to GitHub (needs zyel's go) and confirm
   the public repo is complete.
3. **Pointer README** in each original repo: "merged into
   evidence-runtime" + link. Old links keep working.
4. **Archive** originals whose links have expired (exit-protocol /
   exit-capacity first; receipt-agent after 7 Jan; witness after
   12 Jan; deadlock after Devpost judging). Archive is reversible.
5. **Delete** only after archive + a grace period, one repo at a
   time, each with zyel's explicit go. Deletion is permanent: the old
   URL 404s (GitHub gives no redirect for deleted repos) and public
   commit history as proof-of-date disappears. Keep a local clone /
   bundle backup before any deletion.
6. **Never delete** market-atlas, sq-alpha, grass, or x under this
   plan.

## License hygiene (do before any public push of merged code)

Several originals declare a license in `package.json` but ship no
`LICENSE` file (sentinel-wallet, market-atlas, veilsignal) or have no
license at all (exit-protocol, exit-capacity, x, sq-alpha, sol-a).
Add the `LICENSE` file to any repo that stays public.
