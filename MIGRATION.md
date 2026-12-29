# Migration & repo cleanup plan

Status as of 2026-12-29. super-zyel is public
(github.com/ZyeL13/super-zyel; first pushed main `9ed2610`,
head has moved since -- see the repo). On zyel's explicit
go the same day: **5 repos deleted** (agentbid, moss-moon-greenhouse,
afterimage-protocol, exit-protocol, exit-capacity — verified 404,
exit code backed up locally first) and **9 repos archived**
(sentinel-wallet, veilsignal, agentmeter, realmcraft,
weekly-goal-tracker, rogue-ai-sandbox-escape, sol-a, Xumotion,
project-waba). **zskills stays active** as the big archive skill
library (159 skills, snapshot 2 Dec); only curated own skills enter
`skills/` here. 13 active public repos remain. Each further
destructive step still needs zyel's explicit go on the exact repo
list. sq-alpha stays standalone and is not part of this plan; grass
stays separate; x is a future consumer only.

## Original repos and link status

| Repo | Merged how | Judging / grant link status | Safe to delete? |
|---|---|---|---|
| receipt-agent | Core (claim audit) | Fly.io Hack-mas submitted; prizes announced **4–7 Jan 2027** — judges hold this repo link | **No** — wait until prizes are settled |
| deadlock | Core (dispute/arbiter) | Devpost (Nebius) submission **pending**, deadline **12 Mar 2027** — this repo is what will be submitted | **No** — wait until submitted + judged |
| witness | Gate adapter/interface | dev.to winners announced **12 Jan 2027** | **No** — wait until winners are out |
| market-atlas | EvidenceProducer adapter only | Still **actively upgraded** (v1.11.0, 28 Dec) | **No** — not a delete candidate at all |
| exit-protocol | EvidenceProducer style only | Superteam Long Tail closed **22 Dec 2026**, no win | **Deleted 29 Dec** (local backup kept) |
| exit-capacity | EvidenceProducer style only | Superteam Long Tail closed **22 Dec 2026**, no win | **Deleted 29 Dec** (local backup kept) |
| sentinel-wallet | PolicyEnforcer style only | Portfolio (Cardano DevX submission skipped) | **Archived 29 Dec** |
| agentmeter | PolicyEnforcer style only | Grant/challenge status unclear | **Archived 29 Dec** |
| veilsignal | Not merged (optional sealed-evidence module) | T3N micro-grant under review since 2 Dec | **Archived 29 Dec** (link still resolves; unarchive if grant needs it) |
| realmcraft / weekly-goal-tracker / rogue-ai-sandbox-escape / sol-a / Xumotion / project-waba | Not merged | Finished, parked, or stale projects | **Archived 29 Dec** |
| agentbid / moss-moon-greenhouse / afterimage-protocol | Not merged | Empty placeholder repos (0 KB) | **Deleted 29 Dec** |
| zskills | Curated skills only enter `skills/` | 159-skill archive library, snapshot 2 Dec | **Stays active** — not a delete/archive candidate |

## Safe order

1. **Merge verified locally** — this repo builds, demo runs, tests
   green. ✅ (v0)
2. **Push super-zyel** to GitHub and confirm the public repo is
   complete. ✅ (29 Dec, first push main `9ed2610`, tree verified;
   head has moved since)
3. **Pointer README** in each original repo: "merged into
   super-zyel" + link. Old links keep working. (Pending for
   receipt-agent / deadlock / witness.)
4. **Archive** originals whose links have expired. ✅ Done 29 Dec
   for the 9 finished/parked repos above; receipt-agent after
   7 Jan, witness after 12 Jan, deadlock after Devpost judging.
   Archive is reversible. The 5 deleted repos (3 empty + exit pair)
   went straight to delete on zyel's explicit go, with local
   backups of the exit code kept.
5. **Delete** only after archive + a grace period, one repo at a
   time, each with zyel's explicit go. Deletion is permanent: the old
   URL 404s (GitHub gives no redirect for deleted repos) and public
   commit history as proof-of-date disappears. Keep a local clone /
   bundle backup before any deletion.
6. **Never delete** market-atlas, sq-alpha, grass, x, or zskills
   under this plan.

## License hygiene (do before any public push of merged code)

Several originals declare a license in `package.json` but ship no
`LICENSE` file (sentinel-wallet, market-atlas, veilsignal) or have no
license at all (exit-protocol, exit-capacity, x, sq-alpha, sol-a).
Add the `LICENSE` file to any repo that stays public.
