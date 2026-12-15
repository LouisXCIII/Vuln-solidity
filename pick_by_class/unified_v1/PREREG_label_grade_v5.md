# PREREG v5 — label-grade gate for cloud sigmine candidates (written 2026-12-15, BEFORE the v5 kit is sampled or rated)

Status: frozen before sampling and rating; changes only by dated addendum. Predecessors PREREG_label_grade_v1–v4 (+addenda).
Candidates come from the cloud sigmine lane (branch cloud/bold-mccarthy-ljrujf, commit e2b42de; CLOUD_CANDIDATES_FOR_LOCAL_2026-12-15):
their SmartBugs numbers (11/11, 10/10, 5/5) are development numbers only; the gate is on OUR corpus.

## 1. Rules under test and their pools (sigmine_v5/run_facts.py at c3af73b; Slither facts compiled 1379 of 3508 files, so rows of
non-compiling files cannot fire; pools exclude features.excluded_ids() and every earlier gold kit)
| signature | class | fresh dev / hold (not in any gold kit) | decision possible |
|---|---|---|---|
| SIG_AC_OWNER_WRITE | AccessControl | 32 / 14 | yes (dev must be 32/32 for LCB ≥ 0.90) |
| SIG_TS_COMPARE_V2 | Timestamp | 38 / 8 | yes (dev); hold n < 10 → hold reported, not gated |
| SIG_REEN_PROVENANCE | Reentrancy | 9 / 14 | no — 9/9 gives LCB ≈ 0.77; reported as point precision |
| SIG_AC_ACVAR_WRITE | AccessControl | 9 / 5 | no — reported as point precision |
| SIG_CTU_ARB_CALL, SIG_TOD_SPOT_MANIPULABLE, SIG_REEN_CALLER_TOKEN, SIG_AC_INIT | | ≤ 2 / ≤ 3 | infeasible, not sampled |

## 2. Kit (pick_by_class/human_gold_v5/, local, gitignored), built with human_gold_v1/build_kit.py
- --inject sigmine_v5/out/firing.tsv (pseudo-rules R:SIG_*), --rule-samples the four signatures above, --rule-dev 50 --rule-hold 20
  (the whole fresh pool when smaller; hold from never-inspected families only, as build_kit enforces), --classes
  AccessControl,Timestamp,Reentrancy --per 20 (label-stratified decoys: positives / rule-hit OtherLogic / rule-silent OtherLogic /
  neg_fix), seed 20261216, tag v10_pc15.
- --exclude-keys: every earlier gold kit (agent_gold_v1_480, v1_714, v2_66, human_gold_v1–v4), every mutation/prevalence kit, and the
  agent-label v1 KEY (so no v5 item is an agent-label training item).
- DEFINITIONS.md is written by build_kit from DEF for every class in the kit (KeyError if a class lacks a definition); the
  CallToUnknown definition was added at 107624e (strict CTU, 2026-12-02) though no CTU item is sampled.
- Two isolated raters (Opus 5.5, Fable 5.1), KEY-free copies, run by the formal peer.

## 3. Gate (as v3/v4)
1. AC1 ≥ 0.4 on the kit's items of the class, else no decision.
2. Decoy VULN rate of the class < the rule sample's dev VULN rate, else no decision.
3. Dev one-sided 95% Wilson LCB of agreed VULN ≥ 0.90, then hold point precision ≥ 0.85 with n ≥ 10.
A failing signature stays a development candidate; no rescue edit inside this prereg. v5 items become evaluation gold: any later
training (agent labels, mutation) excludes their rows and families.

## Addendum A1 (2026-12-15, after a first build, BEFORE any item was given to a rater)
- The first build (seed 20261216) excluded the agent-label v1 KEY as §2 says, but §1's pool table had been computed WITHOUT that
  exclusion: the agent-label wave-1 pool holds 20 of the 32 fresh SIG_AC_OWNER_WRITE dev firings and 22 of the 38 SIG_TS_COMPARE_V2
  dev firings (as rule-silent OtherLogic samples or wave-1 rule hits), leaving dev pools 9 / 12 that cannot reach LCB 0.90. That kit
  was never shown to a rater and is discarded.
- Change: the agent-label KEY is removed from --exclude-keys; instead every v5 kit row is excluded (row and family) from AGENT_LABEL
  training and evaluation splits later, so v5 stays evaluation gold and no leakage arises. Everything else in §2–§3 is unchanged.

## Addendum A2 (2026-12-15, kit built, BEFORE rating)
Kit pick_by_class/human_gold_v5 (seed 20261216): 223 items = rule samples 109 (SIG_AC_OWNER_WRITE dev 28 / hold 13; SIG_TS_COMPARE_V2
34 / 6; SIG_REEN_PROVENANCE 8 / 13; SIG_AC_ACVAR_WRITE 3 / 4 — every fresh pool taken whole) + 114 label-stratified decoys (51%;
AccessControl, Timestamp, Reentrancy). Dev margins: 28/28 → LCB 0.912, 27/28 → 0.851 (fail); 34/34 → 0.926, 33/34 → 0.869 (fail).
DEFINITIONS.md sections: AccessControl, Reentrancy, Timestamp.

## Addendum A3 (2026-12-15) — result (two isolated raters Opus 5.5 / Fable 5.1; items/definitions verified identical to the kit)
AC1: AccessControl 0.919, Reentrancy 0.955, Timestamp 1.000. Decoy VULN: AccessControl 11/33 (0.333), Reentrancy 0/32, Timestamp 1/38.
| signature | dev agreed VULN | hold | gate |
|---|---|---|---|
| SIG_AC_OWNER_WRITE | 1/22 (6 no agreement) | 3/12 | no decision by §3.2 (decoys 0.333 ≥ rule dev 0.045) — far below label grade |
| SIG_TS_COMPARE_V2 | 0/33 | 0/6 | no decision by §3.2 (decoys 0.026 ≥ 0.000) — far below label grade |
| SIG_AC_ACVAR_WRITE | 0/3 | 2/4 | no decision (underpowered; decoys ≥ dev) |
| SIG_REEN_PROVENANCE | 1/6 | 2/12 | FAIL |
None of the cloud candidates is label grade on our corpus; their SmartBugs results (11/11, 10/10) do not transfer. The §3.2 "no
decision" outcomes here mean the signature's own precision is at or below the random-decoy rate, not that the kit failed.
