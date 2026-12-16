# Rule-static audit (Claude, luồng 1) — v7 TOD/UR comparator plumbing bug — 2026-12-16

## REPO MISMATCH (read first)
Prepared in the cloud session whose open repo is **LouisXCIII/Vuln-solidity** (origin confirmed).
Intended destination is **LouisXCIII/solidity-vuln-pipeline** (two repos share main HEAD history but differ in branches).
NOTHING was edited/committed/pushed. Apply this handoff on the destination repo, new branch from main, after review.
No protected/sealed/test set was opened. No model trained. No 98% claim.

## Finding (plumbing bug, not a rule gap)
score_v7's RULE-ANY / RULE-BEST comparator is built from pids cached under **RULES_V10 only**, so it EXCLUDES every
rules_v11 rule that production actually runs. Both A21 TOD subtypes and the improved UR rule are therefore missing from the
rule baseline the model was compared against.

Evidence (files/lines):
- vulnerability_analyzer.py:3424 — `_detect_v11(...)` (loads tod_v14→TOD_V14_APPROVE_RACE, ret_v12→RET_V12_NAMED, tod_v15,
  acc_v12, int_v13, ctu_v13, ree_v12) runs only if env RULES_V11=='1'.
- pick_by_class/agent_labels_v1/build_kit_v7.py:45-46 — caches item pids via rules_v10/measure_rules with
  initargs=({'RULES_V10':'1'}, ...). No RULES_V11.
- pick_by_class/rules_v10/measure_rules.py — FLAGS_V9 has no RULES_V11; _init = os.environ.update(FLAGS_V9); update(extra).
- score_v7.py:64,71 — pids = key[i]['pids'] (from the kit KEY); RULE-BEST = max wAP over exactly those cached pids.
- Production (env_prod.sh) sets RULES_V11=1 RULES_ACC_INTERPROC=1; TOD_V14_APPROVE_RACE fires in cached production findings
  (7 SmartBugs / 970 Salzano — FIRE COUNTS ONLY, not precision; benchmark TOD gold too small/non-DEF to score TP/FP here).

Active rules that exist for the A21 subtypes (so no new regex is proposed):
- TOD approve-race: tod_v14.py TOD_V14_APPROVE_RACE (AST: allowance overwrite / _approve(); module KEEP).
- TOD slippage / amountOutMin: tod_v15.py TOD_V15_SPOT_BOUND; TOD_DEFI_NOBOUND; TOD_DEFI_ZERO.
- UR unchecked low-level call (assigned-success-then-ignored): ret_v12.py RET_V12_NAMED (mirrors EXC_007's test-detection:
  VULN only when the success var is assigned and never tested). EXC_006/EXC_007 (v10) ARE in the comparator; RET_V12_NAMED (v11)
  is NOT.

## Impact
- TOD RULE-BEST came out TOD_T5 (0.441) because approve-race/slippage rules were absent from the comparator. The model's TOD
  margin (+0.321) is likely inflated by the missing rules -> recompute before the POSITIVE verdict stands.
- UR comparator has EXC_006 (RULE-BEST) but misses RET_V12_NAMED; UR margin may also shrink, less severely.
- Cannot quantify from cloud: v7 KEY/labels + feature cache are local-only.

## Minimal fix = plumbing (draft diff attached), NOT a new rule.
