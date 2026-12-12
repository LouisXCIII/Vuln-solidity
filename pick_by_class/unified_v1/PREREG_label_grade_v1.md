# PREREG — label-grade gate for rules v10.0 and label model v1 (written 2026-12-11, BEFORE any human-gold answer exists)

Status: FROZEN at 733efcb (2026-12-11). Changes only by dated addendum.

## 1. What is frozen
- Analyzer rules: `vulnerability_analyzer.py` + `rules_v10_extra.py` + `reentrancy_v2.py` / `dos_v2.py` / `acc_v2.py` under `RULES_V10=1`,
  at freeze commit `733efcb (2026-12-11, measured as v10_pc12)`. Drop list `_V10_DROP` as in that commit.
- Label model: `unified_v1/train_label_model.py` at the same commit; arm A, neg-mode full; per-class model kind and tau_label as written
  to `unified_v1/out/A_full/report.json` by the run at that commit.
- Rule tiers: `unified_v1/RULESET_v1.json` generated at that commit.
- Human-gold kit: `human_gold_v1` built by `build_kit.py --classes IntegerOU,UnusedReturn,Timestamp,TOD` (seed 20261211, default
  --rule-samples INT_011,RET_V10_ERC20,TIME_V10_ENTROPY,TOD_DEFI_NODEADLINE, 50 dev + 20 hold each): 714 items, KEY kept local.
  The kit is not rebuilt after answers start to arrive.

## 2. Raters and gold
- Two human raters, blind to rule ids, sources, dataset labels and agent verdicts; definitions = `human_gold_v1/DEFINITIONS.md`.
- Gold item = both raters give the same VULN/SAFE verdict. Disagreements and UNSURE are excluded and reported (count, per class).
- Inter-rater agreement: Cohen's kappa per class. **A class with kappa < 0.4 gets no label-grade decision** (the definition is not
  operational for that class); it is reported as such.

## 3. Primary decisions (each on the human gold, DEV half first, then HOLD half)
For each rule R in tier LABEL-CANDIDATE or REVIEW of class C (today: INT_011, RET_V10_ERC20; REVIEW: TIME_V10_ENTROPY,
TOD_DEFI_NODEADLINE; RAND_001 is outside the 4-class kit):
- precision(R) = VULN-gold share in R's own **uniform random sample of firings** (stratum `rule_sample:R`), i.e. the functions R would
  label in use. The label-stratified strata over-represent positives and are used only for the secondary analyses (§4).
- Power (computed before any answer): a one-sided 95% Wilson LCB ≥ 0.90 needs ≥ 25 gold items with no error (≥ 38 with one error).
  50 dev samples per rule leave room for ~15% rater disagreement and one error (38 gold needed). TIME_V10_ENTROPY fires on only 18 dev / 5 hold
  functions in this corpus: it CANNOT reach the gate here and is reported as undecided (needs more data), not as failed.
- **Label-grade iff** on the DEV half: one-sided 95% lower bound ≥ 0.90 (Wilson; equivalently 29/29 when all fire correctly), AND on the
  HOLD half: point precision ≥ 0.85 with n ≥ 10 (confirmation, not re-selection).
- A rule that fails stays ANCHOR; no threshold, regex or scope change is allowed to "rescue" it inside this prereg.
For the label model, per class C: precision of LABEL-AGREE emissions on gold, same gate; recall on gold positives reported with Wilson CI.

## 4. Secondary (reported, no decision)
- Negative contamination: VULN rate among `rule_hit_otherlogic` and `rule_silent_other` gold items, per class and half.
- Validity of dataset positives: VULN rate among `positives` gold items, per class (compare with the agent relabel rates 23–45%).
- Agent-vs-human agreement on overlapping rows (unblinded only after all answers are in).
- Arm B (agent relabels) vs arm A on the human gold, as a declared ablation.

## 5. What is NOT evidence here
- Agent blind audits, agent relabels, cloud-branch numbers (DAppSCAN / cve_v1 / SmartBugs tuning), SmartBugs-curated and SolidiFI
  recall (used for development in 2026-11 and 2026-12), and the trainset hold folds 3-4 (seen since 2026-12-07).
- Independent so far: VeriSmart-clean n=39 (recall only) and the fix differential on U1 train pairs (lower-bound proxy).

## 6. After the decision
Label-grade rules feed the trainset as T-RULE labels; everything else stays anchor. The PROTECTED sets are looked at once, after this
prereg's decisions are written, with the frozen rules and model, and the result is reported whatever it is.

## Addendum A1 (2026-12-11, before any answer) — counts at the freeze
The §3 power note was written on v10_pc11 counts. At the freeze (v10_pc12) the rule-sample pools are: INT_011 310 dev / 221 hold,
RET_V10_ERC20 128 / 108, TOD_DEFI_NODEADLINE 62 / 21, TIME_V10_ENTROPY 20 / 4 (all taken; still below the gate's minimum → undecided).
Kit: 714 items. No rule, threshold or gate changed.

## Addendum A2 (2026-12-11, written after the first 480 agent answers were seen by the formal session; no rule or gate changed)
1. Rater substitution (user decision, relayed by the formal session): the two raters are LLM agents (Opus 5.5, Fable 5.1), each isolated
   with DEFINITIONS + its items + an empty sheet. Every result of this prereg is therefore labelled **AGENT-RATED GOLD**; a rule that
   passes §3 on it is "passes the gate on agent gold", not "label-grade by human audit". The human-gold requirement of §2 is unmet
   until two human raters score the same kit.
2. Incident: the agents first rated the earlier 480-item kit (f0fddf5); answers were scored against the wrong key once, caught, and
   moved out of human_gold_v1/ (now trainning/agent_gold_v1_480/). The 714-item answer sheets were restored to empty templates and
   checked: 714 ids, each rater's item order, ids == KEY, 0 filled.
3. Definition sensitivity found on the 480 (stratified, not the §3 sample): IntegerOU DEFINITIONS exclude trusted-only operands
   (owner-only mint, owner-set price), which CVE / VeriSmart count as vulnerable. INT_011 scored 4/50 there. Whether IntegerOU means
   "can wrap" (SWC-101 lint) or "exploitable by an untrusted actor" is a definition decision for the user; if it is changed after this
   point, IntegerOU must be re-rated and the change reported as post hoc.

## Addendum A3 (2026-12-12) — results on the 714-item AGENT-RATED GOLD (formal session scored with score_gold.py; stored outside git
in trainning/agent_gold_v1_714/) and the user's definition decision
- Kappa (two LLM raters): IntegerOU 0.888, TOD 0.733, Timestamp 1.0, UnusedReturn 0.725 → decisions allowed (§2).
- §3 on the rule_sample strata:
  | rule | dev agreed-VULN / gold | dev P | one-sided LCB | hold | outcome |
  |---|---|---|---|---|---|
  | RET_V10_ERC20 | 37/40 | 0.925 | 0.827 | 16/17 (0.94) | FAIL (LCB < 0.90) |
  | INT_011 | 9/50 | 0.18 | — | 2/19 | FAIL |
  | TOD_DEFI_NODEADLINE | 3/45 | 0.07 | — | 0/18 | FAIL |
  | TIME_V10_ENTROPY | 16/20 | 0.80 | 0.62 | 3/4 | UNDECIDED (n below the gate's minimum, by design) |
  **No rule passes the gate on agent gold.** All four stay ANCHOR under this prereg; no rescue edit is made.
- User decision 2026-12-12: IntegerOU keeps the "exploitable by an untrusted actor" definition (DEFINITIONS unchanged); no re-rating.
  INT_011 therefore measures "can wrap" (CVE/VeriSmart notion, recall 0.92 there) and is not precise for the exploitable notion.
- RET_V10_ERC20: 12 of the 17 non-VULN dev items are rater DISAGREEMENTS on one clause — a raw ERC20 transfer of a token that reverts
  anyway (protocol-own token, WETH, USDC, sUSD, gOHM…): rater1 SAFE, rater2 VULN. Under the user's "exploitable" principle the SAFE
  reading is the consistent one. Agreed SAFE: an ETH library helper with no ignored bool (G0252, a real rule FP) and three protocol-own
  reverting tokens. Two more disagreements: owner.send as the last statement.
- Rater consistency: rater1 judged "send as the last statement" SAFE in the 480 round and VULN in the 565 round (intra-model drift).
- Agent relabels (relabel_*_v1) vs this agent gold: n 211, agreement 0.787, kappa 0.415 (agent vs agent; not validation).
- Next (outside this prereg): rules v10.1 may address the measured FP causes (RET: transfers of tokens declared/known to revert and
  ETH helpers; TOD_DEFI_NODEADLINE; INT_011 trusted operands) only under a NEW prereg, scored on NEW samples never rated here.
