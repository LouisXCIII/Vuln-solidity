# PREREG v2 — label-grade gate for rules v10.1 (written 2026-12-12, BEFORE any rating of the v2 samples)

Status: FROZEN 2026-12-12 at rules commit 9670398 (measured as v10_pc13). Changes only by dated addendum.
Predecessor: PREREG_label_grade_v1.md (+ A1–A3). Its 714-item kit is spent for the rules it gated; nothing here reuses its items.

## 1. What changes from v1 and why (measured causes, A3)
- **RET_V11_USER_TOKEN** (new, rules_v10_extra.py): an unchecked raw ERC20 transfer/transferFrom fires only when the caller chooses the
  token (parameter, a local derived from one, or storage an unguarded function writes; ctx_provenance.recv_class == USER), or for an
  ETH `send`. Reason: under the user's "exploitable by an untrusted actor" principle (2026-12-12), raw transfers of fixed tokens that
  revert anyway are SAFE; they were 12 of RET_V10_ERC20's 17 non-VULN dev items on agent-rated gold (rater disagreement).
- RET_V10_ERC20, INT_011, TOD_DEFI_NODEADLINE stay ANCHOR (failed v1). TIME_V10_ENTROPY stays undecided (too few firings).

## 2. What is frozen
- Rules at freeze commit `9670398` (measured as v10_pc13), RULES_V10=1.
- Samples: uniform random firings of RET_V11_USER_TOKEN, dev (folds 0-2) and hold (folds 3-4, never-inspected families), EXCLUDING every
  row already in the v1 480-item or 714-item kits (any class). Target 50 dev + 20 hold; actual: dev 46 of a fresh pool of 46, hold 20 of 28 → kit `pick_by_class/human_gold_v2/` (66 items,
  local only, KEY untracked). Power: 46 dev items leave room for ~15% rater disagreement and one error. Label agreement before
  rating (dataset labels, dev, v10_pc13): RET_V11_USER_TOKEN 41 TP / 12 FP (0.77) vs RET_V10_ERC20 42 / 33 (0.56).
- Definitions: human_gold_v1/DEFINITIONS.md (UnusedReturn section unchanged; IntegerOU "exploitable" reading kept by the user).

## 3. Raters
Two isolated raters as in v1 A2 (user decision: LLM agents; results labelled AGENT-RATED GOLD, not human). Same instructions; no rule ids,
sources, labels or prior verdicts shown. Kappa < 0.4 → no decision.

## 4. Gate (unchanged from v1 §3)
Dev: one-sided 95% Wilson LCB of agreed-VULN share ≥ 0.90; then hold: point precision ≥ 0.85 with n ≥ 10. A failing rule stays ANCHOR;
no rescue edit inside this prereg.

## 5. Not evidence
Same list as v1 §5, plus every item of the v1 kits (seen with answers).

## Addendum A1 (2026-12-12, BEFORE any v2 answer) — agreement statistic
A rule-sample kit is dominated by one verdict when the rule is precise, and Cohen's kappa then collapses toward 0 even at >90% raw
agreement (kappa paradox; shown on simulated answers). The §3 condition "kappa < 0.4 → no decision" is therefore replaced, for this
prereg, by **Gwet's AC1 < 0.4 → no decision**; Cohen's kappa, PABAK and raw agreement are still reported. score_gold.py computes all four.
No rule, sample or gate threshold changed.
