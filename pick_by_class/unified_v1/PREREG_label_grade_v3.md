# PREREG v3 — label-grade gate for rules v10.2 (written 2026-12-13, BEFORE the v3 kit is sampled or rated)

Status: FROZEN 2026-12-13 at rules commit `2b800e6` (measured as v10_pc14), kit sampled with seed 20261213, BEFORE any rating. Changes only by
dated addendum. Predecessors: PREREG_label_grade_v1.md (+A1–A3), PREREG_label_grade_v2.md (+A1–A2). Nothing here reuses their items.

## 1. Rule under test and why (measured causes, v1 A3)
- **INT_V11_USER_OPERAND** (rules_v10_extra.py `_int_v11`). INT_011 failed v1 on agent gold (dev 9/50, hold 2/19). The raters' notes on
  its SAFE items name four causes: subtraction guarded by an earlier if/while/require; owner-only operands; operands bounded by
  msg.value or the token supply; wrap confined to an RNG seed or an event. INT_V11 fires only in pre-0.8 code or an `unchecked` block,
  in a function any caller reaches with no auth check, when
  - `A - B` / `-=` has a caller-chosen operand (integer parameter, a local computed from one, or msg.value) and no earlier
    require/assert/if/while mentions both operands; or
  - `A + B` / `A * B` / `+=` / `*=` has a caller-chosen integer parameter (never msg.value) that no earlier condition bounds on its own,
    and the function has no `A + v >= A` overflow check;
  - and the result reaches storage, a require/if/assert condition or a value transfer (not emit/keccak/sha3/sha256 arguments).
- Definition: human_gold_v1/DEFINITIONS.md IntegerOU ("exploitable by an untrusted actor", kept by the user 2026-12-12).
- Design inputs that are therefore NOT evidence for this rule: the v1 714-item kit and its notes, v1/v2 ledgers, clean-label dev numbers.

## 2. What is frozen (kit: pick_by_class/human_gold_v3/, local only, KEY/items/answers/MANIFEST gitignored)
- Rules at `2b800e6`, RULES_V10=1, measured as v10_pc14.
- Rule sample: uniform random firings of INT_V11_USER_OPERAND, dev (folds 0-2) and hold (folds 3-4, never-inspected families only),
  EXCLUDING every row of the v1 480 / v1 714 / v2 66 kits. Target 50 dev + 20 hold. Actual: dev 45 of a pool of 45 (the
  whole unseen dev pool; 2 more dev firings landed in the IntegerOU decoy strata and do not count for the gate), hold 20 of 21.
  Power: dev 45/45 → one-sided LCB 0.943, 44/45 → 0.906 (pass), 43/45 → 0.874 (fail): at most one dev SAFE.
- Before rating (dataset labels, function level, v10_pc14): INT_V11 dev 39 TP / 2 FP, hold 15 / 9; clean labels dev 17 / 2
  (INT_011 for comparison: dataset dev 153 / 5, clean dev 41 / 5). These are label agreements, not gold.
- **Decoys (new in v3, v2 A2 caveat 1):** in the same kit, shuffled with the rule sample, label-stratified items of IntegerOU
  (positives / rule-hit OtherLogic / rule-silent OtherLogic / neg_fix) and of UnusedReturn as an other-class block. Decoys are ≥ 30% of
  the kit. Actual kit: 133 items = 65 rule sample + 68 decoys (51%): 34 IntegerOU label-stratified decoys and 34
  UnusedReturn items (both splits; per-stratum counts in MANIFEST.json, local). Raters see the same header for every item (class name, file pragma, code) and cannot tell a decoy from a rule firing.

## 3. Raters
Two isolated raters, same instructions as v1/v2 (user decision 2026-12-11: LLM agents → AGENT-RATED GOLD, not human). No rule ids,
sources, labels, strata or earlier verdicts shown.

## 4. Gate
1. Agreement: Gwet AC1 < 0.4 on the IntegerOU items → no decision (v2 A1).
2. Context check (new): if the decoy VULN rate on IntegerOU decoys is ≥ the rule sample's dev VULN rate, the kit does not separate
   firings from non-firings → no decision.
3. Precision: dev one-sided 95% Wilson LCB of agreed-VULN share ≥ 0.90; then hold point precision ≥ 0.85 with n ≥ 10.
A failing rule stays ANCHOR; no rescue edit inside this prereg.

## 5. Not evidence
Same list as v1 §5 and v2 §5, plus every item of the v1 and v2 kits.

## Addendum A1 (2026-12-13) — result on the 133-item AGENT-RATED GOLD (two isolated subagents of the dataset session: Opus 5.5, Fable 5.1;
answers stored outside git in pick_by_class/human_gold_v3/)
- IntegerOU items: AC1 0.874, kappa 0.774, agreement 0.919, 0 UNSURE, gold 91. UnusedReturn decoy block: AC1 0.744, 2 UNSURE.
- Context check (§4.2): IntegerOU decoys VULN 3/31 (0.097) < rule sample dev 10/41 (0.244) → the kit separates; the decision stands.
- **INT_V11_USER_OPERAND: dev 10/41 (P 0.244, one-sided LCB 0.152), hold 6/19 (0.316) → FAILS §4.3.** It stays ANCHOR; no rescue edit.
- Rater reasons on the 31 agreed-SAFE firings (design input for a later prereg only, these items are now spent):
  1. operand bounded by storage elsewhere: `amount <= balance` checked inside a called helper (_transfer) or a modifier (when_owns,
     when_has_allowance), so `amount * sellPrice` / `_value * (100 - rate)` would need ≥ 2^256 / factor tokens (13 items);
  2. operand bounded by msg.value or constant fractions of it (7);
  3. trusted caller not caught by the auth heuristic (managerOnly, constructor-like) (3);
  4. invariants kept by another module (`funding -= payout`, `balance - locked`) (4; the raters split on balance-locked);
  5. result only returned, nothing stored (2); explicit overflow checks the regex missed (assert / combined require) (2).
- The VULN firings share one shape: an operand with no bound anywhere (no comparison in the function, its modifiers or the callee that
  receives it) reaching a balance/supply write or the check itself (open mint, signed int balance ± arbitrary, kudos/proxyOverflow sums
  in the guard, transfer without a balance check).
- Dataset IntegerOU positives in this kit: 3/16 VULN on gold. Under the "exploitable" definition true IntegerOU functions are rare, so
  every fresh rule-sample pool is small: v3 used the whole unseen dev pool of INT_V11 (45).
- Measurement note: v10_pc14 was run WITHOUT `--project-context` (v10_pc12/13 used it), so its other-rule counts are not comparable
  with pc13. INT_V11 is text-level per file; the kit pool and the gold result are unaffected. v10_pc15 = same rules (2b800e6) with
  `--project-context`; RULESET tiers are rebuilt from pc15.
