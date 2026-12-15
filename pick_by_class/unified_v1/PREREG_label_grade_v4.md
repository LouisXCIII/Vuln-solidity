# PREREG v4 — family-agreement labels for Reentrancy (written 2026-12-13, BEFORE the v4 kit is sampled or rated)

Status: FROZEN 2026-12-13 at rules `2b800e6` (v10_pc15, --project-context) and tool runs slither_v1 / wake_v1. Changes only by dated
addendum. Predecessors: PREREG v1 (+A1–A3), v2 (+A1–A2), v3 (+A1). Nothing here reuses their items.

## 1. Hypothesis (from the cloud session, sigmine ERR-041) and why it needs gold here
On SmartBugs (889 functions, a development set), Reentrancy labels from agreement of 3–4 independent tool families reached P 0.871
(Wilson LCB 0.711) against OR 0.315. On our trainset (agree_families.py, dev, functions in files all three families analysed), the same
idea measured against DATASET labels gives ≥3 of {v10 rules, Slither, Wake}: 4/25 (0.16), ≥2: 12/108. Dataset labels are known to be
wrong in both directions (v1/v3 gold: positives mostly not exploitable, hard negatives contain real bugs), so only gold can decide.

## 2. Pseudo-rules under test (agree_families.py --dump; pick_by_class/unified_v1/out/agree_*.tsv, local)
- **AGREE3_REEN**: ≥3 of {v10 rule mapped to Reentrancy, Slither reentrancy-*, Wake reentrancy} report a line in the function.
- **AGREE2X_REEN**: exactly 2 of the three (sampled after AGREE3, so the two strata are disjoint; precision of "≥2" is the pool-weighted
  mix, reported with the result, not gated on).
Pools before exclusions: AGREE3 dev 38 / hold 37; ≥2 dev 149 / hold 118.

## 3. Kit (pick_by_class/human_gold_v4/, local only, gitignored)
Uniform samples, dev (folds 0-2) and hold (folds 3-4, never-inspected families), excluding every row of the v1/v2/v3 kits: target 50 dev
+ 20 hold per pseudo-rule. Decoys ≥ 30%: label-stratified Reentrancy items and a TOD block (build_kit --classes Reentrancy,TOD --per 16).
Raters as v3 (two isolated subagents, Opus 5.5 and Fable 5.1, DEFINITIONS + items only) → AGENT-RATED GOLD.

## 4. Gate (as v3 §4)
AC1 ≥ 0.4 on Reentrancy items; Reentrancy decoy VULN rate < the pseudo-rule's dev VULN rate; dev one-sided Wilson LCB ≥ 0.90, then hold
P ≥ 0.85 with n ≥ 10. A passing pseudo-rule becomes tier LABEL-AGENT-GOLD for Reentrancy (positives only, on files all three families
analysed). A failing one is reported with its gold precision; no rescue edit.

## 5. Kit as sampled (seed 20261214, before any rating)
186 items: AGREE3_REEN dev 28 (the whole unseen pool) + hold 20; AGREE2X_REEN dev 50 of 90 + hold 20 of 65; decoys 68 (37%): 34
label-stratified Reentrancy + 34 TOD. Power: AGREE3 dev 28/28 → one-sided LCB 0.912 (pass), 27/28 → fail: no dev SAFE allowed.
AGREE2X dev 50/50 → 0.949, 49/50 → 0.918, 48/50 → 0.888 (fail).

## Addendum A1 (2026-12-13) — result on the 186-item AGENT-RATED GOLD (two isolated subagents, Opus 5.5 / Fable 5.1, KEY-free copies)
- Reentrancy items: AC1 0.977, kappa 0.831, agreement 0.979, 6 UNSURE, gold 143. TOD decoy block: AC1 0.855.
- Context check: Reentrancy decoys VULN 2/32 (0.062) < AGREE3 dev 2/25 (0.08), so the condition holds formally; both rates are near zero.
- **AGREE3_REEN: dev 2/25 (LCB 0.027), hold 0/20 → FAILS. AGREE2X_REEN: dev 4/48, hold 0/18 → FAILS.** No rescue edit.
- The cloud finding (SmartBugs, agreement P 0.871) does NOT transfer to this corpus. The tools agree on the same surface shape (external
  call followed by a state write) and none asks who controls the callee.
- Rater reasons on the agreed-SAFE AGREE3 items: the callee is a fixed or trusted contract (protocol token, admin-set vault, factory, own
  clone, whitelisted target) in ~30 of 41; nonReentrant or checks-effects-interactions in ~5; re-entry gains nothing (stateless adapter,
  own position only) in ~5. Both VULN items: the caller receives control (mint hook / ETH refund to msg.sender) BEFORE a flag or
  timestamp that blocks repetition is written.
- Design input for a later prereg (these items are spent): restrict Reentrancy to callee provenance USER (ctx_provenance recv_class,
  msg.sender / parameter / user-writable storage, including token hooks to msg.sender), a state write after the call that guards
  repetition, and no effective lock.
