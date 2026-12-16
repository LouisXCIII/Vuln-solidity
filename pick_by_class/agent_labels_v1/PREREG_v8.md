# PREREG v8 — template rules v12 and non-template TOD labels (written 2026-12-16, BEFORE any v8 / wave-4 item is sampled)

Status: frozen before use; changes only by dated addendum. User request (this session): "nghiên cứu sâu làm 2 việc trên"
(1. rules for the v7 template patterns; 2. more TOD labels on the rest of Zellic, from non-template code).

## 0. What is already seen
- The v7 kit (A21/A22) was used to DESIGN rules v12 → v7 is a development set for them and is never used to evaluate them.
- Rules v12 dev numbers (v7 + waves 1–3 agent labels, all development data): precision TOD 48/48 (v7), 25/25 (w3), 175/177 (w1);
  UR 43/44 (v7), 117/119 (w3), 279/287 (w1). Three precision fixes were made on wave-3 SAFE items before freezing (ERC721
  approve / transferFrom, createPair initial liquidity).
- Frozen code: pick_by_class/rules_v12/template_rules.py at the commit that adds this file.

## 1. Wave 4 — non-template TOD labels (training data)
- Pool: D2 LABEL part (A14 split), functions not already in wave 3, protected-set functions dropped (A14), in a `contract`.
  TOD candidates (build_pool_w3 TARGET / site / v10 TOD finding) that are NON-TEMPLATE: no rules-v12 TOD hit AND 4-gram Jaccard
  < 0.5 to every TOD training item of waves 1–3.
- Selection, 300 items, ≤ 3 per contract: 150 = top by the S+D TOD arm (A18 recipe, 4-seed mean, retrained to score this pool);
  75 = uniform among v10-TOD-rule-hit; 75 = uniform among the rest. Seed 20261218. Items show contract name, callers, helpers.
- Raters: rater 1 = Opus 5.5; rater 2 = Fable 5.1 if available, else a fresh Opus 5.5 context (A20 precedent, caveat stated);
  15 QC items; Sonnet tie-break (A5 gate); A17 rule (TOD VULN that rests on unseen code → unlabelled). Labels = AGENT_LABEL wave 4.

## 2. Arm S+D+W4 (TOD)
Arm S+D (A18) + wave-4 labels; same recipe, seeds 20261215, 1, 2, 3; scores every D2 reserve function.

## 3. Evaluation kit v8 (D2 EVAL RESERVE, fresh)
- Population per class (UnusedReturn, TOD): reserve candidates as A19 §1 (train-identical dropped, wave-4 identical dropped too),
  MINUS every v7 item (same sid/name/line).
- Strata (partition): S1 = union of the top-20 of each model arm (UR: S+D; TOD: S+D and S+D+W4), ≤ 3 per contract;
  S2 = 40 uniform from (v10 ∪ v12 class rule hit) − S1; S3 = 60 uniform from the rest; IPW weights; ≤ 3 per contract per stratum.
  Seed 20261219. Items as v7 (contract, callers, helpers); 15 QC per class; raters / tie-break as §1. KEY records template flag
  (v12 hit or Jaccard ≥ 0.5 to a training item of the class).
- Scorer score_v8.py committed before any v8 answer exists.

## 4. Decisions (weighted AP, family-cluster bootstrap within strata, 2000, seed 20261215; < 30 VULN → underpowered)
- D1 rules: per class, V12-ANY (any v12 rule of the class) vs v10 RULE-ANY; and V10∪V12 vs v10 RULE-ANY.
  POSITIVE iff the 95% LB of the difference > 0.
- D2 model vs rules: per class, S+D (UR) / S+D+W4 (TOD) vs max(v10 RULE-ANY, v10 RULE-BEST, V12-ANY, V10∪V12, RULE-LABEL for UR).
  POSITIVE iff LB > 0.
- D3 non-template TOD: on v8 TOD items without the template flag, S+D+W4 vs S+D, and S+D+W4 vs max rule; decision only if ≥ 30
  VULN there, else descriptive.
- Secondary: precision@20 per arm in S1; one-per-family rows; rule precision in S2.

## 5. Honesty notes fixed in advance
- Model arms S+D were trained before v12 existed; v12 was built from v7, which shares the D2 distribution (not items) with v8.
- Same-model raters, if used, are reported next to every v8 number.

## Addendum A1 (2026-12-16, wave-4 answers in, BEFORE any wave-4 label is used for training or the v8 kit is built)
- Rater 2 = fresh Opus 5.5 (Fable 5.1 still at its usage limit; §1 fallback). r1 = r2 = Opus: same-model caveat applies.
- Batch TOD_01: QC 12/15 for both raters (< 0.85) → RERATE status, excluded from labels as the gate says. All 3 misses per rater
  are UNSURE (no wrong-direction answer) on QC items whose verdict needs code not shown; a re-rate with the same QC items and
  instructions would repeat them, so TOD_01 is NOT re-rated and stays unlabelled. Labels come from TOD_02 + TOD_03 only.
- Wave 4 before tie-break: 98 agreed (34 VULN: model-top 31/52, rule-hit 3/10, uniform 0/36), 67 pending Sonnet tie-break;
  under A17 tie-breaks can only add SAFE labels.

## Addendum A2 (2026-12-16) — v8 result (scored once, score_v8.py 0ed9936; r1 = r2 = Opus, AC1 1.0 same-model; Sonnet tie-break
35 items: 34 UNSURE → unlabelled, 1 SAFE). QC: UR 15/15 both; TOD 10/15 and 11/15 (2 wrong-direction: 480-dev SAFE items both
raters now call VULN; 3 UNSURE). Weighted AP, family-cluster bootstrap:
UnusedReturn (119 labelled, 53 VULN): v12 0.953, v10 RULE-ANY 0.058, V10∪V12 0.850, S+D 0.880.
- D1 V12 − v10: +0.888 [0.769, 0.969] POSITIVE; V10∪V12 − v10: +0.786 [0.672, 0.887] POSITIVE.
- D2 S+D − max rule (= v12): −0.065 [−0.161, 0.022] NEGATIVE — the frozen v12 rules match the model on modern UR.
  S2 precision: v12 32/32, v10 4/11.
TOD (107 labelled, 42 VULN; 33 unlabelled UNSURE, 32 of them in S1/S2): v10 0.464, v12 0.634, V10∪V12 0.755, S+D 0.906, S+D+W4 0.977.
- D1 V12 − v10: +0.166 [−0.204, 0.542] NEGATIVE (v12 covers templates only); V10∪V12 − v10: +0.287 [0.104, 0.466] POSITIVE.
- D2 S+D+W4 − max rule (V10∪V12): +0.212 [0.071, 0.368] POSITIVE.
- D3 non-template: 66 items, 7 VULN → descriptive: S+D+W4 0.845, S+D 0.723, v10 0.548, v12 0.015.
Exploratory (not pre-registered): unlabelled TOD items set all VULN → S+D+W4 0.810, S+D 0.756, V10∪V12 0.732; all SAFE → S+D+W4
0.609, S+D 0.863, V10∪V12 0.436. The model-over-rules direction holds at both extremes; S+D+W4 vs S+D does not (sign flips).
Reading: (1) UnusedReturn is now a RULE problem solved by v12 — learned models add nothing on modern code; (2) TOD: the model
still beats the best rule union, gains outside templates remain thin (7 VULN), wave-4 benefit unproven; (3) same-model raters and
TOD UNSURE mass remain the main caveats.
