# PREREG gate_v3 — fusion detector + contract-level conformal gate (DRAFT 2026-12-16, written BEFORE any training; for formal review)

Status: draft for the formal session's review; frozen at the commit that marks it FINAL; changes only by dated addendum.
User goal (relayed by the formal session): the best ML/DL gateway for the paper, not a toned-down one.

## 1. Data roles (fixed before training)
- Core labelled set: release_v2 (agent gold, formal PASS d115523): train / val as released (family + code-component split).
- Wave 5 (all 8 classes): from Zellic D4 (8,000, seed 20261223, D2 + D3 excluded, training only). Before any use: formal
  function-level dedup (check_external_pool.py + zellic_fn_hits.py) and near-duplicate-cluster dedup vs D3 (4-gram J ≥ 0.5 →
  dropped). Targeted pools per class with contract name + callers + helper bodies; A11 / A17 / A23 definitions; two raters +
  Sonnet tie-break + QC as the agent-label protocol.
- Weak signal: release_weak_v1 only for pretraining / auxiliary weak loss (never calibration, never evaluation).
- Calibration split C: 15% of release_v2 ∪ wave-5 near-dup clusters (J ≥ 0.5 on the function; contract = all its functions), chosen by
  sha256(cluster id) before training; disjoint from training clusters and from every holdout. Contract-level labels on C:
  contract VULN iff any labelled function VULN; SAFE iff ≥ 1 labelled function and none VULN.
- Holdouts (one look each, last): (H1) D3 Track-2 holdout clusters (modern); (H2) sealed_test_v2; (H3) DHL ≥ 2025 (temporal,
  real exploits). Dev / descriptive only: INDEP72, GATE98 t1/t2 dev parts, v7 / v8 kits, dfhl_mech_v2 pre-2025.

## 2. Model (fusion)
- Inputs per function: (i) PDG-slice structure (existing slice pipeline, slices_v3 / v9 tokens + edges → the v12B graph encoder);
  (ii) code LM: UniXcoder on function head+tail (384 + 128 tokens, recipe of mutation v2 §3); (iii) static-rule features: multi-hot of
  v10 + v12 pids firing in the function (no v11 locally).
- Heads: 8 per-class logits + 1 binary risk head. Contract aggregation LEARNED: attention-weighted noisy-OR over the contract's
  functions (not max-pooling), trained with a contract-level BCE term on top of the function-level losses.
- Training: weak pretraining on release_weak_v1 (y_weak, per-source weight), then fine-tuning on release_v2 + wave 5; 4 seeds;
  model selection on release_v2 val only. GPU jobs sequential (no concurrency).
- Ablations (same splits, same seeds): −rules, −structure, −LM, agent labels vs old labels, era < 0.8 vs ≥ 0.8.
- ZK head: a 256-dim int8 embedding + linear risk head distilled from the fusion risk head; report its accuracy loss vs float on C.

## 3. Gate (conformal risk control, contract level)
- Score s(x) = aggregated contract risk ∈ [0, 1]. Guarantee targeted: false-block rate on clean contracts ≤ α with probability
  ≥ 1 − δ; α = 0.05, δ = 0.05 (one-sided Clopper–Pearson / conformal risk control on the SAFE contracts of C).
- Thresholds: block iff s ≥ t_block, where t_block is the smallest threshold whose upper confidence bound of the clean false-block
  rate on C is ≤ α; pass iff s ≤ t_pass, where t_pass is the largest threshold whose upper bound of the missed-VULN rate on C is ≤
  0.20 (secondary target); t_pass < s < t_block → ABSTAIN (human review). If t_pass ≥ t_block the abstain band is empty.
- Frozen (with model hashes) before any holdout item is scored; one look per holdout.

## 4. Evaluation and report
- Per holdout: realised (blocked-VULN rate, passed-clean rate, abstain rate) at the frozen thresholds, the guarantee check
  (clean false-block ≤ α?), per-class AP and recall, function- and contract-level, era strata.
- Baselines on the same items: Slither, Mythril (where it runs), rule-only (v10 ∪ v12), an LLM auditor (fixed prompt, Sonnet 5.5),
  old C-view / P1. In-distribution (release_v2 val) and real (H1–H3) numbers reported for the SAME checkpoint.
- Not claimed: overall detector accuracy; the guarantee holds for the calibration distribution (exchangeability), stated with
  the realised holdout numbers.

## R1 (2026-12-16, formal review of c4e37aa; before any training) — binding revisions; the text above is superseded where they differ
1. Clean = FULLY rated. C_clean: ≥ 300 contracts (target; ≥ 59 is the floor for a non-vacuous α = 0.05 guarantee at 0 false blocks)
   whose every public / external non-view function is rated for all 8 classes under the agent protocol (two raters + Sonnet
   tie-break + QC); contract SAFE iff no function VULN and no UNSURE; VULN iff any function VULN. Same full rating for the H1
   contracts used to measure passed-clean. Partially rated contracts are never "clean".
2. Strata. C and the thresholds are per era stratum (modern ≥ 0.8 / old < 0.8). PRIMARY guarantee: modern stratum (D4-like
   calibration ↔ H1 D3 holdout). H2 (sealed_test_v2) and H3 (DHL ≥ 2025): realised rates only, labelled "no exchangeability guarantee".
3. Threshold validity: fixed-sequence (Learn-then-Test) search — candidate thresholds scanned from strict to loose; at each, test
   H0: clean false-block rate > α with a one-sided Clopper–Pearson UCB at level δ; stop at the first failure; t_block = the last
   threshold that passed.
4. Two error targets: δ split by Bonferroni (δ/2 = 0.025 for the false-block guarantee, 0.025 for the missed-VULN target ≤ 0.20);
   if the missed-VULN target is not reachable it is reported descriptively and the abstain band uses t_pass = t_block.
5. Holdout label semantics, declared now: H2 DAppSCAN SWC findings → CL8 via SWC (104→UR, 114→TOD, 113/128→DoS, 105/106/115→AC,
   116/120→Timestamp, 101→IntegerOU, 107→Reentrancy, 112/124→CTU; others = out of scope); H3 exploit victims → class by
   dfhl_mech_v2 mechanism map, out-of-CL8 exploits reported separately. Passed-clean measured only where verified-clean contracts
   exist (H1; H2 only for fixed / clean versions if present).
6. Leakage asserts before pretraining: release_weak_v1 deduplicated against C, H1–H3 and the D3 holdout clusters at exact /
   abstract function hash (via slice source files) and near-dup (J ≥ 0.5) level; the build asserts zero overlap.
7. ZK head: if the deployed gate uses the int8 head, its own thresholds are calibrated on C (same procedure); its guarantee is
   reported for that head, not inherited from the float head.
8. LLM-auditor baselines: Sonnet 5.5 is also the tie-break rater (conflict flagged); add Opus 5.5 with the same fixed prompt
   (Fable 5.1 if available) and, if one is available locally, a other-vendor open model; Sonnet's numbers carry the conflict note.
9. Function-level protected numbers only for classes with ≥ 30 positives in that holdout; others descriptive.
FINAL as of this commit.

## R2 (2026-12-16, user decision before any training) — two simultaneous targets
User: per-class precision ≥ 0.98 AND clean-contract false-block ≤ 5%, both.
- Per class c, a flag threshold t_c is chosen on C by Learn-then-Test fixed-sequence search: H0_c: precision(c) < 0.98 (one-sided
  Clopper–Pearson LCB on flagged items of C, items = near-dup clusters, one per cluster). The contract gate blocks iff any class flags.
- Simultaneous control: 9 conditions (8 class precisions + the clean false-block ≤ α = 0.05 of R1) each at δ/9 (Bonferroni,
  δ = 0.05); a threshold vector is accepted only if all 9 pass; scanning stops at the first failure.
- Prevalence: precision depends on prevalence, so C's modern stratum is weighted to the D3/D4 natural prevalence measured on a
  uniform rated sample (IPW, recorded in the KEY); unweighted numbers reported beside it.
- Feasibility rule: a class with < 149 flagged clusters in C cannot certify 0.98 (LCB at 0 FP); it is reported as "not certified"
  and does not flag in the deployed gate (abstain for that class) rather than lowering the target.
- Report per class: certified precision LCB, realised holdout precision, recall, coverage / abstain rate.
