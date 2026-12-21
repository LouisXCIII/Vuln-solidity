# Phase-5 rebuild checklist → local agent

Goal: rebuild **train AND certification holdout through the SAME corpus pipeline** so the model
scores on real bugs, not row-construction (the enrich-shortcut: CTU 100% / TOD ~30% / Reentrancy
~20% enrich-only, bag-of-token AUC 0.991). Family-disjoint at generation. Pilot before the ~6h job.

## A. Pre-flight — apply v2 fixes FIRST (into release_weak_v2; v1 frozen)
- [ ] Drop the **3,099 CTU mutants** (synthetic → never train/gold/holdout). CTU real ≈ 1,430.
- [ ] **(b)** Remove IntegerOU positives on pragma ≥0.8 **without** `unchecked{}`/assembly (~13k,
      incl strong) — compiler-prevented false positives. Keep unchecked/assembly + pre-0.8.
- [ ] **(e)** AC/DoS/Reentrancy: keep only **agent-gold / measured-precision** labels + **abstain
      gate**; drop unmeasured weak positives.
- [ ] **Recalibrate weak-label weights to measured precision** (no more AC P≈0.99 vs measured
      0.16–0.43). Weight = measured precision, not a prior.
- [ ] Backup before this step (you have `before_witness`; make `before_v2`).

## B. Holdout spec (Phase 4) must be FROZEN before building
- [ ] Holdout = **CGT + Gas Gauge + ~20% of clone-closed real CTU**, prevalence-representative
      population, per-class N and K **pre-registered** (do not peek).
- [ ] Reserve holdout families **before** generating train; they never enter train.

## C. Build — identical pipeline both sides (no enrich)
- [ ] Generate BOTH train and holdout via the corpus pipeline: `build_unified_v9.clean` + UFIX +
      `run_mode_internal_v9` with **FNANCHOR=1** and **PIPELINE_FIX_V3_PARSEONLY=1** (pilot showed
      98.1% edge-slices, corpus 98.6%). **Do NOT use `enrich_integrate_v9`** for either side.
- [ ] **Pilot first** (small shard) → confirm edge-slice rate ≈ 98% and the job runs end-to-end
      before the full ~6h run. Chunked + seeded + resumable (a crash must not corrupt the split).
- [ ] **CTU real into val by cluster** (val CTU is 0 now) — family-disjoint from train and holdout.
- [ ] Dedup every row vs **protected + holdout + CVE-holdout** by exact/normalized/abstract-hash/
      address during generation.

## D. Post-build verification gates (all must PASS)
- [ ] **0 family overlap** train ↔ holdout ↔ val (clone-closed; re-run the clone join → empty).
- [ ] **No enrich-only / edgeless rows survive** in train (the shortcut is gone): edge-slice rate
      ≈ corpus baseline for every class, incl CTU/TOD/Reentrancy. Re-run the bag-of-token probe →
      AUC should collapse toward chance (not 0.991).
- [ ] Holdout population is **prevalence-representative**, not enriched-positive; matches the frozen
      spec counts and K.
- [ ] Row kinds are indistinguishable train vs holdout (same tokenizer flags, token_lines, edges).
- [ ] Per-class positive/negative counts recorded; synthetic/mutant count = **0** in train+holdout+gold.

## E. After the rebuild
- [ ] Re-run **holdout-eligibility** on the rebuilt set → the per-class table that sets the **final
      K** (classes clearing 245 family-wise / 149 pointwise).
- [ ] Set per-class thresholds on **calibration / LTT**, NEVER on the holdout.
- [ ] Only then Phase 7: the single blind-holdout pass @0 FP.

## Guardrails
Never open holdout/`split_assignment`. Family-disjoint at generation, not post-hoc quarantine.
Witness/non-LLM for gold; synthetic + tool/LLM-label never to gold/holdout. Backup each step.
Report to cloud: the post-rebuild eligibility table + edge-slice/AUC verification numbers.
