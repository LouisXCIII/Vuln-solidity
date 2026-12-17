# HANDOFF → LOCAL (Codex): final tiered dataset — fetch, dedup, merge, train, certify

Branch claude/confident-mendel-pqksv9. All manifests below are committed here
(provenance+hash only; materialize source locally). Keep separate from release_v2.

## 0. What is already on the branch (pick_by_class/tiered_corpus_v1/)
GOLD (verified):
- GOLD_cgt_manifest.jsonl (CGT, map by SWC — MUST add '114':'TOD' to CGT_SWC: recovers TOD 429/629)
- GOLD_actoolbench_AC_manifest.jsonl (AccessControl 94, 76 w/ source)
- GOLD_bitbench_manifest.jsonl (bit-smartcontract-analysis, Apache; CallToUnknown 12, TOD 60, ...; remap gasless_send -> DoS-failed-call NOT DoSGas)
- ENRICH_rareclass_manifest.jsonl (DoSGas: Gas Gauge 331 runtime out-of-gas [GPL, provenance only]; CallToUnknown: DeFiHackLabs 11 exploit)
- NEG_controls_cgt_manifest.jsonl (6976 verified-SAFE; SUBSET of CGT-SAFE — do not double count)
SILVER (tool/weak, low weight; tool-silence != SAFE):
- SILVER_sbwild_manifest.jsonl (SmartBugs-Wild Slither categories)
- SILVER_sbwild_rareclass_manifest.jsonl (RAW detectors: CallToUnknown 2249 [142 delegatecall-specific + 2107 arbitrary-send=review], DoSGas 11505 smartcheck=noisy)
- SILVER_scrawld_manifest.jsonl (ScrawlD 5-tool vote; TOD 804, etc.)
WEAK (rule-fired candidates): WEAK_mined_rare_manifest.jsonl (CallToUnknown 1264, DoSGas 1300, Timestamp 1300)
Docs: RARE_CLASS_SOURCES.md, RARECLASS_QUALITY_EVAL_2026-12-17.md, PRECISION_PLAN_2026-12-17.md, TIERS.md, RULE_TP_MATRIX.md

## 1. FETCH on local (cloud blocked: Zenodo 403, HF-LFS)
- Zenodo 7606610 — 4,364 MANUAL-labelled real SCs incl DelegateCall (top CallToUnknown GOLD). https://zenodo.org/records/7606610
- Smart-LLaMA (arXiv 2411.06221) — 379 delegatecall manually annotated.
- BCCC bccc_full_v2 (IN-HOUSE local, 60,512) — Class08=CallToUnknown/SWC-112; run formal_check_bccc_v2 to dedup vs protected.
- mwritescode/slither-audited-smart-contracts (HF) — 100k, Slither (noisy, SILVER).
- arXiv 2312.16533 — reentrancy GT 13,773 + 373 hand-labelled.
(DAppSCAN SWC-112/114 = PROTECTED -> eval only, never train.)

## 2. MANDATORY dedup/merge before split (else double-count + leakage)
- Normalise + hash each row's function/contract; dedup EXACT + normalised + contract-address + fp_sol + clone-family ACROSS all sources and vs release_v2 (311 cgt rows).
- Protected-set family dedup: pairs_v3{val,test,sealed}, sealed_test_v2(+85 DAppSCAN), SCRUBD, Salzano, SmartBugs-curated, handlabel_slices*, independent_test, DHL>=2025, GATE98 t2.
- NEG_controls ⊆ CGT-SAFE: use ONE, don't add both.
- Fixes: CGT_SWC += '114':'TOD'; bit gasless_send -> DoS/UnusedReturn (not DoSGas); arbitrary-send (2107) review before trusting as CallToUnknown.
- Tier precedence per family: GOLD-exploit > GOLD-runtime > GOLD(verified) > GOLD-curated > SILVER > WEAK. Negatives: verified (CGT property_holds=f) only for PPV; weak-neg (GasGauge/tool-silence) NOT verified-SAFE.

## 3. Split (clone-closed) + build + train
- Component = connected over (family ∪ adjudicated-true-clone); NO post-hoc quarantine; stratify by per-class positive+negative FAMILIES with floors; family in exactly ONE split; family-disjoint train/calibration/holdout.
- Build dataset_v9 (build_pick_v1 already loads CGT/ASE25; add src_smartbugs_wild + the new fetches). Fix evaluator FIRST: rank/score on FP32 LOGITS (sigmoid saturates) — see train_cloud_v9_logits patch.
- Train (CLEAN_V12), thresholds on calibration ONLY (LTT / pre-registered grid), holdout untouched.

## 4. Evaluate / certify
- Report per class: precision one-sided CP lower bound (Beta.ppf(alpha,TP,FP+1)), recall, coverage, alerts/1000 contracts, abstention. Independent unit = FAMILY.
- >=99% PPV needs 299 independent alert-outcomes/class @0FP (528/class family-wise Bonferroni over 10). Certifier must assert: family clone-closed+disjoint, population=pre-registered prevalence hash, adjudication independent/blind/non-LLM, n==planned_n, K pre-registered.

## 5. Honest per-class standing (verified GOLD positives, pre-dedup)
Strong: IntegerOU 655, Timestamp 384, TOD 429, DoS 323, UncheckedCall 271, Reentrancy 236(+DHL).
Moderate: AccessControl 39+94(ACToolBench)+DHL (+DASP-wide ~130).
Enriched: DoSGas ~352 (Gas Gauge runtime 331 + CGT 21) — well covered; CallToUnknown ~45 clean GOLD (100% mechanism-verified) + 11 exploit + 2249 SILVER; negatives thin (23) -> Zenodo-7606610 + BCCC are the levers.
Likely NOT 99%-certifiable yet: CallToUnknown (scarce pos+neg). Others pursue 99% at moderate coverage with abstention.
