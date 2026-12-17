# HANDOFF INDEX → LOCAL (Codex) — all manifests + pipeline (tip updated)

Branch claude/confident-mendel-pqksv9. Bottleneck is NO LONGER sourcing — it is
dedup + adjudicate + train. All provenance+hash; materialize source locally.

## Manifests on branch (rows)
GOLD (verified / curated):
- GOLD_cgt_manifest.jsonl 11938  (CGT; map by SWC — ADD '114':'TOD' -> +429/629 TOD)
- GOLD_bitbench_manifest.jsonl 389  (bit, Apache, curated; remap gasless_send!=DoSGas)
- GOLD_actoolbench_AC_manifest.jsonl 94  (AccessControl)
- ENRICH_rareclass_manifest.jsonl 913  (GasGauge 331 DoSGas runtime + DHL 11 CallToUnknown exploit + 571 weak-neg)
- NEG_controls_cgt_manifest.jsonl 6976  (verified-SAFE; SUBSET of CGT-SAFE, don't double count)
SILVER (weak, low train weight; tool-silence != SAFE):
- SILVER_forge_manifest.jsonl 15845  (FORGE MIT audit-report CWE: AC 6124, UnusedReturn 3784, IntegerOU 3233, DoS 1739, Timestamp 484, DoSGas 215, TOD 162, CallToUnknown 104)
- SILVER_sbwild_manifest.jsonl 17665  (SmartBugs-Wild Slither categories)
- SILVER_scrawld_manifest.jsonl 15116  (ScrawlD 5-tool vote; TOD 804 ...)
- SILVER_sbwild_rareclass_manifest.jsonl 13754  (raw detectors: CallToUnknown 2249, DoSGas 11505)
- SILVER_delegatecall_mined_manifest.jsonl 388  (CallToUnknown: 52 strong-unguarded=pos cand, 245 guarded=NEG cand, 91 weak)
WEAK: WEAK_mined_rare_manifest.jsonl 3864  (rule-fired CallToUnknown/DoSGas/Timestamp)
Docs: HANDOFF_LOCAL_FINAL_dataset.md, HANDOFF_LOCAL_CallToUnknown.md, RARE_CLASS_SOURCES.md, RARECLASS_QUALITY_EVAL_2026-12-17.md, PRECISION_PLAN_2026-12-17.md, TIERS.md.

## Pipeline (do in order)
1. FIX LEAKAGE in your train/units first (the ~72k overlap with holdout/eval/GATE98) + clone-closed split. (Prompt-1 Option-1.)
2. DEDUP: exact+normalized+address+fp+abstract-hash ACROSS all manifests above + vs protected sets + vs release_v2. Heavy overlap expected: FORGE~GiAnt~C4Audit (audit reports); CGT~bit~NSSC; NEG_controls⊆CGT-SAFE. Keep highest tier per family.
3. ADJUDICATE candidates -> firm GOLD: delegatecall 52 strong-unguarded->pos, 245 guarded->verified-NEG (fixes CallToUnknown neg scarcity); FORGE LLM-labels -> human-review a sample for gold; arbitrary-send!=delegatecall.
4. FETCH (local, optional, license+sha256+leakage): Liu et al 2501.02229 (97 delegatecall), LLM-SmartAudit (110), Smart-LLaMA (379), BCCC Class08 60k (in-house). SKIP Zenodo 7606610 (restricted).
5. Tier-weight: GOLD-exploit > GOLD-runtime > GOLD-verified > GOLD-curated > SILVER-AUDIT(FORGE) > SILVER-tool > WEAK. Negatives for PPV: verified only.
6. Build dataset_v9 (fix evaluator: rank on FP32 logits) -> train (thresholds on calibration/LTT) -> holdout once.

## Honest standing
Every class now has hundreds-to-thousands of samples (incl the 3 formerly-empty: CallToUnknown, DoSGas, Timestamp). Data is sufficient to train all 10. For >=99% cert: 299 indep alert-outcomes/class (528 family-wise); CallToUnknown positives/negatives still the limiting class -> report coverage honestly, abstain where thin.

## CORRECTIONS from local measurement (authoritative — override cloud estimates above)
Local (Codex) has the protected-set lists + adjudication; where it conflicts, LOCAL WINS.
1. GOLD_actoolbench (94) -> ACToolBench is in sealed_test_v1 (PROTECTED) -> EXCLUDE from train entirely (eval-only). (Cloud wrongly listed it as GOLD train.)
2. SILVER_forge (15845) -> measured label accuracy only 3-19% -> DROP or weight <=0.1. The CWE->CL10 mapping (FORGE LLM + my map) is too noisy for training as-is; salvageable only via re-adjudication of its (repo+commit+location) provenance. Do NOT treat SILVER-AUDIT as above tool-vote.
3. GOLD_cgt IntegerOU & Timestamp POSITIVES -> only ~12% / ~5% exploitable -> DOWNGRADE to SILVER low weight. (IntegerOU = pre-0.8 auto-reverted; Timestamp inflated by CGT_SWC mapping '120'=weak-randomness wrongly -> Timestamp. FIX: map '120' -> OtherLogic/bad-randomness, keep only '116' -> Timestamp. CGT NEGATIVES and other CGT classes (TOD SWC-114, Reentrancy, AccessControl, UncheckedCall, DoS) remain usable.)
4. SILVER_sbwild_rareclass arbitrary-send (2107) -> raw ETH send != CallToUnknown -> DROP (keep only 142 delegatecall-specific).
Recorded by local in pick_by_class/HANDOFF_2026-12-17.md §7 (commit ee79021).
