# HANDOFF → local: train on the tiered split (GOLD confident + SILVER weak)

Train the selector on `tiered_corpus_v1`, thresholds on CALIBRATION only, HOLDOUT never
touched. Goal: raise recall on Reentrancy/AccessControl without dropping precision; the
98% precision claim is certified afterward on the blind holdout, not here.

## Inputs (this branch)
- `split_assignment.jsonl` (24296 families; field `split` ∈ train|calibration|holdout, `tier`, `cl10`, `label`, `sources`)
- `GOLD_cgt_manifest.jsonl` (11938 CGT rows: label VULN/SAFE, dasp/swc, fp_sol/fp_runtime, addr)
- `SILVER_sbwild_manifest.jsonl` (17665 Slither weak-positive contracts, address + cl10_multi)
- `../consolidated_v1/manifest.jsonl` (exploit/human-confirmed + weak rows; provenance+hash)

## 0) MANDATORY dedup BEFORE building slices (drop whole families)
- Protected/sealed sets: pairs_v3 {val,test,sealed}, sealed_test_v2 (incl 85 DAppSCAN),
  SCRUBD, Salzano, SmartBugs-curated, handlabel_slices*, independent_test, DHL≥2025, GATE98 t2.
- Codex local **release_v2**: 311 rows already `source=cgt` — dedup CGT against them (fp_sol/addr).
- Keep every clone/family in ONE split (already enforced here; re-check after you add release_v2).

## 1) Materialize source locally (nothing is committed)
- CGT: `ext_raw/cgt/{source,runtime}/…` keyed by fp_sol / addr.
- consolidated_v1: DeFiHackLabs `$DFHL_SOURCE_ROOTS`, CVE `data/contract_sources/<CVE>.sol`,
  CoinFabrik `solidity-rnd@efd7094`, Code4rena contest repos, MSC CSV.
- SILVER: SmartBugs-Wild contract by address.

## 2) Build dataset_v9 slices with tier→label-strength (charter: no tool label is gold)
| split / tier | → dataset_v9 | weight |
|---|---|---|
| train · GOLD-exploit | confident **y** | GOLD |
| train · GOLD (CGT), label VULN | confident **y** | CONS |
| train · GOLD (CGT), label SAFE | confident **negative y** | CONS (verified SAFE) |
| train · SILVER (Slither) | **y_weak**, VULN only | LOW (tool); tool-silent ≠ SAFE |
| train · WEAK (classifier/CVE-auto/audit) | **y_weak** | LOWEST |
| calibration | NOT trained — threshold selection only | — |
| holdout | never touched | — |

Keep per row: label_source, tool+version, confidence, provenance, taxonomy map, compiler/era,
license, adjudication. Use the existing slicer (`pick_by_class/slices_v2/build_trainset_slices.py`).

## 3) Train + select thresholds
```bash
CLEAN_V12=1 python3 cloud_train/train_cloud_v9.py \
  --max_len 800 --dataset <train_v9.jsonl.gz> --dev <calibration_v9.jsonl.gz> ...
```
Thresholds chosen ONLY on the calibration split. Keep the 5×5 family-fold + family-bootstrap.

## 4) Report back
- fold checkpoint `{state_dict,cfg,thresholds}`;
- per-class AP + recall + **precision–coverage** on calibration;
- then run `../consolidated_v1/model_eval_adapter.py` for rule-vs-model, and set the chosen
  operating point into `../holdout_v1/` for the blind 149/class precision certification
  (holdout stays untouched until that single run).

## Stop / falsify
If SILVER/WEAK rows do not raise calibration recall at equal precision, they are noise for
that class — report and drop, do not tune to holdout. Never move a family between splits.

## Keep separate
`tiered_corpus_v1` ≠ cloud `consolidated_v1` (13227/9873) ≠ Codex local `release_v2` (5208).
Report numbers per source; do not silently merge. Do not mirror Zellic D2 source (license unverified).
