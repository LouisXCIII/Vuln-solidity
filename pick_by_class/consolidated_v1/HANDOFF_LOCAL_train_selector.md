# HANDOFF → local: train the selector on train-candidates

Goal: train a selector (model 3, `GraphBilinearVulnModel` via `cloud_train/train_cloud_v9.py`)
on consolidated_v1 train-candidates to raise RECALL on the viable classes (Reentrancy,
AccessControl first) without collapsing precision. This is a TRAIN job, not a precision
claim — precision is certified separately on `holdout_v1`.

## Input
`pick_by_class/consolidated_v1/train_candidates.jsonl` — 9873 rows, provenance+hash only
(NO source committed). Materialize each row's source locally before building slices:
- defihacklabs_mech → `$DFHL_SOURCE_ROOTS/<chain>_<victim>/...` at span
- cve_smart_contracts → CVE extract `data/contract_sources/<CVE>.sol` at localization span
- coinfabrik → clone `CoinFabrik/solidity-rnd@efd7094`
- code4rena → contest repos `code-423n4/<findings_repo>` (per-contest license)
- msc → HF `db-vulnerable.csv` / `db-verified.csv` (`function` column, MIT)

## Label-strength policy (MANDATORY — charter: no LLM/tool label is gold)
Per class, rows split into confident vs weak. Set the dataset_v9 fields accordingly:

| label_state | → dataset_v9 | weight |
|---|---|---|
| confirmed (exploit/human/patch) | confident **y** | GOLD/CONS tier (label_cleaning_v12) |
| uncertain (audit) / positive_class_uncertain (CVE auto) | **y_weak** only | down-weighted (weak_lambda) |
| code4rena classifier class, cve automatic_rule (~7450 rows) | **y_weak** only, LOW weight | never confident-y |
| negative_candidate (MSC verified, 726) | negative y | for balance only |

Confident-y counts available per class (everything else is weak): AccessControl 28,
Reentrancy 24, CallToUnknown 12, IntegerOU 7, TOD 4, DoS 2, DoSGas 1, OtherLogic 17.

## MANDATORY before training — quarantine dedup
Every row is `split=quarantine`. Drop (by family / exact+abstract hash) any overlap with
the PROTECTED/SEALED sets before building the train split:
pairs_v3 {val,test,sealed}, sealed_test_v2 (incl 85 DAppSCAN), SCRUBD, Salzano,
SmartBugs-curated, handlabel_slices*, independent_test, DHL≥2025, GATE98 t2.
Also treat ScBENCH as a likely SmartBugs-curated overlap (flagged, not ingested).
Do NOT train on any eval/gate. Tune thresholds on dev only.

## Build + train
```bash
# 1) materialize sources, then build slices into dataset_v9 jsonl (tier weights + y/y_weak)
python3 -I pick_by_class/slices_v2/build_trainset_slices.py ...   # your existing builder
# 2) train (CLEAN_V12 = tier-weight + SafeMath-zero + weak-demote)
CLEAN_V12=1 python3 cloud_train/train_cloud_v9.py \
  --max_len 800 --dataset <dataset_v9.jsonl.gz> --dev <dev.jsonl.gz> ...
```
Keep the existing 5×5 family-fold + family-bootstrap protocol; headline = macro over the
9 non-exploratory classes (CallToUnknown reported separately).

## Target & stop criteria
- Primary: raise Reentrancy & AccessControl **recall** (rule file-level was .57 / .38)
  without lowering dev macro-AP or the gate precision floor.
- Report per-class AP + recall on dev, confusion, and run the rule-vs-model adapter
  (`HANDOFF_LOCAL_model_eval.md`) so MODEL vs RULE is comparable.
- STOP / falsify: if added weak rows do not raise dev recall at equal precision, or shift
  precision below the gate floor, the weak corpus is noise for that class — report and halt,
  don't tune to the gate.

## Send back
- new fold checkpoint `{state_dict,cfg,thresholds}` (keep off this repo if large),
- dev per-class AP/recall + confusion,
- `MODEL_RESULTS_local.txt` from the adapter.
Cloud merges into PER_CLASS_REPORT (rule-vs-model) and wires the selected operating point
into `holdout_v1` for the blind precision certification.
