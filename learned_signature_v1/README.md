# learned_signature_v1

Research-only, leakage-safe baseline for training transparent Solidity vulnerability signatures.

## Safety policy

- Training input must already be split by family/clone group.
- Only `split=train` rows are accepted.
- Folds 0–1 discover conjunctions; fold 2 calibrates; later folds remain untouched.
- A non-empty protected registry is mandatory.
- Source, length, raw-name, compiler-marker and anchor-class shortcuts are rejected.
- Matches emit `RuleFact` values with `provenance=learned_signature`, `eval_allowed=false`, `analysis_complete=false`, and confidence below 0.95.
- The current version emits only weak positive candidates. It never emits hard negatives.
- Non-match means abstain, not safe.

## Input row

```json
{
  "id": "row-1",
  "class_id": "Reentrancy",
  "label": 1,
  "split": "train",
  "fold": 0,
  "family": "repo-lineage",
  "features": ["R:REEN_CALL_WRITE", "C:valuecall"],
  "content_sha256": "...",
  "function_exact_hash": "...",
  "group_id": "..."
}
```

Both JSONL and `.jsonl.gz` are accepted by the trainer.

## Build protected registry

Each input record may contain any supported identity field. Existing registry JSON files with an `identities` object are also accepted.

```bash
python -m learned_signature_v1.registry_builder \
  --registry-id release-2026-12-18 \
  --input protected_salzano.jsonl \
  --input protected_pairs_eval.jsonl \
  --output protected_registry.json
```

The release registry must combine every val/test/sealed/external source. Do not use a placeholder registry for real training.

## Train bank

```bash
python -m learned_signature_v1.trainer \
  --input signature_rows.jsonl.gz \
  --protected-registry protected_registry.json \
  --output signature_bank.json \
  --report signature_train_report.json \
  --target-lcb 0.8 \
  --min-calibration-support 30 \
  --min-calibration-families 5
```

The result is deterministic for identical input bytes, registry, and parameters. The bank pins both input and registry SHA-256 values.

## Match unlabeled repository functions

The matcher expects the same mechanism-feature vocabulary as training.

```bash
python -m learned_signature_v1.matcher \
  --bank signature_bank.json \
  --protected-registry protected_registry.json \
  --input target_function_features.jsonl.gz \
  --output signature_facts.jsonl.gz \
  --audit signature_match_audit.json
```

Rows marked val/test/sealed/external and rows matching the protected registry are skipped.

## Current limitation

This baseline mines auditable Boolean mechanism signatures. It does not yet train dense token/PDG embeddings or patch-differential signatures. Those stages require the missing U1 pair datasets, release manifests, and protected artifacts described in `PROJECT_WIDE_RESEARCH_AND_SIGNATURE_PLAN.md`.
