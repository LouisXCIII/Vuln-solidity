# Dataset handoff contract for learned signatures

Dataset sessions should deliver one immutable package with these files:

1. `signature_rows.jsonl.gz`
2. `protected_registry.json`
3. `SOURCE_MANIFEST.json`
4. `FAMILY_GROUPS.tsv`
5. `LEAKAGE.json`
6. `COUNTS.json`

## Required signature row fields

- `id`: stable row/function ID.
- `class_id`: one CL10 class.
- `label`: 0 or 1 with source provenance.
- `split`: must be `train`; val/test/sealed rows must not be delivered to the trainer.
- `fold`: family-disjoint integer fold. Folds 0–1 discovery, 2 calibration, 3–4 untouched review/hold.
- `family`: project/repository lineage, never empty.
- `features`: mechanism atoms only. Recommended prefixes: `R:`, `RK:`, security `S:`, curated `C:`.
- `content_sha256`.
- `normalized_file_hash` where available.
- `function_exact_hash` and `function_abstract_hash`.
- `token_sequence_hash` where available.
- `repository`.
- `group_id`: union of family, clone, template, host and pair constraints.
- `near_duplicate_cluster`.
- `pair_id` and `file_pair_id` for vulnerable/fixed data.
- `template_id` for generated/template examples.
- `label_source`, `label_tier`, `label_weight`, and source record ID.
- `pragma_era`, `solc_version`, `ast_mode`.

## Forbidden in features

- raw project or identifier names;
- source/dataset/family/repository markers;
- sequence/source length buckets;
- compiler-version markers;
- anchor class/type/tier;
- test/evaluation membership;
- direct label fields.

`C:pre08`/`C:post08` may be used only for IntegerOU and must be reported as a compiler-era ablation.

## Protected registry

The registry must use `protected-registry-v1` and contain at least one identity. It must combine every val/test/sealed/external source, including Salzano, pair evaluation families, DHL 2025+, SmartBugs-curated, handlabel, SCRUBD and independent sets.

## Required assertions

- No family crosses folds.
- No `group_id` crosses folds.
- No pair side crosses folds.
- No exact/abstract function or near-duplicate cluster crosses discovery/calibration/hold.
- No protected identity appears in `signature_rows`.
- Every label has auditable provenance.
- Every output file has SHA-256 in `SOURCE_MANIFEST.json`.

Do not append rows after these checks. Any enrichment must rerun grouping, protected matching, split assignment and manifests.
