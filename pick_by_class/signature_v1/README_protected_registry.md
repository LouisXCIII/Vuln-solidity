# protected_registry.json (protected-registry-v1) for learned_signature_v1

Built by `build_protected_registry_v1.py` (2026-12-18) and merged with the module's own `registry_builder`, so its fail-closed
rules and source pinning apply. It loads with `learned_signature_v1.schema.ProtectedRegistry.load`.

- registry_id `cl10-protected-v1-2026-12-18`, file sha256 prefix `55364c5af07e17c4`, 238,088 identities from 13 sources.
- The registry data stays local. It holds hashes of sealed and evaluation sets.

| identity | count |
|---|---|
| function_exact_hash | 88,639 |
| function_abstract_hash | 77,413 |
| normalized_file_hash | 33,734 |
| content_sha256 | 30,019 |
| family | 7,016 |
| file_pair_id | 1,197 |
| repository | 70 |

Sources (one JSON per source in `registry_inputs/`):
- pairs_v3 val/test/sealed
- GATE98 t2
- DHL ≥ 2025
- sealed_test_v2 (hash-only)
- sealed_test_contest_v1 held families
- release_v2 eval items (eval_agent_gold, eval_v7v8_reserve)
- Zellic D3
- SmartBugs-curated
- Salzano 2025
- SCRUBD
- independent_test / independent_slices / indep_split_v1
- handlabel_slices*
- sealed_test_v1

Identity definitions: `signature_rows` must use these exact functions, or matching fails silently.
- `content_sha256`: sha256 of the raw file bytes.
- `normalized_file_hash`: `build_sealed_test.norm_hash(source)`.
- `function_exact_hash`: `build_pick_v1.exact_hash(build_pick_v1.func_text(src, f))`.
- `function_abstract_hash`: `build_pick_v1.abstract_hash(...)`, for functions of at least 40 tokens only.

Policy:
- Whole-pool references contribute function hashes only for functions of at least 40 tokens. Below that, the hashes are short library boilerplate that would block most of the corpus.
- The release_v2 evaluation items contribute their exact item function at any length.
- File and family identities are always included.
- sealed_test_v2 contract-level and address seals, and the function_key seal, are not registry fields. The formal release checks cover them.

Known overlap (2026-12-18): release_v2 trainset rows hitting this registry are train 1,429 and val 241. By source:

| source | train | val |
|---|---|---|
| Zellic D3 | 664 | 103 |
| independent | 616 | 109 |
| sealed_test_v1 | 377 | 62 |
| handlabel | 363 | 65 |
| Salzano | 363 | 65 |
| SCRUBD | 286 | 42 |
| SmartBugs-curated | 28 | 5 |
| contest family | 1 | 14 |

The trainer abstains on these rows automatically. The D3 overlap also matters for gate_v3, where D3 is the H1 holdout.

# Using learned signatures as weak labels (2026-12-22)

`accept_signatures.py` decides which signatures may add labels and with what weight; the header explains the rule. Order: apply
`signature_v1_trainer_fix.patch` in the pipeline folder, `prepare`, train, `gate`. Why `prepare` is needed: on synthetic rows labelled by an old
rule that is right 12 % of the time, the patched trainer still accepts the signature "that rule fired" with a claimed bound of 0.98.
Accepted signatures give weak training labels only. They never give a negative label and never count towards the 98 % goal.
