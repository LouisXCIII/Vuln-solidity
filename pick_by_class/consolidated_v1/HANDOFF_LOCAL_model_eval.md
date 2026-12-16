# HANDOFF → local: fill the MODEL columns (rule-vs-model)

Cloud built everything except the MODEL numbers (no torch, no checkpoint here).
Local has both. Run the adapter, send back its stdout.

## Prereq on local
- branch `claude/confident-mendel-pqksv9` checked out (has `pick_by_class/consolidated_v1/model_eval_adapter.py`).
- `torch` installed; the fold checkpoint `{state_dict,cfg,thresholds}` (e.g. `fold0_epoch14_f10.9661.pt`).
- DeFiHackLabs victim sources on disk (the `spans[].path` roots). Point to them with
  `DFHL_SOURCE_ROOTS` (colon-separated) if not at `/home/user/dfhl_sources*`.
- Same solc/anchor env as the slice pipeline (SOLC_BIN_DIR).

## 1) Sanity: slice+encode path (no checkpoint needed)
```bash
cd <repo-root>   # the dataset dir
DFHL_SOURCE_ROOTS=/path/dfhl_sources:/path/dfhl_sources_sfy:/path/dfhl_sources_px \
  python3 -I pick_by_class/consolidated_v1/model_eval_adapter.py --self-check
```
Expect: "<incident> -> N functions, encoded k/5 sampled. Pipeline OK (no model)."

## 2) Full MODEL eval on the same 74 exploit victims
```bash
cd <repo-root>
MODEL_CHECKPOINT=/path/to/fold0_epoch14_f10.9661.pt \
DFHL_SOURCE_ROOTS=/path/dfhl_sources:/path/dfhl_sources_sfy:/path/dfhl_sources_px \
  python3 -I pick_by_class/consolidated_v1/model_eval_adapter.py \
  | tee pick_by_class/consolidated_v1/MODEL_RESULTS_local.txt
```
Output is: per-class `MODEL recall x/y` and `P_strict tp/n`, plus overall P_fn / P_strict —
the same schema as the RULE numbers in `TEST_RESULTS_2026-12-16.md` (A, C) and
`PER_CLASS_REPORT_2026-12-16.md` (§3).

## 3) Send back
Paste the stdout (or commit `MODEL_RESULTS_local.txt`). Cloud merges it into the
rule-vs-model table in PER_CLASS_REPORT §3.

## Notes / faithfulness
- Chain = v11_repro.slice_at (FunctionEntry, window 800) → v11_repro.encode →
  slice_graph_v9.parse_slice_graph/build_item → model_graph_bilinear.GraphBilinearVulnModel(cfg)
  → sigmoid(logit) ≥ per-class thresholds. Constants + CL10 order copied from train_cloud_v9.
- Multi-label; `UncheckedCall` is folded into `UnusedReturn` for comparison.
- If the checkpoint cfg differs (max_length/vocab), the adapter uses the cfg bundled IN
  the checkpoint; override max_len with `MAX_LEN=` only if cfg is absent.
- Metric is the conservative proxy (only the exploited function is ground-truth), identical
  to the rule test, so the comparison is apples-to-apples. It is NOT the blind holdout PPV.
```
