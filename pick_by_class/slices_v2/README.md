# slices_v2: pipeline units for trainset_v1, rebuilt with PIPELINE_FIX_V3=1 PIPELINE_FIX_V4=1 (2026-12-07)

This is data preparation only; no model was trained. `slices_v1/` is left as it was.

- Builder: `build_trainset_slices.py`, a copy of `slices_v1/build_trainset_slices.py`. The unit format, the labelling rules (labels only via `own_fn_entry` / `anchored_inside`, MUST_EXCLUDE rows never labelled), the decl-window unit and dedup are unchanged. See `slices_v1/README.md` for the field list.
- Inputs reused: `slices_v1/_work/resolved.jsonl.gz` and `files.jsonl.gz`; files were not re-resolved.
- FIX_V4 does the following: FN_ENTRY keeps all nested statements, adds MemberAccess data edges and require/assert control edges, reconstructs braces, and normalizes string-aware via `comment_lexer.py`.
- Compile fixes: `compile_fix_v2.py` replays `slices_v1/compile_fix_v1.jsonl`, minus `string_slash_escape_x2f`, which FIX_V4 makes unnecessary. It applies text fixes that keep the line count, and when the pipeline compile still fails it injects the parse-only or same-project AST, as `_work/fix_v1/scripts/runfix.py` did. The result is recorded per job in `_work/raw_cache.jsonl` under `res.compile_fix`.
- New field `excluded_v1_1`: true when the unit carries a label of a row listed in `../exclusions_v1_1.tsv` (sha256 64792a10…). 567 units are marked; none are deleted.
- `SUMMARY.json` adds `exclusions_v1_1`, `compile_fix_replay` and `reused_inputs`. `VERIFY_v2.json` (from `verify_v2.py`) holds U1 coverage, per-class POS counts, anchor recall with the class_map_v9 ANCHOR mapping, and failures by cause.

Run (from dataset/): `export PIPELINE_FIX_V3=1 PIPELINE_FIX_V4=1; (ulimit -v 12000000; PYTHONHASHSEED=0 /home/lvnhuong/anaconda3/bin/python3 -I pick_by_class/slices_v2/build_trainset_slices.py --stage run --workers 6)`
