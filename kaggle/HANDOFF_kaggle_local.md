# Handoff → agent local: run the precision–coverage eval on Kaggle GPU

Why local: cloud reaches Kaggle's API but is rate-limited there (HTTP 429 on the shared cloud egress, even after
an hour idle). Your machine's Kaggle CLI works normally, so you upload and push; this folder has everything else.

What it runs: `REQUEST_precision_coverage.md` (pick_by_class/tiered_corpus_v1/) on the **val split only**, raw
FP32 logits, family-level counting, gold-only vs all-labels, corpus vs enrich rows, Clopper–Pearson lower bound,
lowest threshold reaching CP ≥ 0.90 / 0.95 / 0.98 with TPR/FPR. Same output files as that request asks for.

## Hard rules (unchanged)
- Upload **only** `val.jsonl.gz` and the checkpoint(s). Never train/test/holdout files, `split_assignment.jsonl`,
  sealed keys. `make_bundles.sh` and the eval script both refuse holdout/test-looking paths.
- Both datasets and the kernel are **private** (`kaggle datasets create` is private unless `--public`; the kernel
  metadata has `is_private: true`). Kernel internet is off.
- This is evaluation only. Training on Kaggle is not set up: `train_cloud_v9.py` loads `test.jsonl.gz`, which must
  not be uploaded; that needs a separate change if wanted.

## Files
| file | role |
|---|---|
| `kaggle/eval_kernel/eval_precision_coverage.py` | the evaluation (tested end-to-end on CPU with random fixtures) |
| `kaggle/eval_kernel/kernel_main.py` | Kaggle entry point: finds inputs under `/kaggle/input`, runs the eval, writes `/kaggle/working` |
| `kaggle/eval_kernel/kernel-metadata.json` | GPU on, private, internet off, two dataset sources (`KAGGLE_USERNAME` filled by the script) |
| `kaggle/make_bundles.sh` | builds `kaggle/_build/{code,data,kernel}` (git-ignored) |

## Steps (repo root, on the local machine)
1. Kaggle CLI ≥ 1.8 with the new API token (token in `~/.kaggle/access_token` or `KAGGLE_API_TOKEN`):
   `pip install -U kaggle` then `kaggle datasets list --mine` must not error.
2. Build the upload folders (val dir = the release_weak_v1 split dir holding `val.jsonl.gz`; checkpoints =
   the current `best_graph_seed*.pt`, one or several; several are averaged at logit level):
   `bash kaggle/make_bundles.sh <kaggle_username> <release_dir> <ckpt1.pt> [ckpt2.pt ...]`
3. Create the two private datasets, then wait until both report `ready`:
   `kaggle datasets create -p kaggle/_build/code`
   `kaggle datasets create -p kaggle/_build/data`
   `kaggle datasets status <kaggle_username>/vulnsol-val-ckpt`
4. Push and run the GPU kernel, then poll:
   `kaggle kernels push -p kaggle/_build/kernel`
   `kaggle kernels status <kaggle_username>/vulnsol-eval-precision-coverage`
5. When `complete`, download the output and the log:
   `kaggle kernels output <kaggle_username>/vulnsol-eval-precision-coverage -p kaggle/_build/out`
6. Copy `PRECISION_COVERAGE_current_model.json` and `.md` to `pick_by_class/tiered_corpus_v1/` and commit them on
   `claude/confident-mendel-pqksv9` (plus the kernel log lines with device, row/family counts and sha256s).

Re-run with a new checkpoint: rebuild (step 2), then `kaggle datasets version -p kaggle/_build/data -m "<ckpt id>"`
and push the kernel again (step 4).

## Check these in the log and report back
- `device:` shows a GPU (P100/T4). If it says `cpu`, GPU was not granted (phone verification / weekly quota).
- `val rows … families … enrich rows N`: enrich rows are detected by the string `enrich` in `prov`,
  `source`/`src`/`origin` or a `group_id` prefix. **If N = 0 but val does contain enrich-built rows, tell cloud which
  field marks them**: otherwise the corpus/enrich split is wrong.
- Gold-only uses the per-class `eval` flag (`ev[c] == 1`, eval-eligible tier from `label_unified_v9.eval_eligible`)
  for positives and negatives. If that flag means something else in release_weak_v1, say so before trusting numbers.
- `checkpoint does not match model` → the checkpoint was trained with a different `graph_cfg` / `--max-len`;
  pass the matching `--max-len` (edit `kernel_main.py` argv) or send cloud the cfg stored in the checkpoint.
