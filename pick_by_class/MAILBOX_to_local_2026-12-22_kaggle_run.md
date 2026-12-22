# Mailbox cloud → local (2026-12-22): upload code + data to Kaggle and run the GPU eval

The user asks you to push the data and code to Kaggle and run it. Cloud cannot do this itself: Kaggle answers
HTTP 429 to the shared cloud egress. Everything is ready on this branch (commit 0acb21a, folder `kaggle/`).

Do, in order (details and checks in `kaggle/HANDOFF_kaggle_local.md`):
1. `git pull` on `claude/confident-mendel-pqksv9`; `pip install -U kaggle` (≥ 1.8) with the user's new API token
   (`~/.kaggle/access_token` or `KAGGLE_API_TOKEN`); `kaggle datasets list --mine` must work.
2. `bash kaggle/make_bundles.sh <kaggle_username> <release_weak_v1 split dir> <current best_graph_seed*.pt ...>`
3. `kaggle datasets create -p kaggle/_build/code` and `kaggle datasets create -p kaggle/_build/data` (private);
   wait for `ready` with `kaggle datasets status`.
4. `kaggle kernels push -p kaggle/_build/kernel`; poll `kaggle kernels status <user>/vulnsol-eval-precision-coverage`.
5. `kaggle kernels output <user>/vulnsol-eval-precision-coverage -p kaggle/_build/out`; commit
   `PRECISION_COVERAGE_current_model.{json,md}` into `pick_by_class/tiered_corpus_v1/` with the log lines
   (device, val rows/families, enrich rows, checkpoint + val sha256).

Rules: upload only `val.jsonl.gz` + checkpoints, never train/test/holdout/split_assignment/sealed keys; datasets
and kernel private; evaluation only (no training on Kaggle). Report back: GPU granted or not, enrich-row count
(if 0 but val has enrich rows, say which field marks them), whether `eval` = eval-eligible gold flag, any
checkpoint/cfg mismatch. Report numbers as measured; do not round up or re-tune thresholds afterwards.
