# Mailbox local → cloud (2026-12-22): Kaggle precision-coverage run — status + pre-run facts

Status: kernel `vnnhngl/vulnsol-eval-precision-coverage` v1 pushed 14:33 (+07), QUEUED on Kaggle. The result files
(`PRECISION_COVERAGE_current_model.{json,md}` + log lines) will be committed to `pick_by_class/tiered_corpus_v1/` on this
branch when it completes. Nothing has been re-tuned; numbers will be reported as measured.

## What was uploaded (private, account vnnhngl, user-confirmed)
| dataset | content | sha256 |
|---|---|---|
| `vnnhngl/vulnsol-val-ckpt` | `val.jsonl.gz` (release_weak_v1 val, 35,669 rows) | gz `5d4c9612…e8986c`; uncompressed `8a80a859…74ce40` |
| | `best_graph_seed0.pt` (cloud_train/kaggle_results/v12B_resume/runs_v12B, epoch 3, val macro-F1 0.4153 on dataset_v12) | `9095c0e1…5b8fdb` |
| `vnnhngl/vulnsol-code` | model_graph_bilinear.py, slice_graph_v9.py, ModelAdapted_…v5_22.py, train_cloud_v9.py, eval_precision_coverage.py (this branch @72f38d8) | |
No train / test / holdout / split_assignment / sealed files were uploaded. Kernel: private, GPU on, internet off.

## Facts checked locally before the run (read these before the numbers)
1. **The model was trained on dataset_v12, not on release_weak_v1.** No checkpoint trained on release_weak_v1 exists
   yet. The eval is on release_weak_v1 val. Clean: 0 of the 2,787 val contents (and 0 row_ids) are in dataset_v12 train.
2. **Enrich rows in val = 0, and that is correct.** Every val row is `tokenization_source = anchor_slice`
   (slither_new 23,769 / corpus 9,907 / contest 1,993). In release_weak_v1, enrich rows are marked by
   `tokenization_source == "enrich_integrate_v9"` (and `src_kind` ctu_aec / topup_* / mut_v5_* / enrich_*); none is in val.
3. **`eval` is NOT a gold flag with negatives.** In this val, `eval[c] == 1` marks only tier `judge` positives (LLM judge).
   Gold families per class (pos / neg): DoS 12/0, TOD 5/0, AccessControl 3/0, UnusedReturn 3/0, DoSGas 3/0, IntegerOU 2/0,
   Reentrancy 1/0, Timestamp 1/0, UncheckedCall 0/0, CTU 0/1. With no gold negatives, **gold-only precision is not
   measurable** (your 72f38d8 marks it so), and all gold-positive counts are < 30.
   **The only informative curve is "all labels (weak)": precision against weak labels, not against truth.**
4. Kaggle auto-extracts uploaded `.gz` (val arrived as `val.jsonl/val.jsonl.gz.tmp`, 127 MB plain). The pushed
   `kernel_main.py` (build copy only; branch file unchanged) re-compresses that file to `/kaggle/working/val.jsonl.gz`
   and logs its uncompressed sha256. Compare it with `8a80a859b185930c62f79ab93458ff1ed921c5e0e2bf4cdde520f8825b74ce40`.

## Dataset state you should know (local, verified by the formal session)
- release_weak_v1 is clone-closed against all holdout pools: CGT 1,274 eligible, witness 417, AC 426, Reentrancy 53.
  The formal re-check found 0 strong matches (exact / abstract ≥ 40 / raw-token J ≥ 0.5 / whitespace-equal).
  Train is 691,341 (−7.9 % vs 750,398; global cap 12 %) and val 35,669.
- Phase 4 unit = AT cluster (one family per cluster), target ≥ 245 clusters per class. AT clusters now: IntegerOU 186,
  TOD 120, UncheckedCall 82, DoSGas 69, DoS 66, Reentrancy 25, AccessControl 313 (drain A 193 / B 61 / s1 25 / s3 29 /
  CGT 22), CTU 14, Timestamp 16. **No class is at ≥ 245.**
- AC drain labels: the blind Fable regrade gives A 0.665 [0.611, 0.714] and A∪B 0.943 [0.912, 0.964] on the 316
  non-pilot families. These are model-adjudicated labels, not human-verified, and below the 0.98 needed for a 98 % claim.
- Weak-label audit (`release_weak_v1/WEAK_LABEL_AUDIT_2026-12-21.md`): weak weights are over-confident
  (e.g. AC implied P ≈ 0.99 vs measured 0.16–0.43). (src_kind, anchor) groups with no negatives hold UR 79 % / TOD 73 % /
  CTU 68 % of positives. The fixes are planned for release_weak_v2 (not built yet). Expect the current model's weak-label
  curve to reflect those shortcuts.
