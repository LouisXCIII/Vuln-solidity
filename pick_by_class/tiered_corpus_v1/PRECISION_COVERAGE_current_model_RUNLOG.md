# Run log — Kaggle precision-coverage (kernel vnnhngl/vulnsol-eval-precision-coverage v1, 2026-12-22)

Key log lines (verbatim, stdout):
```
| NVIDIA-SMI 580.178.04             Driver Version: 580.178.04     CUDA Version: 13.0     |
|   0  Tesla T4                       Off |   00000000:00:04.0 Off |                    0 |
|   1  Tesla T4                       Off |   00000000:00:05.0 Off |                    0 |
val: re-compressed /kaggle/input/datasets/vnnhngl/vulnsol-val-ckpt/val.jsonl/val.jsonl.gz.tmp uncompressed sha256 8a80a859b185930c62f79ab93458ff1ed921c5e0e2bf4cdde520f8825b74ce40
code: ['/kaggle/input/datasets/vnnhngl/vulnsol-code/train_cloud_v9.py']
ckpts: ['/kaggle/input/datasets/vnnhngl/vulnsol-val-ckpt/best_graph_seed0.pt']
device: Tesla T4 | torch 2.11.0+cu130
val rows 35669 families 2237 enrich rows 0 (11s)
checkpoints: best_graph_seed0.pt (9095c0e14f04)
val: val.jsonl.gz sha256 9b4a46936aa0, 35669 rows, 2237 families
```

Context (read before the numbers):
- Model: `cloud_train/kaggle_results/v12B_resume/runs_v12B/best_graph_seed0.pt` (sha256 9095c0e14f046e87918bd2ed393b8ed2bf74c3bb9c15ae42ad865637f85b8fdb), **trained on dataset_v12**, not on release_weak_v1.
- Eval: **release_weak_v1 val** (35,669 rows; uncompressed sha256 8a80a859b185930c62f79ab93458ff1ed921c5e0e2bf4cdde520f8825b74ce40, local gz 5d4c9612...e8986c). 0 val contents / row_ids are in dataset_v12 train.
- Kaggle auto-extracted the uploaded gz; the build copy of kernel_main.py re-compressed it in /kaggle/working (hence the kernel-side gz sha256 9b4a46936aa0 differs); the uncompressed sha256 logged by the kernel equals the local one.
- **The curves are against weak labels only** (all_labels_weak). **Gold-only is not measurable**: `eval==1` marks only tier `judge` positives, 0 gold negative families in every class except CTU (1), and < 30 gold positives everywhere.
- Enrich rows in val = 0 (correct: all val rows are anchor_slice).
- Thresholds are calibration thresholds on val; they must not be re-tuned on any holdout.
