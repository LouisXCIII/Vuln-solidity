#!/usr/bin/env bash
# Build the Kaggle upload folders on the LOCAL machine (run from the repo root).
#   bash kaggle/make_bundles.sh <KAGGLE_USERNAME> <dir with val.jsonl.gz> <checkpoint.pt> [more checkpoints...]
# Creates kaggle/_build/{code,data,kernel}. Uploads only val + checkpoints: never train/test/holdout files.
set -euo pipefail
U="$1"; VALDIR="$2"; shift 2
[ "$#" -ge 1 ] || { echo "need at least one checkpoint"; exit 1; }
BAD='holdout|HOLDOUT|SCONE|BlockBench|CVE-holdout|split_assignment|sealed_key|KEY_do_not_give|adjudication_cve'
for p in "$VALDIR" "$@"; do
  if echo "$p" | grep -Eq "$BAD|(^|[/_.-])test([/_.-]|$)"; then echo "REFUSED (holdout/test path): $p"; exit 1; fi
done
[ -f "$VALDIR/val.jsonl.gz" ] || { echo "no val.jsonl.gz in $VALDIR"; exit 1; }

B=kaggle/_build; rm -rf "$B"; mkdir -p "$B/code" "$B/data" "$B/kernel"

# 1) code bundle (own code only)
cp model_graph_bilinear.py slice_graph_v9.py ModelAdapted_BilinearAttention_FFT_RoPE_FINAL_v5_22.py \
   cloud_train/train_cloud_v9.py kaggle/eval_kernel/eval_precision_coverage.py "$B/code/"
cat > "$B/code/dataset-metadata.json" <<EOF
{"title": "vulnsol-code", "id": "$U/vulnsol-code", "licenses": [{"name": "other"}]}
EOF

# 2) data bundle: val split + checkpoint(s) only
cp "$VALDIR/val.jsonl.gz" "$B/data/"
for c in "$@"; do cp "$c" "$B/data/$(basename "$c")"; done
cat > "$B/data/dataset-metadata.json" <<EOF
{"title": "vulnsol-val-ckpt", "id": "$U/vulnsol-val-ckpt", "licenses": [{"name": "other"}]}
EOF

# 3) kernel folder
cp kaggle/eval_kernel/kernel_main.py "$B/kernel/"
sed "s/KAGGLE_USERNAME/$U/g" kaggle/eval_kernel/kernel-metadata.json > "$B/kernel/kernel-metadata.json"

ls -la "$B"/*; echo "sha256:"; sha256sum "$B/data/"* | grep -v metadata
