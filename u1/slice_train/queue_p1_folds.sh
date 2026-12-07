#!/bin/bash
# P1 (MLM init) on expand_v1, folds 1-4 (pooled OOF with fold 0), one GPU job at a time
cd /home/deployer/Desktop/projectAI/buildVocab/trainning/dataset
PY=/home/lvnhuong/anaconda3/bin/python3; R=u1/slice_train/runs; ulimit -v 30000000
export TRAINSET_UNITS=pick_by_class/expand_v1/slices/units.jsonl.gz U1_SLICES=u1/slice_pairs_v2/slices.jsonl.gz INIT_CKPT=u1/pretrain_v1/mlm_ep1.pt
export EXTRA_EXCLUDE=pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv,pick_by_class/expand_v1/exclusions_tokid_v1.tsv
for f in 1 2 3 4; do
  $PY -I u1/slice_train/train_slice.py --mode cv --fold $f --classes IntegerOU,Timestamp,TOD,UnusedReturn,DoS,AccessControl,Reentrancy --lr 1e-4 --w-rank 1 --epochs 20 --patience 3 --vocab v9 --out $R/P1_expand_f$f > $R/P1_expand_f$f.log 2>&1
  echo "fold $f done $(date +%H:%M)"
done; echo QUEUE_DONE
