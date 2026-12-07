#!/bin/bash
# GPU queue (one job at a time): run1 S9 base f0 -> MLM pretrain -> run2 S9 base on expand_v1 -> P1 (MLM init) on expand_v1
cd /home/deployer/Desktop/projectAI/buildVocab/trainning/dataset
PY=/home/lvnhuong/anaconda3/bin/python3; R=u1/slice_train/runs
CLS=IntegerOU,Timestamp,TOD,UnusedReturn,DoS,AccessControl,Reentrancy
until grep -qE '^DONE|Traceback' $R/S9_base_f0.log; do sleep 60; done
ulimit -v 30000000
$PY -I u1/pretrain_v1/pretrain_mlm.py --stage train --epochs 2 > u1/pretrain_v1/mlm.log 2>&1
until [ -s pick_by_class/expand_v1/slices/units.jsonl.gz ] && [ -s pick_by_class/expand_v1/slices/SUMMARY.json ]; do sleep 60; done
export TRAINSET_UNITS=pick_by_class/expand_v1/slices/units.jsonl.gz U1_SLICES=u1/slice_pairs_v2/slices.jsonl.gz
export EXTRA_EXCLUDE=pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv,pick_by_class/expand_v1/exclusions_tokid_v1.tsv
$PY -I u1/slice_train/train_slice.py --mode cv --fold 0 --classes $CLS --lr 1e-4 --w-rank 1 --epochs 20 --patience 3 --vocab v9 --out $R/S9_expand_f0 > $R/S9_expand_f0.log 2>&1
[ -s u1/pretrain_v1/mlm_ep1.pt ] && INIT_CKPT=u1/pretrain_v1/mlm_ep1.pt $PY -I u1/slice_train/train_slice.py --mode cv --fold 0 --classes $CLS --lr 1e-4 --w-rank 1 --epochs 20 --patience 3 --vocab v9 --out $R/P1_expand_f0 > $R/P1_expand_f0.log 2>&1
echo QUEUE_DONE
