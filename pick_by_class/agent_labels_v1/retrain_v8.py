"""retrain_v8.py (2026-12-16) - PREREG_v8 §2: arm S+D+W4 for TOD (A18 recipe, 4 seeds), scores every D2 reserve function.

Training rows = arm S+D of A18 (waves 1-3, eval-kit rows/families and QC removed) + wave-4 labels (QC removed).
Writes out/v8/arms_TOD_w4.json.gz {cls, n, pos, n_w4, pos_w4, reserve_scores (aligned with out/v7/reserve_fns.jsonl.gz)}.
  HF_HOME=/home/deployer/.cache/huggingface python3 -I pick_by_class/agent_labels_v1/retrain_v8.py
"""
import os, sys, json, gzip
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
for p in (D + '/pick_by_class/mutation_v1', HERE): sys.path.insert(0, p)
import build_pool_w4 as W4
import retrain_v7 as R7
import mutate_v1 as M

OUT = os.path.join(HERE, 'out', 'v8')


def main():
    import numpy as np
    import train_eval_v2 as E2
    os.makedirs(OUT, exist_ok=True)
    raw, feats, gold, X, U2R, R2F, T = M.load('v10_pc15')
    evalrows = set()
    for k in R7.EVAL_KITS:
        p = os.path.join(D, k, 'KEY_local_do_not_share.tsv')
        if os.path.exists(p): evalrows |= {l.split('\t')[1] for l in open(p).read().split('\n')[1:] if l}
    efam = {raw[r]['family'] for r in evalrows if r in raw}
    sd = [(x['code'], int(x['label'] == 'VULN'), x['family']) for x in W4.train_labels('TOD')
          if x['family'] not in efam and x['row'] not in evalrows and not x['stratum'].startswith('qc_')]
    w4 = [(x['code'], int(x['label'] == 'VULN'), x['family']) for x in
          R7.labels(os.path.join(W4.OUT, 'labels_agent_v1.jsonl.gz'), os.path.join(W4.OUT, 'pool_items_w4.jsonl.gz'))
          if x['cls'] == 'TOD' and x['sublabel'] in ('TOD', 'TOD_APPROVE') and not x['stratum'].startswith('qc_')]
    rr = sd + w4
    res = [json.loads(l) for l in gzip.open(os.path.join(HERE, 'out', 'v7', 'reserve_fns.jsonl.gz'), 'rt')]
    print('S+D', len(sd), 'W4', len(w4), 'pos_w4', sum(t[1] for t in w4), 'reserve', len(res), flush=True)
    sc = [E2.unixcoder(rr, [x['code'] for x in res], [], seed=s) for s in R7.SEEDS]
    with gzip.open(os.path.join(OUT, 'arms_TOD_w4.json.gz'), 'wt') as fo:
        json.dump(dict(cls='TOD', n=len(rr), pos=sum(t[1] for t in rr), n_w4=len(w4), pos_w4=sum(t[1] for t in w4),
                       reserve_scores=list(map(float, np.mean(sc, axis=0)))), fo)


if __name__ == '__main__':
    main()
