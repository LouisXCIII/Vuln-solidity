#!/usr/bin/env python3
"""compare_epochs_v9.py - is run B better than run A on the same eval cells? Two checkpoints of train_cloud_v9.py --keep-epochs, one val file.

  python3 compare_epochs_v9.py --a runs/v22/epochs/graph_seed0_ep02.pt --b runs/v23/epochs/graph_seed0_ep02.pt --val val.jsonl.gz --out compare.json

Fix the epoch before looking: the script refuses two checkpoints of different epochs. Per class with enough eval positives and negatives:
  AP           on all eval cells
  AP in era    AP inside each pragma_era, averaged by the number of positives. Knowing the era does not raise it.
  metadata AP  a guesser that sees only pragma_era and ast_mode, out of fold with group-disjoint folds. A model below it shows no signal.
Differences B - A come with a 95 % interval from resampling groups (group_id), paired. The interval holds the eval sample only, not the
training seed. AP is not precision.
"""
import argparse, collections, gzip, json, os, re, sys
import numpy as np
import torch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import train_cloud_v9 as T
import pick_epoch_v9 as P
from sklearn.metrics import average_precision_score


def read_meta(path):
    """Same order as V9Data: one entry per line of the file."""
    with gzip.open(path, 'rt') as f:
        rows = [json.loads(line) for line in f]
    return {k: np.array([str(r.get(k)) for r in rows]) for k in ('pragma_era', 'ast_mode', 'group_id')}


def ap(y, p, w=None):
    w = np.ones(len(y)) if w is None else w
    if (w * y).sum() == 0 or (w * (1 - y)).sum() == 0:
        return float('nan')
    return float(average_precision_score(y, p, sample_weight=w))


def ap_in_era(y, p, era, w=None):
    w = np.ones(len(y)) if w is None else w
    num = den = 0.0
    for e in np.unique(era):
        k = era == e
        v = ap(y[k], p[k], w[k])
        if np.isfinite(v):
            num += v * (w[k] * y[k]).sum(); den += (w[k] * y[k]).sum()
    return num / den if den else float('nan')


def metadata_scores(y, era, ast, group, seed=0):
    """Out-of-fold positive rate of the (era, ast_mode) cell, pulled towards the rate of the fold. None when folds cannot be made."""
    from sklearn.model_selection import StratifiedGroupKFold
    k = min(5, len(set(group[y == 1])), len(set(group[y == 0])))
    if k < 2:
        return None
    s = np.zeros(len(y)); cell = np.array(['%s|%s' % x for x in zip(era, ast)])
    for tr, te in StratifiedGroupKFold(k, shuffle=True, random_state=seed).split(cell, y, group):
        base = y[tr].mean(); d = collections.defaultdict(list)
        for c, t in zip(cell[tr], y[tr]):
            d[c].append(t)
        s[te] = [(sum(d[c]) + base) / (len(d[c]) + 1) if c in d else base for c in cell[te]]
    return s


def compare(y, a, b, era, ast, group, boot=1000, seed=0):
    y = y.astype(float); _, g = np.unique(group, return_inverse=True); G = g.max() + 1
    m = metadata_scores(y, era, ast, group, seed)
    rng = np.random.default_rng(seed); D = []
    for _ in range(boot):
        w = np.bincount(rng.integers(0, G, G), minlength=G)[g].astype(float)
        D.append((ap(y, b, w) - ap(y, a, w), ap_in_era(y, b, era, w) - ap_in_era(y, a, era, w)))
    ci = lambda j: [round(float(x), 4) for x in np.nanpercentile([d[j] for d in D], (2.5, 97.5))]
    r = dict(pos=int(y.sum()), neg=int((1 - y).sum()), groups=int(G), chance=y.mean(), metadata_ap=None if m is None else ap(y, m),
             ap_a=ap(y, a), ap_b=ap(y, b), era_ap_a=ap_in_era(y, a, era), era_ap_b=ap_in_era(y, b, era))
    r = {k: round(v, 4) if isinstance(v, float) else v for k, v in r.items()}
    return dict(r, ap_diff_ci=ci(0), era_ap_diff_ci=ci(1),
                by_era={e: dict(pos=int(y[era == e].sum()), neg=int((1 - y[era == e]).sum()), ap_a=round(ap(y[era == e], a[era == e]), 4),
                                ap_b=round(ap(y[era == e], b[era == e]), 4)) for e in np.unique(era)})


def main(argv=None):
    q = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    q.add_argument('--a', required=True); q.add_argument('--b', required=True); q.add_argument('--val', required=True); q.add_argument('--out', required=True)
    q.add_argument('--select-min-cells', type=int, default=10); q.add_argument('--boot', type=int, default=1000)
    q.add_argument('--batch-size', type=int, default=64); q.add_argument('--workers', type=int, default=0)
    q.add_argument('--device', default='cuda' if torch.cuda.is_available() else 'cpu')
    args = q.parse_args(argv)
    if re.search(r'holdout|sealed|split_assignment', os.path.abspath(args.val), re.I):
        raise SystemExit('refused, protected file: ' + args.val)
    head = [torch.load(x, map_location='cpu', weights_only=False) for x in (args.a, args.b)]
    if head[0]['epoch'] != head[1]['epoch']:
        raise SystemExit('different epochs: %d and %d. Compare the same epoch, fixed in advance' % (head[0]['epoch'], head[1]['epoch']))
    val = T.V9Data(args.val, head[0]['cfg']['max_length']); meta = read_meta(args.val)
    (_, pa, y, ev, _), (_, pb, _, _, _) = (P.score_epoch(x, val, args) for x in (args.a, args.b))
    res = dict(a=args.a, b=args.b, val=args.val, epoch=head[0]['epoch'], classes={}, not_judged={})
    print('%-14s %9s %8s %8s %8s %8s  %-18s %8s %8s  %s' % ('class', 'pos/neg', 'chance', 'metadata', 'AP A', 'AP B', 'B-A 95 %', 'era A', 'era B', 'B-A 95 %'))
    for c, name in enumerate(T.CL10):
        k = ev[:, c] == 1; t = y[k, c]; n = int(t.sum()), int((1 - t).sum())
        if min(n) < args.select_min_cells:
            res['not_judged'][name] = '%d/%d' % n; continue
        d = res['classes'][name] = compare(t, pa[k, c], pb[k, c], meta['pragma_era'][k], meta['ast_mode'][k], meta['group_id'][k], args.boot)
        print('%-14s %9s %8s %8s %8s %8s  %-18s %8s %8s  %s' % (name, '%d/%d' % n, d['chance'], d['metadata_ap'], d['ap_a'], d['ap_b'], d['ap_diff_ci'],
                                                               d['era_ap_a'], d['era_ap_b'], d['era_ap_diff_ci']))
    print('not judged (pos/neg):', res['not_judged'])
    with open(args.out, 'w') as f:
        json.dump(res, f, indent=1)


if __name__ == '__main__':
    main()
