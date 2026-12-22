#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Can the weak labels be COMBINED into something usable? Per CL10 class, fit an L2 logistic
regression over binary (tool, rule) features from SmartBugs-wild on the CGT overlap, evaluated with
GroupKFold by CGT family (clones never split across folds). Report CV AUC and, at operating points,
TPR/FPR -> PPV at 5% prevalence (point + conservative with upper-95% FPR). Overlap contracts are
clone-burned (in train) -> no holdout leak. Writes LABEL_MODEL_weak.json."""
import json, math, collections
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from sklearn.metrics import roc_auc_score
TC = 'pick_by_class/tiered_corpus_v1/'; M = '/home/user/ext_raw/sb_results/metadata/'
CLS = ['Reentrancy', 'AccessControl', 'IntegerOU', 'DoS', 'UnusedReturn', 'TOD']
def whi(k, n, z=1.96):
    if not n: return 1.0
    p = k/n; d = 1+z*z/n; c = (p+z*z/(2*n))/d; h = z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d; return min(1, c+h)
def ppv(t, f, pi=.05):
    d = t*pi+f*(1-pi); return t*pi/d if d else 0
gold = collections.defaultdict(dict); fam = {}
for l in open(TC + 'GOLD_cgt_manifest.jsonl'):
    r = json.loads(l); a = (r.get('addr') or '').lower(); cl = r.get('cl10')
    if a and cl in CLS:
        gold[a][cl] = gold[a].get(cl, False) or str(r.get('label')) == 'VULN'; fam[a] = r.get('family') or a
wild = {k.lower(): v for k, v in json.load(open(M + 'results_wild.json')).items()}
ov = [a for a in gold if a in wild]
feats = sorted({f'{t}:{v}' for a in ov for t, tv in wild[a]['tools'].items() for v in tv.get('vulnerabilities', {})})
def X_of(addrs):
    X = np.zeros((len(addrs), len(feats)), dtype=np.float32); ix = {f: i for i, f in enumerate(feats)}
    for r, a in enumerate(addrs):
        for t, tv in wild[a]['tools'].items():
            for v in tv.get('vulnerabilities', {}):
                if f'{t}:{v}' in ix: X[r, ix[f'{t}:{v}']] = 1
    return X
out = {}
for cl in CLS:
    pts = [a for a in ov if cl in gold[a]]
    y = np.array([gold[a][cl] for a in pts], dtype=int); P, N = int(y.sum()), int(len(y)-y.sum())
    if P < 10 or N < 10: print(f'{cl}: pos={P} neg={N} skipped'); continue
    X = X_of(pts); keep = X.sum(0) >= 3; X = X[:, keep]; g = np.array([fam[a] for a in pts])
    oof = np.zeros(len(y))
    for tr, te in GroupKFold(n_splits=5).split(X, y, g):
        m = LogisticRegression(C=0.3, class_weight='balanced', max_iter=2000).fit(X[tr], y[tr])
        oof[te] = m.predict_proba(X[te])[:, 1]
    auc = roc_auc_score(y, oof)
    best = None; ops = []
    for thr in sorted(set(np.round(oof, 4)), reverse=True):
        pred = oof >= thr; tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
        if tp < 5: continue
        t, f = tp/P, fp/N; c = ppv(t, whi(fp, N))
        ops.append((round(thr, 3), tp, fp, round(t, 3), round(f, 3), round(ppv(t, f), 3), round(c, 3)))
        if best is None or c > best[-1]: best = ops[-1]
    out[cl] = dict(pos=P, neg=N, n_features=int(keep.sum()), cv_auc=round(auc, 3), best_op=best)
    print(f'{cl:13} pos={P:4} neg={N:4} feats={int(keep.sum()):3} CV-AUC={auc:.2f}  best: thr={best[0]} TP={best[1]} FP={best[2]} TPR={best[3]:.2f} FPR={best[4]:.2f} PPV@5={best[5]:.2f} cons={best[6]:.2f}')
json.dump(out, open(TC + 'LABEL_MODEL_weak.json', 'w'), indent=1)

# ---- score the whole SmartBugs-wild population with a model fit on the full overlap ----
if __name__ == '__main__' and True:
    lm = json.load(open(TC + 'LABEL_MODEL_weak.json'))
    allA = list(wild); Xall_full = X_of(allA)
    dups = {k.lower(): [x.lower() for x in v] for k, v in json.load(open(M + 'duplicates.json')).items()}
    pools = {}
    for cl, info in lm.items():
        pts = [a for a in ov if cl in gold[a]]; y = np.array([gold[a][cl] for a in pts], dtype=int)
        Xo = X_of(pts); keep = Xo.sum(0) >= 3
        m = LogisticRegression(C=0.3, class_weight='balanced', max_iter=2000).fit(Xo[:, keep], y)
        s = m.predict_proba(Xall_full[:, keep])[:, 1]; thr = info['best_op'][0]
        hit = [allA[i] for i in np.where(s >= thr)[0] if allA[i] not in gold]
        famset = {min(set(dups.get(a, [a])) | {a}) for a in hit}
        pools[cl] = dict(threshold=thr, weight=info['best_op'][6], contracts=len(hit), families=len(famset))
        sc = {allA[i]: float(s[i]) for i in np.where(s >= thr)[0] if allA[i] not in gold}
        with open(TC + f'ADJUDICATE_labelmodel_{cl}_queue.jsonl', 'w') as w:
            for rank, (a, v) in enumerate(sorted(sc.items(), key=lambda x: -x[1]), 1):
                w.write(json.dumps({'uid': f'lm:{cl}:{a}', 'address': a, 'chainid': 1, 'cl10': cl,
                    'label_model_score': round(v, 4), 'rank': rank, 'weight_if_unadjudicated': info['best_op'][6],
                    'tier': 'WEAK-LABELMODEL', 'split': 'train/val only (in SmartBugs-wild)',
                    'gate': 'adjudicate a ~50 sample to measure real precision before using the weight'}) + '\n')
        print(f'{cl:13} thr={thr} weight~{info["best_op"][6]} -> {len(hit)} wild contracts ({len(famset)} families) above threshold')
    json.dump(pools, open(TC + 'LABEL_MODEL_pools.json', 'w'), indent=1)
