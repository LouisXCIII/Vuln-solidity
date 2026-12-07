"""Re-run the TRAIN-only signal probe from cached features with length controls.
Subsets of primary |dlen|<=10% pairs: ALL; ADV = pairs where the fixed side is NOT longer (the LEN rule scores <= 0.5 there).
Feature modes: counts (raw histogram difference) and norm (each side's histogram L1-normalised before differencing,
which removes the 'more tokens' signal)."""
import sys, pickle, collections, numpy as np
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from scipy.sparse import vstack
d = pickle.load(open(sys.argv[1], 'rb')); P = d['pair_feats']
fams = np.array([p['family'] for p in P])
base = np.array([p['primary'] and p['le10'] for p in P])
adv = base & np.array([p['len_a'] <= p['len_b'] for p in P])
lenrule = np.array([1.0 if p['len_b'] < p['len_a'] else (0.5 if p['len_b'] == p['len_a'] else 0.0) for p in P])
print('n primary_le10', base.sum(), '| ADV (fix not longer)', adv.sum())
print('LEN rule: all %.3f | ADV %.3f' % (lenrule[base].mean(), lenrule[adv].mean()))
for mode in ('counts', 'norm'):
    for v in 'ABCD':
        D = []
        for p in P:
            hb, ha = p['hb'][v], p['ha'][v]
            if mode == 'norm':
                sb, sa = max(sum(hb.values()), 1), max(sum(ha.values()), 1)
                D.append({k: hb.get(k, 0) / sb - ha.get(k, 0) / sa for k in set(hb) | set(ha)})
            else:
                D.append({k: hb.get(k, 0) - ha.get(k, 0) for k in set(hb) | set(ha)})
        out = {'all': [], 'adv': []}
        for tr, te in GroupKFold(n_splits=5).split(D, groups=fams):
            dv = DictVectorizer(); Xtr = dv.fit_transform([D[i] for i in tr]); Xte = dv.transform([D[i] for i in te])
            X = vstack([Xtr, -Xtr]); y = np.r_[np.ones(Xtr.shape[0]), np.zeros(Xtr.shape[0])]
            C = 0.1 if mode == 'counts' else 10.0
            s = Xte @ LogisticRegression(C=C, fit_intercept=False, max_iter=3000).fit(X, y).coef_.ravel()
            pa = np.where(s > 0, 1.0, np.where(s == 0, 0.5, 0.0))
            for key, m in (('all', base[te]), ('adv', adv[te])):
                if m.sum(): out[key].append((pa[m].mean(), m.sum()))
        f = lambda L: sum(a * n for a, n in L) / sum(n for _, n in L)
        print('%-6s %s  all %.3f  ADV %.3f' % (mode, v, f(out['all']), f(out['adv'])))
