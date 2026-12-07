"""Repeated-split version of vocab_study.py (same probes, same variants, TRAIN rows only) to shrink fold-assignment noise.
R repeats of 5-fold family-grouped CV (repeat 0 = sklearn GroupKFold, others = families shuffled with a seed and packed
greedily into 5 folds of similar size). Keep-lists are rebuilt inside every fold of every repeat.
Scores per pair / per file are averaged over repeats; the family-cluster bootstrap runs on those averages.
Env: VARIANTS=A,B,H,C,D,E10 (default)  REPEATS=5  PROBES=pair,func
Usage: python3 -I vocab_study2.py CACHE.pkl OUT.json [tag]"""
import os, sys, json, collections, random, zlib
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vocab_study import units, feats, keep_list, load, boot, KEEPV, H
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from sklearn.metrics import roc_auc_score
from scipy.sparse import vstack, hstack, csr_matrix

def group_folds(groups, seed, k=5):
    if seed == 0:
        return list(GroupKFold(n_splits=k).split(np.zeros(len(groups)), groups=groups))
    size = collections.Counter(groups); fams = list(size); random.Random(seed).shuffle(fams)
    fams.sort(key=lambda f: -size[f] + random.Random(seed * 7919 + zlib.crc32(f.encode()) % 1000).random() * 3)  # big first, jittered
    load_, assign = [0] * k, {}
    for f in fams:
        j = min(range(k), key=lambda q: load_[q]); assign[f] = j; load_[j] += size[f]
    fold_of = np.array([assign[g] for g in groups])
    return [(np.where(fold_of != j)[0], np.where(fold_of == j)[0]) for j in range(k)]

def main(src, dst, tag):
    V = os.environ.get('VARIANTS', 'A,B,H,C,D,E10').split(','); R = int(os.environ.get('REPEATS', '5'))
    probes = os.environ.get('PROBES', 'pair,func').split(',')
    items = load(src); fams = np.array([it['family'] for it in items]); N = len(items)
    base = np.array([it['primary'] and it['le10'] and it['regions'] != [] for it in items])
    adv = base & np.array([it['len_a'] <= it['len_b'] for it in items])
    res = dict(tag=tag, variants=V, repeats=R, n_primary_le10=int(base.sum()), n_adv=int(adv.sum()))
    kv = lambda v: KEEPV[v][1] if v in KEEPV else None
    if 'pair' in probes:
        oof = {(v, m): np.zeros(N) for v in V for m in ('counts', 'norm')}
        for rep in range(R):
            folds = group_folds(fams, rep)
            for f, (tr, te) in enumerate(folds):
                K = {k: keep_list([items[i] for i in tr], k) for k in {kv(v) for v in V if v in KEEPV}}
                for v in V:
                    for mode in ('counts', 'norm'):
                        def dfe(it):
                            fb, _ = feats([units(b, v, K.get(kv(v))) for b, _ in it['regions']], mode == 'norm')
                            fa, _ = feats([units(a, v, K.get(kv(v))) for _, a in it['regions']], mode == 'norm')
                            return {q: fb.get(q, 0) - fa.get(q, 0) for q in set(fb) | set(fa)}
                        Xtr = H.transform([dfe(items[i]) for i in tr]); Xte = H.transform([dfe(items[i]) for i in te])
                        X = vstack([Xtr, -Xtr]); y = np.r_[np.ones(Xtr.shape[0]), np.zeros(Xtr.shape[0])]
                        clf = LogisticRegression(C=0.1 if mode == 'counts' else 10.0, fit_intercept=False, solver='liblinear').fit(X, y)
                        s = Xte @ clf.coef_.ravel(); oof[(v, mode)][te] += np.where(s > 0, 1.0, np.where(s == 0, 0.5, 0.0)) / R
            print('pair rep', rep, 'done', flush=True)
        pair = {}
        for (v, m), pa in oof.items():
            pair['%s/%s' % (v, m)] = dict(all=round(float(pa[base].mean()), 4), adv=round(float(pa[adv].mean()), 4))
        res['pair_probe_mean_over_repeats'] = pair
        ci = {}
        for m in ('counts', 'norm'):
            for v in V:
                for ref in ('A', 'D'):
                    if ref in V and v != ref:
                        dd = oof[(v, m)] - oof[(ref, m)]
                        ci['%s-%s/%s' % (v, ref, m)] = dict(all=boot(dd, fams, base), adv=boot(dd, fams, adv))
        res['pair_bootstrap_diff'] = ci
        print(json.dumps(pair), flush=True); json.dump(res, open(dst, 'w'), indent=1)
    if 'func' in probes:
        fitems = [i for i, it in enumerate(items) if len(it['fns']) >= 2 and 0 < sum(c for _, c, _ in it['fns']) < len(it['fns'])]
        rows = [(i, j) for i in fitems for j in range(len(items[i]['fns']))]
        yfn = np.array([items[i]['fns'][j][1] for i, j in rows], dtype=int)
        lens = np.array([len(items[i]['fns'][j][2]) for i, j in rows], dtype=float)
        row_file = np.array([i for i, _ in rows]); row_fam = fams[row_file]
        file_rows = collections.defaultdict(list)
        for r, i in enumerate(row_file): file_rows[i].append(r)
        def per_file(score):
            t1, au = {}, {}
            for i in fitems:
                ix = file_rows[i]; s = score[ix]; yy = yfn[ix]
                best = np.flatnonzero(s == s.max()); t1[i] = float(yy[best].mean()); au[i] = float(roc_auc_score(yy, s))
            return t1, au
        acc = {v: (collections.Counter(), collections.Counter()) for v in V}
        for rep in range(R):
            for f, (tr, te) in enumerate(group_folds(row_fam, rep)):
                trfiles = sorted(set(row_file[tr]))
                K = {k: keep_list([items[i] for i in trfiles], k) for k in {kv(v) for v in V if v in KEEPV}}
                for v in V:
                    def fe(r):
                        i, j = rows[r]; return feats([units(items[i]['fns'][j][2], v, K.get(kv(v)))], True)[0]
                    Xtr = hstack([H.transform([fe(r) for r in tr]), csr_matrix(np.log1p(lens[tr])[:, None])]).tocsr()
                    Xte = hstack([H.transform([fe(r) for r in te]), csr_matrix(np.log1p(lens[te])[:, None])]).tocsr()
                    clf = LogisticRegression(C=1.0, class_weight='balanced', solver='liblinear').fit(Xtr, yfn[tr])
                    sc = np.full(len(rows), np.nan); sc[te] = clf.decision_function(Xte)
                    tefiles = sorted(set(row_file[te]))
                    for i in tefiles:
                        ix = file_rows[i]; s = sc[ix]; yy = yfn[ix]
                        best = np.flatnonzero(s == s.max()); acc[v][0][i] += float(yy[best].mean()) / R
                        acc[v][1][i] += float(roc_auc_score(yy, s)) / R
            print('func rep', rep, 'done', flush=True)
        lt1, lau = per_file(lens)
        func = dict(n_files=len(fitems), baseline_longest=dict(top1=round(float(np.mean(list(lt1.values()))), 4),
                                                               auc=round(float(np.mean(list(lau.values()))), 4)),
                    baseline_random=round(float(np.mean([np.mean([c for _, c, _ in items[i]['fns']]) for i in fitems])), 4))
        for v in V:
            func[v] = dict(top1=round(float(np.mean([acc[v][0][i] for i in fitems])), 4), auc=round(float(np.mean([acc[v][1][i] for i in fitems])), 4))
        ffam = fams[np.array(fitems)]; fci = {}
        for v in V:
            for ref in ('A', 'D'):
                if ref in V and v != ref:
                    for m, ix in (('top1', 0), ('auc', 1)):
                        dd = np.array([acc[v][ix][i] - acc[ref][ix][i] for i in fitems])
                        fci['%s-%s/%s' % (v, ref, m)] = boot(dd, ffam, np.ones(len(fitems), bool))
        res['func_probe_mean_over_repeats'] = func; res['func_bootstrap_diff'] = fci
        print(json.dumps(func), flush=True); json.dump(res, open(dst, 'w'), indent=1)
    if 'leak' in probes:
        from sklearn.model_selection import StratifiedKFold
        from sklearn.multiclass import OneVsRestClassifier
        full = {k: keep_list(items, k) for k in {kv(v) for v in V if v in KEEPV}}
        fc = collections.Counter(fams); keepi = [i for i in range(N) if fc[fams[i]] >= 15 and items[i]['head']]
        y = fams[keepi]; leak = dict(n_docs=len(keepi), n_families=len(set(y)), majority=round(float(collections.Counter(y).most_common(1)[0][1] / len(y)), 4))
        for v in V:
            docs = [feats([units(items[i]['head'], v, full.get(kv(v)))], False, bigram=False)[0] for i in keepi]; accs = []
            for tr, te in StratifiedKFold(n_splits=5, shuffle=True, random_state=0).split(np.zeros(len(y)), y):
                clf = OneVsRestClassifier(LogisticRegression(C=1.0, solver='liblinear')).fit(H.transform([docs[i] for i in tr]), y[tr])
                accs.append(float((clf.predict(H.transform([docs[i] for i in te])) == y[te]).mean()))
            leak[v] = round(float(np.mean(accs)), 4)
        res['family_leak_probe'] = leak; print('leak', json.dumps(leak), flush=True)
    if 'erasure' in probes:
        full = {k: keep_list(items, k) for k in {kv(v) for v in V if v in KEEPV}}; er = {}
        for v in V:
            n_er = n_reg = n_reg_er = 0
            for it in items:
                if not it['regions']: continue
                same = [units(b, v, full.get(kv(v))) == units(a, v, full.get(kv(v))) for b, a in it['regions']]
                n_er += all(same); n_reg += len(same); n_reg_er += sum(same)
            er[v] = dict(pairs_fully_erased=n_er, regions_erased_pct=round(100 * n_reg_er / n_reg, 2))
        res['erasure'] = er; print('erasure', json.dumps(er), flush=True)
    json.dump(res, open(dst, 'w'), indent=1); print('done', flush=True)

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else '')
