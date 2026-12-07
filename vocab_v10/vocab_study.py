"""Vocab variant study on TRAIN rows only (vocab_cache.pkl from vocab_cache.py). No val/test/sealed row is read.
All CV folds are grouped by family; keep-lists for the keep-name variants are rebuilt inside each fold from the
training-fold families only, so a held-out family never contributes to the vocabulary it is scored with.

Variants (one unit per token, so sequence length is the same for all of them):
  A    v9 ids (current v11 recipe)            B  v10 ids (literal values)
  H    B + nameclass                          C  B + role          D  C + nameclass
  RAW  no identifier canonicalisation at all (v7-style raw names; upper bound on memorisation)
  Ek   D + keep-names: a canonical slot (VAR_n/FUNC_n) whose raw name (leading '_' stripped) is in the in-fold keep-list
       (>= 20 occurrences and >= k training families) is emitted as 'N:<name>' (role/nameclass kept)
  F5   C + keep5      G5  A + keep5
Probes:
  erasure       pairs whose changed regions are identical before/after in that variant (label-free)
  pair          antisymmetric logistic regression on f(before) - f(after), uni+bigram, counts and L1-normalised;
                accuracy on primary |dlen|<=10% pairs (ALL) and on ADV (fix side not longer, LEN rule <= 0.5)
  func          function localisation inside the BEFORE file: changed functions vs the other functions of the same file;
                L1-normalised uni+bigram + log length; top-1 hit rate per file, mean within-file AUC; baselines random/length
  leak          bag-of-units family identification from the first 400 lines (families with >= 15 files), lower = less memorisation
  coverage      share of canonical slots in held-out families that a keep-list names
CIs: family-cluster bootstrap (2000 resamples) of the difference to A and to D.
Usage: python3 -I vocab_study.py vocab_cache.pkl OUT.json"""
import sys, json, math, pickle, collections, random
import numpy as np
from sklearn.feature_extraction import FeatureHasher
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold, StratifiedKFold
from sklearn.metrics import roc_auc_score
from scipy.sparse import vstack, hstack, csr_matrix

NF = 2 ** 20
H = FeatureHasher(n_features=NF, input_type='dict', alternate_sign=False)
IS_CANON = lambda t: 32 <= t[0] <= 129
KEY = lambda raw: raw.lstrip('_') or raw

def base_units(stream, v):
    if v == 'A': return [str(t[0]) for t in stream]
    if v == 'B': return [str(t[1]) for t in stream]
    if v == 'H': return ['%d|n%d' % (t[1], t[3]) for t in stream]
    if v == 'C': return ['%d|r%d' % (t[1], t[2]) for t in stream]
    if v == 'D': return ['%d|r%d|n%d' % (t[1], t[2], t[3]) for t in stream]
    if v == 'RAW': return [t[4] if IS_CANON(t) else str(t[1]) for t in stream]
    raise KeyError(v)

KEEPV = {'E3': ('D', 3), 'E5': ('D', 5), 'E10': ('D', 10), 'E20': ('D', 20), 'F5': ('C', 5), 'G5': ('A', 5)}
PLAIN = ['A', 'B', 'H', 'C', 'D', 'RAW']
ALLV = PLAIN + list(KEEPV)

def units(stream, v, keep=None):
    if v in KEEPV:
        b, _ = KEEPV[v]; u = base_units(stream, b)
        for i, t in enumerate(stream):
            if IS_CANON(t):
                k = KEY(t[4])
                if k in keep: u[i] = 'N:%s|%s' % (k, u[i].split('|', 1)[1] if '|' in u[i] else '')
        return u
    return base_units(stream, v)

def feats(seqs, norm, bigram=True):
    c = collections.Counter(); n = 0
    for u in seqs:
        n += len(u); c.update(u)
        if bigram: c.update(a + '>' + b for a, b in zip(u, u[1:]))
    if norm and n:
        return {k: x / n for k, x in c.items()}, n
    return dict(c), n

def keep_list(items, k, min_freq=20):
    freq = collections.Counter(); fams = collections.defaultdict(set)
    for it in items:
        seen = set()
        for _, _, toks in it['fns']:
            for t in toks:
                if IS_CANON(t):
                    key = KEY(t[4]); freq[key] += 1; seen.add(key)
        for t in it['head']:
            if IS_CANON(t): seen.add(KEY(t[4]))
        for key in seen: fams[key].add(it['family'])
    return {w for w, f in freq.items() if f >= min_freq and len(fams[w]) >= k}

def load(path):
    d = pickle.load(open(path, 'rb')); by = collections.OrderedDict()
    for x in d:
        if x['fid'] in by:
            by[x['fid']]['changed_fns'] = sorted(set(by[x['fid']]['changed_fns']) | set(x['changed_fns']))
        else:
            by[x['fid']] = x
    items = list(by.values())
    for it in items:
        ch = set(it['changed_fns']); it['fns'] = [(n, n in ch, t) for n, _, t in it['fns']]
        it['len_b'] = sum(len(b) for b, _ in it['regions']); it['len_a'] = sum(len(a) for _, a in it['regions'])
    return items

def boot(diff, fams, mask, reps=2000, seed=0):
    idx = np.where(mask)[0]; fam_ix = collections.defaultdict(list)
    for i in idx: fam_ix[fams[i]].append(i)
    keys = list(fam_ix); rng = random.Random(seed); out = []
    for _ in range(reps):
        sel = [i for f in (rng.choice(keys) for _ in keys) for i in fam_ix[f]]
        out.append(float(np.mean(diff[sel])))
    out.sort(); return [round(float(np.mean(diff[idx])), 4), round(out[int(0.025 * reps)], 4), round(out[int(0.975 * reps)], 4)]

def main(src, dst):
    items = load(src); fams = np.array([it['family'] for it in items]); N = len(items)
    base = np.array([it['primary'] and it['le10'] and it['regions'] != [] for it in items])
    adv = base & np.array([it['len_a'] <= it['len_b'] for it in items])
    lenrule = np.array([1.0 if it['len_b'] < it['len_a'] else (0.5 if it['len_b'] == it['len_a'] else 0.0) for it in items])
    folds = list(GroupKFold(n_splits=5).split(np.zeros(N), groups=fams))
    fold_keep = {k: [keep_list([items[i] for i in tr], k) for tr, _ in folds] for k in (3, 5, 10, 20)}
    full_keep = {k: keep_list(items, k) for k in (3, 5, 10, 20)}
    res = dict(n_pairs_dedup=N, n_families=len(set(fams)), n_primary_le10=int(base.sum()), n_adv=int(adv.sum()),
               LEN_rule=dict(all=round(float(lenrule[base].mean()), 4), adv=round(float(lenrule[adv].mean()), 4)),
               keep_list_size_full_train={k: len(v) for k, v in full_keep.items()},
               keep_list_size_in_fold={k: [len(s) for s in v] for k, v in fold_keep.items()})
    print(json.dumps(res), flush=True)
    kv = lambda v: KEEPV[v][1] if v in KEEPV else None
    # ---------- coverage of keep-lists on held-out families
    cov = {}
    for k in (3, 5, 10, 20):
        hit = tot = 0
        for f, (tr, te) in enumerate(folds):
            K = fold_keep[k][f]
            for i in te:
                for _, _, toks in items[i]['fns']:
                    for t in toks:
                        if IS_CANON(t): tot += 1; hit += KEY(t[4]) in K
        cov[k] = round(hit / max(tot, 1), 4)
    res['heldout_canon_slot_coverage'] = cov
    # ---------- erasure (label-free, full-train keep-lists)
    er = {}
    for v in ALLV:
        K = full_keep.get(kv(v)) if v in KEEPV else None; n_er = 0; n_reg_er = 0; n_reg = 0
        for it in items:
            if not it['regions']: continue
            all_same = True
            for b, a in it['regions']:
                same = units(b, v, K) == units(a, v, K); n_reg += 1; n_reg_er += same
                if not same: all_same = False
            n_er += all_same
        er[v] = dict(pairs_fully_erased=n_er, regions_erased_pct=round(100 * n_reg_er / n_reg, 2))
    res['erasure'] = er; print('erasure', json.dumps(er), flush=True)
    # ---------- pair probe
    pair = {}; pair_oof = {}
    for v in ALLV:
        for mode in ('counts', 'norm'):
            pa = np.full(N, 0.5)
            for f, (tr, te) in enumerate(folds):
                K = fold_keep[kv(v)][f] if v in KEEPV else None
                def dfe(it):
                    fb, _ = feats([units(b, v, K) for b, _ in it['regions']], mode == 'norm')
                    fa, _ = feats([units(a, v, K) for _, a in it['regions']], mode == 'norm')
                    return {k: fb.get(k, 0) - fa.get(k, 0) for k in set(fb) | set(fa)}
                Xtr = H.transform([dfe(items[i]) for i in tr]); Xte = H.transform([dfe(items[i]) for i in te])
                X = vstack([Xtr, -Xtr]); y = np.r_[np.ones(Xtr.shape[0]), np.zeros(Xtr.shape[0])]
                clf = LogisticRegression(C=0.1 if mode == 'counts' else 10.0, fit_intercept=False, max_iter=3000).fit(X, y)
                s = Xte @ clf.coef_.ravel(); pa[te] = np.where(s > 0, 1.0, np.where(s == 0, 0.5, 0.0))
            pair_oof[(v, mode)] = pa
            pair['%s/%s' % (v, mode)] = dict(all=round(float(pa[base].mean()), 4), adv=round(float(pa[adv].mean()), 4))
            print('pair', v, mode, pair['%s/%s' % (v, mode)], flush=True)
    res['pair_probe'] = pair
    ci = {}
    for mode in ('counts', 'norm'):
        for v in ALLV:
            if v == 'A': continue
            for ref in ('A', 'D'):
                if v == ref: continue
                dd = pair_oof[(v, mode)] - pair_oof[(ref, mode)]
                ci['%s-%s/%s' % (v, ref, mode)] = dict(all=boot(dd, fams, base), adv=boot(dd, fams, adv))
    res['pair_probe_bootstrap_diff'] = ci
    # ---------- function localisation probe
    fitems = [i for i, it in enumerate(items) if len(it['fns']) >= 2 and 0 < sum(c for _, c, _ in it['fns']) < len(it['fns'])]
    rows = [(i, j) for i in fitems for j in range(len(items[i]['fns']))]
    yfn = np.array([items[i]['fns'][j][1] for i, j in rows], dtype=int)
    lens = np.array([len(items[i]['fns'][j][2]) for i, j in rows], dtype=float)
    row_file = np.array([i for i, _ in rows]); row_fam = fams[row_file]
    def per_file(score):
        top1 = {}; aucs = {}
        for i in fitems:
            m = row_file == i; s = score[m]; yy = yfn[m]
            best = np.flatnonzero(s == s.max()); top1[i] = float(yy[best].mean())
            aucs[i] = float(roc_auc_score(yy, s)) if 0 < yy.sum() < len(yy) else 0.5
        return top1, aucs
    func = {}; func_oof = {}
    rnd = {i: float(np.mean([c for _, c, _ in items[i]['fns']])) for i in fitems}
    t1, au = per_file(lens); func['baseline_random'] = dict(top1=round(float(np.mean(list(rnd.values()))), 4), auc=0.5)
    func['baseline_longest'] = dict(top1=round(float(np.mean(list(t1.values()))), 4), auc=round(float(np.mean(list(au.values()))), 4))
    func_oof['LEN'] = (t1, au)
    ffold = list(GroupKFold(n_splits=5).split(np.zeros(len(rows)), groups=row_fam))
    # fold membership must agree with the pair-level folds' families for the keep-lists: rebuild keep-lists per function fold
    for v in ALLV:
        score = np.zeros(len(rows))
        for f, (tr, te) in enumerate(ffold):
            if v in KEEPV:
                trfiles = sorted(set(row_file[tr])); K = keep_list([items[i] for i in trfiles], KEEPV[v][1])
            else:
                K = None
            def fe(r):
                i, j = rows[r]; x, n = feats([units(items[i]['fns'][j][2], v, K)], True); return x
            Xtr = hstack([H.transform([fe(r) for r in tr]), csr_matrix(np.log1p(lens[tr])[:, None])]).tocsr()
            Xte = hstack([H.transform([fe(r) for r in te]), csr_matrix(np.log1p(lens[te])[:, None])]).tocsr()
            clf = LogisticRegression(C=10.0, class_weight='balanced', max_iter=3000).fit(Xtr, yfn[tr])
            score[te] = clf.decision_function(Xte)
        t1, au = per_file(score); func_oof[v] = (t1, au)
        func[v] = dict(top1=round(float(np.mean(list(t1.values()))), 4), auc=round(float(np.mean(list(au.values()))), 4),
                       pooled_auc=round(float(roc_auc_score(yfn, score)), 4))
        print('func', v, func[v], flush=True)
    func['n_files'] = len(fitems); func['n_functions'] = len(rows); func['n_changed'] = int(yfn.sum())
    res['func_probe'] = func
    fl = np.array(fitems); ffam = fams[fl]; fci = {}
    for v in ALLV + ['LEN']:
        for ref in ('A', 'D'):
            if v == ref: continue
            for m, ix in (('top1', 0), ('auc', 1)):
                dd = np.array([func_oof[v][ix][i] - func_oof[ref][ix][i] for i in fitems])
                fci['%s-%s/%s' % (v, ref, m)] = boot(dd, ffam, np.ones(len(fitems), bool))
    res['func_probe_bootstrap_diff'] = fci
    # ---------- family-leak probe (unigram, first 400 lines)
    fc = collections.Counter(fams); keepi = [i for i in range(N) if fc[fams[i]] >= 15 and items[i]['head']]
    y = fams[keepi]; leak = dict(n_docs=len(keepi), n_families=len(set(y)), majority=round(float(collections.Counter(y).most_common(1)[0][1] / len(y)), 4))
    for v in ALLV:
        K = full_keep.get(kv(v)) if v in KEEPV else None
        docs = [feats([units(items[i]['head'], v, K)], False, bigram=False)[0] for i in keepi]; accs = []
        for tr, te in StratifiedKFold(n_splits=5, shuffle=True, random_state=0).split(np.zeros(len(y)), y):
            Xtr = H.transform([docs[i] for i in tr]); Xte = H.transform([docs[i] for i in te])
            clf = LogisticRegression(C=1.0, max_iter=3000).fit(Xtr, y[tr]); accs.append(float((clf.predict(Xte) == y[te]).mean()))
        leak[v] = round(float(np.mean(accs)), 4); print('leak', v, leak[v], flush=True)
    res['family_leak_probe'] = leak
    res['keep5_full_train_sample'] = sorted(full_keep[5])[:400]
    json.dump(res, open(dst, 'w'), indent=1)
    print('done', flush=True)

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
