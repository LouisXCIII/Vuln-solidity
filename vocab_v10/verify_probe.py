"""Independent check 3 (fresh code; does not import vocab_study*): is 'D beats A' and 'RAW is worse than D on ADV'
robust to the probe's settings, to a different family split, and to removing the 22 pairs whose changed regions are
identical to a pair in another family?  Also a null test (random orientation of training pairs -> ~0.5 expected)."""
import sys, json, pickle, hashlib, collections, random, itertools, zlib
import numpy as np
from sklearn.feature_extraction import FeatureHasher
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from scipy.sparse import vstack

c = pickle.load(open(sys.argv[1], 'rb')); dup = set(json.load(open(sys.argv[2]))['cross_family_identical_region_fids'])
seen, items = set(), []
for x in c:
    if x['fid'] in seen: continue
    seen.add(x['fid']); items.append(x)
items = [x for x in items if x['regions']]
N = len(items); fam = np.array([x['family'] for x in items])
lb = np.array([sum(len(b) for b, _ in x['regions']) for x in items]); la = np.array([sum(len(a) for _, a in x['regions']) for x in items])
base = np.array([x['primary'] and x['le10'] for x in items]); adv = base & (la <= lb)
clean = np.array([x['fid'] not in dup for x in items])
canon = lambda t: 32 <= t[0] <= 129

def keep10(idx):
    f = collections.Counter(); fs = collections.defaultdict(set)
    for i in idx:
        for _, _, ts in items[i]['fns']:
            for t in ts:
                if canon(t): k = t[4].lstrip('_') or t[4]; f[k] += 1; fs[k].add(items[i]['family'])
    return {k for k in f if f[k] >= 20 and len(fs[k]) >= 10}

def unit(t, v, K):
    if v == 'A': return 'a%d' % t[0]
    if v == 'D': return 'd%d_%d_%d' % (t[1], t[2], t[3])
    if v == 'RAW': return ('w' + t[4]) if canon(t) else 'd%d' % t[1]
    if v == 'E10':
        k = t[4].lstrip('_') or t[4]
        return ('k%s_%d_%d' % (k, t[2], t[3])) if (canon(t) and k in K) else 'd%d_%d_%d' % (t[1], t[2], t[3])

def side(seqs, bi, binary):
    cnt = collections.Counter()
    for s in seqs:
        cnt.update(s)
        if bi: cnt.update(a + '|' + b for a, b in zip(s, s[1:]))
    return {k: 1.0 for k in cnt} if binary else {k: float(n) for k, n in cnt.items()}

H = FeatureHasher(n_features=2 ** 20, input_type='dict', alternate_sign=False)
def X_for(v, K, bi, binary, idx):
    rows = []
    for i in idx:
        fb = side([[unit(t, v, K) for t in b] for b, _ in items[i]['regions']], bi, binary)
        fa = side([[unit(t, v, K) for t in a] for _, a in items[i]['regions']], bi, binary)
        rows.append({k: fb.get(k, 0.0) - fa.get(k, 0.0) for k in set(fb) | set(fa)})
    return H.transform(rows)

def folds(salt, use):
    fl = sorted(set(fam[use]), key=lambda f: hashlib.md5((salt + f).encode()).hexdigest())
    fo = {f: i % 5 for i, f in enumerate(fl)}; ix = np.where(use)[0]
    out = []
    for k in range(5):
        te = ix[[fo[fam[i]] == k for i in ix]]; tr = ix[[fo[fam[i]] != k for i in ix]]
        assert not (set(fam[te]) & set(fam[tr])); out.append((tr, te))
    return out

CLFS = {'lr0.01': lambda: LogisticRegression(C=0.01, fit_intercept=False, solver='liblinear'),
        'lr0.1': lambda: LogisticRegression(C=0.1, fit_intercept=False, solver='liblinear'),
        'lr1': lambda: LogisticRegression(C=1.0, fit_intercept=False, solver='liblinear'),
        'svm0.1': lambda: LinearSVC(C=0.1, fit_intercept=False)}
VARS = ['A', 'D', 'RAW', 'E10']; SALTS = ['s1', 's2', 's3']
res = collections.defaultdict(lambda: np.zeros(N)); nrep = collections.Counter()
null = collections.defaultdict(lambda: np.zeros(N))
for subset in ('all', 'clean'):
    use = np.ones(N, bool) if subset == 'all' else clean
    for salt in SALTS:
        for tr, te in folds(salt, use):
            K = keep10(tr)
            for v in VARS:
                for bi, binary in itertools.product((False, True), (False, True)):
                    Xa = X_for(v, K, bi, binary, np.r_[tr, te]); Xtr, Xte = Xa[:len(tr)], Xa[len(tr):]
                    Xs = vstack([Xtr, -Xtr]); ys = np.r_[np.ones(len(tr)), np.zeros(len(tr))]
                    for cn, mk in CLFS.items():
                        s = Xte @ mk().fit(Xs, ys).coef_.ravel()
                        res[(subset, v, bi, binary, cn)][te] += np.where(s > 0, 1, np.where(s == 0, .5, 0)) / len(SALTS)
                    if not bi and not binary and v in ('A', 'D'):     # null: random orientation of each training pair
                        rng = np.random.default_rng(zlib.crc32((salt + v).encode())); flip = rng.choice([-1.0, 1.0], len(tr))
                        Xn = Xtr.multiply(flip[:, None]).tocsr()
                        s = Xte @ CLFS['lr0.1']().fit(vstack([Xn, -Xn]), ys).coef_.ravel()
                        null[(subset, v)][te] += np.where(s > 0, 1, np.where(s == 0, .5, 0)) / len(SALTS)
        print(subset, salt, 'done', flush=True)

def acc(a, m): return round(float(a[m].mean()), 4)
table = {}; summ = collections.defaultdict(list)
for (subset, v, bi, binary, cn), a in res.items():
    m_all = base & (clean if subset == 'clean' else True); m_adv = adv & (clean if subset == 'clean' else True)
    table['%s|%s|%s|%s|%s' % (subset, v, 'uni+bi' if bi else 'uni', 'binary' if binary else 'counts', cn)] = dict(all=acc(a, m_all), adv=acc(a, m_adv))
for subset in ('all', 'clean'):
    for bi, binary, cn in itertools.product((False, True), (False, True), CLFS):
        g = lambda v, k: table['%s|%s|%s|%s|%s' % (subset, v, 'uni+bi' if bi else 'uni', 'binary' if binary else 'counts', cn)][k]
        summ[subset + ':D>A all'].append(g('D', 'all') > g('A', 'all')); summ[subset + ':D>A adv'].append(g('D', 'adv') > g('A', 'adv'))
        summ[subset + ':RAW<D adv'].append(g('RAW', 'adv') < g('D', 'adv')); summ[subset + ':E10>D all'].append(g('E10', 'all') > g('D', 'all'))
        summ[subset + ':E10>D adv'].append(g('E10', 'adv') > g('D', 'adv'))
        for k in ('all', 'adv'):
            summ[subset + ':mean D-A ' + k].append(g('D', k) - g('A', k)); summ[subset + ':mean RAW-D ' + k].append(g('RAW', k) - g('D', k))
            summ[subset + ':mean E10-D ' + k].append(g('E10', k) - g('D', k))
summary = {k: (('%d/%d settings' % (sum(v), len(v))) if isinstance(v[0], (bool, np.bool_)) else round(float(np.mean(v)), 4)) for k, v in summ.items()}
nulls = {'%s|%s' % k: dict(all=acc(a, base & (clean if k[0] == 'clean' else True)), adv=acc(a, adv & (clean if k[0] == 'clean' else True))) for k, a in null.items()}
out = dict(n_pairs=N, n_base=int(base.sum()), n_adv=int(adv.sum()), n_base_clean=int((base & clean).sum()), n_adv_clean=int((adv & clean).sum()),
           settings=16, splits=SALTS, summary=summary, null_test=nulls, table=table)
json.dump(out, open('verify_probe.json', 'w'), indent=1)
print(json.dumps(dict(summary=summary, null_test=nulls), indent=1))
