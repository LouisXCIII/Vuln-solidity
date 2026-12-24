#!/usr/bin/env python3
"""How much of the label can be told without reading what the code does?   python3 -I measure_shortcuts.py --addon DIR --out SHORTCUTS.json

Per class, on use = train_candidate only. AUC from group-disjoint 5-fold cross-validation, 95 % interval by bootstrap over groups.
  origin   chain and compiler era          (must stay near 0.5: the package is balanced on them)
  size     number of tokens of the function, lines of the function and of the file
  both     the two together
  words    presence of single identifiers and keywords. This one MAY be high: a lock, a checked bool or an owner test is the real
           difference. The strongest words are listed so that a reader can tell a real guard from an accident of the source.
"""
import argparse, collections, gzip, json, os, sys, warnings
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sol_helpers as H

warnings.filterwarnings('ignore', category=FutureWarning)                     # newer scikit-learn renames C


def scores(X, y, g, model):
    p = np.full(len(y), np.nan)
    for a, b in StratifiedGroupKFold(5, shuffle=True, random_state=0).split(X, y, g):
        if len(set(y[a])) == 2: p[b] = model().fit(X[a], y[a]).predict_proba(X[b])[:, 1]
    return p


def interval(p, y, g, n=300):
    ok = ~np.isnan(p); p, y, g = p[ok], y[ok], g[ok]; ix = collections.defaultdict(list); rnd = np.random.RandomState(0); out = []
    for i, x in enumerate(g): ix[x].append(i)
    k = [np.array(v) for v in ix.values()]
    for _ in range(n):
        s = np.concatenate([k[j] for j in rnd.randint(0, len(k), len(k))])
        if len(set(y[s])) == 2: out.append(roc_auc_score(y[s], p[s]))
    return [round(float(v), 3) for v in (roc_auc_score(y, p), np.percentile(out, 2.5), np.percentile(out, 97.5))]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--addon', required=True); ap.add_argument('--out', required=True); a = ap.parse_args()
    rd = lambda n: [json.loads(l) for l in gzip.open(os.path.join(a.addon, n), 'rt', encoding='utf-8')]
    lines = {f['sha']: f['text'].count('\n') + 1 for f in rd('files_addon.jsonl.gz')}; res = {}
    by = collections.defaultdict(list)
    for r in rd('addon_rows.jsonl.gz'):
        if r['use'] == 'train_candidate': by[r['cls']].append(r)
    forest = lambda: RandomForestClassifier(200, min_samples_leaf=5, random_state=0, n_jobs=-1)
    for c, R in sorted(by.items()):
        y = np.array([int(r['label']) for r in R]); g = np.array([r['group'] for r in R]); res[c] = d = dict(pos=int(y.sum()), neg=int(len(y) - y.sum()))
        if min(d['pos'], d['neg']) < 20: d['note'] = 'fewer than 20 rows on one side: no AUC'; continue
        org = np.array([[r['source'] == s for s in sorted({x['source'] for x in R})] + [r['era'] == 'new', r['era'] == 'unknown'] for r in R], float)
        size = np.array([[len(H.toks(r['code'])), int(r['le']) - int(r['ls']), lines[r['sha']]] for r in R], float)
        for name, X in (('origin', org), ('size', size), ('both', np.hstack([org, size]))): d[name] = interval(scores(X, y, g, forest), y, g)
        bags = [{t: 1 for t in set(H.toks(r['code'])) if t[0].isalpha() or t[0] == '_'} for r in R]; df = collections.Counter(t for b in bags for t in b)
        v = DictVectorizer(sparse=False); X = v.fit_transform([{t: 1 for t in b if df[t] >= 5} or {'_none': 1} for b in bags]); lr = lambda: LogisticRegression(C=0.3, max_iter=500)
        d['words'] = interval(scores(X, y, g, lr), y, g); w = lr().fit(X, y).coef_[0]; o = np.argsort(w); n = v.get_feature_names_out()
        d['words_safe'], d['words_vuln'] = [str(n[i]) for i in o[:10]], [str(n[i]) for i in o[::-1][:10]]
    json.dump(res, open(a.out, 'w'), indent=1); print(json.dumps(res, indent=1))


if __name__ == '__main__': main()
