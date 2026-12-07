"""Usage: python3 -I leak_quick.py vocab_cache.pkl OUT.json A,B,H,C,D,RAW,E5,E10
Family-leak probe (TRAIN only): bag of units from the first 400 lines -> family, families with >= 15 files,
5-fold stratified CV, multinomial logistic regression on DictVectorizer features. Lower = less family-identifying."""
import sys, json, collections, numpy as np
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from vocab_study import units, feats, keep_list, load, KEEPV
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedKFold
items = load(sys.argv[1]); V = sys.argv[3].split(',')
fams = np.array([it['family'] for it in items]); fc = collections.Counter(fams)
keepi = [i for i in range(len(items)) if fc[fams[i]] >= 15 and items[i]['head']]; y = fams[keepi]
full = {k: keep_list(items, k) for k in (3, 5, 10, 20)}
out = dict(n_docs=len(keepi), n_families=len(set(y)), majority=round(float(collections.Counter(y).most_common(1)[0][1] / len(y)), 4))
for v in V:
    K = full[KEEPV[v][1]] if v in KEEPV else None
    docs = [feats([units(items[i]['head'], v, K)], False, bigram=False)[0] for i in keepi]; accs = []
    for tr, te in StratifiedKFold(n_splits=5, shuffle=True, random_state=0).split(np.zeros(len(y)), y):
        dv = DictVectorizer(); Xtr = dv.fit_transform([docs[i] for i in tr]); Xte = dv.transform([docs[i] for i in te])
        accs.append(float((LogisticRegression(C=1.0, max_iter=3000).fit(Xtr, y[tr]).predict(Xte) == y[te]).mean()))
    out[v] = round(float(np.mean(accs)), 4); print(v, out[v], flush=True)
json.dump(out, open(sys.argv[2], 'w'), indent=1)
