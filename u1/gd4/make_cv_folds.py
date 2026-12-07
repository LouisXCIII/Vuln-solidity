"""PREREG_GD4 §4 / Addendum 1 G: ONE family-grouped 5-fold assignment over pair_contract_v3 TRAIN primary rows, seed 20261206,
greedy balancing by primary-row count (largest family first into the emptiest fold, ties broken by the seeded shuffle order).
Shared by all arms and configs; sha deposited with the formal session before the first CV run. Output u1/gd4/cv_folds.json."""
import os, gzip, json, random, hashlib, collections
D = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))); os.chdir(D); SEED, K = 20261206, 5
P = 'u1/pairs_v3/pair_contract_v3.jsonl.gz'
rows = [json.loads(l) for l in gzip.open(P, 'rt')]
prim = [r for r in rows if r['split'] == 'train' and r['fix_complete_in_file'] and not r['trivial_change']]
fam = collections.Counter(r['family'] for r in prim); fams = list(fam); random.Random(SEED).shuffle(fams)
fams.sort(key=lambda f: -fam[f])   # stable sort keeps the seeded order among equal counts
fold_of, load = {}, [0] * K
for f in fams:
    k = min(range(K), key=lambda i: (load[i], i)); fold_of[f] = k; load[k] += fam[f]
le10 = collections.Counter(fold_of[r['family']] for r in prim if r['dlen_stratum'] == 'le10')
out = dict(seed=SEED, n_folds=K, input=P, input_sha256=hashlib.sha256(open(P, 'rb').read()).hexdigest(), n_rows=len(prim), n_families=len(fams),
           fold_of_family=fold_of, rows_per_fold=load, le10_rows_per_fold=[le10[i] for i in range(K)],
           families_per_fold=[sum(1 for f in fold_of if fold_of[f] == i) for i in range(K)])
json.dump(out, open('u1/gd4/cv_folds.json', 'w'), indent=1, sort_keys=True); print({k: v for k, v in out.items() if k != 'fold_of_family'})
