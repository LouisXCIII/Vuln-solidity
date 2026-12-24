"""Train and apply the SAFE student.
  python3 student.py train  BANK.json CALLS.jsonl TOD.jsonl      rows of attach_flags.py and of tod_exec.py, learning folders only
Library: rows -> site labels (teacher), site predictions (signatures, trees, baseline), function predictions (every site SAFE, nothing else dropped).
"""
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'signature_v2_exec'))
import numpy as np
import siglearn as L
from bank import fold

TASKS = ('calls', 'approve', 'swap')
MAX_ERR, MIN_CAL = 0.01, 5


def fate(r): return next((a[7:] for a in r['features'] if a.startswith('C:flag:')), None)


def teacher(r):
    """1 = SAFE by the experiment, 0 = not SAFE (or not clear enough to be called SAFE), None = no label."""
    if r.get('op') == 'approve': return {'GUARDED': 1, 'RACE': 0}.get(r['res'])
    if r.get('op') == 'swap': return {'BOUND': 1, 'ZERO': 0, 'OTHER': 0}.get(r['res'])
    if r['kind'] == 'VOID': return None
    if r['res'] == 'IGNORED': return 0
    if r['res'] == 'HANDLED': return None if r.get('bool_unread') else 1
    if r['res'] == 'DIFFERS' and not r.get('bool_unread'): return 1 if fate(r) == 'returned' else 0   # a branch that goes on after a failure: stay silent
    return None


def task(r): return r.get('op') or 'calls'


def baseline(r):
    """Step 1b of the hand plan: the flag is in a condition or returned, or stored in a variable that is used later."""
    f = set(r['features'])
    if task(r) == 'approve': return any(a.startswith('C:ap:require') or a.startswith('C:ap:if_re') for a in f)
    if task(r) == 'swap': return 'C:min:param' in f and 'C:min_lit0' not in f
    return bool(f & {'C:use:cond', 'C:use:return', 'C:use:assign_read'})


def load(paths):
    rows = collections.defaultdict(dict)
    for p in paths:
        for l in open(p):
            r = json.loads(l)
            if not r.get('features') or 'code' not in r or task(r) == 'calls' and fate(r) is None: continue
            r['y'] = teacher(r)
            if r['y'] is None: continue
            k = L.squash(r['code']) + '|' + ' '.join(r['features']); q = rows[task(r)].get(k)
            if q is None: rows[task(r)][k] = dict(r, key=k, ys={r['y']})
            else: q['ys'].add(r['y'])
    out = {}
    for t, d in rows.items():
        out[t] = [r for r in d.values() if len(r['ys']) == 1]; L.families(out[t])
        n = collections.Counter(r['family'] for r in out[t])
        for r in out[t]: r['w'] = 1 / n[r['family']]
    return out


def errors(rows, hit):
    """(families with a wrong SAFE, families called SAFE)"""
    v = {}
    for r, h in zip(rows, hit):
        if h: v[r['family']] = v.get(r['family'], True) and r['y'] == 1
    return len(v) - sum(v.values()), len(v)


def trees(X, y, w):
    from sklearn.ensemble import RandomForestClassifier
    return RandomForestClassifier(300, min_samples_leaf=2, random_state=0, n_jobs=-1).fit(X, y, sample_weight=w)


def train(paths, out):
    bank = {}
    for t, rows in load(paths).items():
        A, B = [r for r in rows if fold(r['family']) < 6], [r for r in rows if fold(r['family']) >= 6]
        T = L.Table(A); V = L.Table(B, T.atoms); keep = []
        print('\n==', t, 'rows', len(rows), 'SAFE', sum(r['y'] for r in rows), 'families', len({r['family'] for r in rows}), 'SAFE families', len({r['family'] for r in rows if r['y']}))
        for k in L.cover(T, 4, 5, 0.99, 12):
            a, b = T.X[:, k].all(1), V.X[:, k].all(1); d, c = errors(A, a), errors(B, b); ok = c[1] >= MIN_CAL and c[0] <= MAX_ERR * c[1]
            print('keep' if ok else 'drop', [T.atoms[i][2:] for i in k], 'learn wrong/all %d/%d' % d, 'calibrate %d/%d' % c)
            if ok: keep.append([T.atoms[i] for i in k])
        hit = np.array([any(set(s) <= set(r['features']) for s in keep) for r in B], bool)
        print('signatures on calibration: wrong/all %d/%d' % errors(B, hit), 'of', len({r['family'] for r in B if r['y']}), 'SAFE families')
        print('baseline on calibration:   wrong/all %d/%d' % errors(B, [baseline(r) for r in B]))
        m = trees(T.X, T.y, T.w); p = m.predict_proba(V.X)[:, 1]; best = 1.01
        for c in sorted(set(np.round(p, 3)), reverse=True):
            e = errors(B, p >= c)
            if e[0] <= MAX_ERR * e[1]: best = c
        print('trees on calibration: threshold %.3f wrong/all %d/%d' % (best, *errors(B, p >= best)))
        bank[t] = dict(signatures=keep, trees_threshold=float(best), atoms=T.atoms)
        for r, h, q in zip(B, hit, p):
            if (h or q >= best) and not r['y']: print('  WRONG', 'sig' if h else '', '%.2f' % q, r['res'], r['path'][-50:], [x[2:] for x in r['features'] if 'flag' in x or ':ap' in x or 'min' in x], ' '.join(r['code'].split())[:300])
    json.dump(bank, open(out, 'w'), indent=1)


if __name__ == '__main__':
    if sys.argv[1] == 'train': train(sys.argv[3:], sys.argv[2])
