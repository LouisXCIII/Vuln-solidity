"""Learn and judge signatures on labels that come from running code (stranger_exec.py + runf.py).

Rows with a label:   1 = EFFECT (AUTH, LOSS, MINT, DESTROY, or ETHER from a function that is not payable)
                     0 = GUARDED (OWNER can, a stranger cannot) or OPEN (a stranger can, no effect seen)
No label: UNKNOWN, INIT, DRAINED, ETHER from a payable function (senders that only forward), and ERC20 transfer / transferFrom, where a
fee or reflection token moves other balances by design.
Same text (comments and spaces removed) = one row; it is dropped if its label differs between contracts. Family = greedy cluster at 4-gram
Jaccard >= 0.5 for positives and for whatever a signature fires on. One family = one vote, right only if all its rows are positive.
"""
import collections, hashlib, json, math, re, sys
import numpy as np

squash = lambda c: re.sub(r'\s+', '', re.sub(r'//[^\n]*|/\*[\s\S]*?\*/', '', c))


def shingles(c):
    t = re.findall(r'\w+|[^\w\s]', re.sub(r'//[^\n]*|/\*[\s\S]*?\*/', '', c)); return frozenset(zip(t, t[1:], t[2:], t[3:]))


def label(r):
    e = set(r.get('effects') or [])
    if r['function'] in ('transfer', 'transferFrom'): return None
    if r['res'] == 'EFFECT': return 1 if e - ({'ETHER'} if r['payable'] else set()) else None
    return 0 if r['res'] in ('GUARDED', 'OPEN') else None


def load(path):
    rows = {}
    for l in open(path):
        r = json.loads(l)
        if 'features' not in r: continue
        y = label(r)
        if y is None: continue
        k = hashlib.sha256(squash(r['code']).encode()).hexdigest()
        q = rows.get(k)
        if q is None: rows[k] = dict(r, y=y, key=k, ys={y}, copies=1)
        else: q['ys'].add(y); q['copies'] += 1
    mixed = [r for r in rows.values() if len(r['ys']) > 1]
    return [r for r in rows.values() if len(r['ys']) == 1], mixed


def families(rows, start=0, reps=None):
    """Greedy clusters, with an inverted index. Returns reps so that later rows can join earlier families."""
    reps = reps if reps is not None else []; index = reps[0] if reps else collections.defaultdict(list)
    if not reps: reps += [index, []]
    for r in rows:
        s = shingles(r['code']) or frozenset([r['key']]); hit = collections.Counter()
        for g in s: hit.update(index.get(g, ()))
        best = next((i for i, n in hit.most_common(20) if n * 2 >= len(s | reps[1][i])), None)
        if best is None:
            best = len(reps[1]); reps[1].append(s)
            for g in s: index[g].append(best)
        r['family'] = best
    return reps


def bound(right, n, alpha=0.05):
    if not right: return 0.0
    lg = math.lgamma; tail = lambda p: sum(math.exp(lg(n + 1) - lg(i + 1) - lg(n - i + 1) + i * math.log(p) + (n - i) * math.log1p(-p)) for i in range(right, n + 1))
    lo, hi = 0.0, 1.0
    for _ in range(50):
        m = (lo + hi) / 2
        if tail(m) < alpha: lo = m
        else: hi = m
    return lo


def votes(rows):
    v = {}
    for r in rows: v[r['family']] = v.get(r['family'], True) and r['y'] == 1
    return sum(v.values()), len(v)


class Table:
    def __init__(self, rows, atoms=None):
        self.rows = rows
        if atoms is None:
            c = collections.Counter(a for r in rows for a in r['features']); atoms = [a for a, n in sorted(c.items()) if n >= 5]
        self.atoms, at = atoms, {a: i for i, a in enumerate(atoms)}
        self.X = np.zeros((len(rows), len(atoms)), bool)
        for i, r in enumerate(rows):
            for a in r['features']:
                if a in at: self.X[i, at[a]] = True
        self.y = np.array([r['y'] for r in rows], bool); self.w = np.array([r['w'] for r in rows])


def cover(t, max_atoms=5, min_fam=3, min_prec=0.8, max_rules=40):
    """Sequential covering: grow the conjunction with the best score from the positives still uncovered, keep it if it is precise, repeat."""
    X, y, w = t.X, t.y, t.w; left = y.copy(); rules = []; banned = set()
    while left.any() and len(rules) < max_rules:
        beam, best = [((), np.ones(len(y), bool))], None
        for depth in range(max_atoms):
            nxt = {}
            for c, m in beam:
                sub = X[m]; wm = w[m]; p = wm * left[m]; q = wm * ~y[m]
                tp, fp = p @ sub, q @ sub
                sc = (tp + .5) / (tp + fp + 1.5) * np.log1p(tp)
                sc[tp < min_fam] = -1
                for j in np.argsort(-sc)[:12]:
                    if sc[j] <= 0 or int(j) in c: continue
                    k = tuple(sorted(c + (int(j),)))
                    if k not in nxt and k not in banned: nxt[k] = (sc[j], tp[j], fp[j], m & X[:, j])
            top = sorted(nxt.items(), key=lambda x: -x[1][0])[:12]
            if not top: break
            for k, (s, tp, fp, m) in top:
                if tp / (tp + fp) >= min_prec and (best is None or s > best[1] + 1e-9): best = (k, s, tp, fp, m)
            beam = [(k, v[3]) for k, v in top]
        if best is None: break
        banned.add(best[0]); rules.append(best[0]); left &= ~best[4]
    return rules


class Clone:
    """Nearest positive of the learning set at >= 0.5, and nearer than every negative."""
    def __init__(self, rows, near=0.5):
        self.near, self.s = near, [shingles(r['code']) for r in rows]; self.y = [r['y'] for r in rows]; self.index = collections.defaultdict(list)
        for i, s in enumerate(self.s):
            for g in s: self.index[g].append(i)

    def fires(self, r):
        s = shingles(r['code']); hit = collections.Counter()
        for g in s:
            l = self.index.get(g, ())
            if len(l) < 5000: hit.update(l)
        best = {0: 0.0, 1: 0.0}
        for i, n in hit.most_common(400): best[self.y[i]] = max(best[self.y[i]], len(s & self.s[i]) / len(s | self.s[i]))
        return best[1] >= self.near and best[1] > best[0]
