"""The function splitter, hashes and source normaliser of the training pipeline, taken from build_pick_v1.py and build_sealed_test.py
themselves (their modules cannot be imported without the corpus), plus near-clone search."""
import collections, functools, hashlib, os, re
import numpy as np

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')


def _cut(path, start, end):
    t = open(os.path.join(ROOT, path), encoding='utf-8').read(); i = t.index(start)
    return t[i:t.index(end, i)]


_bp = dict(re=re, hashlib=hashlib)
exec(compile(_cut('pick_by_class/build_pick_v1.py', 'def blank(s):', 'CALLKW = '), 'build_pick_v1.py', 'exec'), _bp)
_bp['blank'] = functools.lru_cache(4096)(_bp['blank'])          # same function, remembered: every step asks for the same texts
functions, func_text, toks, abstract, exact_hash, abstract_hash, pragma_ge08, blank, is_viewish = (
    _bp[k] for k in ('functions', 'func_text', 'toks', 'abstract', 'exact_hash', 'abstract_hash', 'pragma_ge08', 'blank', 'is_viewish'))
_bs = dict(re=re, hashlib=hashlib)
exec(compile(_cut('build_sealed_test.py', '_MASK_RE = ', 'def _match_brace('), 'build_sealed_test.py', 'exec'), _bs)
norm_hash = _bs['norm_hash']


def shingles(code, n=5):
    """5-grams of abstracted tokens, as the pipeline's near-duplicate step."""
    t = abstract(toks(code))
    return frozenset(' '.join(t[i:i + n]) for i in range(max(1, len(t) - n + 1)))


_P = (1 << 61) - 1
_rng = np.random.RandomState(20261223)
_A = [int(x) for x in _rng.randint(1, 1 << 62, 64, dtype=np.int64)]


def _sig(s):
    h = np.array([int(hashlib.blake2b(x.encode('utf-8', 'surrogateescape'), digest_size=4).hexdigest(), 16) for x in s], dtype=np.uint64)
    a = np.array([x % _P | 1 for x in _A], dtype=np.uint64)[:, None]
    return ((a * h[None, :]) >> np.uint64(29)).min(axis=1)


def pairs(left, right=None, thr=0.8, rows=4):
    """[(i, j, jaccard)] with jaccard >= thr. One list: i < j inside it. Two lists: i in left, j in right."""
    both = list(left) + list(right or ()); n = len(left); S = [_sig(s) for s in both]; seen = set(); out = []
    for b in range(0, 64, rows):
        B = collections.defaultdict(list)
        for i, s in enumerate(S): B[s[b:b + rows].tobytes()].append(i)
        for g in B.values():
            # a large bucket is compared against its first 40 members only; union-find joins the rest through them
            for x, i in enumerate(g[:40]):
                for j in g[x + 1:]:
                    if (right is not None and (i < n) == (j < n)) or (i, j) in seen: continue
                    seen.add((i, j)); k = len(both[i] & both[j]) / len(both[i] | both[j])
                    if k >= thr: out.append((i, j, k) if right is None else (i, j - n, k))
    return out


def near(left, right, thr=0.8):
    """Exact search: {i: (j, jaccard)} for every left item with a right item at jaccard >= thr."""
    ix = collections.defaultdict(list); out = {}
    for j, s in enumerate(right):
        for x in s: ix[x].append(j)
    for i, s in enumerate(left):
        c = collections.Counter(j for x in s for j in ix.get(x, ()))
        best = max(((n / (len(s) + len(right[j]) - n), j) for j, n in c.items()), default=(0, 0))
        if best[0] >= thr: out[i] = (best[1], best[0])
    return out


def clusters(sets, thr=0.8):
    p = list(range(len(sets)))
    def f(x):
        while p[x] != x: p[x] = p[p[x]]; x = p[x]
        return x
    for i, j, _ in pairs(sets, thr=thr): p[f(i)] = f(j)
    return [f(i) for i in range(len(sets))]
