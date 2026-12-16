"""Contract-level near-duplicate check of a new pool against a reference pool (e.g. Zellic D4 vs D3 holdout).
Each contract = all .sol under its dir, comments stripped, identifier/keyword token 4-grams; MinHash (128 perms) + LSH
(32 bands x 4 rows) for candidates, then exact Jaccard on the shingle sets. Output TSV: pool_dir, best ref_dir, Jaccard;
rows with J >= 0.5 are near-duplicates and must not be used for training when the reference is a holdout.
Usage: python3 neardup_pool_vs_ref.py POOL_DIR REF_DIR OUT_TSV"""
import os, re, sys, glob, hashlib, collections
import numpy as np
P = (1 << 61) - 1; NP, B, RW = 128, 32, 4
rng = np.random.default_rng(20261216); A = rng.integers(1, P, NP, dtype=np.uint64); C = rng.integers(0, P, NP, dtype=np.uint64)
TOK = re.compile(r'[A-Za-z_]\w*|\d+|==|!=|<=|>=|&&|\|\||[{}()\[\];=<>+\-*/%!.,]')
def shingles(d):
    src = ''
    for p in sorted(glob.glob(os.path.join(d, '**', '*.sol'), recursive=True)):
        src += open(p, encoding='utf-8', errors='replace').read() + '\n'
    src = re.sub(r'//[^\n]*|/\*.*?\*/', ' ', src, flags=re.S); t = TOK.findall(src)
    return {int.from_bytes(hashlib.blake2b(' '.join(t[i:i + 4]).encode(), digest_size=7).digest(), 'big') for i in range(max(0, len(t) - 3))}
def mh(s):
    x = np.fromiter(s, dtype=np.uint64, count=len(s))
    return np.array([((a * x + c) % P).min() for a, c in zip(A, C)], dtype=np.uint64) if len(x) else np.zeros(NP, np.uint64)
def load(root):
    out = {}
    for d in sorted(os.listdir(root)):
        q = os.path.join(root, d)
        if os.path.isdir(q): s = shingles(q); out[d] = (s, mh(s))
    return out
pool, ref = load(sys.argv[1]), load(sys.argv[2])
idx = collections.defaultdict(list)
for k, (_, m) in ref.items():
    for b in range(B): idx[(b, m[b * RW:(b + 1) * RW].tobytes())].append(k)
n05 = 0
with open(sys.argv[3], 'w') as o:
    o.write('pool_dir\tbest_ref_dir\tjaccard\n')
    for k, (s, m) in pool.items():
        cand = {r for b in range(B) for r in idx.get((b, m[b * RW:(b + 1) * RW].tobytes()), [])}
        best, bj = '', 0.0
        for r in cand:
            rs = ref[r][0]; j = len(s & rs) / max(1, len(s | rs))
            if j > bj: best, bj = r, j
        n05 += bj >= 0.5; o.write('%s\t%s\t%.3f\n' % (k, best, bj))
print('pool', len(pool), 'ref', len(ref), 'near-dup J>=0.5', n05)
