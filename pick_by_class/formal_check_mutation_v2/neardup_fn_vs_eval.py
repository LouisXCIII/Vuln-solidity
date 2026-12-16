"""Function-level near-duplicate check of mutation-host functions against protected / evaluation functions.
Hosts: rows of mutation_v5/disl_hosts/part.*.jsonl.gz (function text cut from src/<src_sha1>.sol by ls..le).
References: release_v2 eval_agent_gold + eval_v7v8_reserve function code, and every function of the GATE98 t2 and DHL >= 2025
sources (same loaders as check_external_pool.py). Token 4-gram sets (comments stripped); MinHash 126 perms, LSH 42 bands x 3 rows
(P[candidate | J=0.5] ~ 0.996), then exact Jaccard. Output TSV: src_sha1, fn, ls, best_ref_set, best_ref_id, jaccard; J >= 0.5 = exclude.
sealed_test_v2 has no sources on disk (hash-only by design), so it is covered by the seal-hash checks, not here.
Usage (from dataset/): python3 pick_by_class/formal_check_mutation_v2/neardup_fn_vs_eval.py OUT_TSV"""
import os, re, sys, json, gzip, glob, hashlib, collections
import numpy as np
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/formal_check_mutation_v2'); import check_external_pool as CP
P = (1 << 61) - 1; NP, B, RW = 126, 42, 3
rng = np.random.default_rng(20261216); A = rng.integers(1, P, NP, dtype=np.uint64); C = rng.integers(0, P, NP, dtype=np.uint64)
TOK = re.compile(r'[A-Za-z_]\w*|\d+|==|!=|<=|>=|&&|\|\||[{}()\[\];=<>+\-*/%!.,]')
def sh(code):
    t = TOK.findall(re.sub(r'//[^\n]*|/\*.*?\*/', ' ', code, flags=re.S))
    return {int.from_bytes(hashlib.blake2b(' '.join(t[i:i + 4]).encode(), digest_size=7).digest(), 'big') for i in range(max(0, len(t) - 3))}
def mh(s):
    x = np.fromiter(s, dtype=np.uint64, count=len(s))
    return np.array([((a * x + c) % P).min() for a, c in zip(A, C)], dtype=np.uint64)
ref = []
for fn in ('eval_agent_gold', 'eval_v7v8_reserve'):
    for r in map(json.loads, gzip.open(D + '/pick_by_class/release_v2_2026-12-16/%s.jsonl.gz' % fn, 'rt')):
        if r.get('code'): ref.append((fn, r['id'], r['code']))
for r in map(json.loads, open(CP.EV + '/gate98_2026-12-06/t2_scores.jsonl')):
    src = CP.rd(r['src'])
    for f in CP.BP.functions(src): ref.append(('gate98_t2', r['src'] + ':' + str(f), CP.BP.func_text(src, f)))
for r in json.load(open(D + '/u1/dhl_indep_topup_candidates.json'))['candidates']:
    if r['month'] < '2025-01': continue
    for f in r['files']:
        p = os.path.join(D, f['disk_path'])
        if not os.path.exists(p): continue
        src = CP.rd(p)
        for g in CP.BP.functions(src): ref.append(('dhl_2025', f['disk_path'] + ':' + str(g), CP.BP.func_text(src, g)))
RS = []; idx = collections.defaultdict(list)
for i, (s, rid, code) in enumerate(ref):
    st = sh(code); RS.append(st)
    if len(st) < 4: continue
    m = mh(st)
    for b in range(B): idx[(b, m[b * RW:(b + 1) * RW].tobytes())].append(i)
print('reference functions', len(ref), collections.Counter(x[0] for x in ref), flush=True)
H = sys.argv[2] if len(sys.argv) > 2 else D + '/pick_by_class/mutation_v5/disl_hosts'; n = n05 = 0; cache = {}   # host dir: part.*.jsonl.gz + src/
with open(sys.argv[1], 'w') as o:
    o.write('src_sha1\tfn\tls\tbest_ref_set\tbest_ref_id\tjaccard\n')
    for part in sorted(glob.glob(H + '/part.*.jsonl.gz')):
        for r in map(json.loads, gzip.open(part, 'rt')):
            sid = r['src_sha1']
            if sid not in cache: cache = {sid: open(H + '/src/%s.sol' % sid, encoding='utf-8', errors='replace').read().split('\n')}
            code = '\n'.join(cache[sid][int(r['ls']) - 1:int(r['le'])]); s = sh(code); n += 1
            best, bj = None, 0.0
            if len(s) >= 4:
                m = mh(s)
                for i in {i for b in range(B) for i in idx.get((b, m[b * RW:(b + 1) * RW].tobytes()), [])}:
                    j = len(s & RS[i]) / max(1, len(s | RS[i]))
                    if j > bj: best, bj = i, j
            n05 += bj >= 0.5
            o.write('%s\t%s\t%s\t%s\t%s\t%.3f\n' % (sid, r['fn'], r['ls'], ref[best][0] if best is not None else '', ref[best][1] if best is not None else '', bj))
print('host functions', n, 'near-dup J>=0.5', n05)
