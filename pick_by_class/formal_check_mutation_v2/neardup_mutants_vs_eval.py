"""Function-level near-duplicate re-check of mutation candidates (mutants and decoys) against evaluation / holdout functions.
Input: RECHECK.tsv (mutant_id, src_sha1, fn, code_path relative to dataset/). The candidate function = function `fn` cut from the
mutated source (all same-name overloads; the highest Jaccard counts). References: release_v2 eval_agent_gold + eval_v7v8_reserve code,
every function of GATE98 t2 and DHL >= 2025 sources, and every function (>= 20 tokens) of the Zellic D3 pool (all of D3, a superset
of the Track-2 / H1 holdout clusters, so this is conservative). Token 4-grams, MinHash 126 perms, LSH 42 x 3, then exact Jaccard.
Output TSV: mutant_id, jaccard, best_ref_set, best_ref_id; J >= 0.5 -> exclude.
Usage (from dataset/): python3 pick_by_class/formal_check_mutation_v2/neardup_mutants_vs_eval.py RECHECK.tsv OUT_TSV"""
import os, re, sys, json, gzip, glob, hashlib, collections, csv
import numpy as np
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/formal_check_mutation_v2'); import check_external_pool as CP
BP = CP.BP
P = (1 << 61) - 1; NP, B, RW = 126, 42, 3
rng = np.random.default_rng(20261216); A = rng.integers(1, P, NP, dtype=np.uint64); C = rng.integers(0, P, NP, dtype=np.uint64)
TOK = re.compile(r'[A-Za-z_]\w*|\d+|==|!=|<=|>=|&&|\|\||[{}()\[\];=<>+\-*/%!.,]')
def toks(code): return TOK.findall(re.sub(r'//[^\n]*|/\*.*?\*/', ' ', code, flags=re.S))
def sh(t): return {int.from_bytes(hashlib.blake2b(' '.join(t[i:i + 4]).encode(), digest_size=7).digest(), 'big') for i in range(max(0, len(t) - 3))}
def mh(s):
    x = np.fromiter(s, dtype=np.uint64, count=len(s))
    return ((A[:, None] * x[None, :] + C[:, None]) % P).min(1)
ref = []
for fn in ('eval_agent_gold', 'eval_v7v8_reserve'):
    for r in map(json.loads, gzip.open(D + '/pick_by_class/release_v2_2026-12-16/%s.jsonl.gz' % fn, 'rt')):
        if r.get('code'): ref.append((fn, r['id'], r['code']))
def add_src(name, sid, src, minlen=0):
    for f in BP.functions(src):
        code = BP.func_text(src, f)
        if len(toks(code)) >= minlen: ref.append((name, sid + ':' + f['name'] + ':' + str(f['ls']), code))
for r in map(json.loads, open(CP.EV + '/gate98_2026-12-06/t2_scores.jsonl')): add_src('gate98_t2', r['src'], CP.rd(r['src']))
for r in json.load(open(D + '/u1/dhl_indep_topup_candidates.json'))['candidates']:
    if r['month'] < '2025-01': continue
    for f in r['files']:
        p = os.path.join(D, f['disk_path'])
        if os.path.exists(p): add_src('dhl_2025', f['disk_path'], CP.rd(p))
for p in glob.glob(D + '/external_benchmarks/zellic_d3/files/*/*'):
    if not os.path.isfile(p) or not (p.endswith('.sol') or p.endswith('contract.json')): continue
    for src in CP.sources_of(p): add_src('d3', os.path.relpath(p, D), src, 20)
print('reference functions', len(ref), dict(collections.Counter(x[0] for x in ref)), flush=True)
RS = []; idx = collections.defaultdict(list)
for i, (_, _, code) in enumerate(ref):
    st = sh(toks(code)); RS.append(st)
    if len(st) < 4: continue
    m = mh(st)
    for b in range(B): idx[(b, m[b * RW:(b + 1) * RW].tobytes())].append(i)
print('indexed', flush=True)
n = n05 = 0
with open(sys.argv[2], 'w') as o:
    o.write('mutant_id\tjaccard\tbest_ref_set\tbest_ref_id\n')
    for r in csv.DictReader(open(sys.argv[1]), delimiter='\t'):
        src = open(os.path.join(D, r['code_path']), encoding='utf-8', errors='replace').read()
        best, bj = None, 0.0
        for f in BP.functions(src):
            if f['name'] != r['fn']: continue
            code = BP.func_text(src, f)
            s = sh(toks(code))
            if len(s) < 4: continue
            m = mh(s)
            for i in {i for b in range(B) for i in idx.get((b, m[b * RW:(b + 1) * RW].tobytes()), [])}:
                j = len(s & RS[i]) / max(1, len(s | RS[i]))
                if j > bj: best, bj = i, j
        n += 1; n05 += bj >= 0.5
        o.write('%s\t%.3f\t%s\t%s\n' % (r['mutant_id'], bj, ref[best][0] if best is not None else '', ref[best][1] if best is not None else ''))
print('candidates', n, 'near-dup J>=0.5', n05)
