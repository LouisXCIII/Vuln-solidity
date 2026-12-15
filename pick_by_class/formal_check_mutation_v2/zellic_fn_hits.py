"""Function-level hit list for an external pool (companion to check_external_pool.py): every function whose exact hash (any length)
or abstract hash (>= 40 tokens) matches a PROTECTED set or trainset_v1, plus contracts with seal file/contract/address hits.
Output TSV: key, file, function_name, start_line, n_tokens, sets. Policy for use: drop the listed PROTECTED functions (function-level,
as for the trainset); drop whole contracts only for seal hits."""
import os, sys, glob, json, re, hashlib, collections
sys.argv = [sys.argv[0]] + sys.argv[1:]
import check_external_pool as C
root, out = sys.argv[1], sys.argv[2]
REF = collections.defaultdict(list)
import gzip
D = C.D; EV = C.EV
for r in map(json.loads, gzip.open(D + '/u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):
    if r['split'] in ('val', 'test', 'sealed'): REF['pairs_v3_' + r['split']] += [r['before_file'], r['after_file']]
REF['gate98_t2'] = [C.rd(r['src']) for r in map(json.loads, open(EV + '/gate98_2026-12-06/t2_scores.jsonl'))]
REF['dhl_2025'] = [C.rd(os.path.join(D, f['disk_path'])) for r in json.load(open(D + '/u1/dhl_indep_topup_candidates.json'))['candidates']
                   if r['month'] >= '2025-01' for f in r['files'] if os.path.exists(os.path.join(D, f['disk_path']))]
EX = collections.defaultdict(set); AB = collections.defaultdict(set)
for name, texts in REF.items():
    assert texts, name
    for src in texts:
        for e, a in C.fn_hashes(src): EX[e].add(name); a and AB[a].add(name)
for r in map(json.loads, gzip.open(D + '/pick_by_class/release_v1_2026-12-07/trainset_v1.jsonl.gz', 'rt')):
    c = r.get('code') or ''
    if c: EX[C.BP.exact_hash(c)].add('trainset_v1'); (len(C.BP.toks(c)) >= 40) and AB[C.BP.abstract_hash(c)].add('trainset_v1')
rows = []; fn_total = 0; fn_prot = 0
for p in sorted(glob.glob(root + '/**/*', recursive=True)):
    if not (os.path.isfile(p) and (p.endswith('.sol') or p.endswith('contract.json'))): continue
    key = os.path.relpath(os.path.dirname(p), root)
    for si, src in enumerate(C.sources_of(p)):
        for f in C.BP.functions(src):
            code = C.BP.func_text(src, f); n = len(C.BP.toks(code)); fn_total += 1
            h = EX.get(C.BP.exact_hash(code), set()) | (AB.get(C.BP.abstract_hash(code), set()) if n >= 40 else set())
            if h:
                prot = bool(h - {'trainset_v1'}); fn_prot += prot
                rows.append((key, os.path.basename(p) + ('#%d' % si), f.get('name', '?') if isinstance(f, dict) else str(f)[:40], str(n), ','.join(sorted(h))))
with open(out, 'w') as fo:
    fo.write('key\tfile\tfunction\tn_tokens\tsets\n'); [fo.write('\t'.join(r) + '\n') for r in rows]
print('functions', fn_total, 'hit rows', len(rows), 'protected-hit functions', fn_prot)
