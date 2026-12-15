"""Formal-session check (2026-12-15) of mutation v2 hosts: function-level exact_hash / abstract_hash (build_pick_v1, abstract only >= 40 tokens)
of every kept mutant's host function and mutated function against (a) PROTECTED sets (pairs_v3 val/test/sealed, sealed_test_v2, GATE98 t2,
DHL >= 2025) and (b) the agreed natural eval gold items used by train_eval_v2 (all gold kits). Text only."""
import os, sys, json, gzip, glob, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; EV = '/home/deployer/paper_backups/submit_paper2/evidence'
sys.path.insert(0, D + '/pick_by_class'); import build_pick_v1 as BP
sys.path.insert(0, D + '/pick_by_class/mutation_v1'); import train_eval_v1 as E, mutate_v1 as M
rd = lambda p: open(p, encoding='utf-8', errors='ignore').read(); G = lambda pat: sorted(glob.glob(pat, recursive=True))
REF = collections.defaultdict(list)
for r in map(json.loads, gzip.open(D + '/u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):
    if r['split'] in ('val', 'test', 'sealed'): REF['pairs_v3_' + r['split']] += [r['before_file'], r['after_file']]
REF['sealed_test_v2'] = [rd(p) for p in G(D + '/external_benchmarks/_runs/sealtest/deliverables/sealed_test_v2/src*/**/*.sol')]
REF['gate98_t2'] = [rd(r['src']) for r in map(json.loads, open(EV + '/gate98_2026-12-06/t2_scores.jsonl'))]
REF['dhl_2025'] = [rd(os.path.join(D, f['disk_path'])) for r in json.load(open(D + '/u1/dhl_indep_topup_candidates.json')).get('rows', []) if r['month'] >= '2025-01' for f in r['files']]
EX = collections.defaultdict(set); AB = collections.defaultdict(set)
for name, texts in REF.items():
    n = 0
    for src in texts:
        for f in BP.functions(src):
            code = BP.func_text(src, f); n += 1; EX[BP.exact_hash(code)].add(name)
            if len(BP.toks(code)) >= 40: AB[BP.abstract_hash(code)].add(name)
    print(name, len(texts), 'files', n, 'functions', flush=True)
raw = M.load('v10_pc15')[0]
for c in ('UnusedReturn', 'IntegerOU'):
    for rid in E.gold_items(c)[0]:
        code = raw.get(rid, {}).get('code')
        if code: EX[BP.exact_hash(code)].add('evalgold_' + c); (len(BP.toks(code)) >= 40) and AB[BP.abstract_hash(code)].add('evalgold_' + c)
K = [json.loads(l) for l in gzip.open(D + '/pick_by_class/mutation_v1/out/mutants_v2.jsonl.gz', 'rt')]
hits = collections.Counter(); rows = []
for k in K:
    for what in ('host_code', 'mut_code', 'code', 'after_code'):
        code = k.get(what)
        if not code: continue
        ex = EX.get(BP.exact_hash(code), set()); ab = AB.get(BP.abstract_hash(code), set()) if len(BP.toks(code)) >= 40 else set()
        for s in ex | ab: hits[(k['cls'], k.get('src'), what, s)] += 1; rows.append((k.get('host'), k['cls'], what, s, 'exact' if s in ex else 'abstract'))
print('mutants', len(K), collections.Counter((k['cls'], k.get('src')) for k in K), 'fields', sorted(K[0].keys()))
for x, v in sorted(hits.items()): print(x, v)
json.dump(dict(n=len(K), hits=[list(x) + [v] for x, v in hits.items()], rows=rows[:500]), open('RESULT_check_mutation_v2_hosts.json', 'w'), indent=0)
