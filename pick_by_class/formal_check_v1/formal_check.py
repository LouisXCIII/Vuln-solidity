"""Formal-session check of pick_by_class release_v1 (2026-12-07): function-level exact_hash / abstract_hash (the builder's own functions,
imported unchanged from build_pick_v1.py) of every function of every evaluation or reserved source, against hashes_v1.tsv (all 10,958 picks).
A pick is CLEARED iff no exact-hash hit and no abstract-hash hit (abstract hits counted only for functions with >= 40 tokens; shorter bodies such as
getters collide trivially). Output: formal_check_v1.json (counts per reference set, per status, per class), check_cleared_v1.tsv (ids of status=check
picks that are cleared), trainset_hits_v1.tsv (trainset_v1 rows with any hit). Text only; no labels of the reference sets are read."""
import os, sys, json, gzip, glob, collections, hashlib, csv
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; EV = '/home/deployer/paper_backups/submit_paper2/evidence'; H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D + '/pick_by_class'); import build_pick_v1 as BP
rd = lambda p: open(p, encoding='utf-8', errors='ignore').read()
REF = collections.defaultdict(list)   # set name -> list of source texts
for r in map(__import__('json').loads, gzip.open(D + '/u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):
    if r['split'] in ('val', 'test', 'sealed'): REF['pairs_v3_' + r['split']] += [r['before_file'], r['after_file']]
G = lambda pat: sorted(glob.glob(pat, recursive=True))
REF['sealed_test_v2'] = [rd(p) for p in G(D + '/external_benchmarks/_runs/sealtest/deliverables/sealed_test_v2/src*/**/*.sol')]
REF['sealed_test_v1'] = [rd(p) for p in G(D + '/external_benchmarks/sealed_test_v1/src/**/*.sol')]
REF['indep86'] = [rd(p) for p in G(EV + '/indep72_2026-12-05/contracts/**/*.sol') + G(EV + '/indep_topup_2026-12-06/contracts_topup/**/*.sol')]
for S in ('calib', 't2', 't3', 't4'): REF['gate98_' + S] = [rd(r['src']) for r in map(json.loads, open('%s/gate98_2026-12-06/%s_scores.jsonl' % (EV, S)))]
E3 = json.load(open(EV + '/e3_external_heldout_2026-11-30/population.json')); REF['e3_population'] = [rd(os.path.join(E3['root'], c['file'])) for c in E3['contracts']]
REF['smartbugs_curated'] = [rd(p) for p in G(D + '/external_benchmarks/smartbugs-curated/dataset/**/*.sol')]
REF['salzano2025'] = [rd(p) for p in G(D + '/external_benchmarks/salzano2025/contracts/**/*.sol')]
REF['scrubd'] = [rd(p) for p in G(D + '/external_benchmarks/scrubd/**/*.sol')]
REF['handlabel_slices'] = [rd(p) for p in G(D + '/external_benchmarks/handlabel_slices*/**/*.sol')]
REF['independent_slices'] = [rd(p) for p in G(D + '/external_benchmarks/independent_slices/**/*.sol')]
REF['dhl_sealed_2025'] = [rd(p) for r in json.load(open(D + '/u1/dhl_indep_topup_candidates.json')).get('rows', []) if r['month'] >= '2025-01' for p in [os.path.join(D, f['disk_path']) for f in r['files']]]
REF['deploy24'] = [rd(p) for p in G('/home/deployer/paper_backups/submit_paper2/domain2_handoff_g2/contracts/**/*.sol')]
EX = collections.defaultdict(set); AB = collections.defaultdict(set); nfun = {}
for name, texts in REF.items():
    n = 0
    for src in texts:
        for f in BP.functions(src):
            code = BP.func_text(src, f); n += 1; EX[BP.exact_hash(code)].add(name)
            if len(BP.toks(code)) >= 40: AB[BP.abstract_hash(code)].add(name)
    nfun[name] = dict(files=len(texts), functions=n); print(name, nfun[name], flush=True)
P = [json.loads(l) for l in gzip.open(D + '/pick_by_class/release_v1_2026-12-07/picks_v1_gated3.jsonl.gz', 'rt')]
T = {json.loads(l)['id'] for l in gzip.open(D + '/pick_by_class/release_v1_2026-12-07/trainset_v1.jsonl.gz', 'rt')}
res = []; st = collections.Counter(); by_set = collections.Counter(); by_cls = collections.Counter()
for p in P:
    ex = sorted(EX.get(p['h'], ())); ab = sorted(AB.get(p['ha'], ())) if len(BP.toks(p['code'])) >= 40 else []
    hit = bool(ex or ab); res.append((p['id'], p['status'], p['cls'], p['id'] in T, ex, ab))
    st[(p['status'], 'hit' if hit else 'clear')] += 1
    for s in set(ex) | set(ab): by_set[(s, p['status'])] += 1
    if hit: by_cls[(p['cls'], p['status'])] += 1
cleared = [r[0] for r in res if r[1] == 'check' and not (r[4] or r[5])]
open(H + '/check_cleared_v1.tsv', 'w').write('\n'.join(cleared) + '\n')
with open(H + '/trainset_hits_v1.tsv', 'w') as f:
    for r in res:
        if r[3] and (r[4] or r[5]): f.write('%s\t%s\texact=%s\tabstract=%s\n' % (r[0], r[2], ','.join(r[4]), ','.join(r[5])))
out = dict(reference_sets=nfun, picks=len(P), status_hit={'%s|%s' % k: v for k, v in sorted(st.items())}, hits_by_set={'%s|%s' % k: v for k, v in sorted(by_set.items())},
           hits_by_class={'%s|%s' % k: v for k, v in sorted(by_cls.items())}, trainset_rows=len(T), trainset_rows_hit=sum(1 for r in res if r[3] and (r[4] or r[5])),
           check_cleared=len(cleared), check_total=sum(1 for r in res if r[1] == 'check'), abstract_min_tokens=40,
           shas=dict(picks=hashlib.md5(open(D + '/pick_by_class/release_v1_2026-12-07/picks_v1_gated3.jsonl.gz', 'rb').read()).hexdigest(), builder=hashlib.sha256(open(D + '/pick_by_class/build_pick_v1.py', 'rb').read()).hexdigest()[:16]))
json.dump(out, open(H + '/formal_check_v1.json', 'w'), indent=1); print(json.dumps(out, indent=1))
