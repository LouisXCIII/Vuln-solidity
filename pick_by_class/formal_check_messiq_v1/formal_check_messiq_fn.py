"""Formal session 2026-12-07: function-level overlap of the Messi-Q Ethereum dataset (external_benchmarks/messiq_dl, 42,908 .sol) with every
evaluation / reserved set, using build_pick_v1's own exact_hash / abstract_hash (abstract only for >= 40-token functions), same reference sets as
formal_check_v1 (+ supp: sealed_test_v2 project files, DHL >= 2025) plus trainset_v1. Output (fn-level v2): messiq_exclude_functions_v1.tsv + SUMMARY_v2.json; older output bccc_overlap_files.tsv (name, sha1, n_functions,
n_hit, sets hit), SUMMARY.json. PROTECTED = sets still used for scoring (GD4 pairs_v3 val/test/sealed, sealed_test_v2, dhl_sealed_2025,
gate98_t2): any hit file must be excluded from training. Other sets: hit functions must be dropped test-side (dedup) if a BCCC-trained arm is scored there."""
import os, sys, json, gzip, glob, collections, hashlib
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; EV = '/home/deployer/paper_backups/submit_paper2/evidence'; H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D + '/pick_by_class'); import build_pick_v1 as BP
rd = lambda p: open(p, encoding='utf-8', errors='ignore').read(); G = lambda pat: sorted(glob.glob(pat, recursive=True))
REF = collections.defaultdict(list)
for r in map(json.loads, gzip.open(D + '/u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):
    REF['pairs_v3_' + r['split']] += [r['before_file'], r['after_file']]
V2 = D + '/external_benchmarks/_runs/sealtest/deliverables/sealed_test_v2'; P2 = json.load(open(V2 + '/positives.json'))
proj = {('src/' + e['file'].split('/')[1]) if e['file'].startswith('src/') else '/'.join(e['file'].split('/')[:3]) for e in P2}
REF['sealed_test_v2'] = [rd(p) for p in sorted({p for pr in proj for p in G(D + '/external_benchmarks/sealed_test_v1/%s/**/*.sol' % pr)})]
REF['sealed_test_v1'] = [rd(p) for p in G(D + '/external_benchmarks/sealed_test_v1/src/**/*.sol')]
REF['indep86'] = [rd(p) for p in G(EV + '/indep72_2026-12-05/contracts/**/*.sol') + G(EV + '/indep_topup_2026-12-06/contracts_topup/**/*.sol')]
for S in ('calib', 't2', 't3', 't4'): REF['gate98_' + S] = [rd(r['src']) for r in map(json.loads, open('%s/gate98_2026-12-06/%s_scores.jsonl' % (EV, S)))]
E3 = json.load(open(EV + '/e3_external_heldout_2026-11-30/population.json')); REF['e3_population'] = [rd(os.path.join(E3['root'], c['file'])) for c in E3['contracts']]
REF['smartbugs_curated'] = [rd(p) for p in G(D + '/external_benchmarks/smartbugs-curated/dataset/**/*.sol')]
REF['salzano2025'] = [rd(p) for p in G(D + '/external_benchmarks/salzano2025/contracts/**/*.sol')]
REF['scrubd'] = [rd(p) for p in G(D + '/external_benchmarks/scrubd/**/*.sol')]
REF['handlabel_slices'] = [rd(p) for p in G(D + '/external_benchmarks/handlabel_slices*/**/*.sol')]
REF['independent_slices'] = [rd(p) for p in G(D + '/external_benchmarks/independent_slices/**/*.sol')]
C = json.load(open(D + '/u1/dhl_indep_topup_candidates.json'))['candidates']
REF['dhl_sealed_2025'] = [rd(p) for p in sorted({os.path.join(D, f['disk_path']) for r in C if r['month'] >= '2025-01' for f in r['files']}) if os.path.exists(p)]
REF['deploy24'] = [rd(p) for p in G('/home/deployer/paper_backups/submit_paper2/domain2_handoff_g2/contracts/**/*.sol')]
EX = collections.defaultdict(set); AB = collections.defaultdict(set)
for name, texts in REF.items():
    for src in texts:
        for f in BP.functions(src):
            code = BP.func_text(src, f); EX[BP.exact_hash(code)].add(name)
            if len(BP.toks(code)) >= 40: AB[BP.abstract_hash(code)].add(name)
    print('ref', name, len(texts), flush=True)
for t in map(json.loads, gzip.open(D + '/pick_by_class/release_v1_2026-12-07/trainset_v1.jsonl.gz', 'rt')):
    EX[BP.exact_hash(t['code'])].add('trainset_v1')
    if len(BP.toks(t['code'])) >= 40: AB[BP.abstract_hash(t['code'])].add('trainset_v1')
PROT = {'pairs_v3_val', 'pairs_v3_test', 'pairs_v3_sealed', 'sealed_test_v2', 'dhl_sealed_2025', 'gate98_t2'}
K = [dict(name=os.path.relpath(p, D + '/external_benchmarks/messiq_dl'), path=os.path.relpath(p, D)) for p in G(D + '/external_benchmarks/messiq_dl/Ethereum_smart_contract_datast/**/*.sol')]
fn_all = collections.Counter(); fn_big = collections.Counter(); files_prot_big = 0; nf = nbig = 0
with open(H + '/messiq_exclude_functions_v1.tsv', 'w') as fo:
    fo.write('name\tfunction\tls\tle\tntok\tprotected_sets\tother_sets\n')
    for k in K:
        src = rd(os.path.join(D, k['path'])); pb = False
        for f in BP.functions(src):
            code = BP.func_text(src, f); nt = len(BP.toks(code)); s = set(EX.get(BP.exact_hash(code), ()))
            if nt >= 40: s |= AB.get(BP.abstract_hash(code), set())
            nf += 1; nbig += nt >= 40
            for x in s:
                fn_all[x] += 1
                if nt >= 40: fn_big[x] += 1
            if s & PROT:
                fo.write('%s\t%s\t%d\t%d\t%d\t%s\t%s\n' % (k['name'], f['name'], f['ls'], f['le'], nt, ','.join(sorted(s & PROT)), ','.join(sorted(s - PROT))))
                pb |= nt >= 40
        files_prot_big += pb
S = dict(files=len(K), functions=nf, functions_ge40tok=nbig, files_with_protected_hit_ge40tok=files_prot_big,
         function_hits_all=dict(fn_all.most_common()), function_hits_ge40tok=dict(fn_big.most_common()), protected_sets=sorted(PROT),
         rule='drop at training every BCCC unit whose function appears in messiq_exclude_functions_v1.tsv (any size); hits on other sets -> test-side dedup if scored there',
         script_sha256=hashlib.sha256(open(os.path.abspath(__file__), 'rb').read()).hexdigest(),
         tsv_sha256=hashlib.sha256(open(H + '/messiq_exclude_functions_v1.tsv', 'rb').read()).hexdigest())
json.dump(S, open(H + '/SUMMARY_v2.json', 'w'), indent=1); print(json.dumps({k:v for k,v in S.items()}, indent=1))
