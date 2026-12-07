"""Formal session, 2026-12-07 (README_AGENTS CẢNH BÁO 2, user choice B): per-benchmark lists of functions to REMOVE before any model trained on
trainset_v1 is scored there. A benchmark function is removed iff its exact_hash equals the exact_hash of any trainset_v1 row (MUST_EXCLUDE rows
included, to be safe), or (both >= 40 tokens) its abstract_hash equals a train row's abstract_hash. Hash functions imported unchanged from
build_pick_v1.py. Output: dedup_v1/<benchmark>.tsv (file, function, ls, le, match, train ids) + dedup_v1/SUMMARY.json. Reads benchmark text only."""
import os, sys, json, gzip, glob, collections, hashlib
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; EV = '/home/deployer/paper_backups/submit_paper2/evidence'; H = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D + '/pick_by_class'); import build_pick_v1 as BP
rd = lambda p: open(p, encoding='utf-8', errors='ignore').read(); G = lambda pat: sorted(glob.glob(pat, recursive=True))
TR = [json.loads(l) for l in gzip.open(D + '/pick_by_class/release_v1_2026-12-07/trainset_v1.jsonl.gz', 'rt')]
EXH = collections.defaultdict(list); ABH = collections.defaultdict(list)
for t in TR:
    EXH[BP.exact_hash(t['code'])].append(t['id'])
    if len(BP.toks(t['code'])) >= 40: ABH[BP.abstract_hash(t['code'])].append(t['id'])
BENCH = dict(independent_slices=G(D + '/external_benchmarks/independent_slices/**/*.sol'), salzano2025=G(D + '/external_benchmarks/salzano2025/contracts/**/*.sol'),
             handlabel_slices=G(D + '/external_benchmarks/handlabel_slices*/**/*.sol'), scrubd=G(D + '/external_benchmarks/scrubd/**/*.sol'),
             smartbugs_curated=G(D + '/external_benchmarks/smartbugs-curated/dataset/**/*.sol'),
             indep86=G(EV + '/indep72_2026-12-05/contracts/**/*.sol') + G(EV + '/indep_topup_2026-12-06/contracts_topup/**/*.sol'),
             sealed_test_v1=G(D + '/external_benchmarks/sealed_test_v1/src/**/*.sol'))
os.makedirs(H + '/dedup_v1', exist_ok=True); S = {}
for name, files in BENCH.items():
    nf = nrem = 0; fa = set(); kinds = collections.Counter()
    with open('%s/dedup_v1/%s.tsv' % (H, name), 'w') as fo:
        fo.write('file\tfunction\tls\tle\tmatch\ttrain_ids\n')
        for p in files:
            src = rd(p)
            for f in BP.functions(src):
                code = BP.func_text(src, f); nf += 1; ids = EXH.get(BP.exact_hash(code)); kind = 'exact'
                if not ids and len(BP.toks(code)) >= 40: ids = ABH.get(BP.abstract_hash(code)); kind = 'abstract'
                if ids:
                    nrem += 1; fa.add(p); kinds[kind] += 1
                    fo.write('%s\t%s\t%d\t%d\t%s\t%s\n' % (os.path.relpath(p, D), f['name'], f['ls'], f['le'], kind, ','.join(ids[:20])))
    S[name] = dict(files=len(files), functions=nf, functions_removed=nrem, share_removed=round(nrem / max(1, nf), 4), files_with_removed_function=len(fa), by_match=dict(kinds),
                   tsv_sha256=hashlib.sha256(open('%s/dedup_v1/%s.tsv' % (H, name), 'rb').read()).hexdigest())
    print(name, S[name], flush=True)
S['_meta'] = dict(trainset_md5='294a37e5a75c51039a161abae19c34da', train_rows=len(TR), abstract_min_tokens=40, rule='remove benchmark function iff exact hash = a train row, or abstract hash (>=40 tokens) = a train row; report "benchmark đã khử trùng với train v1"',
                  script_sha256=hashlib.sha256(open(os.path.abspath(__file__), 'rb').read()).hexdigest())
json.dump(S, open(H + '/dedup_v1/SUMMARY.json', 'w'), indent=1)
