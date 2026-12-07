"""Supplement to formal_check.py (2026-12-07): the two reference sets read as empty there. sealed_test_v2 stores no sources: its test files are the
sealed_test_v1/src files of the v2 test projects (positives.json). DHL >= 2025: u1/dhl_indep_topup_candidates.json key 'candidates'. Same hash functions."""
import os, sys, json, gzip, glob, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; H = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, D + '/pick_by_class'); import build_pick_v1 as BP
rd = lambda p: open(p, encoding='utf-8', errors='ignore').read()
V2 = D + '/external_benchmarks/_runs/sealtest/deliverables/sealed_test_v2'; P2 = json.load(open(V2 + '/positives.json'))
proj = {('src/' + e['file'].split('/')[1]) if e['file'].startswith('src/') else '/'.join(e['file'].split('/')[:3]) for e in P2}
v2files = sorted({p for pr in proj for p in glob.glob(D + '/external_benchmarks/sealed_test_v1/%s/**/*.sol' % pr, recursive=True)})
C = json.load(open(D + '/u1/dhl_indep_topup_candidates.json'))['candidates']
dhl = sorted({os.path.join(D, f['disk_path']) for r in C if r['month'] >= '2025-01' for f in r['files']})
REF = dict(sealed_test_v2=[rd(p) for p in v2files], dhl_sealed_2025=[rd(p) for p in dhl if os.path.exists(p)])
EX = collections.defaultdict(set); AB = collections.defaultdict(set); n = {}
for k, texts in REF.items():
    c = 0
    for s in texts:
        for f in BP.functions(s):
            code = BP.func_text(s, f); c += 1; EX[BP.exact_hash(code)].add(k)
            if len(BP.toks(code)) >= 40: AB[BP.abstract_hash(code)].add(k)
    n[k] = dict(files=len(texts), functions=c, projects=len(proj) if k == 'sealed_test_v2' else None)
P = [json.loads(l) for l in gzip.open(D + '/pick_by_class/release_v1_2026-12-07/picks_v1_gated3.jsonl.gz', 'rt')]
hits = {p['id']: sorted(EX.get(p['h'], set()) | (AB.get(p['ha'], set()) if len(BP.toks(p['code'])) >= 40 else set())) for p in P}
hits = {k: v for k, v in hits.items() if v}
json.dump(dict(reference_sets=n, hits=hits), open(H + '/formal_check_supp.json', 'w'), indent=1); print(json.dumps(n), 'picks hit', len(hits), collections.Counter(s for v in hits.values() for s in v))
