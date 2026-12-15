"""Formal-session supplement (2026-12-15). formal_check_v1 (2026-12-07) and check_mutation_v2_hosts.py read sealed_test_v2 from
_runs/sealtest/deliverables/sealed_test_v2/src*/ (source files absent since 2026-11-23 09:34; 0 files) and DHL>=2025 from
u1/dhl_indep_topup_candidates.json['rows'] (key does not exist; it is 'candidates') -> both reference sets were EMPTY.
This check uses (1) the seal itself: sealed_hashes_v2.txt kinds file_norm_sha1 / file_norm_md5 / contract_norm_sha1 / function_key / address,
computed with build_sealed_test.py's own functions; (2) DHL >= 2025 victim sources via the correct key, function-level exact/abstract hash.
Targets: mutation v2 kept mutants' host files and host functions, and trainset_v1 rows (release_v1)."""
import os, sys, re, json, gzip, hashlib, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D); import build_sealed_test as BS
sys.path.insert(0, D + '/pick_by_class'); import build_pick_v1 as BP
sys.path.insert(0, D + '/pick_by_class/mutation_v1'); import mutate_v1 as M
SEAL = collections.defaultdict(set)
for l in open(D + '/external_benchmarks/_runs/sealtest/deliverables/sealed_test_v2/sealed_hashes_v2.txt'):
    if l.startswith('#') or not l.strip(): continue
    k, h, _ = l.rstrip('\n').split('\t'); SEAL[k].add(h.lower())
print({k: len(v) for k, v in SEAL.items()})
keep = None   # keep_words() needs external_benchmarks/handlabel_slices_v2/vocab_run.json (lvnhuong-owned, permission denied): function_key NOT checked
def seal_hits(text):
    hits = set(); nc = BS.strip_comments(text); nh = BS.norm_hash(text); cs, fs = BS.parse_structure(text); fs = []
    for c in cs: c['norm'] = hashlib.sha1(re.sub(r'\s+', '', nc[c['start']:c['end'] + 1]).encode('utf-8', 'surrogateescape')).hexdigest()
    if nh in SEAL['file_norm_sha1']: hits.add('file_norm_sha1')
    if hashlib.md5(re.sub(r'\s+', '', nc).encode('utf-8', 'surrogateescape')).hexdigest() in SEAL['file_norm_md5']: hits.add('file_norm_md5')
    if any(c['norm'] in SEAL['contract_norm_sha1'] for c in cs): hits.add('contract_norm_sha1')
    if any(f['key'] and f['key'] in SEAL['function_key'] for f in fs): hits.add('function_key')
    if any(a in text.lower() for a in SEAL['address']): hits.add('address')
    return hits
cand = json.load(open(D + '/u1/dhl_indep_topup_candidates.json'))['candidates']
EX = collections.defaultdict(set); AB = collections.defaultdict(set); nf = 0
for r in cand:
    if r['month'] < '2025-01': continue
    for f in r['files']:
        p = os.path.join(D, f['disk_path'])
        if not os.path.exists(p): continue
        src = open(p, errors='ignore').read(); nf += 1
        for fn in BP.functions(src):
            code = BP.func_text(src, fn); EX[BP.exact_hash(code)].add('dhl2025')
            if len(BP.toks(code)) >= 40: AB[BP.abstract_hash(code)].add('dhl2025')
print('dhl2025 files', nf, 'functions', len(EX))
def dhl_hits(code):
    return bool(EX.get(BP.exact_hash(code))) or (len(BP.toks(code)) >= 40 and bool(AB.get(BP.abstract_hash(code))))
out = collections.Counter(); rows = []
# mutation v2 hosts
K = [json.loads(l) for l in gzip.open(D + '/pick_by_class/mutation_v1/out/mutants_v2.jsonl.gz', 'rt')]
T = M.load('v10_pc15')[6]; SS = D + '/external_benchmarks/smartscan/full/SmartScan-Dataset-main/evaluation-dataset/'
fcache = {}
for k in K:
    f = k['file']
    if f not in fcache:
        text = open(SS + f[3:], errors='ignore').read() if f.startswith('ss:') else T.get(f, '')
        fcache[f] = seal_hits(text) if text else {'NO_TEXT'}
    h = set(fcache[f]) | ({'dhl2025_fn'} if dhl_hits(k['host_code']) else set())
    for x in h: out[('mutant', k['cls'], k['src'], x)] += 1
    if h: rows.append(('mutant', k['id'], k['cls'], k['src'], sorted(h)))
# trainset_v1 rows (function code only; file text not stored there)
for r in map(json.loads, gzip.open(D + '/pick_by_class/release_v1_2026-12-07/trainset_v1.jsonl.gz', 'rt')):
    code = r.get('code') or ''
    h = set()
    if code:
        if dhl_hits(code): h.add('dhl2025_fn')
    for x in h: out[('trainset_v1', r.get('cls'), x)] += 1
    if h: rows.append(('trainset_v1', r['id'], r.get('cls'), '', sorted(h)))
print('mutants', len(K), 'files', len(fcache))
for x, v in sorted(out.items()): print(x, v)
json.dump(dict(seal_kinds={k: len(v) for k, v in SEAL.items()}, dhl2025_files=nf, counts=[list(x) + [v] for x, v in out.items()], rows=rows),
          open('RESULT_check_seal_v2_dhl2025.json', 'w'), indent=0)
