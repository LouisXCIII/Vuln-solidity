"""Formal check of release_weak_v1 (dataset_v12 schema: rows carry token ids, not code). Sources are recovered per row:
u9 corpus rows from external_benchmarks/unified_corpus_v9/shards_d264/*.tar.xz (+ u9_content_cache), other rows by file name under
release_weak_v1/topup/ and external_benchmarks/ (unresolved rows are counted, never guessed). The row's function = fn [name, ls, le].
Checks
 1. seal: every source file vs sealed_test_v2 (file norm sha1 / md5, contract_norm_sha1, addresses).
 2. function hashes (build_pick_v1 exact / abstract) vs protected sets (pairs_v3 val/test/sealed, GATE98 t2, DHL >= 2025), the release_v2
    eval sets (eval_agent_gold, eval_v7v8_reserve) and the Zellic D3 holdout pool; 'strict' = any exact hit, 'substantive' = hit on a
    function >= 40 tokens (short boilerplate collides by design).
 3. family names vs sealed_test_contest_v1 families_held (normalised, both prefix directions) -> listed for review, not auto-dropped;
    DAppSCAN / ACV / SCRUBD / Salzano / SmartBugs provenance by family, src_kind, prov and file name.
 4. split hygiene: function exact hashes shared between train and val / test; duplicate rows (same file, function span, slice lines).
Output: RESULT_check_release_weak_v1.json + hits_*.tsv in this folder. Usage (from dataset/): python3 pick_by_class/formal_check_release_weak_v1/check_release_weak_v1.py"""
import os, re, sys, json, gzip, glob, ast, tarfile, hashlib, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; OUT = D + '/pick_by_class/formal_check_release_weak_v1/'
sys.path.insert(0, D); sys.path.insert(0, D + '/pick_by_class'); sys.path.insert(0, D + '/pick_by_class/formal_check_mutation_v2')
import build_sealed_test as BS, build_pick_v1 as BP, check_external_pool as CP
REL = D + '/pick_by_class/release_weak_v1/'
lit = lambda v: v if not isinstance(v, str) else (ast.literal_eval(v) if v not in ('', 'None') else None)
def log(*a): print(*a, flush=True)
# ---------------------------------------------------------------- references
def fh(code):
    n = len(BP.toks(code)); return BP.exact_hash(code), (BP.abstract_hash(code) if n >= 40 else None), n
EX = collections.defaultdict(set); AB = collections.defaultdict(set)
def add_ref(name, code):
    e, a, n = fh(code); EX[e].add(name); a and AB[a].add(name)
def add_src(name, src):
    for f in BP.functions(src): add_ref(name, BP.func_text(src, f))
for r in map(json.loads, gzip.open(D + '/u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):
    if r['split'] in ('val', 'test', 'sealed'):
        for k in ('before_file', 'after_file'): add_src('pairs_v3_' + r['split'], r[k])
for r in map(json.loads, open(CP.EV + '/gate98_2026-12-06/t2_scores.jsonl')): add_src('gate98_t2', CP.rd(r['src']))
for r in json.load(open(D + '/u1/dhl_indep_topup_candidates.json'))['candidates']:
    if r['month'] >= '2025-01':
        for f in r['files']:
            p = os.path.join(D, f['disk_path'])
            if os.path.exists(p): add_src('dhl_2025', CP.rd(p))
for fn in ('eval_agent_gold', 'eval_v7v8_reserve'):
    for r in map(json.loads, gzip.open(D + '/pick_by_class/release_v2_2026-12-16/%s.jsonl.gz' % fn, 'rt')):
        if r.get('code'): add_ref('rv2_' + fn, r['code'])
for p in glob.glob(D + '/external_benchmarks/zellic_d3/files/*/*.sol'): add_src('zellic_d3', CP.rd(p))
log('reference exact hashes', len(EX), 'abstract', len(AB))
SEAL = collections.defaultdict(set)
for l in open(D + '/external_benchmarks/_runs/sealtest/deliverables/sealed_test_v2/sealed_hashes_v2.txt'):
    if l.startswith('#') or not l.strip(): continue
    k, h, _ = l.rstrip('\n').split('\t'); SEAL[k].add(h.lower())
def seal_hits(src):
    nc = BS.strip_comments(src); h = set()
    if BS.norm_hash(src) in SEAL['file_norm_sha1'] or hashlib.md5(re.sub(r'\s+', '', nc).encode('utf-8', 'surrogateescape')).hexdigest() in SEAL['file_norm_md5']: h.add('file')
    try:
        for c in BS.parse_structure(src)[0]:
            if hashlib.sha1(re.sub(r'\s+', '', nc[c['start']:c['end'] + 1]).encode('utf-8', 'surrogateescape')).hexdigest() in SEAL['contract_norm_sha1']: h.add('contract')
    except Exception: pass
    low = src.lower()
    if any(a in low for a in SEAL['address']): h.add('address')
    return h
HELD = json.load(open(D + '/external_benchmarks/sealed_test_contest_v1/TEST_MANIFEST.json'))['families_held']
norm = lambda s: re.sub(r'(-|_)?(labs?|finance|protocol|network|money|v\d+|dao|update(-\d+)?|invitational|\d{4}(-\d{2})?)$', '', re.sub(r'^\d{4}-\d{2}-', '', s.lower().split(':')[-1])).strip('-_')
HN = {norm(h): h for h in HELD}
PROT_WORD = re.compile(r'dappscan|salzano|scrubd|smartbugs|solidifi_curated|handlabel|independent_test', re.I)
# ---------------------------------------------------------------- rows
rows = []
for sp in ('train', 'val', 'test'):
    if not os.path.exists(REL + sp + '.jsonl.gz'): log('split missing (retired?):', sp); continue
    for l in gzip.open(REL + sp + '.jsonl.gz', 'rt'):
        r = json.loads(l)
        rows.append((sp, r['row_id'], r['file_name'], lit(r.get('fn')), r.get('family'), r.get('src_kind'), str(r.get('prov'))[:300], str(r.get('slice_lines'))))
log('rows', len(rows), collections.Counter(x[0] for x in rows))
need = {x[2] for x in rows if x[2].startswith('u9_')}; SRC = {}
for p in glob.glob(D + '/external_benchmarks/dataset_v12_enrich/u9_content_cache/*.sol'): pass   # cache is keyed by full sha, shards cover u9 names
for sh in sorted(glob.glob(D + '/external_benchmarks/unified_corpus_v9/shards_d264/*.tar.xz')):
    with tarfile.open(sh, 'r:xz') as t:
        for m in t:
            b = m.name.rsplit('/', 1)[-1]
            if b in need and b not in SRC: SRC[b] = t.extractfile(m).read().decode('utf-8', 'surrogateescape')
log('u9 files needed', len(need), 'found', len(SRC))
other = {x[2] for x in rows if not x[2].startswith('u9_')}; idx = collections.defaultdict(list)
import csv
for r in csv.DictReader(open(D + '/pick_by_class/mutation_v5/weak_rows_map.tsv'), delimiter='\t'):   # mut_v5 rows: enrich names are not on disk
    if r['file_name'] in other: idx[r['file_name']].append(os.path.join(D, r['source_path']))
for base in (REL + 'topup', D + '/external_benchmarks'):
    for dp, dn, fns in os.walk(base):
        for b in fns:
            if b in other and b.endswith('.sol'): idx[b].append(os.path.join(dp, b))
for b in other:
    if len(set(idx[b])) == 1: SRC[b] = CP.rd(idx[b][0])
log('other files', len(other), 'resolved uniquely', sum(b in SRC for b in other), 'ambiguous', sum(len(idx[b]) > 1 for b in other))
# ---------------------------------------------------------------- checks
res = collections.OrderedDict(); seal_file = {}
for b, s in SRC.items():
    h = seal_hits(s)
    if h: seal_file[b] = sorted(h)
res['seal_hit_files'] = seal_file
fcache = {}; hitrows = []; split_hash = collections.defaultdict(set); dup = collections.Counter(); fam_match = collections.Counter(); prov_hit = collections.Counter()
unresolved = collections.Counter(); seal_rows = collections.Counter(); row_hash = []
for sp, rid, fname, fn, fam, sk, prov, sl in rows:
    dup[(sp, fname, str(fn), sl)] += 1
    if fam and fam != 'None':
        n = norm(fam)
        for hn, h in HN.items():
            if n and hn and (n.startswith(hn) or hn.startswith(n)): fam_match[(sp, fam, h)] += 1
    if PROT_WORD.search(' '.join(map(str, (fam, sk, prov, fname)))): prov_hit[(sp, PROT_WORD.search(' '.join(map(str, (fam, sk, prov, fname)))).group(0).lower())] += 1
    if fname in seal_file: seal_rows[(sp, ','.join(seal_file[fname]))] += 1
    s = SRC.get(fname)
    if s is None or not fn: unresolved[(sp, 'no_source' if s is None else 'no_fn')] += 1; continue
    key = (fname, int(fn[1]), int(fn[2]))
    if key not in fcache:
        code = '\n'.join(s.split('\n')[key[1] - 1:key[2]]); fcache[key] = fh(code)
    e, a, n = fcache[key]
    split_hash[e].add(sp); row_hash.append((sp, rid, fname, fn[0], e, n))
    h = EX.get(e, set()) | (AB.get(a, set()) if a else set())
    if h: hitrows.append((sp, rid, fname, fn[0], n, ','.join(sorted(h))))
res['unresolved_rows'] = {'%s:%s' % k: v for k, v in unresolved.items()}
res['seal_hit_rows'] = {'%s:%s' % k: v for k, v in seal_rows.items()}
agg = collections.Counter(); aggs = collections.Counter()
for sp, rid, fname, f, n, h in hitrows:
    for x in h.split(','):
        agg[(sp, x)] += 1
        if n >= 40: aggs[(sp, x)] += 1
res['fn_hits_strict'] = {'%s:%s' % k: v for k, v in sorted(agg.items())}
res['fn_hits_substantive_ge40'] = {'%s:%s' % k: v for k, v in sorted(aggs.items())}
res['family_matches_for_review'] = {'%s|%s|%s' % k: v for k, v in sorted(fam_match.items())}
res['protected_provenance_words'] = {'%s:%s' % k: v for k, v in sorted(prov_hit.items())}
tr = {e for e, s in split_hash.items() if 'train' in s}
res['fn_exact_shared_train_val'] = sum(1 for e, s in split_hash.items() if 'train' in s and 'val' in s)
res['fn_exact_shared_train_test'] = sum(1 for e, s in split_hash.items() if 'train' in s and 'test' in s)
res['duplicate_row_groups'] = sum(1 for v in dup.values() if v > 1); res['duplicate_rows_extra'] = sum(v - 1 for v in dup.values() if v > 1)
with open(OUT + 'val_rows_sharing_train_fn.tsv', 'w') as o:   # val rows whose function (exact hash) also occurs in train
    o.write('row_id\tfile_name\tfn\texact_hash\tn_tokens\n')
    for sp, rid, fname, f, e, n in row_hash:
        if sp == 'val' and 'train' in split_hash[e]: o.write('%s\t%s\t%s\t%s\t%s\n' % (rid, fname, f, e, n))
with open(OUT + 'hits_fn.tsv', 'w') as o:
    o.write('split\trow_id\tfile_name\tfn\tn_tokens\tsets\n')
    for x in hitrows: o.write('\t'.join(map(str, x)) + '\n')
json.dump(res, open(OUT + 'RESULT_check_release_weak_v1.json', 'w'), indent=1)
print(json.dumps({k: v for k, v in res.items() if k != 'seal_hit_files'}, indent=1)); print('seal-hit files', len(seal_file))
