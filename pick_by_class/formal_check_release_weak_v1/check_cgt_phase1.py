"""Independent re-check of Phase 1 (clone-closed CGT removal) on the applied release_weak_v1 train/val.
Reference = the holdout-eligible CGT families (CGT_PHASE1_PLAN.json `eligible`), source external_benchmarks/cgt/source/<fp_sol>.sol.
Methods differ from cgt_closed_removal.py on purpose:
  exact    build_pick_v1.exact_hash of every function >= 40 tokens
  abstract build_pick_v1.abstract_hash (identifiers / literals normalised -> renamed clones), >= 40 tokens
  jabs     token-4-gram Jaccard >= 0.5 on the ABSTRACTED token stream (MinHash 126 perms, LSH 42 x 3, then exact)
  file     whitespace/comment-normalised file equality
Boilerplate: a function whose exact OR abstract hash occurs in >= 5 distinct CGT anchor files (all 2,829 anchors) is not used for the main
verdict; its matches are counted separately (bp_only). Train/val sources: u9 shards + EVERY topup folder (enrich_<sha16>.sol resolved by
sha256(text)[:16]) -> the unresolved count is reported.
Output: RESULT_cgt_phase1.json (summary) + cgt_phase1_hits.tsv (content, split rows, family, method, n functions).
  python3 pick_by_class/formal_check_release_weak_v1/check_cgt_phase1.py   (not -I: numpy is in the user site)"""
import os, re, sys, json, gzip, glob, tarfile, hashlib, collections
import numpy as np
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; R = D + '/pick_by_class/release_weak_v1'
OUT = os.environ.get('CHECK_OUT') or os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, D + '/pick_by_class/formal_check_mutation_v2'); import check_external_pool as CP
BP = CP.BP
MINTOK, DFMAX, JMIN = 40, 5, 0.5
P = (1 << 61) - 1; NP, B, RW = 126, 42, 3
rng = np.random.default_rng(20261221); A = rng.integers(1, P, NP, dtype=np.uint64); C = rng.integers(0, P, NP, dtype=np.uint64)
def sh(t): return {int.from_bytes(hashlib.blake2b(' '.join(t[i:i + 4]).encode(), digest_size=7).digest(), 'big') for i in range(max(0, len(t) - 3))}
def mh(s):
    x = np.fromiter(s, dtype=np.uint64, count=len(s)); return ((A[:, None] * x[None, :] + C[:, None]) % P).min(1)
def wsnorm(s): return hashlib.md5(re.sub(r'\s+', '', re.sub(r'//[^\n]*|/\*.*?\*/', '', s, flags=re.S)).encode('utf-8', 'surrogateescape')).hexdigest()
def feats(src):
    out = []
    try: fl = BP.functions(src)
    except Exception: return out
    for f in fl:
        try: code = BP.func_text(src, f)
        except Exception: continue
        t = BP.toks(code)
        if len(t) < MINTOK: continue
        at = BP.abstract(t)
        out.append((BP.exact_hash(code), BP.abstract_hash(code), sh(at), sh(t)))
    return out
def log(*a): print(*a, flush=True)

plan = json.load(open(R + '/CGT_PHASE1_PLAN.json')); ELIG = set(plan['eligible'])
if os.environ.get('ONLY_FAMS'): ELIG = set(json.load(open(os.environ['ONLY_FAMS'])))   # targeted re-check of a family subset
anchors = [json.loads(l) for l in open(D + '/pick_by_class/tiered_corpus_v1/CGT_holdout_anchor_set.jsonl')]
df = collections.Counter(); dfa = collections.Counter(); per = []; filen = {}; nosrc_elig = 0
for a in anchors:
    p = D + '/external_benchmarks/cgt/source/' + a['fp_sol'] + '.sol'
    if not os.path.exists(p):
        nosrc_elig += a['family'] in ELIG; continue
    src = CP.rd(p); fs = feats(src)
    for e in {x[0] for x in fs}: df[e] += 1
    for e in {x[1] for x in fs}: dfa[e] += 1
    if a['family'] in ELIG:
        filen[wsnorm(src)] = a['family']; per += [(a['family'],) + x for x in fs]
# witness pool (cloud WITNESS_GOLD manifest): eligible families from WITNESS_PLAN.json; sources via the ML session's resolve()
# (source lookup only, matching is ours); boilerplate DF within the witness pool, as its frozen rule.
sys.path.insert(0, R); import holdout_clone_check as H
WELIG = set() if os.environ.get('ONLY_FAMS') else set(json.load(open(R + '/WITNESS_PLAN.json'))['eligible'])
wit, _wst, _meta = H.resolve(); dfw = collections.Counter(); dfwa = collections.Counter(); wper = []
for fam, src in wit:
    fs = feats(src)
    for e in {x[0] for x in fs}: dfw[e] += 1
    for e in {x[1] for x in fs}: dfwa[e] += 1
    if fam in WELIG: filen[wsnorm(src)] = fam; wper += [(fam,) + x for x in fs]
log('witness eligible', len(WELIG), 'resolved eligible', len({x[0] for x in wper}), 'ref functions', len(wper))
per = [(f, e, ab, s, sr, df[e] >= DFMAX or dfa[ab] >= DFMAX) for f, e, ab, s, sr in per] + \
      [(f, e, ab, s, sr, dfw[e] >= DFMAX or dfwa[ab] >= DFMAX) for f, e, ab, s, sr in wper]
ELIG = ELIG | WELIG
EX = collections.defaultdict(set); AB = collections.defaultdict(set); ref = []; idx = collections.defaultdict(list); refr = []; idxr = collections.defaultdict(list)
for fam, e, ab, s, sr, bp in per:   # bp = exact OR abstract fanout >= DFMAX within its own pool
    EX[e].add((fam, bp)); AB[ab].add((fam, bp))
    if len(s) >= 4:
        ref.append((fam, bp, s)); m = mh(s)
        for b in range(B): idx[(b, m[b * RW:(b + 1) * RW].tobytes())].append(len(ref) - 1)
    if len(sr) >= 4:
        refr.append((fam, bp, sr)); m = mh(sr)
        for b in range(B): idxr[(b, m[b * RW:(b + 1) * RW].tobytes())].append(len(refr) - 1)
log('eligible', len(ELIG), 'eligible without source', nosrc_elig, 'ref functions', len(per), 'boilerplate', sum(1 for x in per if df[x[1]] >= DFMAX))

cont = collections.defaultdict(lambda: dict(rows=collections.Counter(), fname=None))
for sp in ('train', 'val'):
    for l in gzip.open(R + '/%s.jsonl.gz' % sp, 'rt'):
        r = json.loads(l); c = cont[r['content_sha256']]; c['rows'][sp] += 1; c['fname'] = r['file_name']
byname = collections.defaultdict(list)
for k, c in cont.items(): byname[c['fname']].append(k)
log('contents', len(cont))
s2p = {}
for p in glob.glob(R + '/topup/*/*.sol') + glob.glob(R + '/topup/*/*/*.sol'):
    try: s2p[hashlib.sha256(open(p, encoding='utf-8', errors='ignore').read().encode('utf-8', 'ignore')).hexdigest()[:16]] = p
    except OSError: pass
for mp in glob.glob(R + '/topup/*_MAP.tsv'):
    for l in open(mp).read().split('\n')[1:]:
        if not l: continue
        p = os.path.join(D, l.split('\t')[1])
        try: s2p[hashlib.sha256(open(p, encoding='utf-8', errors='ignore').read().encode('utf-8', 'ignore')).hexdigest()[:16]] = p
        except OSError: pass
log('topup sources hashed', len(s2p))

hits = []; st = collections.Counter(); BPF = set()
def judge(k, src, kind):
    st['checked_' + kind] += 1
    fh = collections.defaultdict(lambda: collections.Counter())
    if wsnorm(src) in filen: fh[filen[wsnorm(src)]]['file'] += 1
    for e, ab, s, sr in feats(src):
        if len(sr) >= 4:
            m = mh(sr); seen = set()
            for i in {i for b in range(B) for i in idxr.get((b, m[b * RW:(b + 1) * RW].tobytes()), [])}:
                fam, bp, rs = refr[i]
                if (fam, bp) in seen: continue
                if len(sr & rs) / max(1, len(sr | rs)) >= JMIN: seen.add((fam, bp)); fh[fam]['jraw_bp' if bp else 'jraw'] += 1
        for fam, bp in EX.get(e, ()): fh[fam]['exact_bp' if bp else 'exact'] += 1
        for fam, bp in AB.get(ab, ()): fh[fam]['abstract_bp' if bp else 'abstract'] += 1
        if len(s) < 4: continue
        m = mh(s); seen = set()
        for i in {i for b in range(B) for i in idx.get((b, m[b * RW:(b + 1) * RW].tobytes()), [])}:
            fam, bp, rs = ref[i]
            if (fam, bp) in seen: continue
            if len(s & rs) / max(1, len(s | rs)) >= JMIN: seen.add((fam, bp)); fh[fam]['jabs_bp' if bp else 'jabs'] += 1
    for fam, cnt in fh.items():
        if any(cnt.get(x) for x in ('file', 'exact', 'abstract', 'jraw', 'jabs')):
            hits.append((k, cont[k]['rows']['train'], cont[k]['rows']['val'], fam, kind, dict(cnt)))
        else: BPF.add(fam)   # boilerplate-only overlap: family set only (one bp function matches many families)
for shp in sorted(glob.glob(D + '/external_benchmarks/unified_corpus_v9/shards_d264/*.tar.xz')):
    with tarfile.open(shp, 'r:xz') as t:
        for m in t:
            b = m.name.rsplit('/', 1)[-1]
            if b not in byname: continue
            src = t.extractfile(m).read().decode('utf-8', 'surrogateescape')
            for k in byname.pop(b): judge(k, src, 'u9')
    log(os.path.basename(shp), dict(st), 'hits', len(hits))
for b in list(byname):
    mm = re.match(r'enrich_([0-9a-f]{16})\.sol$', b or '')
    if mm and mm.group(1) in s2p:
        src = CP.rd(s2p[mm.group(1)])
        for k in byname.pop(b): judge(k, src, 'topup')
left = {b: ks for b, ks in byname.items() if ks}
CMAP = json.load(open(R + '/CONTEST_CONTENT_MAP.json')) if os.path.exists(R + '/CONTEST_CONTENT_MAP.json') else {}   # ML session's content -> path (lookup only)
for b in list(left):
    for k in [k for k in left[b] if k in CMAP]:
        p = CMAP[k] if os.path.isabs(CMAP[k]) else os.path.join(D, CMAP[k])
        if os.path.exists(p): judge(k, CP.rd(p), 'contest'); left[b].remove(k)
if left:
    for p in glob.glob(D + '/external_benchmarks/raw_downloads/audit_contests/**/*.sol', recursive=True):
        b = os.path.basename(p)
        if b not in left: continue
        try: h = hashlib.sha256(open(p, 'rb').read()).hexdigest()
        except OSError: continue
        for k in [k for k in left[b] if k == h]:
            judge(k, CP.rd(p), 'contest'); left[b].remove(k)
    byname = {b: ks for b, ks in left.items() if ks}
unres = collections.Counter()
for b, ks in byname.items():
    for k in ks: unres[re.sub(r'[0-9a-f]{8,}.*', '', b or 'None')] += cont[k]['rows']['train'] + cont[k]['rows']['val']
MAIN = ('file', 'exact', 'abstract', 'jraw')   # verdict methods; jabs (abstract-token Jaccard) is diagnostic only: it matches nearly every content
leak = [h for h in hits if any(h[5].get(x) for x in MAIN)]
jabs_only = [h for h in hits if not any(h[5].get(x) for x in MAIN)]
by = collections.Counter(next(x for x in MAIN if h[5].get(x)) for h in leak)
res = dict(eligible=len(ELIG), eligible_witness=len(WELIG), leak_families_witness=len({h[3] for h in leak if h[3] in WELIG}), eligible_without_source=nosrc_elig, contents=len(cont), checked=dict(st),
           unresolved_contents=sum(len(v) for v in byname.values()), unresolved_rows_by_name_prefix=dict(unres),
           leak_pairs=len(leak), leak_families=len({h[3] for h in leak}), leak_contents=len({h[0] for h in leak}),
           leak_train_rows=sum(r for r in {h[0]: h[1] for h in leak}.values()), leak_val_rows=sum(r for r in {h[0]: h[2] for h in leak}.values()),
           leak_first_method=dict(by), leak_contents_list=sorted({h[0] for h in leak}), leak_by_source_kind=dict(collections.Counter(h[4] for h in leak)),
           bp_only_families=len(BPF - {h[3] for h in leak}), jabs_only_pairs_diagnostic=len(jabs_only),
           verdict='PASS' if not leak else 'FAIL')
json.dump(res, open(OUT + '/RESULT_cgt_phase1.json', 'w'), indent=1)
with open(OUT + '/cgt_phase1_hits.tsv', 'w') as fo:
    fo.write('content_sha256\ttrain_rows\tval_rows\tfamily\tsource_kind\tmethods\n')
    for h in hits: fo.write('%s\t%d\t%d\t%s\t%s\t%s\n' % (h[0], h[1], h[2], h[3], h[4], json.dumps(h[5], sort_keys=True)))
log(json.dumps(res, indent=1))
