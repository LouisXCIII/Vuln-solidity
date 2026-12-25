"""cgt_closed_removal.py (2026-12-21, roadmap fd588f2 Phase 1, user-approved) - remove CGT and its clones from release_weak_v1 train/val so
CGT stays a clean certification source.

Reference: the 2,829-family CGT anchor set (cloud a3f3635, pick_by_class/tiered_corpus_v1/CGT_holdout_anchor_set.jsonl; source =
external_benchmarks/cgt/source/<fp_sol>.sol). Boilerplate guard: only functions with >= 40 tokens, and a reference function whose exact
token hash occurs in >= 5 distinct CGT anchor files (SafeMath / Ownable / ERC20 library code) is never used for matching (a naive join
chains files through boilerplate into one giant component).
A content (family = file content) is flagged when (a) a row's prov names cgt, (b) its whitespace-normalised text equals a CGT anchor file,
or (c) any non-boilerplate function has token-4-gram Jaccard >= 0.5 with a CGT function (MinHash 126 perms, LSH 42 x 3, then exact).
Direct match only (no transitive closure through train). All rows of a flagged content are dropped.
Sources: u9 corpus rows from unified_corpus_v9/shards_d264; ctu_aec / ctu_aec_ms rows via topup MAP (sha16 of the source); other
enrich rows are counted as unresolved (their prov is still checked).
  python3 -I pick_by_class/release_weak_v1/cgt_closed_removal.py            # dry run -> CGT_CLOSED_REPORT.json, DROP_cgt_closed.tsv
  python3 -I pick_by_class/release_weak_v1/cgt_closed_removal.py --apply    # drop the flagged contents (backup first)
"""
import os, re, sys, json, gzip, glob, tarfile, hashlib, collections
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__)); D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D + '/pick_by_class/formal_check_mutation_v2'); import check_external_pool as CP
BP = CP.BP
ANCH = D + '/pick_by_class/tiered_corpus_v1/CGT_holdout_anchor_set.jsonl'; CGT = D + '/external_benchmarks/cgt/source/'
MINTOK, DFMAX, JMIN = 40, 5, 0.5
P = (1 << 61) - 1; NP, B, RW = 126, 42, 3
rng = np.random.default_rng(20261216); A = rng.integers(1, P, NP, dtype=np.uint64); C = rng.integers(0, P, NP, dtype=np.uint64)
TOK = re.compile(r'[A-Za-z_]\w*|\d+|==|!=|<=|>=|&&|\|\||[{}()\[\];=<>+\-*/%!.,]')     # = neardup_mutants_vs_eval.py
def toks(code): return TOK.findall(re.sub(r'//[^\n]*|/\*.*?\*/', ' ', code, flags=re.S))
def sh(t): return {int.from_bytes(hashlib.blake2b(' '.join(t[i:i + 4]).encode(), digest_size=7).digest(), 'big') for i in range(max(0, len(t) - 3))}
def mh(s):
    x = np.fromiter(s, dtype=np.uint64, count=len(s)); return ((A[:, None] * x[None, :] + C[:, None]) % P).min(1)
def wsnorm(s): return hashlib.md5(re.sub(r'\s+', '', re.sub(r'//[^\n]*|/\*.*?\*/', '', s, flags=re.S)).encode('utf-8', 'surrogateescape')).hexdigest()
def fns(src):
    try: return [BP.func_text(src, f) for f in BP.functions(src)]
    except Exception: return []
def log(*a): print(*a, flush=True)


def build_ref():
    anchors = [json.loads(l) for l in open(ANCH)]; per = []; df = collections.Counter(); filen = {}; missing = 0
    for a in anchors:
        p = CGT + a['fp_sol'] + '.sol'
        if not os.path.exists(p): missing += 1; continue
        src = CP.rd(p); filen[wsnorm(src)] = a['family']; seen = set()
        for code in fns(src):
            t = toks(code)
            if len(t) < MINTOK: continue
            k = hashlib.sha1(' '.join(t).encode()).digest()
            if k not in seen: seen.add(k); df[k] += 1
            per.append((a['family'], k, sh(t)))
    ref = [(fam, s) for fam, k, s in per if df[k] < DFMAX]
    idx = collections.defaultdict(list)
    for i, (_, s) in enumerate(ref):
        if len(s) < 4: continue
        m = mh(s)
        for b in range(B): idx[(b, m[b * RW:(b + 1) * RW].tobytes())].append(i)
    global FAMN
    FAMN = collections.Counter(fam for fam, _ in ref)
    log('anchors', len(anchors), 'missing source', missing, 'ref fns >= %d tok' % MINTOK, len(per), 'boilerplate dropped (df >= %d)' % DFMAX,
        len(per) - len(ref), 'kept', len(ref))
    return ref, idx, filen, dict(anchors=len(anchors), missing_source=missing, ref_functions=len(per), boilerplate_dropped=len(per) - len(ref))


def match(src, ref, idx, filen):
    """-> {cgt_family: [n distinct reference functions of that family matched at J >= JMIN, best J]}; file equality -> [-1, 1.0]."""
    hit = collections.defaultdict(set); best = collections.Counter()
    if wsnorm(src) in filen: hit[filen[wsnorm(src)]].add(-1); best[filen[wsnorm(src)]] = 1.0
    for code in fns(src):
        t = toks(code)
        if len(t) < MINTOK: continue
        s = sh(t)
        if len(s) < 4: continue
        m = mh(s)
        for i in {i for b in range(B) for i in idx.get((b, m[b * RW:(b + 1) * RW].tobytes()), [])}:
            j = len(s & ref[i][1]) / max(1, len(s | ref[i][1]))
            if j >= JMIN:
                hit[ref[i][0]].add(i); best[ref[i][0]] = max(best[ref[i][0]], round(j, 3))
    return {f: [(-1 if -1 in v else len(v)), best[f]] for f, v in hit.items()}


def main():
    apply = '--apply' in sys.argv
    ref, idx, filen, rep = build_ref()
    cont = collections.defaultdict(lambda: dict(rows=collections.Counter(), cgt_prov=False, fname=None))
    for sp in ('train', 'val'):
        for l in gzip.open(os.path.join(HERE, sp + '.jsonl.gz'), 'rt'):
            r = json.loads(l); c = cont[r['content_sha256']]; c['rows'][sp] += 1; c['fname'] = r['file_name']
            if 'cgt' in json.dumps(r.get('prov') or {}).lower(): c['cgt_prov'] = True
    log('contents', len(cont))
    paths = set()
    for mp in ('ctu_aec_MAP.tsv', 'ctu_aec_ms_MAP.tsv'):
        for l in open(os.path.join(HERE, 'topup', mp)).read().split('\n')[1:]:
            if l: paths.add(os.path.join(D, l.split('\t')[1]))
    s2p = {}
    for p in paths:
        try: s2p[hashlib.sha256(open(p, encoding='utf-8', errors='ignore').read().encode('utf-8', 'ignore')).hexdigest()[:16]] = p
        except OSError: pass
    byname = collections.defaultdict(list)
    for k, c in cont.items(): byname[c['fname']].append(k)
    flag, st = {}, collections.Counter()
    allm = {}
    def judge(k, src):
        mm = match(src, ref, idx, filen)
        if mm:
            allm[k] = mm; fam = max(mm, key=lambda f: mm[f][1])
            flag[k] = ('file_equal' if wsnorm(src) in filen else 'fn_jaccard', mm[fam][1], fam)
        st['checked'] += 1
    for shp in sorted(glob.glob(D + '/external_benchmarks/unified_corpus_v9/shards_d264/*.tar.xz')):
        with tarfile.open(shp, 'r:xz') as t:
            for m in t:
                b = m.name.rsplit('/', 1)[-1]
                if b not in byname: continue
                src = t.extractfile(m).read().decode('utf-8', 'surrogateescape')
                for k in byname.pop(b): judge(k, src)
        log(os.path.basename(shp), 'checked', st['checked'], 'flagged', len(flag))
    for b in list(byname):
        mm = re.match(r'enrich_([0-9a-f]{16})\.sol$', b or '')
        if mm and mm.group(1) in s2p:
            src = CP.rd(s2p[mm.group(1)])
            for k in byname.pop(b): judge(k, src)
    st['unresolved_contents'] = sum(len(v) for v in byname.values())
    for k, c in cont.items():
        if c['cgt_prov'] and k not in flag: flag[k] = ('cgt_prov', 1.0, 'cgt')
    lost = collections.Counter()
    for k in flag:
        for sp, n in cont[k]['rows'].items(): lost[sp] += n
    why = collections.Counter(v[0] for v in flag.values())
    rep.update(contents=len(cont), checked=st['checked'], unresolved_contents=st['unresolved_contents'], flagged_contents=len(flag),
               flagged_by=dict(why), rows_lost=dict(lost), rows_total={sp: sum(c['rows'][sp] for c in cont.values()) for sp in ('train', 'val')},
               jaccard_min=JMIN, min_tokens=MINTOK, boilerplate_df=DFMAX, applied=apply)
    with gzip.open(os.path.join(HERE, 'CGT_MATCHES.jsonl.gz'), 'wt') as fo:     # every content -> all matched CGT families (per-family decision)
        for k, mm in allm.items(): fo.write(json.dumps(dict(content_sha256=k, file_name=cont[k]['fname'], train_rows=cont[k]['rows']['train'],
                                                             val_rows=cont[k]['rows']['val'], cgt_prov=cont[k]['cgt_prov'], families=mm)) + '\n')
    with open(os.path.join(HERE, 'DROP_cgt_closed.tsv'), 'w') as fo:
        fo.write('content_sha256\tfile_name\treason\tjaccard\tcgt_family\ttrain_rows\tval_rows\n')
        for k, (how, j, fam) in sorted(flag.items()):
            fo.write('%s\t%s\t%s\t%s\t%s\t%d\t%d\n' % (k, cont[k]['fname'], how, j, fam, cont[k]['rows']['train'], cont[k]['rows']['val']))
    if apply:
        for sp in ('train', 'val'):
            p = os.path.join(HERE, sp + '.jsonl.gz'); kept = 0
            with gzip.open(p + '.tmp', 'wt') as fo:
                for l in gzip.open(p, 'rt'):
                    if json.loads(l)['content_sha256'] in flag: continue
                    fo.write(l); kept += 1
            os.replace(p + '.tmp', p); rep['rows_kept_' + sp] = kept
        Cn = json.load(open(os.path.join(HERE, 'COUNTS.json'))); Cn['cgt_closed_removal_2026_12_21'] = rep
        json.dump(Cn, open(os.path.join(HERE, 'COUNTS.json'), 'w'), indent=1)
    json.dump(dict(FAMN), open(os.path.join(HERE, 'CGT_FAMILY_NFN.json'), 'w'))
    json.dump(rep, open(os.path.join(HERE, 'CGT_CLOSED_REPORT.json'), 'w'), indent=1); log(json.dumps(rep, indent=1))


if __name__ == '__main__':
    main()
