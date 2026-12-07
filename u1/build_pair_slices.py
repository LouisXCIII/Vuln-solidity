"""T4 rows: for each L2 pair (gold or single-function fix), slice the vulnerable function in the BEFORE file and the fixed
function in the AFTER file with the frozen input fn (FN_ENTRY, v11 recipe). Output u1/T4_pair_rows.jsonl.gz."""
import os, sys, json, gzip, glob, re, collections, hashlib
H = os.path.dirname(os.path.abspath(__file__)); D = os.path.dirname(H); sys.path.insert(0, D); sys.path.insert(0, D + '/e3_qaq')
from concurrent.futures import ProcessPoolExecutor
def nt(s): return re.sub(r'[^a-z0-9]+', ' ', re.sub(r'^#\s*issue\s+[hm]-\d+:\s*', '', s.lower())).strip()
def slice_fn(text, fn, nth):
    import qaq_slices as Q, v11_repro as V
    content = V.normalize(text)
    try: ast = V.ast_of(content)
    except Exception: ast = None
    if ast is None:
        try:
            r = V.SA._fixv3_parse_only_ast(content); a = next(iter(r[0].values()))['ast'] if r else None; ast = a if a and 'nodeType' in a else None
        except Exception: ast = None
    if ast is None: return None, 'no_ast'
    lines = [ln for n, ln in Q.functions(content, ast) if n == fn]
    if nth >= len(lines): return None, 'fn_not_found'
    t, sl, meth = V.slice_at(content, fn, lines[nth], 'FunctionEntry')
    return (dict(indices=V.encode(t), slice_lines=sl, method=meth, nchar=len(t)) if t else None), meth
def work(job):
    p, before, after = job
    try:
        v, why1 = slice_fn(before, p['fn'], p['nth']); f, why2 = slice_fn(after, p['fn'], p['nth'])
    except Exception as e: return dict(pid=p['pid'], fail='ERR ' + str(e)[:60])
    if not v or not f: return dict(pid=p['pid'], fail='%s/%s' % (why1, why2))
    return dict(pid=p['pid'], tier=p['tier'], family=p['family'], vuln=v, fixed=f)
if __name__ == '__main__':
    os.chdir(D)
    cited = collections.defaultdict(list)
    for d in glob.glob('external_benchmarks/raw_downloads/audit_contests/sherlock/*@*'):
        c = d.split('/')[-1].split('@')[0]
        for x in json.load(open(d + '/labels.json')): cited[(c, nt(x.get('title') or '')[:80])].append((os.path.basename(x.get('file') or ''), x.get('function')))
    P = [json.loads(l) for l in open('u1/L2_pairs.jsonl')]
    iss = collections.defaultdict(list)
    for p in P: iss[p['contest'] + p['title']].append(p)
    full = {}
    for fp in glob.glob('pairs_full/*.json'):
        j = json.load(open(fp))
        for x in j['files']:
            if x.get('before') and x.get('after'): full[(j['contest'], j['title'][:200], x['filename'])] = (x['before'], x['after'])
    jobs = []
    for k, v in iss.items():
        for p in v:
            c = p['contest'].replace('-judging', ''); fs = {(b, f) for b, f in cited.get((c, nt(p['title'])[:80]), []) if f}
            gold = (os.path.basename(p['file']), p['fn']) in fs
            if not gold and len(v) != 1: continue
            src = full.get((p['contest'], p['title'], p['file']))
            if not src: continue
            same = sorted([q for q in v if q['file'] == p['file'] and q['fn'] == p['fn']], key=lambda q: q['vuln_lines'][0])
            fam = re.sub(r'-(judging|v\d+|\d+)$', '', re.sub(r'^\d{4}-\d{2}(-\d{2})?-', '', c.lower()))
            jobs.append((dict(pid=p['pid'], fn=p['fn'], nth=[q['pid'] for q in same].index(p['pid']), tier='pair_gold' if gold else 'pair_single', family=fam), src[0], src[1]))
    print('jobs', len(jobs), collections.Counter(j[0]['tier'] for j in jobs), flush=True)
    st = collections.Counter()
    with ProcessPoolExecutor(3) as P, gzip.open('u1/T4_pair_rows.jsonl.gz', 'wt') as f:
        for r in P.map(work, jobs, chunksize=4):
            f.write(json.dumps(r) + '\n'); st['fail:' + r['fail'] if 'fail' in r else 'ok:' + r['tier']] += 1
    print(dict(st))
