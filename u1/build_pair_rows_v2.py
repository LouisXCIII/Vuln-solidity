"""H3 data: for every pairs_v2 function pair with full before/after files in pair_contract.jsonl.gz, slice the vulnerable function
(before) and the fixed function (after) with the frozen v11 FN_ENTRY recipe, and build the real PDG edge record of each normalized
file (build_pdg_edges.build_file) so pair training can use real graphs. AST = build_pdg_edges.get_ast (parse-only when imports),
seeded into v11_repro._ast_cache so slice_at reuses it. Output u1/pairs_v2/pair_rows_v2.jsonl.gz (one row per pair) + _META.json."""
import os, sys, gzip, json, time, collections, hashlib
H = os.path.dirname(os.path.abspath(__file__)); D = os.path.dirname(H); sys.path.insert(0, D); sys.path.insert(0, D + '/e3_qaq'); sys.path.insert(0, H)
from concurrent.futures import ProcessPoolExecutor
def locate(content, fn_lines, fn_text):
    """Which same-name occurrence is the pair's function: nearest to the line whose text equals the first line of the
    (v11-normalized) fn snippet. Unique name -> 0. None if ambiguous and no text match within 2 lines."""
    import v11_repro as V
    if len(fn_lines) == 1: return 0
    first = V.normalize(fn_text).split('\n')[0].strip()
    L = content.split('\n'); hits = [i + 1 for i, l in enumerate(L) if l.strip() == first]
    best = [(min(abs(h - ln) for h in hits), i) for i, ln in enumerate(fn_lines)] if hits else []
    return min(best)[1] if best and min(best)[0] <= 2 else None
def changed_lines(a_text, b_text):
    """Lines of a (v11-normalized, stripped) that are not 'equal' in an ordered difflib alignment against b."""
    import v11_repro as V, difflib
    A = [l.strip() for l in V.normalize(a_text).split('\n') if l.strip()]; Bl = [l.strip() for l in V.normalize(b_text).split('\n') if l.strip()]
    out = set()
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, A, Bl, autojunk=False).get_opcodes():
        if tag != 'equal': out.update(A[i1:i2])
    return out
def diff_in_slice(content, sl, changed):
    L = content.split('\n'); return any(L[int(x) - 1].strip() in changed for x in (sl or []) if 0 < int(x) <= len(L))
def prep(text):
    import v11_repro as V, build_pdg_edges as B
    B._init(); content = V.normalize(text); sha = V.content_sha(content)
    has_import = any(l.lstrip().startswith('import') for l in content.split('\n'))
    ast, mode, ver = B.get_ast(content, has_import)
    if ast is None: return None
    V._ast_cache[sha] = ast
    try: rec = B.build_file(content)
    except Exception as e: rec = dict(fail='ERR ' + str(e)[:60])
    return dict(content=content, sha=sha, ast=ast, mode=mode, rec=rec)
def slice_side(P, fn, nth):
    import qaq_slices as Q, v11_repro as V
    lines = [ln for n, ln in Q.functions(P['content'], P['ast']) if n == fn]
    if nth is None or nth >= len(lines): return None, 'fn_not_found(%d/%d)' % (nth if nth is not None else -1, len(lines)), lines
    t, sl, meth = V.slice_at(P['content'], fn, lines[nth], 'FunctionEntry')
    if not t: return None, meth, lines
    return dict(indices=V.encode(t), sl=sl, method=meth, line=lines[nth], nchar=len(t)), meth, lines
def work(job):
    fp, pairs = job          # one file pair, its function pairs
    import qaq_slices as Q
    out = []
    try:
        B_, A_ = prep(fp['before_file']), prep(fp['after_file'])
    except Exception as e:
        return [dict(pid=p['pid'], fail='ERR prep ' + str(e)[:60]) for p in pairs]
    if B_ is None or A_ is None: return [dict(pid=p['pid'], fail='no_ast_%s' % ('before' if B_ is None else 'after')) for p in pairs]
    for p in pairs:
        try:
            same_v = [ln for n, ln in Q.functions(B_['content'], B_['ast']) if n == p['fn']]; same_f = [ln for n, ln in Q.functions(A_['content'], A_['ast']) if n == p['fn']]
            nv = locate(B_['content'], same_v, p['before_fn']); nf = locate(A_['content'], same_f, p['after_fn'])
            if nf is None and nv is not None and nv < len(same_f): nf = nv
            v, w1, _ = slice_side(B_, p['fn'], nv); f, w2, _ = slice_side(A_, p['fn'], nf)
            if not v or not f: out.append(dict(pid=p['pid'], fail='%s/%s' % (w1, w2))); continue
            ch_v = changed_lines(p['before_fn'], p['after_fn']); ch_f = changed_lines(p['after_fn'], p['before_fn'])
            dis = dict(diff_in_slice_v=diff_in_slice(B_['content'], v['sl'], ch_v), diff_in_slice_f=diff_in_slice(A_['content'], f['sl'], ch_f), n_changed_v=len(ch_v), n_changed_f=len(ch_f))
            out.append(dict(pid=p['pid'], file_pair_id=p['file_pair_id'], split=p['split'], family=p['family'], kind=p['kind'], source=p['source'],
                            dlen_rel=p['dlen_rel'], ntok_before=p['ntok_before'], fn=p['fn'], ast_mode=[B_['mode'], A_['mode']], **dis,
                            iv=v['indices'], slv=v['sl'], if_=f['indices'], slf=f['sl'], method=[v['method'], f['method']],
                            sha_v=B_['sha'], sha_f=A_['sha'],
                            edges_v=(B_['rec'].get('edges') if 'edges' in B_['rec'] else None), edges_f=(A_['rec'].get('edges') if 'edges' in A_['rec'] else None)))
        except Exception as e: out.append(dict(pid=p['pid'], fail='ERR ' + str(e)[:60]))
    return out
if __name__ == '__main__':
    os.chdir(D)
    PC = {}
    for l in gzip.open('u1/pairs_v2/pair_contract.jsonl.gz', 'rt'):
        r = json.loads(l); PC[r['file_pair_id']] = r
    P = [json.loads(l) for l in gzip.open('u1/pairs_v2/pairs_v2.jsonl.gz', 'rt')]
    byf = collections.defaultdict(list)
    for p in P:
        if p['file_pair_id'] in PC: byf[p['file_pair_id']].append(p)
    jobs = [(PC[k], v) for k, v in byf.items()]
    lim = int(os.environ.get('LIMIT', 0)); jobs = jobs[:lim] if lim else jobs
    print('file pairs', len(jobs), 'fn pairs', sum(len(v) for _, v in jobs), 'uncovered', sum(p['file_pair_id'] not in PC for p in P), flush=True)
    st = collections.Counter(); t0 = time.time(); n = 0
    out = os.environ.get('OUT', 'u1/pairs_v2/pair_rows_v2.jsonl.gz')
    with ProcessPoolExecutor(int(os.environ.get('NPROC', 3))) as ex, gzip.open(out, 'wt') as f:
        for res in ex.map(work, jobs, chunksize=2):
            for r in res:
                f.write(json.dumps(r) + '\n'); st['fail:' + r['fail'].split('(')[0] if 'fail' in r else 'ok:%s:%s' % (r['split'], r['kind'])] += 1
            n += 1
            if n % 100 == 0: print(n, len(jobs), int(time.time() - t0), 's', dict(st), flush=True)
    meta = dict(n_file_pairs=len(jobs), status=dict(st), secs=int(time.time() - t0), out=out, sha256=hashlib.sha256(open(out, 'rb').read()).hexdigest())
    json.dump(meta, open(out.replace('.jsonl.gz', '_META.json'), 'w'), indent=1); print('done', json.dumps(meta), flush=True)
