"""Compile batch: REAL program-dependence edges for the U1 contest files (replaces the stub consecutive-line 'cfg' graph that
every QAQ^T-CF / tokenizer run has used for u1 rows; see slice_graph_v9.stub_edges and DATASET_DEVELOPMENT_REPORT §8-9).

Per file (normalized content text = u1/contents.jsonl.gz, the SAME coordinates as qaqcf `sl`, manifest ls/le, T2 slice_lines):
  AST   : v11 order (v11_repro.ast_of: full compile -> fallback -> parse-only). Files with `import` cannot compile standalone,
          so they go straight to the parse-only AST (solc --standard-json stopAfter=parsing); ast_mode is recorded per file.
          parse-only AST has no type info; PDGBuilder is name-based, so data/control/cfg are unaffected; unresolved external
          callees simply get no call edge.
  Edges : for every FunctionDefinition with a body, solidity_pdg_slicer.PDGBuilder (the pipeline's own builder):
            data / control  = pdg.edges (statement last-def -> use; Cytron control dependence), mapped node -> source line
            cfg             = pdg.cfg_succ (the real CFG, incl. loops/branches), EXIT dropped
            call            = call-site statement line -> callee FunctionDefinition line (same file, name match; this./super.)
            callee_return   = callee Return-statement line (or its last statement) -> call-site line
            modifier        = function definition line -> ModifierDefinition line, per ModifierInvocation
          Kinds = model_graph_bilinear.EDGE_KINDS exactly; lines are SOURCE lines of the normalized content.
  Output: u1/pdg/edges.jsonl.gz, one record per sha: {sha, ast_mode, solc_version, has_import, n_functions, n_modifiers,
          functions: [[name, ls, le], ...], edges: [[s, d, kind], ...], kinds: {kind: n}, secs} or {sha, fail}.
          Resumable (existing shas skipped). META u1/pdg/edges_META.json: counts, kinds, ast_mode, failures, sha256.
  Join  : slice_graph_v9.parse_slice_graph({'edges': rec['edges'], 'line_order': sorted(sl)}, sl) -> SliceGraph(stub=False);
          edges outside the slice are dropped there (counted in .dropped). `attach()` below does exactly this.
No label is read. Nothing from the contracts is executed. CPU only.
Run : NPROC=8 /home/lvnhuong/anaconda3/bin/python3 -I u1/build_pdg_edges.py --set units          (1,804 files)
      ... --set all (every content a U1 unit points to) | --shas FILE | --limit N (smoke) | --check N (join check on qaqcf units)"""
import os, sys, gzip, json, time, signal, hashlib, argparse, collections, bisect
H = os.path.dirname(os.path.abspath(__file__)); D = os.path.dirname(H); sys.path.insert(0, D); sys.path.insert(0, D + '/e3_qaq'); os.chdir(D)
from concurrent.futures import ProcessPoolExecutor
OUT = 'u1/pdg/edges.jsonl.gz'; META = 'u1/pdg/edges_META.json'
KINDS = ('data', 'control', 'cfg', 'call', 'callee_return', 'modifier')
_W = {}
def _init():
    if _W: return
    import logging; logging.disable(logging.CRITICAL)
    import v11_repro as V                                   # pins the v11 env flags BEFORE the pipeline modules load
    import secondAnalyzer as SA, solidity_pdg_slicer as PS, solidity_cfg_dfg_builder as CB
    from label_unified_v9 import blank_comments_keep_bytes
    _W.update(V=V, SA=SA, PS=PS, CB=CB, blank=blank_comments_keep_bytes, installed=sorted(SA._fixv3_installed(), key=SA._fixv3_vt))
def _parse_only_newest(src):
    """Fallback after SA._fixv3_parse_only_ast (which tries 0.8.19 / 0.7.6 / 0.4.x): newest installed 0.8.x, stopAfter=parsing."""
    import subprocess, json as J
    SA = _W['SA']; v8 = [v for v in _W['installed'] if v.startswith('0.8.')]
    if not v8: return None, None
    v = v8[-1]; exe = SA._fixv3_solc_executable(v)
    if not exe: return None, None
    inp = {'language': 'Solidity', 'sources': {'<stdin>': {'content': SA._fixv3_wildcard_pragmas(src)}},
           'settings': {'stopAfter': 'parsing', 'outputSelection': {'*': {'': ['ast']}}}}
    try:
        p = subprocess.run([exe, '--standard-json'], input=J.dumps(inp), capture_output=True, text=True, timeout=120); o = J.loads(p.stdout)
    except Exception: return None, None
    if any(e.get('severity') == 'error' for e in o.get('errors', [])): return None, None
    return o.get('sources', {}).get('<stdin>', {}).get('ast'), v
def get_ast(content, has_import):
    V, SA = _W['V'], _W['SA']
    if not has_import:
        try:
            comp, ver = SA.compile_with_correct_solidity_version(content)
            if comp:
                e = next(iter(comp.values()))
                if e.get('ast'): return e['ast'], ('parse_only' if e.get('parse_only') else 'full'), ver
        except Exception: pass
    try:
        r = SA._fixv3_parse_only_ast(content)
        if r:
            a = next(iter(r[0].values())).get('ast')
            if a: return a, 'parse_only', r[1]
    except Exception: pass
    a, v = _parse_only_newest(content)
    return (a, 'parse_only', v) if a else (None, None, None)
def walk(n):
    if isinstance(n, dict):
        yield n
        for v in n.values(): yield from walk(v)
    elif isinstance(n, list):
        for v in n: yield from walk(v)
def line_offsets(code):
    offs = [0]
    for ln in code.split('\n')[:-1]: offs.append(offs[-1] + len(ln.encode('utf-8')) + 1)
    return offs
def fn_name(n, CB):
    nm = CB.get_attr(n, 'name')
    if nm: return nm
    k = CB.get_attr(n, 'kind') or ('constructor' if CB.get_attr(n, 'isConstructor') else None)
    return k or 'fallback'
def callee_names(stmt_ast, CB):
    """Names of functions called inside one statement AST: f(..), this.f(..), super.f(..) (both AST formats)."""
    out = set()
    for n in walk(stmt_ast):
        if CB.get_type(n) != 'FunctionCall': continue
        ex = n.get('expression') if 'expression' in n else (CB.get_children(n)[0] if CB.get_children(n) else None)
        if not isinstance(ex, dict): continue
        t = CB.get_type(ex)
        if t == 'Identifier': out.add(CB.get_attr(ex, 'name') or CB.get_attr(ex, 'value'))
        elif t == 'MemberAccess':
            base = ex.get('expression') if 'expression' in ex else (CB.get_children(ex)[0] if CB.get_children(ex) else None)
            if isinstance(base, dict) and CB.get_type(base) == 'Identifier' and (CB.get_attr(base, 'name') or CB.get_attr(base, 'value')) in ('this', 'super'):
                out.add(CB.get_attr(ex, 'memberName') or CB.get_attr(ex, 'member_name'))
    out.discard(None); return out
def modifier_names(fn, CB):
    out = []
    for n in CB.get_children(fn):
        if CB.get_type(n) == 'ModifierInvocation':
            mn = n.get('modifierName') if 'modifierName' in n else (CB.get_children(n)[0] if CB.get_children(n) else None)
            nm = CB.get_attr(mn, 'name') if isinstance(mn, dict) else None
            if nm: out.append(nm)
    return out
def build_file(content):
    PS, CB, blank = _W['PS'], _W['CB'], _W['blank']
    has_import = any(l.lstrip().startswith('import') for l in content.split('\n'))
    ast, mode, ver = get_ast(content, has_import)
    if ast is None: return dict(fail='no_ast', has_import=has_import)
    code = blank(content); offs = line_offsets(code)
    fns, mods = [], {}
    for n in walk(ast):
        t = CB.get_type(n)
        if t == 'FunctionDefinition':
            has_body = (n.get('body') is not None) or CB.get_attr(n, 'implemented') or any(CB.get_type(c) == 'Block' for c in CB.get_children(n))
            if not has_body: continue
            ls = PS._src_start_line(n, offs); le = PS._src_end_line(n, offs)
            if ls: fns.append((fn_name(n, CB), int(ls), int(le or ls), n))
        elif t == 'ModifierDefinition':
            ls = PS._src_start_line(n, offs); nm = CB.get_attr(n, 'name')
            if ls and nm: mods.setdefault(nm, int(ls))
    fns.sort(key=lambda x: x[1])
    by_name = collections.defaultdict(list)
    for nm, ls, le, n in fns: by_name[nm].append(ls)
    E = set(); kinds = collections.Counter(); returns = {}; nfail = 0
    pdgs = []
    for nm, ls, le, n in fns:
        try: pdg = PS.PDGBuilder(n, code).build()
        except Exception: nfail += 1; continue
        pdgs.append((nm, ls, le, pdg))
        L = lambda nid: pdg.node_line.get(nid) if nid >= -1 else None
        for s, d, k in pdg.edges:
            a, b = L(s), L(d)
            if a and b and k in KINDS: E.add((a, b, k))
        for s, succ in pdg.cfg_succ.items():
            a = L(s)
            for d in succ:
                b = L(d)
                if a and b and a != b: E.add((a, b, 'cfg'))
        rl = [pdg.node_line[nid] for nid, an in pdg.node_ast.items() if nid >= 0 and CB.get_type(an) == 'Return' and nid in pdg.node_line]
        last = max((pdg.node_line[nid] for nid in pdg.node_ast if nid >= 0 and nid in pdg.node_line), default=None)
        returns[ls] = sorted(set(rl)) or ([last] if last else [])
    for nm, ls, le, pdg in pdgs:
        for nid, an in pdg.node_ast.items():
            if nid < 0 or nid not in pdg.node_line: continue
            site = pdg.node_line[nid]
            for cn in callee_names(an, CB):
                for cls_ in by_name.get(cn, []):
                    if cls_ == ls: continue                       # direct recursion: no self edge
                    E.add((site, cls_, 'call'))
                    for r in returns.get(cls_, []): E.add((r, site, 'callee_return'))
        for mn in modifier_names(next(n for x, y, z, n in fns if y == ls), CB):
            if mn in mods: E.add((ls, mods[mn], 'modifier'))
    for a, b, k in E: kinds[k] += 1
    return dict(ast_mode=mode, solc_version=ver, has_import=has_import, n_functions=len(fns), n_pdg_fail=nfail, n_modifiers=len(mods),
                functions=[[nm, ls, le] for nm, ls, le, _ in fns], edges=sorted([list(e) for e in E]), kinds=dict(kinds))
def _alarm(*a): raise TimeoutError('job timeout')
def work(job):
    sha, text, tmo = job; _init(); t0 = time.time()
    signal.signal(signal.SIGALRM, _alarm); signal.alarm(tmo)
    try: r = build_file(text)
    except TimeoutError: r = dict(fail='timeout')
    except Exception as e: r = dict(fail='ERR ' + type(e).__name__ + ' ' + str(e)[:80])
    finally: signal.alarm(0)
    r['sha'] = sha; r['secs'] = round(time.time() - t0, 2); return r
def attach(rec, slice_lines):
    """-> the dict slice_graph_v9.parse_slice_graph() expects for a real (non-stub) graph of one slice."""
    return {'edges': rec['edges'], 'line_order': sorted({int(x) for x in slice_lines})}
if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--set', default='units', choices=['units', 'all']); ap.add_argument('--shas')
    ap.add_argument('--limit', type=int, default=0); ap.add_argument('--timeout', type=int, default=300); ap.add_argument('--check', type=int, default=0)
    ap.add_argument('--out', default=OUT); a = ap.parse_args()
    units = [json.loads(l) for l in gzip.open('u1/U1_MANIFEST.jsonl.gz', 'rt')]
    if a.shas: need = set(open(a.shas).read().split())
    elif a.set == 'units': need = {u['content'] for u in units if u['tier'] in ('human_judged', 'silver_clean')}
    else: need = {u['content'] for u in units}
    if a.check:
        import random; import slice_graph_v9 as SG
        recs = {r['sha']: r for r in map(json.loads, gzip.open(a.out, 'rt')) if 'edges' in r}
        byuid = {u['uid']: u for u in units}
        Q = [json.loads(l) for l in gzip.open('u1/qaqcf/train.jsonl.gz', 'rt')]
        Q = [q for q in Q if q['kind'] == 'unit' and q.get('sl') and byuid[q['uid']]['content'] in recs]
        random.seed(0); S = random.sample(Q, min(a.check, len(Q))); kept = collections.Counter(); stub = 0; tot_in = 0; tot_kept = 0
        for q in S:
            g = SG.parse_slice_graph(attach(recs[byuid[q['uid']]['content']], q['sl']), q['sl'])
            stub += g.stub; tot_kept += len(g.edges); tot_in += len(g.edges) + g.dropped
            for _, _, k in g.edges: kept[k] += 1
        print(json.dumps(dict(check_units=len(S), units_with_record=len(Q), stub_graphs=stub, edges_inside_slices=tot_kept,
                              file_edges_seen=tot_in, kinds_inside=dict(kept), mean_edges_per_slice=round(tot_kept / max(1, len(S)), 1)), indent=1)); sys.exit()
    done = set()
    if os.path.exists(a.out):
        for l in gzip.open(a.out, 'rt'):
            try: done.add(json.loads(l)['sha'])
            except Exception: pass
    jobs = [(r['sha'], r['text'], a.timeout) for r in map(json.loads, gzip.open('u1/contents.jsonl.gz', 'rt')) if r['sha'] in need and r['sha'] not in done]
    if a.limit: jobs = jobs[:a.limit]
    print('need', len(need), 'done', len(done), 'todo', len(jobs), flush=True)
    st = collections.Counter(); t0 = time.time(); n = 0
    with ProcessPoolExecutor(int(os.environ.get('NPROC', 8))) as P, gzip.open(a.out, 'at') as fo:
        for r in P.map(work, jobs, chunksize=1):
            fo.write(json.dumps(r) + '\n'); fo.flush(); n += 1
            st['fail:' + r['fail'].split(' ')[0] if 'fail' in r else 'ok:' + r['ast_mode']] += 1
            if n % 50 == 0 or n == len(jobs): print('done %d/%d %s %.1f min' % (n, len(jobs), dict(st), (time.time() - t0) / 60), flush=True)
    # META over the whole file
    kinds = collections.Counter(); modes = collections.Counter(); fails = collections.Counter(); nf = 0; nrec = 0; secs = []
    for l in gzip.open(a.out, 'rt'):
        r = json.loads(l); nrec += 1; secs.append(r.get('secs', 0))
        if 'fail' in r: fails[r['fail'].split(' ')[0]] += 1; continue
        modes[r['ast_mode']] += 1; nf += r['n_functions']; kinds.update(r['kinds'])
    meta = dict(records=nrec, ok=sum(modes.values()), ast_mode=dict(modes), fails=dict(fails), functions=nf, edge_kinds=dict(kinds),
                secs_p50=float(sorted(secs)[len(secs) // 2]) if secs else None, secs_max=max(secs) if secs else None,
                sha256=hashlib.sha256(open(a.out, 'rb').read()).hexdigest(), script_sha256=hashlib.sha256(open(__file__, 'rb').read()).hexdigest())
    json.dump(meta, open(META, 'w'), indent=1); print(json.dumps(meta, indent=1))
