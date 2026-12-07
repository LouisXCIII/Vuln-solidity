#!/usr/bin/env python3
"""build_trainset_slices.py - run the project pipeline on the FULL source files behind pick_by_class release_v1 trainset rows and attach the rows'
function-level labels to the resulting units. Data preparation only.
Units per distinct file (content sha1), computed once:
  analyzer : UltimateVulnerabilityAnalyzer anchors (v9 flags) -> v11_repro.slice_at PDG slices (PIPELINE_FIX_V3)   [copied from u1/slice_pairs_v1/build_slice_pairs.analyze]
  fn_entry : v11 FN_ENTRY slices via e3_qaq/qaq_slices.functions on normalize(raw), lines mapped back to the original file   [copied from analyze_fe]
  decl     : one DECLARATION-WINDOW unit per contract (header/inheritance line, state vars, events/errors, structs/enums, using-for, modifiers)
             (PREREG_SLICE_DRAFT 7a.3), built from the same normalized-content AST as fn_entry, lines mapped back to the original file.
Labels: a unit gets row r's label when its slice lines intersect r's span [ls, le] in that file. role pos -> POS(cls); neg_after_fix/neg_verified -> NEG(cls);
hardneg_otherlogic -> HARDNEG (NEG for every CL10 head). Units touching no labelled function -> UNL (labels = []).
Full file text is resolved with pick_by_class/build_pick_v1.py's own src_* loaders (imported read-only, `add` monkeypatched).
Run (from dataset/):
  (ulimit -v 12000000; PYTHONHASHSEED=0 /home/lvnhuong/anaconda3/bin/python3 -I pick_by_class/slices_v1/build_trainset_slices.py --stage resolve)
  (ulimit -v 12000000; PYTHONHASHSEED=0 /home/lvnhuong/anaconda3/bin/python3 -I pick_by_class/slices_v1/build_trainset_slices.py --stage run [--sample 30] [--workers 6])
Writes only under pick_by_class/slices_v1/.

slices_v2 (2026-12-07): copy of slices_v1/build_trainset_slices.py run with PIPELINE_FIX_V3=1 PIPELINE_FIX_V4=1. Reuses slices_v1/_work resolved.jsonl.gz +
files.jsonl.gz (no re-resolve), replays slices_v1/compile_fix_v1.jsonl via compile_fix_v2.py (minus string_slash_escape_x2f), marks units carrying a label
of a row in exclusions_v1_1.tsv with excluded_v1_1=true. Same labelling rules. Writes only under pick_by_class/slices_v2/."""
import os, sys, re, json, gzip, time, signal, hashlib, random, argparse, bisect, collections, multiprocessing as mp
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
PB = D + '/pick_by_class'
OUT = PB + '/slices_v2'; WORK = OUT + '/_work'; WORK_V1 = PB + '/slices_v1/_work'
TRAINSET = PB + '/release_v1_2026-12-07/trainset_v1.jsonl.gz'; TRAINSET_MD5 = '294a37e5a75c'
EXCL = PB + '/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv'; EXCL_SHA256 = '9b0209f9'
RESOLVED = WORK_V1 + '/resolved.jsonl.gz'; FILES = WORK_V1 + '/files.jsonl.gz'; CACHE = WORK + '/raw_cache.jsonl'   # v2: reuse v1 resolved texts
EXCL11 = PB + '/exclusions_v1_1.tsv'; EXCL11_SHA256 = '64792a10'
assert os.environ.get('PIPELINE_FIX_V4') == '1' and os.environ.get('PIPELINE_FIX_V3') == '1', 'export PIPELINE_FIX_V3=1 PIPELINE_FIX_V4=1'
ANALYZER_FLAGS = dict(ANALYZER_RULES_V4='1', RULES_REEN_V2='1', RULES_REEN_V2_BTIER='none', RULES_TOD_V2='1', RULES_ACC_V2='1',
                      EMIT_SAFE_ANCHORS='0', REEN_P4_FIX='1', TOD_T401='1', TOD_G4_COLS='1', AST_OK_COL='1', RULES_DOS_V2='1',
                      SOLC_BIN_DIR='/home/deployer/Desktop/projectAI/tools/solc_env/solc_bin', CUDA_VISIBLE_DEVICES='')
T_AN, T_AST, T_SL, T_FE = 60, 20, 60, 120
CL10 = ['Reentrancy', 'UncheckedCall', 'UnusedReturn', 'IntegerOU', 'Timestamp', 'TOD', 'AccessControl', 'CallToUnknown', 'DoS', 'DoSGas']
SEED = 20261207

# ============================================================ stage 1: resolve full file text with the builder's own loaders
def stage_resolve():
    md5 = hashlib.md5(open(TRAINSET, 'rb').read()).hexdigest(); assert md5.startswith(TRAINSET_MD5), 'trainset md5 mismatch ' + md5
    rows = [json.loads(l) for l in gzip.open(TRAINSET, 'rt')]
    sys.path.insert(0, PB); os.chdir(D)
    import build_pick_v1 as M
    want = {M.exact_hash(r['code']) for r in rows}
    cand = collections.defaultdict(list); texts = {}
    def add(source, tier, cls, label, code, family, *, status, file='', func='', ls=0, le=0, ge08=None, pair=None, ref='', extra=None, ctx=None):
        if not code or not ctx: return
        h = M.exact_hash(code)
        if h not in want: return
        t = ctx[0]; s = hashlib.sha1(t.encode('utf-8', 'surrogateescape')).hexdigest()
        texts[s] = t; cand[h].append(dict(source=source, file=file, ls=ls, le=le, func=func, sha=s, cls=cls, label=label))
    M.add = add
    for fn in (M.src_pairs, M.src_audit, M.src_dappscan, M.src_forge, M.src_cve, M.src_erebus, M.src_dhl, M.src_solodit, M.src_cgt, M.src_ase25):
        t0 = time.time(); fn(); print(fn.__name__, 'cand_hashes', len(cand), '%.0fs' % (time.time() - t0), flush=True)
    res, st = [], collections.Counter()
    for r in rows:
        h = M.exact_hash(r['code']); cs = cand.get(h, [])
        def span(c): return '\n'.join(texts[c['sha']].split('\n')[r['ls'] - 1:r['le']])
        ok = [c for c in cs if c['source'] == r['source'] and c['file'] == r['file'] and c['ls'] == r['ls'] and c['le'] == r['le'] and span(c) == r['code']]
        how = 'exact_meta_span'
        if not ok: ok = [c for c in cs if span(c) == r['code']]; how = 'span_only'
        if not ok: ok = [c for c in cs if M.exact_hash(span(c)) == h]; how = 'span_hash'
        if not ok:
            st['unresolved/' + r['source'] + ('/no_candidate' if not cs else '/span_mismatch')] += 1
            res.append(dict(id=r['id'], sha=None, how='unresolved_' + ('no_candidate' if not cs else 'span_mismatch'))); continue
        shas = sorted({c['sha'] for c in ok})
        st['resolved/' + r['source'] + '/' + how] += 1
        if len(shas) > 1: st['multi_file_candidates'] += 1
        res.append(dict(id=r['id'], sha=shas[0], how=how, n_files=len(shas)))
    os.makedirs(WORK, exist_ok=True)
    with gzip.open(RESOLVED, 'wt') as f:
        for x in res: f.write(json.dumps(x) + '\n')
    used = {x['sha'] for x in res if x['sha']}
    with gzip.open(FILES, 'wt') as f:
        for s in sorted(used): f.write(json.dumps(dict(sha=s, text=texts[s])) + '\n')
    json.dump(dict(trainset_md5=md5, stats=dict(sorted(st.items())), files=len(used)), open(WORK + '/resolve_stats.json', 'w'), indent=1)
    print(json.dumps(dict(sorted(st.items())), indent=1), 'files', len(used))

# ============================================================ stage 2: pipeline per distinct file (copied logic, see header)
class TO(Exception): pass
def _alarm(*a): raise TO()
_V = None; _FIX = None
def _init():
    global _V, _FIX
    os.environ.update(ANALYZER_FLAGS)
    sys.path.insert(0, '/home/deployer/Desktop/projectAI/tools/solc_env/shim'); sys.path.insert(1, D)
    os.chdir(WORK)
    import v11_repro as V
    import logging; logging.disable(logging.CRITICAL)
    from anchor_slicing_integration import AnchorBasedSlicingIntegration
    V._slicer = AnchorBasedSlicingIntegration(window_tokens=800, enable_structural_filter=True)
    _V = V
    sys.path.insert(0, OUT); import compile_fix_v2 as CF; _FIX = (CF, CF.load('pick_by_class/slices_v1'))
    signal.signal(signal.SIGALRM, _alarm)

def analyze(tag, content):
    """= build_slice_pairs.analyze (analyzer anchors -> slice_at on the raw content; lines index the original file)."""
    V = _V; r = {'fail': None}
    p = os.path.join(WORK, tag + '.sol')
    with open(p, 'w', encoding='utf-8', errors='surrogateescape') as f: f.write(content)
    try:
        from vulnerability_analyzer import UltimateVulnerabilityAnalyzer
        signal.alarm(T_AN)
        try: vr = UltimateVulnerabilityAnalyzer(p).analyze_functions() or {}
        finally: signal.alarm(0)
    except TO:
        r['fail'] = 'timeout_analyzer'; os.remove(p); return r
    except Exception as e:
        r['fail'] = 'analyzer_error'; r['err'] = repr(e)[:120]; os.remove(p); return r
    os.remove(p)
    code = V.blank_comments_keep_bytes(content); cl = code.split('\n'); S = V._slicer; S._orig_to_new_line = None
    anchors, seen, nol = [], set(), 0
    for fn, vs in vr.items():
        if not isinstance(vs, (list, tuple)): continue
        for v in vs:
            try: ln = int(S._extract_line_number_enhanced(v, fn, code, cl) or 0)
            except Exception: ln = 0
            t = S._extract_vuln_type(v)
            if not ln: nol += 1; continue
            k = (fn, ln, t)
            if k not in seen: seen.add(k); anchors.append(k)
    r['anchors'] = anchors; r['n_no_line'] = nol
    try:
        signal.alarm(T_AST)
        try: ast = V.ast_of(content)
        finally: signal.alarm(0)
    except TO:
        r['fail'] = 'timeout_ast'; return r
    except Exception as e:
        ast = None; r['ast_err'] = repr(e)[:120]
    if ast is None:
        r['fail'] = 'no_ast'; return r
    per, st = [], collections.Counter(); t0 = time.time()
    for fn, ln, t in anchors:
        left = T_SL - (time.time() - t0)
        if left < 1: st['timeout'] += 1; continue
        try:
            signal.alarm(int(left) + 1)
            try: txt, lines, meth = V.slice_at(content, fn, ln, t)
            finally: signal.alarm(0)
        except TO: st['timeout'] += 1; continue
        except Exception: st['error'] += 1; continue
        if txt is None: st[meth if meth in ('no_slice', 'no_ast') else 'error'] += 1; continue
        st['ok'] += 1
        per.append(dict(fn=fn, line=ln, type=t, method=meth, lines=sorted(set(int(x) for x in (lines or []))), text=txt))
    r['slices'] = per; r['slice_stats'] = dict(st)
    return r

def _walk(n):
    if isinstance(n, dict):
        yield n
        for v in n.values():
            if isinstance(v, (dict, list)): yield from _walk(v)
    elif isinstance(n, list):
        for v in n: yield from _walk(v)

DECL_NODES = {'VariableDeclaration', 'EventDefinition', 'ErrorDefinition', 'ModifierDefinition', 'StructDefinition', 'EnumDefinition',
              'UsingForDirective', 'UserDefinedValueTypeDefinition'}
def decl_windows(content, ast, o2):
    """One declaration-window unit per ContractDefinition: header lines (contract start .. first '{'), every non-function member (full span),
    and the closing '}' line. Lines of `content` (normalized) -> original via o2."""
    bl = [0]
    for i, ch in enumerate(content.encode('utf-8', 'ignore')):
        if ch == 10: bl.append(i + 1)
    L = content.split('\n')
    def rng(src):
        a, n = [int(x) for x in str(src).split(':')[:2]]
        return bisect.bisect_right(bl, a), bisect.bisect_right(bl, max(a, a + n - 1))
    out = []
    for c in _walk(ast):
        legacy = c.get('nodeType') is None and c.get('name') == 'ContractDefinition'
        if c.get('nodeType') != 'ContractDefinition' and not legacy: continue
        cs, ce = rng(c.get('src', '0:0:0'))
        hdr_end = cs
        while hdr_end <= ce and hdr_end <= len(L) and '{' not in L[hdr_end - 1]: hdr_end += 1
        lines = set(range(cs, min(hdr_end, ce) + 1)); lines.add(ce)
        nm = (c.get('attributes') or {}).get('name') if legacy else c.get('name')
        members = (c.get('children') or []) if legacy else (c.get('nodes') or [])
        for m in members:
            t = m.get('name') if legacy else m.get('nodeType')
            if t in DECL_NODES:
                a, b = rng(m.get('src', '0:0:0')); lines.update(range(a, b + 1))
        ln = sorted(j for j in lines if 1 <= j <= len(L))
        out.append(dict(fn=nm or '?', line=o2(cs) or cs, line_norm=cs, type='DeclarationWindow', method='decl_window',
                        lines=sorted({o2(j) for j in ln if o2(j)}), lines_norm=ln, text='\n'.join(L[j - 1] for j in ln)))
    return out

def analyze_fe(tag, raw):
    """= build_slice_pairs.analyze_fe (FN_ENTRY on normalize(raw), parse-only fallback, lines mapped to the original file) + decl windows."""
    V = _V
    sys.path.insert(0, D + '/e3_qaq'); import qaq_slices as Q
    content = V.normalize(raw); sha = V.content_sha(content)
    t = re.sub(r'/\*.*?\*/', lambda m: '\n' * m.group(0).count('\n'), raw, flags=re.S); t = re.sub(r'//[^\n]*', '', t)
    if getattr(V, 'FIX_V4', False): t = V.strip_comments_v4(raw)   # (2026-12-07) line map must follow V.normalize
    kept = [i + 1 for i, x in enumerate(t.split('\n')) if x.strip()]
    r = {'fail': None}
    if len(kept) != len(content.split('\n')) - 1: r['map_warn'] = [len(kept), len(content.split('\n')) - 1]
    o2 = lambda j: kept[j - 1] if 1 <= j <= len(kept) else None
    try:
        signal.alarm(T_AST)
        try:
            ast = V.ast_of(content)
            if ast is None:
                try:
                    rr = V.SA._fixv3_parse_only_ast(content); aa = next(iter(rr[0].values()))['ast'] if rr else None
                    ast = aa if aa and 'nodeType' in aa else None
                    if ast is not None: V._ast_cache[sha] = ast
                except Exception: ast = None
        finally: signal.alarm(0)
    except TO: r['fail'] = 'timeout_ast'; return r
    except Exception as e: ast = None; r['ast_err'] = repr(e)[:120]
    if ast is None: r['fail'] = 'no_ast'; return r
    try: r['decl'] = decl_windows(content, ast, o2)
    except Exception as e: r['decl'] = []; r['decl_err'] = repr(e)[:120]
    fns = Q.functions(content, ast); r['n_functions'] = len(fns); r['anchors'] = [(fn, o2(ln) or ln, 'FunctionEntry') for fn, ln in fns]
    per, st = [], collections.Counter(); t0 = time.time()
    for fn, ln in fns:
        left = T_FE - (time.time() - t0)
        if left < 1: st['timeout'] += 1; continue
        try:
            signal.alarm(int(left) + 1)
            try: txt, lines, meth = V.slice_at(content, fn, ln, 'FunctionEntry')
            finally: signal.alarm(0)
        except TO: st['timeout'] += 1; continue
        except Exception: st['error'] += 1; continue
        if txt is None: st[meth if meth in ('no_slice', 'no_ast') else 'error'] += 1; continue
        st['ok'] += 1; ln_n = sorted(set(int(x) for x in (lines or [])))
        per.append(dict(fn=fn, line=o2(ln) or ln, line_norm=ln, type='FunctionEntry', method=meth, lines=sorted({o2(j) for j in ln_n if o2(j)}), lines_norm=ln_n, text=txt))
    r['slices'] = per; r['slice_stats'] = dict(st)
    return r

def job(item):
    sha, mode, text = item
    t0 = time.time(); cfi = None
    try:
        text, cfi = _FIX[0].prepare(_FIX[1], text, mode, _V)      # v2: compile_fix_v1 replay (no string-slash escapes)
        o = (analyze if mode == 'analyzer' else analyze_fe)(sha[:20] + '_' + mode[:2], text)
    except Exception as e: o = {'fail': 'crash', 'err': repr(e)[:120]}
    if cfi is not None: o['compile_fix'] = cfi
    o['sec'] = round(time.time() - t0, 1)
    return dict(sha=sha, mode=mode, res=o)

def stage_run(a):
    md5 = hashlib.md5(open(TRAINSET, 'rb').read()).hexdigest(); assert md5.startswith(TRAINSET_MD5), 'trainset md5 mismatch ' + md5
    rows = [json.loads(l) for l in gzip.open(TRAINSET, 'rt')]
    resv = {x['id']: x for x in map(json.loads, gzip.open(RESOLVED, 'rt'))}
    assert hashlib.sha256(open(EXCL, 'rb').read()).hexdigest().startswith(EXCL_SHA256), 'MUST_EXCLUDE sha mismatch'
    excl = {l.split('\t')[0] for l in open(EXCL) if l.strip()}
    if a.sample:
        rows = random.Random(SEED).sample(rows, a.sample)
    rows_excl = [r for r in rows if r['id'] in excl]; rows = [r for r in rows if r['id'] not in excl]   # excluded rows: never labelled, files not run for them
    need = {resv[r['id']]['sha'] for r in rows if resv[r['id']]['sha']}
    texts = {}
    for l in gzip.open(FILES, 'rt'):
        z = json.loads(l)
        if z['sha'] in need: texts[z['sha']] = z['text']
    items = [(s, md, texts[s]) for s in sorted(need) for md in ('analyzer', 'fn_entry')]
    cached = {}
    if os.path.exists(CACHE):
        for l in open(CACHE):
            try: z = json.loads(l); cached[(z['sha'], z['mode'])] = z
            except Exception: pass
    res = {(s, md): cached[(s, md)] for s, md, _ in items if (s, md) in cached}
    todo = [it for it in items if (it[0], it[1]) not in cached]
    todo.sort(key=lambda x: -len(x[2]))
    print('rows', len(rows), 'files', len(need), 'jobs cached', len(res), 'to run', len(todo), flush=True)
    t0 = time.time()
    if todo:
        cf = open(CACHE, 'a')
        with mp.get_context('fork').Pool(a.workers, initializer=_init, maxtasksperchild=25) as pool:
            for i, o in enumerate(pool.imap_unordered(job, todo, chunksize=1)):
                res[(o['sha'], o['mode'])] = o; cf.write(json.dumps(o) + '\n'); cf.flush()
                if (i + 1) % 50 == 0: print('%d/%d %.0fs' % (i + 1, len(todo), time.time() - t0), flush=True)
        cf.close()
    wall = time.time() - t0
    # ---------------- units
    rows_by_sha = collections.defaultdict(list)
    for r in rows:
        s = resv[r['id']]['sha']
        if s: rows_by_sha[s].append(r)
    excl_by_sha = collections.defaultdict(list)
    for r in rows_excl:
        s = resv[r['id']]['sha']
        if s in need: excl_by_sha[s].append(r)
    units, fail = [], collections.Counter()
    row_units = collections.defaultdict(list); row_ctx = collections.Counter()
    src_of = lambda s: sorted({r['source'] for r in rows_by_sha[s]})
    for s in sorted(need):
        A = res[(s, 'analyzer')]['res']; F = res[(s, 'fn_entry')]['res']
        for md, o in (('analyzer', A), ('fn_entry', F)):
            if o.get('fail'):
                for src in src_of(s): fail['%s/%s/%s' % (md, o['fail'], src)] += 1
            elif not o.get('slices') and not (md == 'fn_entry' and o.get('decl')):
                for src in src_of(s): fail['%s/%s/%s' % (md, 'no_anchor' if not o.get('anchors') else 'no_slice', src)] += 1
        U = [('analyzer', x) for x in (A.get('slices') or [])] + [('fn_entry', x) for x in (F.get('slices') or [])] + [('decl', x) for x in (F.get('decl') or [])]
        R = rows_by_sha[s]
        def one(vals):
            v = sorted({json.dumps(x) for x in vals}); return json.loads(v[0]) if len(v) == 1 else [json.loads(x) for x in v]
        for k, (md, x) in enumerate(U):
            sl = set(x['lines']); labs = []; ctx = []
            for r in R:
                inside = r['ls'] <= x['line'] <= r['le']
                if md in ('fn_entry', 'analyzer') and inside:      # HANDOFF_PIPELINE_RESEARCH 2026-12-07: label only via own FN_ENTRY / analyzer anchor inside
                    via = 'own_fn_entry' if md == 'fn_entry' else 'anchored_inside'
                    lab = 'POS' if r['role'] == 'pos' else 'HARDNEG' if r['role'] == 'hardneg_otherlogic' else 'NEG'
                    labs.append(dict(cls=r['cls'], label=lab, role=r['role'], weight=r['weight'], tier=r['tier'], row_id=r['id'], via=via,
                                     group=r['group'], family=r['family'], pair=r['pair'], source=r['source']))
                    row_units[r['id']].append((md, via, lab, x['type']))
                elif sl & set(range(r['ls'], r['le'] + 1)):            # includes lines of the function (interprocedural text / decl window): context only
                    ctx.append(dict(row_id=r['id'], cls=r['cls'], role=r['role'], via='includes_lines'))
                    row_ctx[r['id']] += 1
            uid = '%s|%s|%s|%s|%d' % (s[:16], md, x['fn'], x['type'], x['line'])
            units.append(dict(unit_id=uid + '|%d' % k, file_sha=s, anchor_mode=md, fn=x['fn'], anchor_line=x['line'], anchor_type=x['type'], method=x.get('method'),
                              slice_lines=x['lines'], slice_lines_norm=x.get('lines_norm'), slice_text=x['text'], labels=labs, context_of=ctx,
                              group=one([r['group'] for r in R]), family=one([r['family'] for r in R]), ge08=one([r['ge08'] for r in R]),
                              source=one([r['source'] for r in R]), pair=sorted({r['pair'] for r in R if r['pair']}) or None,
                              overlaps_excluded_fn=any(sl & set(range(r['ls'], r['le'] + 1)) for r in excl_by_sha.get(s, []))))
    # ---------------- slice-level near-duplicate clusters (MinHash 5-gram on abstracted tokens, Jaccard >= 0.8; build_pick_v1.clusters unchanged)
    sys.path.insert(0, PB); import build_pick_v1 as BP
    VM = re.compile(r'<VULN_(?:START|END)>')
    raw = [VM.sub(' ', u['slice_text']) for u in units]; norm = [' '.join(BP.abstract(BP.toks(t))) for t in raw]
    uniq, rep_txt = {}, []; ui = []
    for t, rt in zip(norm, raw):
        if t not in uniq: uniq[t] = len(uniq); rep_txt.append(rt)
        ui.append(uniq[t])
    print('dedup: units', len(units), 'distinct normalised texts', len(uniq), flush=True)
    cid = BP.clusters([dict(code=t) for t in rep_txt]) if rep_txt else []
    for u, i in zip(units, ui): u['dup_cluster'] = cid[i]
    assert hashlib.sha256(open(EXCL11, 'rb').read()).hexdigest().startswith(EXCL11_SHA256), 'exclusions_v1_1 sha mismatch'
    ex11 = {l.split('\t')[0] for l in open(EXCL11) if l.strip() and not l.startswith('id\t')}
    for u in units: u['excluded_v1_1'] = any(l['row_id'] in ex11 for l in u['labels'])
    sfx = '_sample%d' % a.sample if a.sample else ''
    with gzip.open(OUT + '/units%s.jsonl.gz' % sfx, 'wt') as f:
        for u in units: f.write(json.dumps(u) + '\n')
    # ---------------- summary
    res_st = collections.Counter(); unres = collections.Counter()
    for r in rows:
        x = resv[r['id']]
        if x['sha']: res_st[r['source']] += 1
        else: unres['%s/%s' % (r['source'], x['how'])] += 1
    def cause(r):
        x = resv[r['id']]
        if not x['sha']: return 'unresolved'
        A = res[(x['sha'], 'analyzer')]['res']; F = res[(x['sha'], 'fn_entry')]['res']
        if A.get('fail') and F.get('fail'): return 'file_fail:an=%s|fe=%s' % (A['fail'], F['fail'])
        if not any(r['ls'] <= fl <= r['le'] for _, fl, _ in (F.get('anchors') or [])): return 'fn_not_found_by_ast' + ('' if not F.get('fail') else '(fe_%s)' % F['fail'])
        if not any(x['fn'] and r['ls'] <= x['line'] <= r['le'] for x in (F.get('slices') or [])): return 'fn_entry_slicer_no_slice(no_other_unit_overlaps)'
        return 'other(only_context_units)' if row_ctx[r['id']] else 'other'
    per = {}
    for c in CL10 + ['OtherLogic']:
        Rc = [r for r in rows if r['cls'] == c]
        posg, negg, hng = set(), set(), set(); pu = nu = hu = 0; nounit = collections.Counter(); ownfe = 0
        for u in units:
            ls_ = [l for l in u['labels'] if l['cls'] == c]
            if any(l['label'] == 'POS' for l in ls_): pu += 1; posg.update(l['group'] for l in ls_ if l['label'] == 'POS')
            if any(l['label'] == 'NEG' for l in ls_): nu += 1; negg.update(l['group'] for l in ls_ if l['label'] == 'NEG')
            if any(l['label'] == 'HARDNEG' for l in ls_): hu += 1; hng.update(l['group'] for l in ls_ if l['label'] == 'HARDNEG')
        for r in Rc:
            if not row_units.get(r['id']): nounit[cause(r)] += 1
            elif any(v == 'own_fn_entry' for _, v, _, _ in row_units[r['id']]): ownfe += 1
        per[c] = dict(rows_pos=sum(r['role'] == 'pos' for r in Rc), rows_neg=sum(r['role'] in ('neg_after_fix', 'neg_verified') for r in Rc),
                      rows_hardneg=sum(r['role'] == 'hardneg_otherlogic' for r in Rc),
                      groups_rows_pos=len({r['group'] for r in Rc if r['role'] == 'pos'}),
                      groups_with_pos_unit=len(posg), groups_with_neg_unit=len(negg), groups_with_hardneg_unit=len(hng),
                      pos_units=pu, neg_units=nu, hardneg_units=hu, rows_with_own_fn_entry_unit=ownfe,
                      rows_without_any_unit=sum(nounit.values()), rows_without_any_unit_by_cause=dict(nounit))
    mode_ct = collections.Counter(u['anchor_mode'] for u in units)
    lab_ct = collections.Counter((u['anchor_mode'], 'UNL' if not u['labels'] else '+'.join(sorted({l['label'] for l in u['labels']}))) for u in units)
    sec = [res[(s, m)]['res'].get('sec', 0) for s in need for m in ('analyzer', 'fn_entry')]
    S = dict(trainset=TRAINSET, trainset_md5=md5, sample=a.sample, seed=SEED if a.sample else None, workers=a.workers, wall_s_this_run=round(wall, 1),
             cpu_s_sum_all_jobs=round(sum(sec), 1),
             anchor_stage='UltimateVulnerabilityAnalyzer.analyze_functions (v9 flags) + _extract_line_number_enhanced (as u1/slice_pairs_v1/build_slice_pairs.py)',
             slicer='v11_repro.slice_at (PIPELINE_FIX_V3=1, PIPELINE_FIX_V4=1, window_tokens=800)', flags=dict(ANALYZER_FLAGS, PIPELINE_FIX_V3='1', PIPELINE_FIX_V4='1'), timeouts_s=dict(analyzer=T_AN, ast=T_AST, slices_per_file=T_SL, fn_entry_per_file=T_FE),
             excluded_must=dict(file=EXCL, n=len(rows_excl), per_class=dict(collections.Counter(r['cls'] for r in rows_excl)),
                                rule='rows never labelled; units overlapping their span carry overlaps_excluded_fn=true; files run only if needed by other rows',
                                units_overlapping=None),
             rows_total=len(rows) + len(rows_excl), rows=len(rows), rows_resolved=sum(res_st.values()), rows_resolved_by_source=dict(res_st), rows_unresolved=sum(unres.values()), rows_unresolved_by_source=dict(unres),
             files_processed=len(need), file_failures_by_mode_reason_source=dict(sorted(fail.items())),
             map_warn_files=sum(1 for s in need if res[(s, 'fn_entry')]['res'].get('map_warn')),
             units=len(units), units_per_mode=dict(mode_ct), units_per_mode_label={'%s/%s' % k: v for k, v in sorted(lab_ct.items())},
             units_multi_class=sum(1 for u in units if len({l['cls'] for l in u['labels']}) > 1),
             units_conflicting_pos_neg_same_cls=sum(1 for u in units if any(l['label'] == 'POS' and any(m['cls'] == l['cls'] and m['label'] == 'NEG' for m in u['labels']) for l in u['labels'])),
             files_with_multiple_groups=sum(1 for s in need if len({r['group'] for r in rows_by_sha[s]}) > 1),
             per_class=per, outputs=dict(units=OUT + '/units%s.jsonl.gz' % sfx))
    S['excluded_must']['units_overlapping'] = sum(u['overlaps_excluded_fn'] for u in units)
    S['exclusions_v1_1'] = dict(file=EXCL11, sha256_prefix=EXCL11_SHA256, rows=len(ex11), rows_in_trainset=sum(1 for r in rows if r['id'] in ex11),
                                units_marked=sum(u['excluded_v1_1'] for u in units), rule='unit carries a label of a listed row -> excluded_v1_1=true (not deleted)')
    cfx = collections.Counter()
    for s in need:
        for m in ('analyzer', 'fn_entry'):
            ci = res[(s, m)]['res'].get('compile_fix')
            if ci: cfx['%s/%s' % (m, ci.get('via'))] += 1; cfx['%s/ok_after' % m] += not res[(s, m)]['res'].get('fail')
    S['compile_fix_replay'] = dict(source=PB + '/slices_v1/compile_fix_v1.jsonl', skipped='string_slash_escape_x2f (FIX_V4)', per_mode_via=dict(cfx))
    S['reused_inputs'] = dict(resolved=RESOLVED, files=FILES)
    S['labelling_rule'] = 'label only via own_fn_entry (FN_ENTRY slice of the function) or anchored_inside (analyzer anchor line in [ls, le]); other overlaps -> context_of (no label)'
    S['units_context_only'] = sum(1 for u in units if u['context_of'] and not u['labels'])
    S['rows_with_context_units'] = sum(1 for r in rows if row_ctx[r['id']])
    # slice-level dedup report
    cg = collections.defaultdict(set); cn = collections.Counter(u['dup_cluster'] for u in units)
    for u in units:
        for g in (u['group'] if isinstance(u['group'], list) else [u['group']]): cg[u['dup_cluster']].add(g)
    multi = {c for c, n in cn.items() if n > 1}; cross = {c for c, gs in cg.items() if len(gs) > 1}
    posd = collections.Counter(); posx = collections.Counter(); posall = collections.Counter(); confl = 0
    byc = collections.defaultdict(list)
    for u in units: byc[u['dup_cluster']].append(u)
    for c in cross:
        lab = collections.defaultdict(set)
        for u in byc[c]:
            for l in u['labels']: lab[l['cls']].add(l['label'])
        confl += sum(1 for v in lab.values() if 'POS' in v and 'NEG' in v)
    for u in units:
        for c in {l['cls'] for l in u['labels'] if l['label'] == 'POS'}:
            posall[c] += 1; posd[c] += u['dup_cluster'] in multi; posx[c] += u['dup_cluster'] in cross
    S['slice_dedup'] = dict(method='build_pick_v1.clusters (MinHash 64 perm, 16 bands, 5-gram on build_pick_v1.abstract tokens, exact Jaccard >= 0.8) on slice text with <VULN_*> markers removed; nothing deleted, field dup_cluster',
                            units=len(units), distinct_normalised_texts=len(uniq), clusters=len(cn),
                            units_in_dup_clusters=sum(cn[c] for c in multi), share_units_in_dup_clusters=round(sum(cn[c] for c in multi) / max(1, len(units)), 4),
                            units_in_cross_group_clusters=sum(cn[c] for c in cross), share_units_in_cross_group_clusters=round(sum(cn[c] for c in cross) / max(1, len(units)), 4),
                            cross_group_clusters_with_pos_and_neg_same_cls=confl,
                            pos_units_per_class={c: dict(n=posall[c], in_dup_cluster=posd[c], in_cross_group_cluster=posx[c]) for c in sorted(posall)},
                            splits_note='trainset_v1 has no split field: train/val is to be cut by group, so cross-group clusters are the cross-split risk',
                            benchmarks='NOT checked at slice level: no pipeline slices of the scoring benchmarks exist that this job may read (sealed/test paths are off-limits); test-side function-level dedup is formal_check_v1/dedup_v1/*.tsv')
    # analyzer anchor recall on positives
    T2C = {'IntegerUO': 'IntegerOU', 'DenialOfService': 'DoS', 'Reentrancy': 'Reentrancy', 'CallToUnknown': 'CallToUnknown', 'GasException': 'DoSGas',
           'MishandledException': 'UncheckedCall', 'TransactionOrderDependence': 'TOD', 'Timestamp': 'Timestamp', 'BadRandomness': 'Timestamp',
           'UnusedReturn': 'UnusedReturn', 'WeakAccessMod': 'AccessControl'}   # = build_slice_pairs.TYPE2CLASS
    okc = lambda cls, t: T2C.get(t) == cls or (cls == 'UnusedReturn' and T2C.get(t) == 'UncheckedCall')   # trainset merges UncheckedCall into UnusedReturn
    rec = {}
    for c in CL10:
        P = [r for r in rows if r['cls'] == c and r['role'] == 'pos']
        if not P: continue
        def anc(r):
            x = resv[r['id']]
            return [] if not x['sha'] else [(t, ln) for _, ln, t in (res[(x['sha'], 'analyzer')]['res'].get('anchors') or []) if r['ls'] <= ln <= r['le']]
        n = len(P); a1 = sum(1 for r in P if anc(r)); a2 = sum(1 for r in P if any(okc(c, t) for t, _ in anc(r)))
        u1 = sum(1 for r in P if any(m == 'analyzer' for m, _, _, _ in row_units[r['id']]))
        u2 = sum(1 for r in P if any(m == 'analyzer' and okc(c, t) for m, _, _, t in row_units[r['id']]))
        f1 = sum(1 for r in P if any(m == 'fn_entry' for m, _, _, _ in row_units[r['id']]))
        rec[c] = dict(pos_rows=n, anchor_inside_any_type=a1, anchor_inside_class_type=a2, unit_anchored_inside_any_type=u1, unit_anchored_inside_class_type=u2,
                      recall_unit_any=round(u1 / n, 3), recall_unit_class=round(u2 / n, 3), recall_anchor_any=round(a1 / n, 3), recall_anchor_class=round(a2 / n, 3),
                      own_fn_entry_unit=f1, meets_95_unit_any=u1 / n >= 0.95, meets_95_unit_class=u2 / n >= 0.95)
    S['analyzer_anchor_recall_on_pos'] = dict(note='anchor_* = analyzer anchors (before slicing) with line in [ls, le]; unit_* = analyzer slice produced for such an anchor; class_type = anchor type maps to the row class (UncheckedCall counts for UnusedReturn); target >= 0.95', per_class=rec)
    json.dump(S, open(OUT + '/SUMMARY%s.json' % sfx, 'w'), indent=1)
    print(json.dumps(S, indent=1))

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--stage', required=True, choices=['resolve', 'run'])
    ap.add_argument('--sample', type=int, default=0); ap.add_argument('--workers', type=int, default=6); a = ap.parse_args()
    os.makedirs(WORK, exist_ok=True)
    stage_resolve() if a.stage == 'resolve' else stage_run(a)
