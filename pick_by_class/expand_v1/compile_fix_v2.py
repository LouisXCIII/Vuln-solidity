"""compile_fix_v2.py - replay pick_by_class/slices_v1/compile_fix_v1.jsonl for the v2 builders (PIPELINE_FIX_V4=1).
For every file listed there (key = sha1 of the ORIGINAL text) the recorded semantics-preserving text fixes are re-applied to the original text,
EXCEPT `string_slash_escape_x2f` (per-file `//`-in-string escapes; FIX_V4's string-aware normalize makes them unnecessary). Line count is kept.
If the pipeline compile of the (fixed) text still yields no AST, a parse-only AST (empty import stubs) or the same-project-dir compile is put into
secondAnalyzer's compilation cache for that exact content, as in slices_v1/_work/fix_v1/scripts/runfix.py. Pipeline code is not changed."""
import os, sys, json, glob, subprocess, hashlib
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
FIXLOG = D + '/pick_by_class/slices_v1/compile_fix_v1.jsonl'
SCR = D + '/pick_by_class/slices_v1/_work/fix_v1/scripts'
sys.path.insert(0, SCR)
import fixlib as F
import fixrun as FR          # only fix_missing_semicolon is used (module has no side effects outside __main__)
SKIP = {'string_slash_escape_x2f'}
ORDER = [('line_comment_star_blank', F.fix_line_comment_stars), ('placeholder_add_semicolon', F.fix_placeholder_nospace),
         ('zero_literal_collapse', F.fix_zero_literal), ('missing_semicolon_decl', FR.fix_missing_semicolon),
         ('assembly_bare_builtin_parens', F.fix_assembly_bare_builtins)]
PROJ = {'fc1c48801c': (D + '/external_benchmarks/raw_downloads/weak_class/dhl_victims_etherscan/1_0xb0f8fe96b4880adbdede0ddf446bd1e7ef122c4e/contracts/markets',
                       'CErc20Delegator.sol', '0.5.16')}

def load(dataset_prefix):
    m = {}
    for l in open(FIXLOG):
        d = json.loads(l)
        if d['dataset'].startswith(dataset_prefix): m[d['file_sha']] = d
    return m

def sha1(t): return hashlib.sha1(t.encode('utf-8', 'surrogateescape')).hexdigest()

def fixed_text(rec, text, SA):
    t, applied = text, {}
    for nm, fn in ORDER:
        if nm not in rec.get('fix', {}) or nm in SKIP: continue
        t2, n = fn(t, SA)
        if n and t2 != t: applied[nm] = n; t = t2
    assert t.count('\n') == text.count('\n'), 'line count changed'
    return t, applied

def project_compile(content, pdir, main, v):
    src = {os.path.basename(p): open(p, encoding='utf-8', errors='surrogateescape').read() for p in glob.glob(pdir + '/*.sol')}
    src[main] = content
    sel = {'*': {'': ['ast', 'legacyAST'], '*': ['abi', 'evm.bytecode.object']}}
    o = json.loads(subprocess.run([F.BIN + '/solc-v' + v, '--standard-json'], input=json.dumps({'language': 'Solidity', 'sources': {k: {'content': c} for k, c in src.items()},
                                  'settings': {'outputSelection': sel}}), capture_output=True, text=True, timeout=300).stdout)
    if any(e['severity'] == 'error' for e in o.get('errors', [])): return None
    s = o['sources'][main]; ast = s['legacyAST'] if F.vt(v) < (0, 8, 0) else s['ast']; sid = s['id']
    def walk(n):
        if isinstance(n, dict):
            if isinstance(n.get('src'), str):
                p = n['src'].split(':')
                if len(p) == 3: n['src'] = '%s:%s:%s' % (p[0], p[1], '0' if p[2] == str(sid) else ('9%s' % p[2]))
            for x in n.values(): walk(x)
        elif isinstance(n, list):
            for x in n: walk(x)
    walk(ast)
    if isinstance(ast.get('attributes'), dict): ast['attributes']['absolutePath'] = '<stdin>'
    if 'absolutePath' in ast: ast['absolutePath'] = '<stdin>'
    return {'<stdin>:' + nm: {'ast': ast, 'abi': c.get('abi', []), 'bin': c.get('evm', {}).get('bytecode', {}).get('object', ''), 'metadata': '', 'opcodes': ''}
            for nm, c in o['contracts'][main].items()}

def inject_ast(content, orig_sha, SA):
    """= runfix.ast_info + cache put. -> info dict"""
    if orig_sha[:10] in PROJ:
        pdir, main, v = PROJ[orig_sha[:10]]
        comp = project_compile(content, pdir, main, v)
        if comp:
            SA._global_compilation_cache.put(content, comp, v); return dict(ok=True, via='project_imports_same_dir', solc=v)
    comp, ver = SA.compile_with_correct_solidity_version(content, use_cache=False)
    if comp: return dict(ok=True, via='pipeline', solc=str(ver))
    res, v, stubs = F.parse_only_with_stubs(content, SA)
    if res:
        SA._global_compilation_cache.put(content, res, v)
        return dict(ok=True, via='parse_only_import_stubs' if stubs else 'parse_only_all_installed_versions', solc=v, stubs=stubs)
    return dict(ok=False, via=None, last_err=str(v)[:150])

def prepare(FIXMAP, text, mode, V):
    """-> (text_to_run, info or None). mode 'analyzer' compiles text; fn_entry compiles V.normalize(text)."""
    s = sha1(text); rec = FIXMAP.get(s)
    if rec is None: return text, None
    t, applied = fixed_text(rec, text, V.SA)
    content = t if mode == 'analyzer' else V.normalize(t)
    try: info = inject_ast(content, s, V.SA)
    except Exception as e: info = dict(ok=False, via='error', last_err=repr(e)[:150])
    info['applied'] = applied; info['skipped_string_slash'] = rec.get('fix', {}).get('string_slash_escape_x2f', 0)
    return t, info
