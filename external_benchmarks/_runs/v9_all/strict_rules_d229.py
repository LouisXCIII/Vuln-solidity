"""D229 strict primary sub-rules for TOD, IntegerOU, UnusedReturn - implements STRICT_RULES_PREREG.md (md5 b1ba6b51, commit ac2887f) exactly.
python -I strict_rules_d229.py measure <out_dir>        -> <out>/strict_units.json, strict_result.json (S selection, H held-out)
python -I strict_rules_d229.py count <out_dir>          -> <out>/strict_counts.json (new per-class primary counts on the D208 corpus)
Units = smallest enclosing function body (learnability.load: comments and strings masked). pre08 = the file's pragmas allow no 0.8.x;
a file without any pragma is treated as pre-0.8 because the pipeline compiles it with its default 0.4.24 (secondAnalyzer default_version)."""
import sys, os, re, json, gzip, glob, random, hashlib, math, collections as C
assert sys.flags.isolated
E = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset/external_benchmarks'; V9 = E + '/_runs/v9_all'; U = E + '/unified_corpus_v9'
sys.path[:0] = [E + '/_runs/taxonomy_v2', V9, E + '/_runs/fnanchor/tree_mv4', '/home/deployer/Desktop/projectAI/tools/solc_env/shim']
import signatures_v2 as S, learnability as LB, canon
MODE, OUT = sys.argv[1], sys.argv[2]; os.makedirs(OUT, exist_ok=True)
V08 = [(0, 8, p) for p in range(0, 29)]
PR = re.compile(r'pragma\s+solidity\s*([^;]+);')
def pallows(p, v):
    for op, a in re.findall(r'([<>=^~]*)\s*(\d+\.\d+\.\d+)', p):
        t = tuple(int(x) for x in a.split('.'))
        ok = (t <= v and v[:2] == t[:2]) if op in ('^', '~') else (v >= t if op == '>=' else v > t if op == '>' else v <= t if op == '<=' else v < t if op == '<' else v == t)
        if not ok: return False
    return True
_PRE = {}
def pre08(path, raw=None):
    if path not in _PRE:
        if raw is None: raw = open(path, encoding='utf-8', errors='ignore').read()
        ps = PR.findall(raw); _PRE[path] = (not ps) or not any(all(pallows(p, v) for p in ps) for v in V08)
        if len(_PRE) > 5000: _PRE.pop(next(iter(_PRE)))
    return _PRE[path]
# ------------------------------------------------------------------ helpers on masked function text
DECLL = S.DECL
SAFEM = re.compile(r'\.(?:add|sub|mul|div|tryAdd|trySub|tryMul|tryDiv)\s*\(|SafeMath\.|\bchecked\w*\s*\(')
ARITH = re.compile(r'(?<![=!<>+\-*/])\s*(?:\*\*|[+\-*])\s*(?![=+\-])|\+=|-=|\*=')
def stmts(fn):
    out, a = [], fn.find('{') + 1
    for m in re.finditer(r'[;{}]', fn[a:]):
        e = a + m.start(); seg = fn[a:e]
        if seg.strip(): out.append((a, e, seg))
        a = e + 1
    return out
def params_of(fn):
    ps = set(S.params(fn)) | {'msg.value', 'msg.data'}
    for m in re.finditer(r'\b(?:uint\d*|int\d*|address|bytes\d*)\s+(\w+)\s*=\s*([^;]*);', fn):
        if any(re.search(r'\b' + re.escape(p) + r'\b', m.group(2)) for p in ps if '.' not in p) or 'msg.value' in m.group(2): ps.add(m.group(1))
    return ps
def has_word(seg, ws):
    return [w for w in ws if (w in seg if '.' in w else re.search(r'\b' + re.escape(w) + r'\b', seg))]
def guarded(fn, pos, w):
    pre = fn[:pos]; pat = (re.escape(w) if '.' in w else r'\b' + re.escape(w) + r'\b')
    return bool(re.search(r'(?:require|assert)\s*\([^;]*' + pat, pre) or re.search(r'\bif\s*\([^)]*' + pat + r'[^)]*\)\s*(?:\{?\s*)?(?:revert|throw|return)', pre))
def in_unchecked(fn, pos):
    for m in re.finditer(r'\bunchecked\s*\{', fn):
        d, j = 0, m.end() - 1
        while j < len(fn):
            d += (fn[j] == '{') - (fn[j] == '}')
            if d == 0: break
            j += 1
        if m.end() <= pos <= j: return True
    return False
def locals_of(fn): return set(DECLL.findall(fn))
def writes_state(seg, loc, ps):
    m = re.match(r'\s*([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:\.\s*\w+\s*)*(?:=(?!=)|\+=|-=|\*=)', seg)
    return bool(m and m.group(1) not in loc and m.group(1) not in ps)
def ar_ok(fn, a, pre):
    return pre or in_unchecked(fn, a)
# ------------------------------------------------------------------ IntegerOU
def I1(fn, pre, ctx=None, state_only=False):
    ps = params_of(fn); loc = locals_of(fn)
    for a, e, seg in stmts(fn):
        if not ar_ok(fn, a, pre) or not ARITH.search(seg) or SAFEM.search(seg): continue
        ws = has_word(seg, ps)
        if not ws or any(guarded(fn, a, w) for w in ws): continue
        if state_only and not writes_state(seg, loc, ps): continue
        return True
    return False
def I2(fn, pre, ctx=None): return I1(fn, pre, state_only=True)
def I3(fn, pre, ctx=None):
    ps = params_of(fn)
    for a, e, seg in stmts(fn):
        if not ar_ok(fn, a, pre) or SAFEM.search(seg): continue
        for m in re.finditer(r'([\w\]\)\.]+)\s*-=?\s*([A-Za-z_][\w\.]*)', seg):
            b = m.group(2)
            if b in ps and not guarded(fn, a, b): return True
    return False
def I4(fn, pre, ctx=None):
    ps = params_of(fn); loc = locals_of(fn)
    for a, e, seg in stmts(fn):
        if not ar_ok(fn, a, pre) or SAFEM.search(seg) or not re.search(r'(?<!\*)\*(?!=)|\*\*|\*=', seg): continue
        if not has_word(seg, ps): continue
        if writes_state(seg, loc, ps) or re.search(r'\.(?:transfer|send|transferFrom|mint)\s*\(|\bvalue\s*:|_mint\s*\(', seg): return True
    return False
def I5(fn, pre, ctx=None): return S.sig_cast(fn)
def I6(fn, pre, ctx=None):
    if not pre: return False
    ps = params_of(fn)
    for m in re.finditer(r'\bfor\s*\(([^;]*);([^;]*);', fn):
        cond = m.group(2); ws = has_word(cond, ps) + [x for x in re.findall(r'(\w+)\s*\.\s*length', cond) if x in ps]
        if ws and not any(guarded(fn, m.start(), w) for w in ws): return True
    return False
# ------------------------------------------------------------------ TOD
def T1(fn, pre, ctx=None):
    if not re.match(r'\s*function\s+approve\s*\(', fn): return False
    ps = S.params(fn)
    if not re.search(r'\b(?:allowance|allowed|_allowances|allowances)\s*\[[^\]]*\]\s*\[[^\]]*\]\s*=(?!=)\s*(?:' + '|'.join(map(re.escape, ps or ['_x_'])) + r')\b', fn): return False
    return not re.search(r'==\s*0\s*\|\||\|\|\s*[^;)]*==\s*0|\b(?:allowance|allowed|_allowances)\s*\[[^\]]*\]\s*\[[^\]]*\]\s*==\s*0', fn)
PRICEV = re.compile(r'\b(\w*(?:price|Price|rate|Rate|reward|Reward|cost|Cost|exchange|Exchange)\w*)\b')
def T2(fn, pre, ctx):
    h = S.header(fn)
    if not re.search(r'\b(public|external)\b', h) or re.search(r'\b(view|pure|constant)\b', h): return False
    if not re.search(r'\.(?:transfer|send|transferFrom|mint)\s*\(|_mint\s*\(|\bbalances?\s*\[', fn): return False
    if [p for p in S.params(fn) if re.search(r'(?i)min|max|expected|limit|deadline|slippage', p)]: return False
    loc = locals_of(fn)
    for v in set(PRICEV.findall(fn[fn.find('{'):])) - loc - set(S.params(fn)):
        if not re.search(r'=\s*[^;=]*\b' + re.escape(v) + r'\b', fn): continue
        for other in (ctx or {}).get('setters', {}).get(v, []):
            if other != h: return True
    return False
def T3(fn, pre, ctx=None): return S.sig_slippage(fn)
def T4(fn, pre, ctx=None):
    h = S.header(fn)
    if not re.search(r'\b(public|external)\b', h): return False
    pays = re.search(r'msg\.sender\s*\.\s*(?:transfer|send|call)|transfer\s*\(\s*msg\.sender', fn)
    chk = re.search(r'(?:require|if)\s*\([^;]*(?:keccak256|sha3|sha256)?\s*\(?[^;]*\b\w*(?:hash|Hash|answer|Answer|solution|Solution|guess|Guess|secret|Secret|puzzle|Puzzle)\w*\b', fn)
    return bool(pays and chk and S.params(fn) and not re.search(r'(?i)commit', fn))
def T5(fn, pre, ctx=None):
    w = re.search(r'\b(\w*(?:highest|Highest|current|Current|leader|Leader|king|King|top|Top)\w*(?:Bid|bid|Bidder|bidder|Price|price|King|king|Leader|leader)?)\s*=(?!=)\s*(?:msg\.value|msg\.sender|\w+)', fn)
    return bool(w and re.search(r'\.(?:transfer|send)\s*\(|\.call\s*(?:\.value|\{)', fn) and re.search(r'msg\.value|' + '|'.join(map(re.escape, S.params(fn) or ['_x_'])), fn))
# ------------------------------------------------------------------ UnusedReturn
WRAP = re.compile(r'^\s*(?:require|assert|if|return|bool\b|\(\s*bool|[\w\[\]\.]+\s*=(?!=)|emit\b)')
def U1(fn, pre, ctx=None):
    for a, e, seg in stmts(fn):
        if re.search(r'\.send\s*\(|\.call\s*(?:\.value\s*\(|\{|\()|\.delegatecall\s*\(|\.callcode\s*\(', seg) and not WRAP.match(seg): return True
    return False
def U2(fn, pre, ctx=None):
    for a, e, seg in stmts(fn):
        if WRAP.match(seg) or re.search(r'\bsafe(?:Transfer|Approve)', seg): continue
        if re.search(r'\.\s*(?:transfer|approve)\s*\([^;()]*(?:\([^()]*\)[^;()]*)*,', seg) or re.search(r'\.\s*transferFrom\s*\(', seg): return True
    return False
STD = {'transfer', 'transferFrom', 'approve', 'balanceOf', 'allowance', 'totalSupply', 'ownerOf', 'getApproved', 'mint', 'burn'}
def U3(fn, pre, ctx):
    ret = (ctx or {}).get('returns', set()); ctyped = (ctx or {}).get('ctyped', set()); libs = (ctx or {}).get('using', set())
    for a, e, seg in stmts(fn):
        if WRAP.match(seg) or re.search(r'\bsafe\w*\s*\(', seg): continue
        for m in re.finditer(r'(?:\b([A-Z]\w*)\s*\(\s*[^()]*\)|\b([a-z_]\w*))\s*\.\s*(\w+)\s*\(', seg):
            recv, f = m.group(2), m.group(3)
            if recv in ('this', 'super', 'msg', 'abi', 'block', 'tx') or f in ('push', 'pop', 'length', 'send', 'call', 'delegatecall', 'value', 'gas'): continue
            if recv is not None and recv not in ctyped: continue        # value receivers (library / using-for) excluded
            if f in ('transfer', 'transferFrom', 'approve') : continue  # U2's domain
            if (f in ret or f in STD) and f not in libs: return True
    return False
def U4(fn, pre, ctx): return U2(fn, pre) or U3(fn, pre, ctx)
RULES = {'IntegerOU': {'I1': I1, 'I2': I2, 'I3': I3, 'I4': I4, 'I5': I5, 'I6': I6},
         'TOD': {'T1': T1, 'T2': T2, 'T3': T3, 'T4': T4, 'T5': T5},
         'UnusedReturn': {'U1': U1, 'U2': U2, 'U3': U3, 'U4': U4}}
_CTX = {}
def file_ctx(path):
    if path in _CTX: return _CTX[path]
    L = LB.load(path)
    if not L: return None
    t = L[0]; setters = C.defaultdict(list)
    for a, b in L[1]:
        f = t[a:b]; h = S.header(f)
        if re.search(r'\b(public|external)\b', h):
            for v in set(re.findall(r'\b(\w+)\s*=(?!=)', f[f.find('{'):])): setters[v].append(h)
    ret = set(re.findall(r'\bfunction\s+(\w+)\s*\([^)]*\)[^{;]*\breturns\b', t))
    ctyped = set(re.findall(r'\b[A-Z]\w*\s+(?:public\s+|private\s+|internal\s+|constant\s+|immutable\s+)*([a-z_]\w*)\s*[;=]', t))
    using = set(re.findall(r'\busing\s+\w+\s+for', t)); libf = set()
    for m in re.finditer(r'\blibrary\s+\w+\s*\{', t): libf |= set(re.findall(r'\bfunction\s+(\w+)', t[m.end():m.end() + 20000]))
    _CTX[path] = {'setters': setters, 'returns': ret, 'ctyped': ctyped, 'using': libf}
    if len(_CTX) > 400: _CTX.pop(next(iter(_CTX)))
    return _CTX[path]
def fkey(fn): return hashlib.sha1(re.sub(r'\s+', '', fn).encode('utf-8', 'surrogateescape')).hexdigest()
def eval_fn(cls, fn, path):
    pre = pre08(path); ctx = file_ctx(path)
    return {r: bool(f(fn, pre, ctx)) for r, f in RULES[cls].items()}
HUM = {'gold', 'dataset_author_manual', 'textbook'}
CT = {'IntegerOU': {'IntegerOU', 'Typecast'}, 'TOD': {'TOD', 'Slippage'}, 'UnusedReturn': {'UnusedReturn', 'UnsafeERC20'}}
V2 = {'IntegerOU': {'IntegerOverflow', 'UnsafeCast'}, 'TOD': {'FrontRunning', 'MissingSlippageDeadline'}, 'UnusedReturn': {'UnsafeERC20', 'UncheckedCall'}}
def byname(path, name):
    L = LB.load(path)
    if not L or not name: return None
    nm = str(name).split('.')[-1].split('(')[0]
    for a, b in L[1]:
        if re.match(r'\s*function\s+' + re.escape(nm) + r'\s*\(', L[0][a:b]): return L[0][a:b]
    return None
if MODE == 'measure':
    POS = {c: {} for c in RULES}       # c -> fkey -> (fn, path, filekey, src)
    for l in open(E + '/_runs/v9_all/census/raw_labels.jsonl'):
        r = json.loads(l)
        if r['pol'] != 1 or r['tier'] not in HUM or r['unit'] not in ('line', 'function') or not r.get('path') or r['ds'] in ('solidifi_slices', 'huanggai'): continue
        ct = canon.ctype(r['raw'], r['ds']); cls = [c for c, v in CT.items() if ct in v]
        if not cls: continue
        p = E + '/' + r['path']; fn = None
        if r.get('ls'): fn = LB.enclosing(p, int(r['ls']), r.get('le') and int(r['le']))[0]
        if fn is None and r.get('fn'): fn = byname(p, r['fn'])
        if fn:
            for c in cls: POS[c].setdefault(fkey(fn), (fn, p, r['path'], r['ds']))
    for x in map(json.loads, open(E + '/_runs/taxonomy_v2/findings_v2.jsonl')):
        cls = [c for c, v in V2.items() if x.get('v2_class') in v]
        if not cls: continue
        for lo in x['locs'][:3]:
            p = os.path.join(E, x['contest_dir'], 'code', lo['file'])
            fn = LB.enclosing(p, int(lo['line_start']), lo.get('line_end') and int(lo['line_end']))[0]
            if fn:
                for c in cls: POS[c].setdefault(fkey(fn), (fn, p, x['contest_dir'] + '/' + lo['file'], 'contest_' + x['tier']))
                break
    rnd = random.Random(42); NEGA = {}; NEGB = {}
    bc = sorted(glob.glob('/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset/SourceCodesCleaned1/NonVulnerable/*.sol')); rnd.shuffle(bc)
    for p in bc:
        L = LB.load(p)
        if not L: continue
        for a, b in L[1]:
            fn = L[0][a:b]
            if fn.lstrip().startswith('function'): NEGA.setdefault(fkey(fn), (fn, p, 'bccc_nv:' + os.path.basename(p), 'bccc_nonvuln'))
        if len(NEGA) >= 20000: break
    # safe-anchor negatives: SCRUBD 0-functions, un-injected functions of SolidiFI/HuangGai/injected12 hosts, zeus_safe, CGT property-false contracts
    haspos = C.defaultdict(set); scr0 = []; cgtneg = C.defaultdict(set); inj = set(); zs = set()
    for l in open(E + '/_runs/v9_all/census/raw_labels.jsonl'):
        r = json.loads(l)
        if not r.get('path'): continue
        p = E + '/' + r['path']
        if r['pol'] == 1: haspos[p].add((r.get('ls'), r.get('le')))
        if r['ds'] == 'scrubd' and r['pol'] == 0: scr0.append((p, r['fn']))
        if r['ds'] in ('solidifi', 'huanggai_train_v1', 'injected12'): inj.add(p)
        if r['ds'] == 'salzano2025' and r['sub'] == 'zeus_safe': zs.add(p)
        if r['ds'] == 'cgt' and r['pol'] == 0:
            ct = canon.ctype(r['raw'], r['ds'])
            for c, v in CT.items():
                if ct in v: cgtneg[c].add(p)
    for p, nm in scr0:
        fn = byname(p, nm)
        if fn: NEGB.setdefault(fkey(fn), (fn, p, 'scrubd:' + p, 'scrubd_0'))
    for p in sorted(inj | zs):
        L = LB.load(p)
        if not L: continue
        t = L[0]
        for a, b in L[1]:
            la = t.count('\n', 0, a) + 1; lb = t.count('\n', 0, b) + 1
            if p in inj and any(ls and la <= int(ls) <= lb for ls, le in haspos.get(p, ())): continue
            fn = t[a:b]
            if fn.lstrip().startswith('function'): NEGB.setdefault(fkey(fn), (fn, p, p, 'inj_host' if p in inj else 'zeus_safe'))
    NEGB_c = {c: dict(NEGB) for c in RULES}
    for c in RULES:
        for p in sorted(cgtneg[c] - set(haspos)):
            L = LB.load(p)
            if not L: continue
            for a, b in L[1]:
                fn = L[0][a:b]
                if fn.lstrip().startswith('function'): NEGB_c[c].setdefault(fkey(fn), (fn, p, p, 'cgt_false'))
    def cap(d, k=20000):
        ks = sorted(d); random.Random(42).shuffle(ks); return {x: d[x] for x in ks[:k]}
    NEGA = cap(NEGA)
    allfiles = sorted({v[2] for c in RULES for v in list(POS[c].values()) + list(NEGA.values()) + list(NEGB_c[c].values())})
    sr = random.Random(42); HALF = {f: ('S' if sr.random() < 0.5 else 'H') for f in allfiles}
    res = {}; units = {}
    for c in RULES:
        negb = cap({k: v for k, v in NEGB_c[c].items() if k not in POS[c]}); nega = {k: v for k, v in NEGA.items() if k not in POS[c]}
        def score(d):
            out = {'S': C.Counter(), 'H': C.Counter()}; n = {'S': 0, 'H': 0}; srcs = {'S': C.Counter(), 'H': C.Counter()}
            orr = {}
            for k, (fn, p, fk, src) in d.items():
                h = HALF[fk]; n[h] += 1; srcs[h][src] += 1
                try: e = eval_fn(c, fn, p)
                except Exception: e = {r: False for r in RULES[c]}
                for r, v in e.items(): out[h][r] += v
                orr[k] = e
            return out, n, srcs, orr
        P, nP, sP, eP = score(POS[c]); A, nA, sA, eA = score(nega); Bn, nB, sB, eB = score(negb)
        rr = {}
        for h in ('S', 'H'):
            for r in RULES[c]:
                rec = P[h][r] / max(1, nP[h]); nbg = nA[h] + nB[h]; bg = (A[h][r] + Bn[h][r]) / max(1, nbg)
                rr.setdefault(r, {})[h] = dict(n_pos=nP[h], recall=round(rec, 4), n_bg=nbg, bg=round(bg, 4), bg_bccc_nv=round(A[h][r] / max(1, nA[h]), 4),
                                               bg_safe=round(Bn[h][r] / max(1, nB[h]), 4), lift=round(rec / max(bg, 1 / max(1, nbg)), 2))
        kept = [r for r in RULES[c] if rr[r]['S']['lift'] >= 2.0 and rr[r]['S']['recall'] >= 0.30]
        def wil(k, n):
            if n == 0: return [0, 0]
            p = k / n; z = 1.96; d = 1 + z * z / n; m = (p + z * z / (2 * n)) / d; w = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
            return [round(m - w, 4), round(m + w, 4)]
        orres = {}
        for h in ('S', 'H'):
            kp = sum(1 for k, e in eP.items() if HALF[POS[c][k][2]] == h and any(e[r] for r in kept))
            kb = sum(1 for d_, e_ in ((nega, eA), (negb, eB)) for k, e in e_.items() if HALF[d_[k][2]] == h and any(e[r] for r in kept))
            nbg = nA[h] + nB[h]; rec = kp / max(1, nP[h]); bg = kb / max(1, nbg)
            orres[h] = dict(recall=round(rec, 4), recall_ci=wil(kp, nP[h]), bg=round(bg, 4), bg_ci=wil(kb, nbg), lift=round(rec / max(bg, 1 / max(1, nbg)), 2) if kept else None,
                            precision_proxy=round(rec * nP[h] / max(1e-9, rec * nP[h] + bg * nbg), 4) if kept else None)
        res[c] = dict(kept=kept, rules=rr, OR=orres, pos_sources={h: dict(sP[h]) for h in sP}, bg_sources={h: dict(sA[h] + sB[h]) for h in sA})
        print(c, 'kept', kept, json.dumps(orres))
    json.dump(res, open(OUT + '/strict_result.json', 'w'), indent=1)
elif MODE == 'count':
    R = json.load(open(OUT + '/strict_result.json'))
    out = {c: C.Counter() for c in RULES}; nvset = set()
    with gzip.open(U + '/SELECTION_D208.jsonl.gz', 'rt') as f:
        for l in f:
            r = json.loads(l); p = next((q for q in r['paths'] if q.startswith('/home/')), None)
            if not p: continue
            nv = r['kind'] == 'neg'
            L = LB.load(p)
            if not L: continue
            for c in RULES:
                kept = R[c]['kept']
                if not kept: continue
                nf = 0
                for a, b in L[1]:
                    fn = L[0][a:b]
                    if not fn.lstrip().startswith('function'): continue
                    try: e = eval_fn(c, fn, p)
                    except Exception: continue
                    if any(e[x] for x in kept): nf += 1
                if nf:
                    out[c]['contents'] += 1; out[c]['functions'] += nf; out[c]['contents_in_negatives'] += nv
                    out[c]['contents_bccc'] += 'bccc111k' in r['sources']
    json.dump({c: dict(v) for c, v in out.items()}, open(OUT + '/strict_counts.json', 'w'), indent=1); print({c: dict(v) for c, v in out.items()})
if MODE == 'flags':   # D235: per-content function counts of I5, I1-only (I1 and not I5), U2|U4 -> <out>/strict_flags.jsonl (for the final per-class counts)
    with gzip.open(U + '/SELECTION_D208.jsonl.gz', 'rt') as f, open(OUT + '/strict_flags.jsonl', 'w') as fo:
        for l in f:
            r = json.loads(l); p = next((q for q in r['paths'] if q.startswith('/home/')), None)
            if not p: continue
            L = LB.load(p)
            if not L: continue
            n5 = n1 = nu = 0
            for a, b in L[1]:
                fn = L[0][a:b]
                if not fn.lstrip().startswith('function'): continue
                try:
                    ei = eval_fn('IntegerOU', fn, p); eu = eval_fn('UnusedReturn', fn, p)
                except Exception: continue
                n5 += ei['I5']; n1 += ei['I1'] and not ei['I5']; nu += eu['U2'] or eu['U4']
            if n5 or n1 or nu:
                fo.write(json.dumps({'content_sha256': r['content_sha256'], 'kind': r['kind'], 'bccc': 'bccc111k' in r['sources'], 'I5': n5, 'I1_only': n1, 'UR': nu}) + '\n')
    print('flags done')
