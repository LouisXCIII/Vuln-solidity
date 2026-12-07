"""pick_by_class v1: collect function-level samples per vulnerability class from EVERY eligible source on this machine,
attach an evidence tier, normalise, de-duplicate (exact + near-duplicate MinHash) and group by project family.

Usage (from buildVocab/trainning/dataset):   python3 -I pick_by_class/build_pick_v1.py [--max-weak-neg N]
Outputs (pick_by_class/out/):  picks_v1.jsonl.gz   one row per kept sample (code included)
                               stats_v1.json       per class x tier x status counts, families, >=0.8 share, dedup counts
                               hashes_v1.tsv       sample id, exact hash, abstract hash  (for the formal session's
                                                   overlap check against val/test/sealed and the reserved benchmarks)
Never read here (reserved for evaluation): pairs_v3 val/test/sealed rows (filtered on the raw line before parsing),
SCRUBD, Salzano 2025, SmartBugs-curated, handlabel_slices*, independent_test, sealed_test*, DeFiHackLabs >= 2025.
No LLM decides a label. Class = deterministic rules: the project's title rules (taxonomy_v2 rules_v2 + V2MAP + TIGHT, as in
expanded_gold_build.map_classes) for audit findings; SWC ids for DAppSCAN/CVE; incident-title keywords for DeFiHackLabs.

Evidence tiers (higher = stronger):  T1-FIX      before side of a real fix pair (after side = paired negative)
                                     T1-EXPLOIT  function used in a real exploit (DeFiHackLabs < 2025 PoC, erebus front-run)
                                     T2-CVE      CVE claim with reviewed function localisation
                                     T2-AUDIT    judged H/M contest finding or audit-firm finding localised to the function
                                     T2-DAPPSCAN audit-report weakness annotated by the DAppSCAN authors (SWC, function, lines)
                                     T2-CGT      contract-level label VERIFIED BY HUMANS (Consolidated Ground Truth, di Angelo & Salzer),
                                                 localised to the 1-3 functions of that contract that contain the class mechanism;
                                                 CGT 'property does not hold' contracts give verified negatives (same mechanism, safe)
                                     T3-FORGE    audit finding extracted by FORGE (LLM extraction; class from our title rules)
                                     T3-TAG      Solodit finding whose class comes only from its Solodit tag (title rules silent)
Status: 'safe'  = family is a pairs_v3 TRAIN family, or a non-contest source whose name matches no contest family;
        'check' = contest-derived family that is not a TRAIN family (may be val/test/sealed): formal session clears it.
Class 'OtherLogic' = finding outside the 10 classes (business logic etc.): hard negative for every CL10 head."""
import os, sys, re, json, gzip, glob, zlib, hashlib, collections, argparse

HERE = os.path.dirname(os.path.abspath(__file__))
B = os.environ.get('DATASET_DIR', os.path.dirname(HERE)).rstrip('/') + '/'
E = B + 'external_benchmarks/'
R = E + 'raw_downloads/'
CL10 = ['Reentrancy', 'UncheckedCall', 'UnusedReturn', 'IntegerOU', 'Timestamp', 'TOD', 'AccessControl', 'CallToUnknown', 'DoS', 'DoSGas']
TIER_RANK = {'T1-FIX': 0, 'T1-EXPLOIT': 1, 'T2-CVE': 2, 'T2-AUDIT': 3, 'T2-CGT': 4, 'T2-DAPPSCAN': 5, 'T3-FORGE': 6, 'T3-TAG': 7, 'T1-EXPLOIT-aux': 8}
STATS = collections.Counter()

# ------------------------------------------------------------------ class rules (copied from expanded_gold_build.map_classes)
_rv2 = {}
exec(compile(open(E + '_runs/taxonomy_v2/rules_v2.py').read(), 'rules_v2', 'exec'), _rv2)
V2MAP = {'FrontRunning': 'TOD', 'MissingSlippageDeadline': 'TOD', 'UnsafeERC20': 'UnusedReturn', 'UncheckedCall': 'UnusedReturn',
         'IntegerOverflow': 'IntegerOU', 'UnsafeCast': 'IntegerOU', 'DoSRevert': 'DoS', 'DoSUnboundedLoop': 'DoSGas',
         'ArbitraryCall': 'CallToUnknown', 'Reentrancy': 'Reentrancy', 'AccessControl': 'AccessControl',
         'ProxyInitializer': 'AccessControl', 'BlockTimestampRandomness': 'Timestamp'}
TIGHT = {'DoSUnboundedLoop': re.compile(r'unbound|out[- ]of[- ]gas|block gas limit|gas grief|\bdos\b|denial|too many (?:epochs|items|entries|'
                                        r'users|elements|orders|positions|tokens|loans|deposits|rewards)|array .{0,20}(?:grow|large)|'
                                        r'large array|gas limit (?:dos|reached)|maximum gas', re.I),
         'BlockTimestampRandomness': re.compile(r'not (?:truly |really )?random|predictab|prevrandao|blockhash|block\.difficulty|'
                                                r'(?:weak|insecure|bad|manipulable) (?:source of )?random|source of random|'
                                                r'manipulat\w* .{0,25}(?:random|timestamp)|(?:miner|validator)s? can', re.I)}
UNSAFE_NOREBAS = re.compile(_rv2['CANDIDATES'][[c[0] for c in _rv2['CANDIDATES']].index('UnsafeERC20')][1].replace(r'rebas(?:e|ing|able)|', ''), re.I)
REBAS_TOKEN = re.compile(r'rebas\w*[/ \w-]{0,40}tokens?|tokens? .{0,20}rebas', re.I)

def map_title(title, desc=''):
    t = re.sub(r'\s+', ' ', title or ''); t = re.sub(r'\b\w*Permissionless\w+', 'X', t)
    raw, _, _ = _rv2['classify'](t, desc or '')
    if raw in TIGHT and not TIGHT[raw].search(t.replace('`', '')):
        h = [x for x in _rv2['title_hits'](t) if x != raw]; raw = (h[0] + '*') if h else 'none*'
    if raw == 'UnsafeERC20' and not UNSAFE_NOREBAS.search(t.replace('`', '')) and not REBAS_TOKEN.search(t): raw = 'none*'
    c = V2MAP.get(raw.rstrip('*'))
    if c and raw.endswith('*') and raw.rstrip('*') in TIGHT and not TIGHT[raw.rstrip('*')].search(t.replace('`', '')): c = None
    return c

SWC = {'101': 'IntegerOU', '104': 'UncheckedCall', '107': 'Reentrancy', '114': 'TOD', '116': 'Timestamp', '120': 'Timestamp',
       '113': 'DoS', '128': 'DoSGas', '105': 'AccessControl', '106': 'AccessControl', '115': 'AccessControl', '112': 'CallToUnknown'}
DHL_RX = [(c, re.compile(p, re.I)) for c, p in [
    ('Reentrancy', r're-?entran'), ('IntegerOU', r'overflow|underflow'),
    ('CallToUnknown', r'arbitrary (?:external )?call|arbitrary .{0,15}call|delegatecall|untrusted (?:call|input)|calldata'),
    ('AccessControl', r'access control|unprotected|unauthori|missing (?:auth|access|check|modifier|permission)|lack of (?:access|auth|permission)|'
                      r'initiali[sz]|anyone can|privilege|permission|onlyowner|ownership'),
    ('TOD', r'front-?run|sandwich|\bmev\b'), ('Timestamp', r'timestamp|randomness|random number|predictable'),
    ('UncheckedCall', r'unchecked (?:return|call)'), ('DoS', r'\bdos\b|denial')]]

# ------------------------------------------------------------------ Solidity helpers
def blank(s):
    s = re.sub(r'/\*.*?\*/', lambda m: re.sub(r'[^\n]', ' ', m.group()), s, flags=re.S)
    return re.sub(r'//[^\n]*', lambda m: ' ' * len(m.group()), s)

FN_HEAD = re.compile(r'\b(function\s+([A-Za-z_$][\w$]*)|constructor|fallback|receive|modifier\s+([A-Za-z_$][\w$]*))\s*\(')
def functions(src):
    """-> list of dict(name, ls, le, kind) for every function/modifier with a body (1-based inclusive lines)"""
    b = blank(src); out = []
    for m in FN_HEAD.finditer(b):
        name = m.group(2) or m.group(3) or m.group(1).split()[0]
        i = m.end(); depth = 1
        while i < len(b) and depth:                     # skip the parameter list
            depth += {'(': 1, ')': -1}.get(b[i], 0); i += 1
        j = i
        while j < len(b) and b[j] not in '{;': j += 1
        if j >= len(b) or b[j] == ';': continue          # declaration without body
        k = j + 1; d = 1
        while k < len(b) and d: d += {'{': 1, '}': -1}.get(b[k], 0); k += 1
        out.append(dict(name=name, ls=b.count('\n', 0, m.start()) + 1, le=b.count('\n', 0, k) + 1,
                        kind='modifier' if m.group(3) else 'function'))
    return out

VIEWISH = re.compile(r'\)\s*[^{;]*\b(view|pure|constant)\b')
def is_viewish(code):
    head = blank(code).split('{', 1)[0]
    return bool(VIEWISH.search(head))

def func_text(src, f):
    L = src.split('\n'); return '\n'.join(L[f['ls'] - 1:f['le']])

PRAGMA = re.compile(r'pragma\s+solidity\s+([^;]+);')
def pragma_ge08(src):
    m = PRAGMA.search(blank(src))
    if not m: return None
    v = re.findall(r'0\.(\d+)', m.group(1))
    return (min(int(x) for x in v) >= 8) if v else None

TOK = re.compile(r'[A-Za-z_$][\w$]*|0x[0-9a-fA-F]+|\d+(?:\.\d+)?|"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[^\s\w]')
KEEP = set('''function modifier constructor fallback receive returns return if else for while do break continue require assert revert
emit event error mapping struct enum memory storage calldata public private internal external view pure payable virtual override
constant immutable new delete msg sender value data sig tx origin block timestamp number difficulty prevrandao gasleft this super
address uint int bool bytes string unchecked try catch call delegatecall staticcall send transfer transferFrom approve balanceOf
selfdestruct keccak256 abi encode encodePacked decode ecrecover true false'''.split())
def toks(code): return TOK.findall(blank(code))
def exact_hash(code): return hashlib.sha1(' '.join(toks(code)).encode('utf-8', 'surrogateescape')).hexdigest()
def abstract(tk):
    return ['ID' if (re.match(r'[A-Za-z_$]', t) and t not in KEEP and not re.match(r'u?int\d+$|bytes\d+$', t)) else
            ('LIT' if re.match(r'\d|0x|["\']', t) else t) for t in tk]
def abstract_hash(code): return hashlib.sha1(' '.join(abstract(toks(code))).encode()).hexdigest()

CALLKW = {'if', 'for', 'while', 'require', 'assert', 'revert', 'return', 'emit', 'new', 'keccak256', 'abi', 'address', 'payable', 'uint',
          'uint256', 'int', 'int256', 'bytes', 'bytes32', 'string', 'bool', 'type', 'super', 'this', 'function', 'modifier', 'mapping'}
def callee_code(code, fs, src, self_name, depth=2, cap_fns=6, cap_chars=8000):
    """text of same-file functions/modifiers called (directly, then one level deeper) by this function, incl. its modifiers"""
    if not src or not fs: return ''
    byname = collections.defaultdict(list)
    for f in fs: byname[f['name']].append(f)
    out, seen, frontier = [], {self_name}, [code]
    for _ in range(depth):
        nxt = []
        for c in frontier:
            for n in re.findall(r'\b([A-Za-z_$][\w$]*)\s*\(', blank(c)):
                if n in seen or n in CALLKW or n not in byname: continue
                seen.add(n)
                for f in byname[n][:2]:
                    t = func_text(src, f); out.append(t); nxt.append(t)
                if len(out) >= cap_fns: break
        frontier = nxt
    s = '\n'.join(out); return s[:cap_chars]

# ------------------------------------------------------------------ families
GEN = {'update', 'contest', 'audit', 'fix', 'review', 'ii', 'iii', 'iv', 'new', 'judging', 'findings', 'protocol', 'finance', 'network',
       'code', 'v1', 'v2', 'v3', 'v4', 'v5', 'smart', 'contract', 'contracts', 'security', 'report', 'final', 'token', 'core'}
ALIAS = {'symmio': 'symmetrical', 'symm': 'symmetrical', 'nounsdao': 'nouns', 'nounsbuilder': 'nouns', 'flatmoney': 'flat',
         'initcapital': 'init', 'amphor': 'amphora'}
def family_of(name):
    s = re.sub(r'@.*$', '', name.lower()); s = re.sub(r'^\d{4}-\d{2}-', '', s)
    parts = [p for p in re.split(r'[^a-z0-9]+', s) if p and p not in GEN and not p.isdigit()]
    f = parts[0] if parts else s
    return ALIAS.get(f, f)

# ------------------------------------------------------------------ sample store
SAMPLES = []
# a view/pure function cannot be the vulnerable site of these classes (it changes no state, makes no state-changing call);
# it is often only the 'read point' an exploit uses (e.g. getReserves in erebus TOD traces) -> never a positive here
VIEW_EXCLUDED = {'TOD', 'DoSGas', 'UncheckedCall', 'UnusedReturn', 'Reentrancy', 'AccessControl', 'CallToUnknown', 'Timestamp'}   # IntegerOU kept: pure math helpers (unsafe casts) are real sites
def add(source, tier, cls, label, code, family, *, status, file='', func='', ls=0, le=0, ge08=None, pair=None, ref='', extra=None, ctx=None):
    if not code or len(code) < 20: STATS['drop_empty_code'] += 1; return
    view = is_viewish(code)
    if label == 1 and view and cls in VIEW_EXCLUDED: STATS['pos_view_fn_dropped_' + source] += 1; return
    SAMPLES.append(dict(source=source, tier=tier, cls=cls, label=label, family=family, status=status, file=file, func=func, ls=ls, le=le,
                        ge08=ge08, pair=pair, ref=ref, view=view, code=code, h=exact_hash(code), ha=abstract_hash(code),
                        callee_code=callee_code(code, ctx[1], ctx[0], func) if ctx else '', **(extra or {})))

def read(p):
    try: return open(p, errors='replace').read()
    except OSError: STATS['missing_file'] += 1; return None

# ------------------------------------------------------------------ 1) pairs_v3 TRAIN fix pairs
TRAIN_FAMS = set()
def src_pairs():
    p = B + 'u1/pairs_v3/pair_contract_v3.jsonl.gz'
    if not os.path.exists(p): STATS['pairs_missing'] += 1; return
    seen = set()
    for line in gzip.open(p, 'rt'):
        if '"split": "train"' not in line: continue           # val/test/sealed never parsed
        r = json.loads(line)
        if r.get('split') != 'train': continue
        TRAIN_FAMS.add(r['family'])
        k = (r['file_pair_id'], r['before_file_sha256'])
        if k in seen: continue
        seen.add(k)
        if r.get('trivial_change'): STATS['pairs_trivial'] += 1; continue
        cls = map_title(r.get('issue_title', '')) or 'OtherLogic'
        fb = {f['name']: f for f in functions(r['before_file'])}; fa = {f['name']: f for f in functions(r['after_file'])}
        ge = pragma_ge08(r['before_file'])
        for n in (r.get('changed_fns') or [])[:3]:
            if n not in fb: STATS['pairs_fn_unresolved'] += 1; continue
            cb = func_text(r['before_file'], fb[n]); ca = func_text(r['after_file'], fa[n]) if n in fa else None
            if ca is not None and exact_hash(cb) == exact_hash(ca): STATS['pairs_fn_unchanged'] += 1; continue
            pid = '%s:%s' % (r['file_pair_id'], n)
            add('pairs_v3', 'T1-FIX', cls, 1, cb, r['family'], status='safe', file=r.get('before_path', ''), func=n, ls=fb[n]['ls'],
                le=fb[n]['le'], ge08=ge, pair=pid, ref=r['file_pair_id'], extra=dict(contest=r.get('contest'), date=r.get('date')),
                ctx=(r['before_file'], list(fb.values())))
            if ca is not None:
                add('pairs_v3', 'T1-FIX', cls, 0, ca, r['family'], status='safe', file=r.get('before_path', ''), func=n, ls=fa[n]['ls'],
                    le=fa[n]['le'], ge08=pragma_ge08(r['after_file']), pair=pid, ref=r['file_pair_id'],
                    extra=dict(contest=r.get('contest'), date=r.get('date')), ctx=(r['after_file'], list(fa.values())))

# ------------------------------------------------------------------ 2) audit findings (Sherlock / Code4rena, function-level)
CONTEST_FAMS = set()
def contest_dir(source, contest, commit):
    root = R + 'audit_contests/' + ('sherlock' if source == 'sherlock' else 'code4rena') + '/'
    c = glob.glob(root + glob.escape(contest) + '@' + (commit or '')[:12] + '*') or glob.glob(root + glob.escape(contest) + '@*')
    return c[0] if c else None

def src_audit():
    p = B + 'audit_findings_all.json'
    if not os.path.exists(p): STATS['audit_missing'] += 1; return
    A = json.load(open(p)); cache = {}
    for x in A: CONTEST_FAMS.add(family_of(x['contest']))
    for x in A:
        if not x.get('function') and not x.get('file'): STATS['audit_no_function'] += 1; continue
        cls = map_title(x.get('title', '')) or 'OtherLogic'
        d = contest_dir(x['source'], x['contest'], x.get('commit'))
        if not d: STATS['audit_no_contest_dir'] += 1; continue
        fp = d + '/code/' + x['file']
        if fp not in cache:
            s = read(fp); cache[fp] = (s, functions(s) if s else [])
        s, fs = cache[fp]
        if not s: continue
        if x.get('function'):
            cand = [f for f in fs if f['name'] == x['function']]
        else:   # no function in the finding: the function that contains the cited line, else the one named in backticks in the title
            ln = x.get('line_start'); nm = set(re.findall(r'`([A-Za-z_$][\w$]*)(?:\(\))?`', x.get('title', '')))
            cand = sorted([f for f in fs if f['kind'] == 'function' and ln and f['ls'] <= ln <= f['le']], key=lambda f: f['le'] - f['ls'])[:1] \
                or [f for f in fs if f['kind'] == 'function' and f['name'] in nm]
            if len({f['name'] for f in cand}) != 1: STATS['audit_no_function'] += 1; continue
            STATS['audit_fn_from_line_or_title'] += 1
        if len(cand) > 1 and x.get('line_start'):
            cand = [f for f in cand if f['ls'] <= x['line_start'] <= f['le']] or cand[:1]
        if not cand: STATS['audit_fn_unresolved'] += 1; continue
        f = cand[0]; fam = family_of(x['contest'])
        add('audit_' + x['source'], 'T2-AUDIT', cls, 1, func_text(s, f), fam, status='safe' if fam in TRAIN_FAMS else 'check',
            file=x['file'], func=f['name'], ls=f['ls'], le=f['le'], ge08=pragma_ge08(s), ref='%s:%s' % (x['contest'], x.get('finding_src')),
            extra=dict(contest=x['contest'], severity=x.get('severity')), ctx=(s, fs))

# ------------------------------------------------------------------ 3) DAppSCAN (SWC annotations with function + lines)
def src_dappscan():
    root = R + 'dappscan_labels/'
    files = glob.glob(root + 'DAppSCAN-source/SWCsource/**/*.json', recursive=True)
    if not files: STATS['dappscan_missing'] += 1; return
    for jp in files:
        try: j = json.load(open(jp))
        except Exception: STATS['dappscan_bad_json'] += 1; continue
        s = read(root + j.get('filePath', ''))
        if not s: continue
        proj = os.path.relpath(jp, root + 'DAppSCAN-source/SWCsource/').split('/')[0]
        fam = family_of(proj.split('-', 1)[1] if '-' in proj else proj)
        fs = functions(s); ge = pragma_ge08(s)
        for w in j.get('SWCs', []):
            m = re.match(r'SWC-(\d+)', w.get('category', '')); cls = SWC.get(m.group(1)) if m else None
            if not cls: STATS['dappscan_swc_unmapped'] += 1; continue
            lm = re.findall(r'L(\d+)', w.get('lineNumber', '')); l0 = int(lm[0]) if lm else None
            cand = [f for f in fs if f['name'] == w.get('function')]
            if l0: cand = [f for f in cand if f['ls'] <= l0 <= f['le']] or [f for f in fs if f['ls'] <= l0 <= f['le']]
            if not cand: STATS['dappscan_fn_unresolved'] += 1; continue
            f = min(cand, key=lambda f: f['le'] - f['ls'])
            add('dappscan', 'T2-DAPPSCAN', cls, 1, func_text(s, f), 'dappscan:' + fam,
                status='check' if fam in CONTEST_FAMS and fam not in TRAIN_FAMS else 'safe',
                file=j.get('filePath', ''), func=f['name'], ls=f['ls'], le=f['le'], ge08=ge, ref=proj, extra=dict(swc=w.get('category')),
                ctx=(s, fs))

# ------------------------------------------------------------------ 4) FORGE-Curated (vfp-vuln: findings + affected files)
BT = re.compile(r'`([A-Za-z_$][\w$]*)(?:\([^`]*\))?`|\b([A-Za-z_$][\w$]*)\(\)')
def src_forge():
    files = sorted(glob.glob(E + 'forge_curated/flatten/vfp-vuln/vfp_*.json'))
    if not files: STATS['forge_missing'] += 1; return
    for jp in files:
        try: j = json.load(open(jp))
        except Exception: STATS['forge_bad_json'] += 1; continue
        proj = j.get('project_name', ''); fam = family_of(re.sub(r'\.pdf$', '', proj))
        aff = j.get('affected_files') or {}
        fdefs = {fn: functions(code) for fn, code in aff.items()}
        for fi in j.get('findings', []):
            cls = map_title(fi.get('title', ''), fi.get('description', '')) or 'OtherLogic'
            names = []
            for loc in (fi.get('location') or []):
                names += re.findall(r'[A-Za-z_$][\w$]*', str(loc))
            for m in BT.finditer((fi.get('title') or '') + ' ' + (fi.get('description') or '')[:600]):
                names.append(m.group(1) or m.group(2))
            hits = []
            for fn, defs in fdefs.items():
                for f in defs:
                    if f['name'] in names and (fn, f['name']) not in [(h[0], h[1]['name']) for h in hits]: hits.append((fn, f))
            if not hits or len(hits) > 2: STATS['forge_unlocalised' if not hits else 'forge_too_many_fns'] += 1; continue
            for fn, f in hits:
                add('forge', 'T3-FORGE', cls, 1, func_text(aff[fn], f), 'forge:' + fam,
                    status='check' if fam in CONTEST_FAMS and fam not in TRAIN_FAMS else 'safe',
                    file=fn, func=f['name'], ls=f['ls'], le=f['le'], ge08=pragma_ge08(aff[fn]), ref='%s#%s' % (j['vfp_id'], fi.get('id')),
                    extra=dict(severity=fi.get('severity'), cwe=fi.get('category')), ctx=(aff[fn], fdefs[fn]))

# ------------------------------------------------------------------ 5) CVE Smart Contracts
def src_cve():
    root = R + 'cve_smart_contracts/'
    if not os.path.exists(root + 'cve.json'): STATS['cve_missing'] += 1; return
    recs = json.load(open(root + 'cve.json'))['records']
    for cid, r in recs.items():
        sw = ((((r.get('labels') or {}).get('SWC') or {}).get('primary') or {}).get('id') or '').replace('SWC-', '')
        cls = SWC.get(sw)
        if not cls: STATS['cve_class_unmapped'] += 1; continue
        sp = ((r.get('artifacts') or {}).get('source') or {}).get('path')
        s = read(root + sp) if sp else None
        if not s: continue
        name = ((r.get('artifacts') or {}).get('source') or {}).get('contract', '')
        for loc in ((r.get('localization') or {}).get('locations') or []):
            fn = loc.get('function') or {}
            a, b = fn.get('start_line'), fn.get('end_line')
            if not a or not b: STATS['cve_no_lines'] += 1; continue
            code = '\n'.join(s.split('\n')[a - 1:b])
            add('cve', 'T2-CVE', cls, 1, code, 'cve:' + name.lower(), status='safe', file=sp, func=(fn.get('signature') or '').split('(')[0],
                ls=a, le=b, ge08=pragma_ge08(s), ref=cid, ctx=(s, functions(s)))

# ------------------------------------------------------------------ 6) erebus-redgiant real front-running (zhang_tod_gold.json)
def src_erebus():
    p = B + 'zhang_tod_gold.json'
    if not os.path.exists(p): STATS['erebus_missing'] += 1; return
    cache = {}
    for x in json.load(open(p)):
        sp = E + x['sol'].split('external_benchmarks/', 1)[1]
        if sp not in cache:
            s = read(sp); cache[sp] = (s, functions(s) if s else [])
        s, fs = cache[sp]
        if not s: continue
        n = x['func'].split('(')[0]; cand = [f for f in fs if f['name'] == n]
        if not cand: STATS['erebus_fn_unresolved'] += 1; continue
        f = cand[0]
        add('erebus', 'T1-EXPLOIT' if x.get('core') else 'T1-EXPLOIT-aux', 'TOD', 1, func_text(s, f), 'erebus:' + x['contract'].lower(),
            status='safe', file=x['rel'], func=n, ls=f['ls'], le=f['le'], ge08=pragma_ge08(s), ref=x['rel'], ctx=(s, fs))

# ------------------------------------------------------------------ 7) DeFiHackLabs < 2025 exploited entry functions
def src_dhl():
    p = B + 'u1/dhl_exploited_fns.jsonl'; t = B + 'u1/dhl_readme_titles.json'
    if not os.path.exists(p) or not os.path.exists(t): STATS['dhl_missing'] += 1; return
    titles = json.load(open(t)); V = R + 'weak_class/dhl_victims_etherscan/'
    for line in open(p):
        e = json.loads(line)
        if e['month'] >= '2025-01': STATS['dhl_2025plus_skipped'] += 1; continue
        title = titles.get(e['exploit']) or ''
        cls = next((c for c, rx in DHL_RX if rx.search(title)), 'OtherLogic')
        for d in e.get('defs', [])[:1]:
            s = read(V + d['path'])
            if not s: continue
            a, b = d['lines']
            add('defihacklabs', 'T1-EXPLOIT', cls, 1, '\n'.join(s.split('\n')[a - 1:b]), 'dhl:' + e['exploit'].split('/')[-1].replace('_exp.sol', '').lower(),
                status='safe', file=d['path'], func=e['fn'], ls=a, le=b, ge08=pragma_ge08(s), ref=e['exploit'], extra=dict(month=e['month']),
                ctx=(s, functions(s)))

# ------------------------------------------------------------------ 8) Solodit (only if solodit_fetch.py + solodit_locate.py were run)
CONTEST_HOSTS = re.compile(r'code4rena|sherlock|cantina|codehawks|hats\.finance', re.I)
def src_solodit():
    p = R + 'solodit/located.jsonl'
    if not os.path.exists(p): STATS['solodit_not_run'] += 1; return
    for line in open(p):
        x = json.loads(line); fam = family_of(x.get('protocol') or x.get('repo', '').split('/')[-1])
        contest = bool(CONTEST_HOSTS.search(x.get('contest_link') or '') or CONTEST_HOSTS.search(x.get('firm') or ''))
        status = 'safe' if fam in TRAIN_FAMS else ('check' if (contest or fam in CONTEST_FAMS) else 'safe')
        add('solodit', x.get('tier') or 'T2-AUDIT', x['cls'], 1, x['code'], ('' if contest else 'solodit:') + fam, status=status,
            file='%s/%s' % (x['repo'], x['path']), func=x['func'], ls=x['ls'], le=x['le'], ge08=x.get('ge08'), ref='solodit:%s' % x['id'],
            extra=dict(firm=x.get('firm'), impact=x.get('impact'), tags=x.get('tags'), commit=x.get('commit')))

# ------------------------------------------------------------------ 9) CGT: human-verified contract labels, localised by mechanism
CGT_SWC = {'104': 'UncheckedCall', '128': 'DoSGas', '112': 'CallToUnknown', '116': 'Timestamp', '120': 'Timestamp', '107': 'Reentrancy',
           '113': 'DoS', '101': 'IntegerOU', '115': 'AccessControl', '105': 'AccessControl', '106': 'AccessControl'}
CGT_MECH = {'101': 'IntegerOUStrict', '116': 'TimestampAny', '120': 'TimestampAny', '115': 'AccessControl115', '105': 'AccessControl105', '106': 'AccessControl105'}
PRIV_HEAD = re.compile(r'\bonly[A-Z]\w*|\bonly(?:owner|admin|governance|role|operator|authorized)\b', re.I)
ACC_BODY = re.compile(r'(?:require|if)\s*\(\s*(?:msg\.sender|_msgSender\(\))\s*[=!]=|isOwner\s*\(|hasRole\s*\(', re.I)
def _hb(code):
    b = blank(code); i = b.find('{'); return (b[:i], b[i + 1:]) if i >= 0 else (b, '')
def _params(head):
    m = re.search(r'\(([^)]*)\)', head); return [p.split()[-1] for p in (m.group(1).split(',') if m else []) if len(p.split()) >= 2]
def _stmt_unchecked_lowcall(body):
    for m in re.finditer(r'\.\s*(?:call|send|delegatecall)\b', body):
        st = max(body.rfind(';', 0, m.start()), body.rfind('{', 0, m.start()), body.rfind('}', 0, m.start())) + 1
        stmt = body[st:m.start()]
        if re.search(r'\b(require|assert|if|return|bool|while)\b|=', stmt): continue
        return True
    return False
TRUSTED_RECV = {'msg.sender', 'tx.origin', 'owner', '_owner', 'owner()', 'admin', 'creator', 'wallet', 'beneficiary', 'developer', 'dev',
                'ceoaddress', 'cfoaddress', 'cooaddress', 'this', 'multisig', 'treasury', 'feeaddress', 'devaddress', 'teamaddress'}
def _push_receivers(body):
    """receivers of ETH pushes that revert the whole tx on failure: X.transfer(one arg), require/assert(X.send|X.call...), if(!X.send(..)) throw/revert"""
    R = r'((?:payable|address)\s*\(\s*[\w$\[\].]+\s*\)|[A-Za-z_$][\w$]*(?:\[[^\]]*\])*(?:\.[A-Za-z_$][\w$]*(?:\[[^\]]*\])*)*)'
    for m in re.finditer(R + r'\s*\.\s*transfer\s*\(', body):
        i, d = m.end(), 1
        while i < len(body) and d:
            d += body[i] == '('; d -= body[i] == ')'
            if d == 1 and body[i] == ',': break
            i += 1
        if d == 0: yield m.group(1)
    for m in re.finditer(r'(?:require|assert)\s*\(\s*' + R + r'\s*\.\s*(?:send\s*\(|call\s*(?:\.value|\{))', body): yield m.group(1)
    for m in re.finditer(r'if\s*\(\s*!\s*' + R + r'\s*\.\s*send\s*\([^;]*?\)\s*\)\s*(?:\{\s*)?(?:throw|revert)', body): yield m.group(1)
TRUSTED_PAT = re.compile(r'wallet|treasury|beneficiar|fee|^_?dev|team|admin|creator|ceo|cfo|coo|founder|platform|company|project|vault|multisig|^_?owner$', re.I)
def _untrusted_receiver(x, ps):
    m = re.match(r'(?:payable|address)\s*\(\s*([\w$\[\].]+)\s*\)$', x)
    x = (m.group(1) if m else x).strip()
    base = re.split(r'[\[.]', x)[0]
    return (x.lower() not in TRUSTED_RECV and base.lower() not in TRUSTED_RECV and not TRUSTED_PAT.search(base) and base not in ps
            and base not in ('msg', 'tx'))
def mechanism(cls, code):
    """does this function body contain the mechanism of cls? (localisation of contract-level labels; deterministic)"""
    head, body = _hb(code); ps = _params(head)
    if re.search(r'\b(view|pure|constant)\b', head) and cls != 'IntegerOU': return False
    if cls == 'UncheckedCall': return _stmt_unchecked_lowcall(body)
    if cls == 'DoSGas':
        if PRIV_HEAD.search(head) or ACC_BODY.search(body[:300]): return False
        for m in re.finditer(r'\bfor\s*\([^;]*;([^;]*);', body):
            ids = [i for i in re.findall(r'[A-Za-z_$][\w$.]*', m.group(1)) if not re.match(r'^(?:i|j|k|idx|index)$', i)]
            if ids and ids[-1].split('.')[0] not in ps: return True
        return bool(re.search(r'\bwhile\s*\(', body))
    if cls == 'CallToUnknown':
        t = ps + ['msg.data', 'msg_data']
        return bool(re.search(r'(?:\b(?:%s)\b[^;]*?\.\s*(?:call|delegatecall|callcode)\b|\.\s*(?:delegatecall|callcode)\s*(?:\.value\([^)]*\))?\s*\([^;]*\b(?:%s)\b)' % (('|'.join(map(re.escape, t)),) * 2), body)) if ps or 'msg.data' in body else False
    if cls == 'Timestamp116':   # block values used as a clock inside the condition itself (balanced parentheses, not the next statement)
        for m in re.finditer(r'\b(?:if|require|assert|while)\s*\(', body):
            i, d = m.end(), 1
            while i < len(body) and d: d += {'(': 1, ')': -1}.get(body[i], 0); i += 1
            if re.search(r'\bnow\b|block\.(?:timestamp|number)', body[m.end():i]): return True
        return False
    if cls == 'IntegerOUStrict':   # raw arithmetic that writes storage, or that takes a caller-controlled operand (param / msg.value)
        if re.search(r'\b(view|pure|constant)\b', head) or re.search(r'\.\s*(?:add|sub|mul)\s*\(', body): return False
        if re.search(r'\b\w+(?:\[[^\]]*\])*(?:\.\w+)*\s*(?:\+=|-=|\*=)', body): return True
        if re.search(r'\b\w+(?:\[[^\]]*\])+(?:\.\w+)*\s*=(?!=)[^;]*[\w\])]\s*[-+*]\s*[\w(]', body): return True
        ctl = [re.escape(p) for p in ps] + [r'msg\.value']
        return bool(ctl and re.search(r'(?:\b(?:%s)\b\s*[-+*]\s*[\w(]|[\w\])]\s*[-+*]\s*\b(?:%s)\b)' % ('|'.join(ctl), '|'.join(ctl)), body))
    if cls == 'Timestamp120':   # chain attributes used as a source of randomness (inside the hash call itself, or modulo)
        if re.search(r'(?:\bnow\b|block\.(?:timestamp|number|difficulty))\s*%|\bblock\.blockhash\s*\(|\bblockhash\s*\(', body): return True
        for m in re.finditer(r'(?:keccak256|sha3|sha256)\s*\(', body):
            i, d = m.end(), 1
            while i < len(body) and d: d += {'(': 1, ')': -1}.get(body[i], 0); i += 1
            if re.search(r'\bnow\b|block\.(?:timestamp|number|difficulty|coinbase|gaslimit)', body[m.end():i]): return True
        return False
    if cls == 'TimestampAny':   # CGT maps 'block info / block state dependency' (clock use) to SWC-120 too, so both readings count
        return mechanism('Timestamp116', code) or mechanism('Timestamp120', code)
    if cls == 'AccessControl115':   # authorisation through tx.origin
        return bool(re.search(r'tx\.origin\s*[!=]=|[!=]=\s*tx\.origin', body))
    if cls == 'AccessControl105':   # ether / selfdestruct reachable by anyone (no modifier, no sender check)
        if PRIV_HEAD.search(head) or ACC_BODY.search(body) or re.search(r'\b(internal|private)\b', head): return False
        return bool(re.search(r'\b(?:selfdestruct|suicide)\s*\(', body) or
                    any(_untrusted_receiver(x, []) and not re.match(r'msg\.sender', x) for x in _push_receivers(body)) or
                    re.search(r'\b(\w+)\s*\.\s*(?:transfer|send)\s*\(', body) and any(re.search(r'\b%s\s*\.\s*(?:transfer|send)\s*\(' % re.escape(p), body) for p in ps))
    if cls == 'Timestamp':
        return bool(re.search(r'(?:if|require|while|return)\s*\([^;{]*(?:\bnow\b|block\.(?:timestamp|number)|blockhash)|(?:keccak256|sha3|sha256)\s*\([^;]*(?:\bnow\b|block\.(?:timestamp|number|difficulty)|blockhash)|(?:\bnow\b|block\.timestamp)\s*%', body))
    if cls == 'Reentrancy':
        m = re.search(r'\.\s*call\s*(?:\.value\s*\(|\{)|\.\s*call\s*\(', body)
        return bool(m and re.search(r'\b\w+(?:\[[^\]]*\])+\s*(?:[-+]?=)(?!=)|\b\w+\s*(?:[-+]=)', body[m.end():]))
    if cls == 'DoS':      # a payment that reverts on failure, pushed to an address an outsider can control (not caller, not owner/param)
        if PRIV_HEAD.search(head) or ACC_BODY.search(body[:300]): return False
        return any(_untrusted_receiver(x, ps) for x in _push_receivers(body))
    if cls == 'IntegerOU':
        if re.search(r'\.\s*(?:add|sub|mul)\s*\(', body): return False
        return bool(re.search(r'\b\w+(?:\[[^\]]*\])*\s*(?:\+=|-=|\*=)|[\w\])]\s*[-+*]\s*[\w(]', body))
    if cls == 'AccessControl':
        if PRIV_HEAD.search(head) or ACC_BODY.search(body): return bool(re.search(r'tx\.origin', body))
        return bool(re.search(r'\b(?:selfdestruct|suicide)\s*\(|\.\s*(?:transfer|send)\s*\(|\.\s*call\s*(?:\.value|\{)|tx\.origin', body)) and bool(re.search(r'\b(public|external)\b', head) or not re.search(r'\b(internal|private)\b', head))
    return False

def src_cgt():
    import csv
    root = E + 'cgt/'
    if not os.path.exists(root + 'consolidated.csv'): STATS['cgt_missing'] += 1; return
    rd = list(csv.reader(open(root + 'consolidated.csv'), delimiter=';')); h = rd[0]; rows = [dict(zip(h, x)) for x in rd[1:]]
    banned = {r['fp_sol'] for r in rows if r['dataset'] in ('SBcurated', 'SolidiFI') and r['fp_sol']}   # test set + synthetic
    # SmartBugs-curated was built from SWC-registry / not-so-smart-contracts examples, so those two and any contract that shares a
    # name with an SBcurated contract may be a copy of a reserved test contract: kept as 'check' until the formal overlap check clears it
    sb_names = {r['contractname'].lower() for r in rows if r['dataset'] == 'SBcurated' and r['contractname']}
    GENERIC = {'token', 'erc20', 'ownable', 'safemath', 'crowdsale', 'standardtoken', 'basictoken', 'mytoken', 'contract', 'wallet', 'test'}
    done = set(); cache = {}
    for r in rows:
        cls = CGT_SWC.get(r['swc']); fp = r['fp_sol']
        if not cls or not fp or r['dataset'] in ('SBcurated', 'SolidiFI') or fp in banned: continue
        lab = 1 if r['property_holds'] == 't' else 0
        if (fp, cls, lab) in done: continue
        done.add((fp, cls, lab))
        if fp not in cache:
            s = read(root + 'source/' + fp + '.sol'); cache[fp] = (s, functions(s) if s else [])
        s, fs = cache[fp]
        if not s: continue
        cname = (r['contractname'] or '').lower()
        mech = 'IntegerOU' if (lab == 0 and r['swc'] == '101') else CGT_MECH.get(r['swc'], cls)
        hits = [f for f in fs if f['kind'] == 'function' and f['name'].lower() not in ('constructor', cname) and mechanism(mech, func_text(s, f))]
        if not hits: STATS['cgt_%s_no_mechanism_fn' % ('pos' if lab else 'neg')] += 1; continue
        if lab == 1 and len(hits) > 3: STATS['cgt_pos_ambiguous_gt3'] += 1; continue
        name = (r['contractname'] or '').lower()
        fam = 'cgt:' + (name if len(name) >= 6 and name not in GENERIC else fp)
        status = 'check' if r['dataset'] in ('SWCregistry', 'NotSoSmartC') or name in sb_names else 'safe'
        STATS['cgt_%s_%s' % ('pos' if lab else 'neg', status)] += 1
        for f in hits[:6]:
            add('cgt', 'T2-CGT', cls, lab, func_text(s, f), fam, status=status, file=fp + '.sol',
                func=f['name'], ls=f['ls'], le=f['le'], ge08=pragma_ge08(s), ref='%s:%s:%s' % (r['dataset'], r['id'], r['property']),
                extra=dict(swc=r['swc']), ctx=(s, fs))

# ------------------------------------------------------------------ 10) ASE'25 access-control benchmark (DeFiHackLabs/CVE + Code4rena)
def xlsx_rows(path):
    """minimal .xlsx reader (stdlib only): {sheet_name: [[cell values]]}, cached values for formulas"""
    import zipfile, xml.etree.ElementTree as ET
    ns = {'m': 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'}
    z = zipfile.ZipFile(path); ss = []
    if 'xl/sharedStrings.xml' in z.namelist():
        for si in ET.fromstring(z.read('xl/sharedStrings.xml')).findall('m:si', ns):
            ss.append(''.join(t.text or '' for t in si.iter('{%s}t' % ns['m'])))
    wb = ET.fromstring(z.read('xl/workbook.xml'))
    rels = ET.fromstring(z.read('xl/_rels/workbook.xml.rels'))
    rid = {r.get('Id'): r.get('Target') for r in rels}
    out = {}
    for sh in wb.find('m:sheets', ns):
        tgt = rid[sh.get('{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id')]
        x = ET.fromstring(z.read('xl/' + tgt.lstrip('/').replace('xl/', '')))
        rows = []
        for row in x.iter('{%s}row' % ns['m']):
            vals = {}
            for c in row.findall('m:c', ns):
                col = re.match(r'[A-Z]+', c.get('r')).group(); v = c.find('m:v', ns); t = c.get('t')
                if v is None:
                    is_ = c.find('m:is', ns); val = ''.join(tt.text or '' for tt in is_.iter('{%s}t' % ns['m'])) if is_ is not None else None
                else: val = ss[int(v.text)] if t == 's' else v.text
                idx = 0
                for ch in col: idx = idx * 26 + ord(ch) - 64
                vals[idx - 1] = val
            rows.append([vals.get(i) for i in range(max(vals) + 1)] if vals else [])
        out[sh.get('name')] = rows
    return out

def src_ase25():
    root = E + 'accesscontrol_ase25/repo/datasets/'
    if not os.path.exists(root + 'datasets.xlsx'): STATS['ase25_missing'] += 1; return
    sheets = xlsx_rows(root + 'datasets.xlsx')
    dirs = {d.split('@', 1)[-1].lower(): d for d in os.listdir(root + 'DeFiHackLabsCVEs')} if os.path.isdir(root + 'DeFiHackLabsCVEs') else {}
    def solfiles(d): return [p for p in glob.glob(d + '/**/*.sol', recursive=True) if not re.search(r'/(?:@openzeppelin|openzeppelin|lib|node_modules|interfaces?)/', p)]
    def emit(files, fname, tier, fam, status, ref):
        n = 0
        for p in files:
            s = read(p)
            if not s: continue
            fs = functions(s)
            for f in fs:
                if f['name'] == fname:
                    add('ase25', tier, 'AccessControl', 1, func_text(s, f), fam, status=status, file=os.path.relpath(p, root), func=fname,
                        ls=f['ls'], le=f['le'], ge08=pragma_ge08(s), ref=ref, ctx=(s, fs)); n += 1
        if not n: STATS['ase25_fn_unresolved'] += 1
    for sh, rows in sheets.items():
        hdr = [str(x or '') for x in rows[0]] if rows else []
        i_date = hdr.index('Date') if 'Date' in hdr else None          # first 'Date' column = raw yyyymmdd (later ones are formulas)
        for r in rows[1:]:
            d = dict(zip(hdr, r))
            if i_date is not None: d['Date'] = r[i_date] if i_date < len(r) else None
            fn = re.split(r'[\s(]', str(d.get('Function') or '').strip())[0]
            if not fn: continue
            if 'DeFiHack' in sh:
                date = str(d.get('Date') or '')
                if date[:4].isdigit() and date[:8] >= '20250101': STATS['ase25_2025plus_skipped'] += 1; continue
                folder = dirs.get(str(d.get('address') or '').lower())
                if not folder: STATS['ase25_no_folder'] += 1; continue
                tier = 'T2-CVE' if 'CVE' in str(d.get('Sources') or '') else 'T1-EXPLOIT'
                emit(solfiles(root + 'DeFiHackLabsCVEs/' + folder), fn, tier, 'ase25:' + str(d.get('address')).lower()[:10], 'safe', 'ase25:%s:%s' % (folder, fn))
            else:
                m = re.search(r'(20\d\d-\d\d-[A-Za-z0-9-]+)', ' '.join(str(d.get(k) or '') for k in ('Repo', 'Link', 'File')))
                if not m: STATS['ase25_no_contest'] += 1; continue
                contest = m.group(1).rstrip('-'); fam = family_of(contest)
                emit(solfiles(root + 'Code4rena/' + contest), fn, 'T2-AUDIT', fam, 'safe' if fam in TRAIN_FAMS else 'check', 'ase25:c4:%s:%s' % (contest, fn))

# ------------------------------------------------------------------ near-duplicate clustering (MinHash on abstract 5-gram shingles)
def clusters(samples, nperm=64, bands=16, thr=0.8):
    """MinHash + LSH; numpy if available, otherwise pure Python (same permutations, same result, slower)."""
    import random as _r
    P = (1 << 31) - 1; rr = _r.Random(20261206)
    A = [rr.randint(1, P - 1) for _ in range(nperm)]; Bc = [rr.randint(0, P - 1) for _ in range(nperm)]
    try:
        import numpy as np
        An = np.array(A, dtype=np.int64)[:, None]; Bn = np.array(Bc, dtype=np.int64)[:, None]
    except ImportError:
        np = None; print('numpy not found: pure-Python MinHash (a few minutes)', flush=True)
    sh = []; sig = []
    for i, s in enumerate(samples):
        a = abstract(toks(s['code'])); g = {zlib.crc32(' '.join(a[k:k + 5]).encode()) for k in range(max(1, len(a) - 4))}
        sh.append(g)
        if np is not None:
            x = np.fromiter(g, dtype=np.int64)[None, :]; sig.append(tuple(int(v) for v in ((An * x + Bn) % P).min(axis=1)))
        else:
            sig.append(tuple(min((a_ * x + b_) % P for x in g) for a_, b_ in zip(A, Bc)))
        if i and i % 5000 == 0: print('  minhash', i, '/', len(samples), flush=True)
    parent = list(range(len(samples)))
    def find(i):
        while parent[i] != i: parent[i] = parent[parent[i]]; i = parent[i]
        return i
    r = nperm // bands; checked = set()
    for b in range(bands):
        buckets = collections.defaultdict(list)
        for i in range(len(samples)): buckets[sig[i][b * r:(b + 1) * r]].append(i)
        for ids in buckets.values():
            if len(ids) < 2: continue
            for k in range(1, len(ids)):
                i, j = ids[0], ids[k]
                if (i, j) in checked: continue
                checked.add((i, j)); u = sh[i] | sh[j]
                if u and len(sh[i] & sh[j]) / len(u) >= thr: parent[find(i)] = find(j)
    return [find(i) for i in range(len(samples))]

def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--out', default=os.path.join(HERE, 'out')); a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    for fn in (src_pairs, src_audit, src_dappscan, src_forge, src_cve, src_erebus, src_dhl, src_solodit, src_cgt, src_ase25):
        n0 = len(SAMPLES); fn(); STATS['rows_' + fn.__name__[4:]] = len(SAMPLES) - n0; print(fn.__name__, len(SAMPLES) - n0, flush=True)
    # exact de-dup within (class, label): keep the strongest tier
    best = {}
    for s in sorted(SAMPLES, key=lambda s: TIER_RANK[s['tier']]):
        k = (s['cls'], s['label'], s['h'])
        if k in best: best[k].setdefault('also', []).append('%s:%s' % (s['source'], s['ref'])); STATS['exact_dup_dropped'] += 1
        else: best[k] = s
    S = list(best.values())
    cid = clusters(S)
    for s, c in zip(S, cid): s['cluster'] = c
    # near-dup de-dup within (class, label, cluster), strongest tier kept; conflicts: negative near-dup of a positive of same class
    keep = {}
    for s in sorted(S, key=lambda s: TIER_RANK[s['tier']]):
        k = (s['cls'], s['label'], s['cluster'])
        if k in keep: keep[k].setdefault('also', []).append('%s:%s' % (s['source'], s['ref'])); STATS['near_dup_dropped'] += 1
        else: keep[k] = s
    # a fix pair is a minimal pair: its after side is near-identical to its before side BY DESIGN, so a paired negative is only
    # dropped when it is token-identical to some positive of the same class (true contradiction) or near-dup of a positive
    # that is not its own pair partner
    pos_h = {(s['cls'], s['h']) for s in keep.values() if s['label'] == 1}
    pos_cl = collections.defaultdict(set)
    for s in keep.values():
        if s['label'] == 1: pos_cl[(s['cls'], s['cluster'])].add(s['pair'])
    final = []
    for s in keep.values():
        if s['label'] == 0:
            if (s['cls'], s['h']) in pos_h: STATS['neg_identical_to_pos_dropped'] += 1; continue
            other = pos_cl.get((s['cls'], s['cluster']), set()) - {s['pair']}
            if other: STATS['neg_neardup_of_other_pos_dropped'] += 1; continue
        final.append(s)
    # split group = union of family and near-dup cluster
    par = {}
    def f2(x):
        while par.setdefault(x, x) != x: x = par[x]
        return x
    for s in final: par[f2('F:' + s['family'])] = f2('C:%d' % s['cluster'])
    for s in final: s['group'] = f2('F:' + s['family'])
    gid = {g: i for i, g in enumerate(sorted({s['group'] for s in final}))}
    with gzip.open(os.path.join(a.out, 'picks_v1.jsonl.gz'), 'wt') as fo, open(os.path.join(a.out, 'hashes_v1.tsv'), 'w') as fh:
        for i, s in enumerate(sorted(final, key=lambda s: (s['cls'], -s['label'], TIER_RANK[s['tier']], s['source'], s['ref']))):
            s['id'] = 'pk1_%06d' % i; s['group'] = gid[s['group']]; fo.write(json.dumps(s, ensure_ascii=False) + '\n')
            fh.write('%s\t%s\t%s\t%s\t%s\n' % (s['id'], s['h'], s['ha'], s['source'], s['family']))
    # stats per class
    per = {}
    for c in CL10 + ['OtherLogic']:
        P = [s for s in final if s['cls'] == c and s['label'] == 1]; N = [s for s in final if s['cls'] == c and s['label'] == 0]
        safe = [s for s in P if s['status'] == 'safe']; fams = collections.Counter(s['family'] for s in safe)
        per[c] = dict(pos_total=len(P), pos_safe=len(safe), pos_check=len(P) - len(safe), neg_paired=len(N),
                      safe_by_tier=dict(collections.Counter(s['tier'] for s in safe)), safe_by_source=dict(collections.Counter(s['source'] for s in safe)),
                      safe_families=len(fams), safe_groups=len({s['group'] for s in safe}),
                      safe_top_family_share=round(fams.most_common(1)[0][1] / len(safe), 3) if safe else None,
                      safe_ge08_share=round(sum(1 for s in safe if s['ge08']) / len(safe), 3) if safe else None,
                      safe_with_pair_share=round(sum(1 for s in safe if s['pair']) / len(safe), 3) if safe else None)
    out = dict(per_class=per, counters=dict(STATS), n_rows=len(final), train_families=len(TRAIN_FAMS), contest_families=len(CONTEST_FAMS))
    json.dump(out, open(os.path.join(a.out, 'stats_v1.json'), 'w'), indent=1, ensure_ascii=False)
    print(json.dumps(out['per_class'], ensure_ascii=False, indent=0)[:6000]); print(json.dumps(dict(STATS)))

if __name__ == '__main__':
    main()
