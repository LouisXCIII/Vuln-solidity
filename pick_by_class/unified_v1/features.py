"""features.py - per-function MECHANISM features for the unified label model (no tokens, no lexical n-grams).

Why no tokens: a text classifier learns era vocabulary and does not transfer (rules_v11 ARCHITECTURE §1: 0.430 DAppSCAN → 0.180 Salzano;
INDEP72 C-view AUC 0.235 here). Features below describe what the code DOES:
  R:<rule>        a v10 analyzer rule of any class fired inside the function span (pattern id without the @kind.target suffix)
  RK:<kind>       Reentrancy call kind/target bucket from the v10 pid suffix (call/hook/typed × user/admin/const/…)
  S:<detector>    a Slither detector fired inside the span (only on files Slither compiled; S:_covered marks coverage)
  P:<class>       callee provenance of the function (rules_v11 G67 ctx_provenance: USER / ADMIN / INERT / NONE)
  C:<predicate>   context predicates on the function text and file (pre-0.8, unchecked, view/pure, value call, sender check,
                  auth modifier, loop, external-call count bucket, payable, assembly, delegatecall, ...)
build(tag='v10_pc11', slither='slither_v1') -> list of dicts {id, family, split, fold, role, cls, source, ok, feats:set}
"""
import os, re, sys, json, gzip, hashlib, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'
sys.path.insert(0, D); sys.path.insert(0, D + '/pick_by_class/rules_v11_import')
EXCL = ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv',
        'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv',
        'pick_by_class/formal_check_mutation_v2/trainset_MUST_EXCLUDE_dhl2025_v1.tsv')   # 2026-12-15: DHL>=2025 hits (formal_check_v1 read it empty)
NORM = {'UncheckedCall': 'UnusedReturn', 'IntegerUO': 'IntegerOU'}


def excluded_ids():
    """Every protected / excluded row id; fails loudly if a list is missing or empty (2026-12-15: an empty protected set went unnoticed)."""
    X = set()
    for p in EXCL:
        q = p if os.path.isabs(p) else os.path.join(D, p)
        ids = {l.split('\t')[0] for l in open(q) if l.strip() and not l.startswith(('id\t', 'row_id\t', '#'))}
        if not ids: raise RuntimeError('exclusion list is empty: ' + p)
        X |= ids
    return X


def fold_of(r):
    return int(hashlib.md5(str(r.get('family')).encode()).hexdigest(), 16) % 5


def ctx_preds(code, file_text):
    hdr, _, body = code.partition('{')
    p = set()
    m = re.search(r'pragma\s+solidity\s*[\^>=<~ ]*\s*0\s*\.\s*(\d+)', file_text or '')
    minor = int(m.group(1)) if m else None
    p.add('C:pre08' if minor is not None and minor < 8 else ('C:post08' if minor is not None else 'C:nopragma'))
    if 'unchecked' in body: p.add('C:unchecked')
    if re.search(r'\b(?:view|pure|constant)\b', hdr): p.add('C:viewpure')
    if re.search(r'\bpayable\b', hdr): p.add('C:payable')
    if re.search(r'\b(?:internal|private)\b', hdr): p.add('C:internal')
    if re.search(r'\b(?:only\w+|auth|requiresAuth|whenNotPaused)\b', hdr.split(')', 1)[-1] if ')' in hdr else hdr): p.add('C:authmod')
    if re.search(r'\bnonReentrant\b|\block\b', hdr): p.add('C:lockmod')
    if re.search(r'msg\.sender\s*==|==\s*msg\.sender|msg\.sender\s*!=|!=\s*msg\.sender|_msgSender\(\)\s*[!=]=', body): p.add('C:sendercheck')
    if re.search(r'tx\.origin', body): p.add('C:txorigin')
    if re.search(r'\b(?:for|while)\s*\(', body): p.add('C:loop')
    if re.search(r'\.\s*call\s*(?:\{[^}]*value|\.value\s*\()', body): p.add('C:valuecall')
    if re.search(r'\.\s*delegatecall\s*\(', body): p.add('C:delegatecall')
    if re.search(r'\bassembly\s*\{', body): p.add('C:assembly')
    if re.search(r'\b(?:uint(?:8|16|32|40|48|64|80|96|112|128|160|192|224)|int(?:8|16|32|64|128))\s*\(\s*[A-Za-z_]', body): p.add('C:downcast')   # explicit narrowing cast
    if re.search(r'\bselfdestruct\s*\(|\bsuicide\s*\(', body): p.add('C:selfdestruct')
    if re.search(r'block\.timestamp|\bnow\b', body): p.add('C:timestamp')
    if re.search(r'blockhash|block\.number|block\.difficulty|block\.prevrandao', body): p.add('C:blockvalue')
    if re.search(r'keccak256|sha3\s*\(|sha256', body): p.add('C:hash')
    if re.search(r'(?:^|[^.\w])(?:require|assert)\s*\(', body): p.add('C:require')
    if re.search(r'\bSafeMath\b|\.add\(|\.sub\(|\.mul\(', body): p.add('C:safemath')
    if re.search(r'[^=!<>]=[^=]|\+=|-=', body): p.add('C:writes')
    if re.search(r'\b(?:approve|safeApprove)\s*\(', body): p.add('C:approve')
    if re.search(r'\b(?:transferFrom|safeTransferFrom)\s*\(', body): p.add('C:transferfrom')
    if re.search(r'\b(?:swap\w*|getAmountsOut|getReserves|slot0|quote\w*)\s*\(', body): p.add('C:dex')
    if re.search(r'\b(?:deadline|minOut|amountOutMin|minAmount\w*|slippage)\b', code): p.add('C:boundparam')
    n = len(re.findall(r'\.\s*[A-Za-z_]\w*\s*(?:\{[^}]*\})?\s*\(', body))
    p.add('C:extcalls_' + ('0' if n == 0 else '1-2' if n <= 2 else '3-6' if n <= 6 else '7+'))
    L = body.count('\n')
    p.add('C:len_' + ('s' if L < 10 else 'm' if L < 40 else 'l'))
    return p


def build(tag='v10_pc11', slither='slither_v1', verbose=True):
    import ctx_provenance as CP
    os.chdir(D)
    X = set()
    for p in EXCL:
        X |= {l.split('\t')[0] for l in open(p) if l.strip()}
    rows = [r for r in map(json.loads, gzip.open('pick_by_class/expand_v1/trainset_v1.jsonl.gz', 'rt')) if r['id'] not in X]
    U2R = collections.defaultdict(set)
    for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'):
        u = json.loads(l)
        for lb in (u.get('labels') or []) + (u.get('context_of') or []): U2R[u['file_sha']].add(lb['row_id'])
    R2F = {rid: f for f, rs in U2R.items() for rid in rs}
    F = {o['sha']: o for o in map(json.loads, gzip.open('pick_by_class/rules_v10/%s/findings.jsonl.gz' % tag, 'rt'))}
    SL = {o['sha']: o for o in map(json.loads, gzip.open('pick_by_class/rules_v10/%s/findings.jsonl.gz' % slither, 'rt'))} if slither else {}
    need = set(R2F.values()); TXT = {}
    for l in gzip.open('pick_by_class/slices_v1/_work/files.jsonl.gz', 'rt'):
        o = json.loads(l)
        if o['sha'] in need: TXT[o['sha']] = o['text']
    FC, out, st = {}, [], collections.Counter()
    for r in rows:
        f = R2F.get(r['id']); o = F.get(f); fo = fold_of(r)
        rec = dict(id=r['id'], family=r.get('family'), fold=fo, split='dev' if fo < 3 else 'hold', role=r['role'],
                   cls=NORM.get(r['cls'], r['cls']), source=r['source'], ok=False, feats=set())
        if not r.get('ls') or not o or o['fail']:
            st['no_features'] += 1; out.append(rec); continue
        ls, le = int(r['ls']), int(r['le']); code = r.get('code') or ''; ft = TXT.get(f, '')
        fs = set()
        for x in o['findings']:
            if ls <= x['line'] <= le:
                pid = str(x['pid']); base = pid.split('@')[0]
                fs.add('R:' + base)
                if base.startswith('REEN_V10_') and '@' in pid:
                    kt = pid.split('@')[1].split('.')
                    fs.add('RK:%s.%s' % (kt[0], kt[1] if len(kt) > 1 else ''))
        so = SL.get(f)
        if so is not None and not so['fail']:
            fs.add('S:_covered')
            for x in so['findings']:
                if ls <= x['line'] <= le: fs.add('S:' + str(x['pid']).split(':', 1)[-1])
        fs |= ctx_preds(code, ft)
        if f not in FC: FC[f] = CP.FileCtx(ft)
        try:
            fs.add('P:' + CP.classify(code, FC[f]))
            if CP.lowval_user(code, FC[f], need_write=True): fs.add('P:user_valuecall_write')
            if CP.access_checked(code, FC[f]): fs.add('P:access_checked')
        except Exception:
            fs.add('P:ERR')
        rec['feats'] = fs; rec['ok'] = True; st['ok'] += 1; out.append(rec)
    if verbose: print('features', dict(st), 'distinct', len({x for r in out for x in r['feats']}), flush=True)
    return out
