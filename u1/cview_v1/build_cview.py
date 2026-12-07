"""build_cview.py - contract view (C-view), the user's design: input = whole .sol, output = the same contract kept in original line order with
code unrelated to vulnerabilities removed, then tokenized as ONE sequence per contract.
Kept lines = union of the pipeline's own slices for that file (FIX_V3=1, FIX_V4=1 builds):
  analyzer-anchor PDG slices  +  declaration windows  +  FN_ENTRY PDG slices of every function that is not view/pure/constant,
  plus brace-only lines (structure). Comments blanked (line numbers kept). Each analyzer anchor line is wrapped <VULN_START> ... <VULN_END>.
Labels (contract level, partial): class c = 1 if the file has a POS row of c; 0 if it has a negative row of c or only hard negatives; else masked.
U1 pairs (pair_contract_v3, train/val only, primary file): ANY = 1 for before, 0 for after.
Outputs u1/cview_v1/{trainset,u1}_cview.jsonl.gz + STATS.json."""
import os, sys, re, json, gzip, collections
D = '/home/deployer/Desktop/projectAI/buildVocab/trainning/dataset'; os.chdir(D); sys.path.insert(0, D)
import v11_repro as V
VP = re.compile(r'\b(view|pure|constant)\b'); BR = re.compile(r'^[\s\}\)\;]*\}[\s\}\)\;]*$')
OUT = 'u1/cview_v1'; CL = ['IntegerOU', 'Timestamp', 'TOD', 'UnusedReturn', 'DoS', 'AccessControl', 'Reentrancy', 'DoSGas', 'CallToUnknown']
def lines_of(u):
    sl = u['slice_lines']; return [int(x) for x in (sl if isinstance(sl, list) else json.loads(sl or '[]'))]
def view(text, units):
    code = V.blank_comments_keep_bytes(text); L = code.split('\n'); keep = set(); anc = set(); st = collections.Counter()
    for u in units:
        m = u['anchor_mode']
        if m == 'fn_entry' and VP.search(u['slice_text'].split('{')[0]): st['fn_view_dropped'] += 1; continue
        ls = lines_of(u); keep.update(ls); st[m] += 1
        if m == 'analyzer' and u.get('anchor_line'): anc.add(int(u['anchor_line']))
    if keep: keep |= {i for i in range(min(keep), max(keep) + 1) if BR.match(L[i - 1] if i <= len(L) else '')}
    out = []
    for i in sorted(j for j in keep if 1 <= j <= len(L)):
        s = L[i - 1].strip()
        if not s: continue
        out.append('<VULN_START> %s <VULN_END>' % s if i in anc else s)
    t = '\n'.join(out); return t, dict(st, n_lines_file=len(L), n_lines_view=len(out), n_anchor_lines=len(anc & keep))
HDR = re.compile(r'^\s*(pragma|import)\b')
def view_sol(text, units):
    """v2 (2026-12-07, user: "nó mất cấu trúc của sol rồi"): the same kept lines as view(), but written as Solidity source - original lines
    verbatim (indentation kept, comments blanked), pragma/import lines kept, NO inline markers. Anchor lines are returned separately as line
    numbers of the view (1-based) and as original file line numbers."""
    code = V.blank_comments_keep_bytes(text); L = code.split('\n'); keep = set(); anc = set(); st = collections.Counter()
    for u in units:
        m = u['anchor_mode']
        if m == 'fn_entry' and VP.search(u['slice_text'].split('{')[0]): st['fn_view_dropped'] += 1; continue
        keep.update(lines_of(u)); st[m] += 1
        if m == 'analyzer' and u.get('anchor_line'): anc.add(int(u['anchor_line']))
    if keep: keep |= {i for i in range(min(keep), max(keep) + 1) if BR.match(L[i - 1] if i <= len(L) else '')}
    keep |= {i + 1 for i, x in enumerate(L) if HDR.match(x)}
    out, orig, av = [], [], []
    for i in sorted(j for j in keep if 1 <= j <= len(L)):
        if not L[i - 1].strip(): continue
        out.append(L[i - 1].rstrip()); orig.append(i)
        if i in anc: av.append(len(out))
    return '\n'.join(out) + '\n', dict(st, n_lines_file=len(L), n_lines_view=len(out), n_anchor_lines=len(av)), av, orig
def _nodes(n):
    if isinstance(n, dict):
        yield n
        for v in n.values(): yield from _nodes(v)
    elif isinstance(n, list):
        for v in n: yield from _nodes(v)
def view_ast(text, units, drop_types=('fn', 'library', 'interface')):
    """v3 (2026-12-07): structure-preserving contract view. Comments blanked (byte offsets kept), then WHOLE AST nodes are removed by their
    solc src span, so braces always stay balanced: (a) functions that are view/pure/constant, contain no analyzer anchor and whose name is not
    referenced anywhere else in the remaining code; (b) libraries/interfaces whose name is not referenced elsewhere. Everything else is kept
    verbatim (pragma, imports, indentation). Blank lines dropped. No inline markers: analyzer anchor lines are returned separately
    (1-based line numbers of the view, and original line numbers). Returns None if solc gives no AST."""
    code = V.blank_comments_keep_bytes(text); ast = V.ast_of(code)
    if ast is None: return None
    B = code.encode('utf-8', 'surrogateescape'); nl = [i for i, ch in enumerate(B) if ch == 10]
    line_of = lambda off: 1 + sum(1 for x in nl if x < off)
    anc = {int(u['anchor_line']) for u in units if u['anchor_mode'] == 'analyzer' and u.get('anchor_line')}
    def span(n): a_, l_ = [int(x) for x in str(n.get('src', '0:0:0')).split(':')[:2]]; return a_, a_ + l_
    def kind(n): return n.get('nodeType') or n.get('name')
    def attr(n, k): return n.get(k) if 'nodeType' in n else (n.get('attributes') or {}).get(k)   # legacy AST: n['name'] is the node kind
    def nm(n): return attr(n, 'name')
    cand = []
    for n in _nodes(ast):
        k = kind(n)
        if k == 'FunctionDefinition':
            mut = attr(n, 'stateMutability'); ro = mut in ('view', 'pure') or attr(n, 'constant') is True
            if ro and nm(n) and attr(n, 'kind') not in ('constructor', 'fallback', 'receive'): cand.append(('fn', nm(n), span(n)))
        elif k == 'ContractDefinition' and attr(n, 'contractKind') in ('library', 'interface') and nm(n): cand.append((attr(n, 'contractKind'), nm(n), span(n)))
    removed, st = [], collections.Counter()
    for typ, name, (s0, e0) in sorted(cand, key=lambda x: -(x[2][1] - x[2][0])):
        if typ not in drop_types: continue
        if any(r0 <= s0 and e0 <= r1 for r0, r1 in removed): continue
        if any(line_of(s0) <= a_ <= line_of(e0) for a_ in anc): st['kept_has_anchor'] += 1; continue
        rest = b''.join(B[x:y] for x, y in _complement(removed + [(s0, e0)], len(B))).decode('utf-8', 'replace')
        pat = (r'\b%s\s*\(' if typ == 'fn' else r'\b%s\b') % re.escape(name)
        if re.search(pat, rest): st['kept_referenced_' + typ] += 1; continue
        removed.append((s0, e0)); st['removed_' + typ] += 1
    keep_b = bytearray(B)
    for s0, e0 in removed:
        for i in range(s0, e0): keep_b[i] = 10 if B[i] == 10 else 32       # blank the span, keep line numbers
    L = keep_b.decode('utf-8', 'surrogateescape').split('\n'); out, orig, av = [], [], []
    for i, x in enumerate(L, 1):
        if not x.strip(): continue
        out.append(x.rstrip()); orig.append(i)
        if i in anc: av.append(len(out))
    return '\n'.join(out) + '\n', dict(st, n_lines_file=len(L), n_lines_view=len(out), n_anchor_lines=len(av)), av, orig
def _compiles(t):
    """strict: a real solc compile (type-checked); parse-only fallback ASTs do not count."""
    try: comp, _ = V.SA.compile_with_correct_solidity_version(t); return bool(comp) and all(v.get('ast') and not v.get('parse_only') for v in comp.values())
    except Exception: return False
def view_checked(text, units):
    """view_ast + solc check: the sliced file must compile; else retry removing functions only; else the whole cleaned file (nothing removed)."""
    for mode, dt in (('full', ('fn', 'library', 'interface')), ('fn_only', ('fn',)), ('none', ())):
        r = view_ast(text, units, dt)
        if r is None: return None
        if mode == 'none' or _compiles(r[0]): r[1]['view_mode'] = mode; return r
def _complement(rs, n):
    rs = sorted(rs); out, p = [], 0
    for a_, b_ in rs:
        if a_ > p: out.append((p, a_))
        p = max(p, b_)
    if p < n: out.append((p, n))
    return out
if __name__ == '__main__':
    X = set()
    for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv',
              'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
        X |= {l.split('\t')[0] for l in open(p) if l.strip()}
    T = {}
    for l in gzip.open('pick_by_class/slices_v1/_work/files.jsonl.gz', 'rt'): r = json.loads(l); T[r['sha']] = r['text']
    F = collections.defaultdict(list)
    for l in gzip.open('pick_by_class/expand_v1/slices/units.jsonl.gz', 'rt'): u = json.loads(l); F[u['file_sha']].append(u)
    S = collections.Counter(); n_tok = []
    with gzip.open(OUT + '/trainset_cview.jsonl.gz', 'wt') as fo:
        for f, us in F.items():
            if f not in T: S['no_text'] += 1; continue
            pos, neg, hard = set(), set(), False
            for u in us:
                for lb in u.get('labels') or []:
                    if lb['row_id'] in X: continue
                    c = 'UnusedReturn' if lb.get('cls') == 'UncheckedCall' else lb.get('cls')
                    if lb.get('label') == 'POS': pos.add(c)
                    elif c == 'OtherLogic' or lb.get('role') == 'hardneg_otherlogic': hard = True
                    else: neg.add(c)
            if not pos and not neg and not hard: S['no_label'] += 1; continue
            y = {c: 1 if c in pos else (0 if (c in neg or (hard and not pos)) else None) for c in CL}
            y['ANY'] = 1 if pos else (0 if hard or neg else None)
            if hard and pos: S['file_pos_and_hardneg'] += 1
            t, st = view(T[f], us); ids = V.encode(t); n_tok.append(len(ids)); S['files'] += 1
            u0 = us[0]
            fo.write(json.dumps(dict(file_sha=f, group=u0.get('group'), family=u0.get('family'), source=u0.get('source'), ge08=u0.get('ge08'),
                                     y=y, n_tokens=len(ids), stats=st, text=t)) + '\n')
    # U1 pairs: primary file, train/val only (pair_key = file_pair_id#global row index, as in slice_pairs_v2)
    PU = collections.defaultdict(list)
    for l in gzip.open('u1/slice_pairs_v2/slices.jsonl.gz', 'rt'): u = json.loads(l); PU[(u['pair_key'], u['side'])].append(u)
    seen = collections.Counter(); n_u1 = 0
    with gzip.open(OUT + '/u1_cview.jsonl.gz', 'wt') as fo:
        for i, l in enumerate(gzip.open('u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt')):   # pair_key = file_pair_id#<global row index>
            r = json.loads(l)
            if r['split'] not in ('train', 'val'): continue
            k = '%s#%d' % (r['file_pair_id'], i)
            for side, txt in (('before', r['before_file']), ('after', r['after_file'])):
                us = PU.get((k, side))
                if not us: S['u1_no_units'] += 1; continue
                t, st = view(txt, us); ids = V.encode(t); n_u1 += 1
                fo.write(json.dumps(dict(pair_key=k, side=side, split=r['split'], family=r['family'], y={'ANY': 1 if side == 'before' else 0},
                                         n_tokens=len(ids), stats=st, text=t)) + '\n')
    import numpy as np
    a = np.array(n_tok); S.update({'u1_contracts': n_u1})
    S = dict(S, tok_p50=int(np.median(a)), tok_p90=int(np.percentile(a, 90)), le1024=float(np.mean(a <= 1024)), le2048=float(np.mean(a <= 2048)), le4096=float(np.mean(a <= 4096)))
    json.dump(S, open(OUT + '/STATS.json', 'w'), indent=1); print(S)
