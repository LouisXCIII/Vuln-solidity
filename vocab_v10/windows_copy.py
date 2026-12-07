"""PREREG_GD4 §8d unit rule + Addendum 1 D window splitter. Deterministic; shared by trainer and scorer (sha in PREREG_GD4 §7).
build_unit(before, after, diff_lines, B, ntok) -> dict(case, lines_before, lines_after, diff_truncated)
    case in {file, contract, contract+parents, contract_truncated, file_truncated}; the SAME line selection rule is applied to both sides
    (contract chosen on the before side by the first diff line; the after side uses the contract of the same NAME, else same lines);
    tail-only truncation to B tokens on both sides.
split_windows(text_lines, ntok, max_tok=512) -> list of (start_line, end_line) windows aligned to syntactic units: each
    function / modifier / constructor is its own window, the leading state-var/event/struct block of a contract is a window, long
    units are split at statement boundaries (lines ending with ';' or '}' ) and never mid-line; consecutive small units are packed
    greedily into one window while <= max_tok. ntok(str) -> int is the model's own token counter (v9 tokenizer or BPE)."""
import re
FN = re.compile(r'^\s*(?:function\s+[A-Za-z_]\w*|constructor|receive|fallback|modifier\s+[A-Za-z_]\w*)\s*\(', re.M)
CT = re.compile(r'^\s*(?:abstract\s+)?(?:contract|library|interface)\s+([A-Za-z_]\w*)(?:\s+is\s+([^{]*))?', re.M)
def _spans(text, rx):
    out = []
    for m in rx.finditer(text):
        i = text.find('{', m.end() - 1)
        if i < 0 or ';' in text[m.end():i]: continue   # body-less declaration (interface/abstract/virtual): no unit of its own
        depth, j = 0, i
        while j < len(text):
            if text[j] == '{': depth += 1
            elif text[j] == '}':
                depth -= 1
                if depth == 0: break
            j += 1
        out.append((m, text.count('\n', 0, m.start()) + 1, text.count('\n', 0, j) + 1))
    return out
def contracts(text): return [(m.group(1), [p.strip().split('(')[0] for p in (m.group(2) or '').split(',') if p.strip()], s, e) for m, s, e in _spans(text, CT)]
def functions(text): return [(s, e) for _, s, e in _spans(text, FN)]
def _tok_lines(L, ntok, rngs): return sum(ntok('\n'.join(L[s - 1:e])) for s, e in rngs)
def _truncate(L, ntok, rngs, B):
    """tail-only: keep lines in order until the cumulative token count would exceed B."""
    out, acc = [], 0
    for s, e in sorted(rngs):
        for ln in range(s, e + 1):
            t = ntok(L[ln - 1]) if L[ln - 1].strip() else 0
            if acc + t > B: return out, True
            acc += t; out.append(ln)
    return out, False
def build_unit(before, after, diff_lines, B, ntok):
    LB, LA = before.split('\n'), after.split('\n'); d0 = diff_lines[0][0] if diff_lines else 1
    if _tok_lines(LB, ntok, [(1, len(LB))]) <= B and _tok_lines(LA, ntok, [(1, len(LA))]) <= B:
        return dict(case='file', lines_before=list(range(1, len(LB) + 1)), lines_after=list(range(1, len(LA) + 1)), diff_truncated=False)
    cb = contracts(before); ca = {c[0]: c for c in contracts(after)}
    ct = next((c for c in cb if c[2] <= d0 <= c[3]), None)
    if ct is None:
        lb, tb = _truncate(LB, ntok, [(1, len(LB))], B); la, ta = _truncate(LA, ntok, [(1, len(LA))], B)
        return dict(case='file_truncated', lines_before=lb, lines_after=la, diff_truncated=tb or not all(ln in set(lb) for s, e in diff_lines for ln in range(s, e + 1)))
    byname = {c[0]: c for c in cb}; sel_b = [(ct[2], ct[3])]; sel_a = [(ca[ct[0]][2], ca[ct[0]][3])] if ct[0] in ca else None
    case = 'contract'; q = list(ct[1]); seen = {ct[0]}
    while q:   # inheritance-list order, nearest first (Addendum 1 H)
        p = q.pop(0)
        if p in seen or p not in byname: continue
        seen.add(p); cand_b = sel_b + [(byname[p][2], byname[p][3])]; cand_a = (sel_a + [(ca[p][2], ca[p][3])]) if (sel_a is not None and p in ca) else None
        if _tok_lines(LB, ntok, cand_b) <= B and (cand_a is None or _tok_lines(LA, ntok, cand_a) <= B):
            sel_b = cand_b; sel_a = cand_a if cand_a is not None else sel_a; case = 'contract+parents'; q += byname[p][1]
    if sel_a is None:   # contract renamed in the fix: fall back to the same line ranges on the after side
        sel_a = sel_b
    lb, tb = _truncate(LB, ntok, sel_b, B); la, ta = _truncate(LA, ntok, sel_a, B)
    if tb or ta: case = 'contract_truncated'
    dt = not all(ln in set(lb) for s, e in diff_lines for ln in range(s, e + 1))
    return dict(case=case, lines_before=lb, lines_after=la, diff_truncated=dt)
def split_windows(L, lines, ntok, max_tok=512):
    """L = all file lines; lines = sorted selected line numbers (unit). Returns windows as lists of line numbers."""
    sel = set(lines); text = '\n'.join(L)
    owner = {}   # line -> unit id; first function span that claims a line wins (overlaps from brace mismatches cannot duplicate lines)
    for uid, (s, e) in enumerate(functions(text)):
        if s not in sel: continue
        for ln in range(s, e + 1):
            if ln in sel and ln not in owner: owner[ln] = uid
    units, cur, cur_id = [], [], None
    for ln in lines:   # one ordered pass: consecutive lines with the same owner (or consecutive unowned lines) form a unit
        oid = owner.get(ln, 'rest')
        if cur and (oid != cur_id or (oid == 'rest' and ln != cur[-1] + 1)): units.append(cur); cur = []
        cur.append(ln); cur_id = oid
    if cur: units.append(cur)
    def tok(u): return sum(ntok(L[ln - 1]) if L[ln - 1].strip() else 0 for ln in u)
    def split_long(u):   # at statement boundaries, never mid-line
        out, cur, acc = [], [], 0
        for ln in u:
            t = ntok(L[ln - 1]) if L[ln - 1].strip() else 0
            if cur and acc + t > max_tok and L[cur[-1] - 1].rstrip().endswith((';', '}', '{')): out.append(cur); cur, acc = [], 0
            cur.append(ln); acc += t
        if cur: out.append(cur)
        return out
    pieces = [p for u in units for p in (split_long(u) if tok(u) > max_tok else [u])]
    windows, cur, acc = [], [], 0   # greedy packing of consecutive small pieces
    for p in pieces:
        t = tok(p)
        if cur and acc + t > max_tok: windows.append(cur); cur, acc = [], 0
        cur += p; acc += t
    if cur: windows.append(cur)
    return windows
if __name__ == '__main__':   # self-test on 60 TRAIN rows with the regex token count (the real run passes the model tokenizer)
    import gzip, json, collections, itertools
    REG = re.compile(r'[A-Za-z_]\w*|\d+|[^\s\w]'); ntok = lambda s: len(REG.findall(s))
    rows = (json.loads(l) for l in gzip.open('u1/pairs_v3/pair_contract_v3.jsonl.gz', 'rt'))
    rows = list(itertools.islice((r for r in rows if r['split'] == 'train' and r['fix_complete_in_file'] and not r['trivial_change']), 60))
    cases, nw, over, dt = collections.Counter(), [], 0, 0
    for r in rows:
        u = build_unit(r['before_file'], r['after_file'], r['diff_lines'], 6000, ntok); cases[u['case']] += 1; dt += u['diff_truncated']
        W = split_windows(r['before_file'].split('\n'), u['lines_before'], ntok); nw.append(len(W))
        over += sum(sum(ntok(r['before_file'].split('\n')[ln - 1]) for ln in w) > 512 for w in W)
        assert sorted(ln for w in W for ln in w) == u['lines_before'], 'windows must partition the unit'
    REGFN = sum(1 for r in rows for m in FN.finditer(r['before_file']) if (lambda i: i < 0 or ';' in r['before_file'][m.end():i])(r['before_file'].find('{', m.end() - 1)))
    print('body-less declarations skipped', REGFN); print('cases', dict(cases), 'diff_truncated', dt, 'windows per unit p50/max', sorted(nw)[len(nw) // 2], max(nw), 'windows >512 (single line/statement too long)', over)
