r"""guard_provenance.py - G72. AccessControl: an access check on a variable ANY caller can write (Rubixi type).

`require(msg.sender == owner)` protects nothing if some function without an access check assigns `owner`
(Rubixi: the constructor was renamed, so `DynamicPyramid()` became a public function setting `creator`).
For every function that carries a sender-comparison guard - in its body or in a modifier it uses - take the
compared variable X and ask whether an UNGUARDED, non-constructor function writes X (ctx_provenance.FileCtx).
Fixed before measuring; gold rate of AccessControl in each group, all functions, counts only.
"""
import sys, re, gzip, json, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
from ab_rule import BENCH, IO, blank
from ctx_provenance import FileCtx
from acc_v11 import split_decl
from consensus_tier import wil

S = r'(?:msg\s*\.\s*sender|_msgSender\s*\(\s*\)|tx\s*\.\s*origin)'
CMP = re.compile(S + r'\s*(?:==|!=)\s*([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*(?:==|!=)\s*' + S)


def guard_vars(func_text, fctx):
    decl, rest = split_decl(func_text)
    out = {m.group(1) or m.group(2) for m in CMP.finditer(rest)}
    for name in re.findall(r'\b([A-Za-z_]\w*)\s*(?:\([^)]*\))?', decl.split(')', 1)[-1] if ')' in decl else ''):
        for d, b, g in fctx.funcs:
            if re.match(r'\s*modifier\s+' + re.escape(name) + r'\b', d):
                out |= {m.group(1) or m.group(2) for m in CMP.finditer(b)}
    return {v for v in out if v not in ('msg', 'tx', 'address', 'this')}


def ineffective(func_text, fctx):
    gv = guard_vars(func_text, fctx)
    if not gv: return None                     # no sender-comparison guard
    return any(fctx.written_by_user(v) for v in gv)


def main():
    for b, (tag, root) in BENCH.items():
        c = collections.Counter(); files = {}; pos = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = 'AccessControl' in (r.get('gold') or []); pos += g
            p, (s, t) = r['path'], r['span']
            if p not in files:
                try: txt = blank(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
                except OSError: files[p] = None
            if not files[p]: continue
            L, fc = files[p]
            k = ineffective('\n'.join(L[s - 1:t]), fc)
            c[({None: 'no sender guard', True: 'guard var writable by anyone', False: 'guard var admin-only'}[k], g)] += 1
            if k: c[('ineffective & rule fired' if any(f.startswith('AccessControl/') for f in r['fired']) else 'ineffective & no rule', g)] += 1
        print('%-9s pos %3d' % (b, pos))
        for k in ('no sender guard', 'guard var admin-only', 'guard var writable by anyone', 'ineffective & rule fired', 'ineffective & no rule'):
            tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
            print('   %-30s P%.3f lcb%.3f R%.3f n%d' % (k, tp / max(1, n), wil(tp, n), tp / max(1, pos), n))


if __name__ == '__main__':
    main()


# ---- G72 v2: label the WRITER, not the guarded function ------------------------------------------------------
def guard_var_set(fctx):
    """every STATE variable some sender-comparison check (in a function body or a modifier) compares against
    (G72: locals that happen to be compared with msg.sender - `address owner = ownerOf(id)` - are not guards)."""
    from acc_context import state_vars
    out = set()
    for d, b, g in fctx.funcs:
        out |= {m.group(1) or m.group(2) for m in CMP.finditer(b)}
    return {v for v in out if v not in ('msg', 'tx', 'address', 'this', 'true', 'false')} & state_vars(fctx.text)


def unguarded_guard_writer(func_text, fctx, gvars):
    """a public/external, unguarded, non-constructor function that assigns a guard variable."""
    decl, rest = split_decl(func_text)
    if re.search(r'\b(internal|private|view|pure)\b', decl): return False
    fn = re.search(r'\bfunction\s+(\w+)', decl)
    if re.match(r'\s*(constructor|modifier)\b', decl) or (fn and fn.group(1) in fctx.contracts) or \
            re.search(r'\binitiali[sz]e\w*\b|\binitializer\b', decl):
        return False
    me = [g for d, b, g in fctx.funcs if d.strip() == decl.strip()]
    if me and me[0]: return False
    for v in gvars:
        if re.search(r'(?<![\w.])' + re.escape(v) + r'\s*=(?!=)', rest):
            return True
    return False


def main2():
    for b, (tag, root) in BENCH.items():
        c = collections.Counter(); files = {}; pos = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = 'AccessControl' in (r.get('gold') or []); pos += g
            p, (s, t) = r['path'], r['span']
            if p not in files:
                try:
                    txt = blank(open(root + p, encoding='utf-8', errors='replace').read()); fc = FileCtx(txt)
                    files[p] = (txt.split('\n'), fc, guard_var_set(fc))
                except OSError: files[p] = None
            if not files[p]: continue
            L, fc, gv = files[p]
            hit = unguarded_guard_writer('\n'.join(L[s - 1:t]), fc, gv)
            rule = any(f.startswith('AccessControl/') for f in r['fired'])
            if hit: c[('GUARDVAR_SETTER', g)] += 1
            if hit and not rule: c[('GUARDVAR_SETTER, no rule fired', g)] += 1
            if rule: c[('rules OR', g)] += 1
            if rule or hit: c[('rules OR + GUARDVAR_SETTER', g)] += 1
        print('%-9s pos %3d' % (b, pos))
        for k in ('rules OR', 'GUARDVAR_SETTER', 'GUARDVAR_SETTER, no rule fired', 'rules OR + GUARDVAR_SETTER'):
            tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
            print('   %-30s P%.3f lcb%.3f R%.3f n%d' % (k, tp / max(1, n), wil(tp, n), tp / max(1, pos), n))
