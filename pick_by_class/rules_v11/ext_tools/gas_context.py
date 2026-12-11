r"""gas_context.py - G74b. DoS by block gas limit (SWC-128): can an outsider grow what the loop iterates?

SWC-128: "an array that can be artificially inflated by users". Fixed before measuring. For a function with a
loop whose bound is `X.length` (X a state array, possibly X[i].y / s.X) classify X:
  USER-GROWABLE  some unguarded, non-constructor function grows X (X.push(...), X.length++ / X.length = ...)
  ADMIN-GROWN    X grows only in guarded functions / constructors
  OTHER          loop bound not a state array length (a parameter, a constant, a local)
Gold = DoS or DoSGas (the benchmarks' one category). Counts only.
"""
import sys, re, gzip, json, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
from ab_rule import BENCH, IO, blank
from ctx_provenance import FileCtx
from acc_v11 import split_decl
from consensus_tier import wil, POOL

LOOPB = re.compile(r'\b(?:for\s*\([^;]*;|while\s*\()[^;{)]*?<=?\s*([A-Za-z_][\w.\[\]]*?)\s*\.\s*length')


def grown_by(var, fctx):
    """'USER' if an unguarded non-constructor function grows var; 'ADMIN' if only guarded ones; None if never."""
    pat = re.compile(r'(?<![\w.])' + re.escape(var) + r'\s*(?:\[[^\]\n]*\]\s*)?(?:\.\s*push\s*\(|\.\s*length\s*(?:\+\+|\+=|=(?!=)))')
    who = None
    for d, b, g in fctx.funcs:
        if pat.search(b):
            if not g: return 'USER'
            who = 'ADMIN'
    return who


def gas_class(func_text, fctx):
    decl, rest = split_decl(func_text)
    best = 'OTHER'
    for m in LOOPB.finditer(rest):
        x = re.sub(r'\s+', '', m.group(1))
        base = re.split(r'[.\[]', x)[-1] if '.' in x else re.split(r'[\[]', x)[0]
        k = grown_by(base, fctx)
        if k == 'USER': return 'USER-GROWABLE'
        if k == 'ADMIN': best = 'ADMIN-GROWN'
    return best


def main():
    for b, (tag, root) in BENCH.items():
        if b == 'cve': continue
        c = collections.Counter(); files = {}; pos = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            g = bool(set(r.get('gold') or []) & POOL['DoS']); pos += g
            rule = any(f.partition('/')[0] in POOL['DoS'] for f in r['fired'])
            if not rule: continue
            p, (s, t) = r['path'], r['span']
            if p not in files:
                try: txt = blank(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
                except OSError: files[p] = None
            if not files[p]: continue
            L, fc = files[p]
            k = gas_class('\n'.join(L[s - 1:t]), fc)
            c[('rules OR', g)] += 1; c[(k, g)] += 1
        print('%-9s pos(DoS+DoSGas) %3d' % (b, pos))
        for k in ('rules OR', 'USER-GROWABLE', 'ADMIN-GROWN', 'OTHER'):
            tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
            print('   %-14s P%.3f lcb%.3f R%.3f n%d' % (k, tp / max(1, n), wil(tp, n), tp / max(1, pos), n))


if __name__ == '__main__':
    main()
