r"""boundary_ab.py - G65. Interprocedural CEI only where the violation CROSSES the function boundary.

Naive inlining copies a callee's whole call->write pattern into every wrapper (Compound mintInternal ->
mintFresh): the evidence belongs to the callee's own row, so the wrapper hit is a duplicate. The
re-entry window that only the caller creates is:
  A  an internal callee performs a mutating external call, and AFTER that call site the CALLER itself
     writes state (LPGauge.deposit: _claimSTACK() transfers, then balances[msg.sender] = ...)
  B  the caller performs the external call, and AFTER it calls an internal callee that writes state
     (DynamicLiquidTokenConverter: msg.sender.transfer(...); syncReserveBalance(...))
Callee facts come from the callee's text with its own callees inlined (depth 2), so a transfer two
levels down counts as "the callee performs a call".
"""
import sys, os, re, gzip, json, argparse, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
from ab_rule import BENCH, IO, READABLE, blank
from inline_ab import functions, inline, CALL, KW
from ree_v11 import MUT_CALL, MUT_HELPER, STATE_WRITE, CAST_CALL
from acc_v11 import split_decl

LOCK = re.compile(r'\b(nonReentrant|noReentran\w*|lock\w*|mutex)\b', re.I)


def ext_calls(text):
    out = [m.end() for m in MUT_CALL.finditer(text)] + [m.end() for m in MUT_HELPER.finditer(text)]
    out += [m.end() for m in CAST_CALL.finditer(text)]
    return sorted(out)


def boundary(body, fns):
    decl, rest = split_decl(body)
    hits = set()
    sites = []
    for m in CALL.finditer(rest):
        n = m.group(1)
        if n in KW or n not in fns or len(fns[n]) != 1: continue
        inner = inline(fns[n][0], fns, 1, {n})
        sites.append((m.start(), m.end(), bool(ext_calls(inner)), bool(STATE_WRITE.search(inner))))
    for s, e, has_call, _ in sites:                       # A
        if has_call and STATE_WRITE.search(rest[e:]):
            hits.add('A'); break
    own = ext_calls(rest)
    if own:                                               # B
        first = own[0]
        if any(s > first and has_w for s, e, _, has_w in sites):
            hits.add('B')
    return hits, bool(LOCK.search(decl))


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--show', default=None); a = ap.parse_args()
    for b, (tag, root) in BENCH.items():
        c = collections.Counter(); files = {}; shown = 0
        for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
            r = json.loads(l)
            if r.get('excluded'): continue
            p, (s, t) = r['path'], r['span']; g = 'Reentrancy' in (r.get('gold') or [])
            if p not in files:
                try: txt = blank(open(root + p, encoding='utf-8', errors='replace').read())
                except OSError: files[p] = None; continue
                files[p] = (txt.split('\n'), functions(txt))
            if not files[p]: continue
            L, fns = files[p]; c['pos'] += g
            if any(f.startswith('Reentrancy/') for f in r['fired']): continue
            hits, locked = boundary('\n'.join(L[s - 1:t]), fns)
            for h in hits | ({'A|B'} if hits else set()):
                k = h + ('/locked' if locked else '/open')
                c[(k, g)] += 1
                if a.show == b and b in READABLE and h == 'A|B' and shown < 30:
                    shown += 1; print('   %s %s %s:%d %s' % ('TP' if g else 'FP', sorted(hits), p.split('/')[-1][:30], s, ' '.join(L[s - 1].split())[:70]))
        print('%-9s pos %4d | ' % (b, c['pos']) + '  '.join('%s +TP %d +FP %d' % (k, c[(k, True)], c[(k, False)])
              for k in ('A/open', 'A/locked', 'B/open', 'B/locked', 'A|B/open')))


if __name__ == '__main__':
    main()
