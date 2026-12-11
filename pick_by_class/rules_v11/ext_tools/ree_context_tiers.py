"""ree_context_tiers.py - G67. Reentrancy labelling tiers built from context, per benchmark (counts only)."""
import sys, gzip, json, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
from ab_rule import BENCH, IO, blank
from provenance import FileCtx, classify, lowval_user
from consensus_tier import wil
TIERS = ('OR', 'USER', 'USER value-call', 'USER value-call + write after')
for b, (tag, root) in BENCH.items():
    c = collections.Counter(); files = {}; pos = 0
    for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
        r = json.loads(l)
        if r.get('excluded'): continue
        g = 'Reentrancy' in (r.get('gold') or []); pos += g
        if not any(f.startswith('Reentrancy/') for f in r['fired']): continue
        p, (s, t) = r['path'], r['span']
        if p not in files:
            try: txt = blank(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
            except OSError: files[p] = None
        if not files[p]: continue
        L, fc = files[p]; body = '\n'.join(L[s - 1:t])
        hit = {'OR': True, 'USER': classify(body, fc) == 'USER', 'USER value-call': lowval_user(body, fc),
               'USER value-call + write after': lowval_user(body, fc, True)}
        for k in TIERS:
            if hit[k]: c[(k, g)] += 1
    print('%-9s pos %3d' % (b, pos))
    for k in TIERS:
        tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
        print('   %-31s P%.3f lcb%.2f R%.2f n%d' % (k, tp / max(1, n), wil(tp, n), tp / max(1, pos), n))
