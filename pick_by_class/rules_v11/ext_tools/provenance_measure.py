"""provenance_measure.py - gold rate of a class's rule firings by callee provenance, per benchmark (counts only)."""
import sys, gzip, json, collections, argparse
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
from ab_rule import BENCH, IO, blank
from provenance import FileCtx, classify
from consensus_tier import wil
ap = argparse.ArgumentParser(); ap.add_argument('--cls', default='Reentrancy'); ap.add_argument('--all', action='store_true'); a = ap.parse_args()
for b, (tag, root) in BENCH.items():
    c = collections.Counter(); files = {}
    for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
        r = json.loads(l)
        if r.get('excluded'): continue
        if not a.all and not any(f.startswith(a.cls + '/') for f in r['fired']): continue
        p, (s, t) = r['path'], r['span']
        if p not in files:
            try:
                txt = blank(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt.split('\n'), FileCtx(txt))
            except OSError:
                files[p] = None
        if not files[p]: continue
        L, fc = files[p]
        k = classify('\n'.join(L[s - 1:t]), fc)
        c[(k, a.cls in (r.get('gold') or []))] += 1
    tot_t = sum(v for (k, g), v in c.items() if g); tot = sum(c.values())
    cells = []
    for k in ('USER', 'ADMIN', 'INERT', 'NONE'):
        tp, n = c[(k, True)], c[(k, True)] + c[(k, False)]
        cells.append('%s %d/%d P%.3f lcb%.3f' % (k, tp, n, tp / max(1, n), wil(tp, n)))
    print('%-9s all %d/%d P%.3f | %s' % (b, tot_t, tot, tot_t / max(1, tot), ' | '.join(cells)))
