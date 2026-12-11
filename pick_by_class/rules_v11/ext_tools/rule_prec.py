"""rule_prec.py - precision of one module's kept rules with a flag off/on, and of the class OR with that module
replaced, per benchmark. Counts only."""
import sys, os, gzip, json, importlib, collections, argparse
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
from ab_rule import BENCH, IO, blank
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11')
ap = argparse.ArgumentParser(); ap.add_argument('--module'); ap.add_argument('--flag'); ap.add_argument('--cls')
ap.add_argument('--prefix', help='rule-id prefix of this module in fired, e.g. REE_V11_'); a = ap.parse_args()
mod = importlib.import_module(a.module)
for b, (tag, root) in BENCH.items():
    c = collections.Counter(); src = {}
    for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
        r = json.loads(l)
        if r.get('excluded'): continue
        p, (s, t) = r['path'], r['span']; g = a.cls in (r.get('gold') or [])
        others = any(f.partition('/')[0] == a.cls and not f.partition('/')[2].startswith(a.prefix) for f in r['fired'])
        try: L = src.setdefault(p, blank(open(root + p, encoding='utf-8', errors='replace').read()).split('\n'))
        except OSError: continue
        body = '\n'.join(L[s - 1:t]); c['pos'] += g
        for st in ('0', '1'):
            os.environ[a.flag] = st; h = bool(mod.fires_kept(body))
            if h: c[('rule', st, g)] += 1
            if h or others: c[('or', st, g)] += 1
    def f(k, st):
        tp, fp = c[(k, st, True)], c[(k, st, False)]; return 'P%.3f R%.3f (%d/%d)' % (tp / max(1, tp + fp), tp / max(1, c['pos']), tp, tp + fp)
    print('%-9s rule off %-26s on %-26s | OR off %-26s on %s' % (b, f('rule', '0'), f('rule', '1'), f('or', '0'), f('or', '1')))
