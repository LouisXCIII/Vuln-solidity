"""acc_v13_measure.py - G82. Per-rule precision of acc_v13 and the AccessControl golds it adds beyond the current
labels, on the four benchmarks; and reach on the DeFi mechanism benchmark's AccessControl incidents. Counts only
for numbers-only benchmarks."""
import os, sys, gzip, json, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11'); sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
sys.path.insert(0, '/home/user/Vuln-solidity')
from label_unified_v9 import blank_comments_keep_bytes as B
from ab_rule import BENCH, IO
from consensus_tier import wil
from ctx_provenance import FileCtx
import label_emit as LE, acc_v13 as A
for b, (tag, root) in BENCH.items():
    c = collections.Counter(); files = {}; pos = 0
    for l in gzip.open('%s/%s/ext_lf_spec.jsonl.gz' % (IO, tag), 'rt'):
        r = json.loads(l)
        if r.get('excluded'): continue
        g = 'AccessControl' in (r.get('gold') or []); pos += g
        p, (s, t) = r['path'], r['span']
        if p not in files:
            try: txt = B(open(root + p, encoding='utf-8', errors='replace').read()); files[p] = (txt, txt.split('\n'), None)
            except OSError: files[p] = None
        if not files[p]: continue
        txt, L, _ = files[p]; body = '\n'.join(L[s - 1:t])
        hits = A.fires(body, txt)
        if not hits: continue
        if files[p][2] is None: files[p] = (txt, L, FileCtx(txt))
        has = 'AccessControl' in LE.label_one(r['fired'], body, files[p][2])
        for h in hits | {'ANY'}:
            c[(h, g)] += 1
            if not has: c[(h + ' NEW', g)] += 1
    print('%-9s AccessControl pos %d' % (b, pos))
    for k in sorted(A.KEEP) + ['ANY']:
        tp, fp = c[(k, True)], c[(k, False)]; ntp, nfp = c[(k + ' NEW', True)], c[(k + ' NEW', False)]
        if tp + fp: print('   %-30s fires P%.3f (%d/%d)   beyond current labels: +TP %d +FP %d' % (k, tp / (tp + fp), tp, tp + fp, ntp, nfp))
# DeFi mechanism benchmark: AccessControl incidents reached
bench = json.load(open('/home/user/Vuln-solidity/pick_by_class/dfhl_mech_v1/dfhl_mech_v1.json'))
spans = collections.defaultdict(list)
for l in gzip.open(IO + '/dfhl_tag/ext_lf_spec.jsonl.gz', 'rt'):
    r = json.loads(l); spans[r['partition']].append(r)
reach = collections.Counter(); other = collections.Counter(); srcs = {}
for inc in bench:
    if inc['cl10'] is None: continue
    hit = set()
    for row in spans.get(inc['victim'], []):
        p = row['path']
        if p not in srcs: srcs[p] = B(open('/home/user/dfhl_sources_px/' + p, encoding='utf-8', errors='replace').read())
        L = srcs[p].split('\n'); hit |= A.fires('\n'.join(L[row['span'][0] - 1:row['span'][1]]), srcs[p])
    if inc['cl10'] == 'AccessControl':
        reach['n'] += 1; reach['hit'] += bool(hit)
        if hit: print('   DeFi AC reached: %s %s %s' % (inc['date'], inc['poc'][:18], sorted(hit)))
    elif hit:
        other[inc['cl10']] += 1
print('DeFi bench: AccessControl incidents reached %d of %d; fired on incidents of other mechanisms: %s' % (reach['hit'], reach['n'], dict(other)))
