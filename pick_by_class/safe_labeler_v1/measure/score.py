"""python3 -I score.py KIT     right = BOTH graders say SAFE; a class is void when both say VULN on fewer than 85 % of its decoys (PREREG_2026-12-23.md)."""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'signature_v2_exec'))
from siglearn import bound

kit = sys.argv[1]; key = [json.loads(l) for l in open(kit + '/key/KEY.jsonl')]; V = {}
for g in key[0]['uid']:
    rows = []
    for b in sorted(os.listdir('%s/graders/%s' % (kit, g))):
        rows += [l.rstrip('\n').split('\t') for l in open('%s/graders/%s/%s/answers.tsv' % (kit, g, b)) if l.strip() and not l.startswith('uid')]
    V[g] = {r[0]: r[1:] for r in rows}
    assert len(rows) == len(V[g]) and set(V[g]) == {k['uid'][g] for k in key} and {v[0] for v in V[g].values()} <= {'SAFE', 'VULN', 'UNSURE'}, g
out = open(kit + '/RESULT_graded.jsonl', 'w')
for c in sorted({k['cls'] for k in key}):
    s, d, bad = [], [], []
    for k in key:
        if k['cls'] != c: continue
        v = {g: V[g][k['uid'][g]] for g in V}; w = {x[0] for x in v.values()}
        out.write(json.dumps(dict(id=k['id'], cls=c, truth=k['truth'], v=v)) + '\n')
        if k['truth']: d.append(w == {'VULN'})
        else: s.append(w == {'SAFE'})
        if not (d[-1] if k['truth'] else s[-1]): bad.append((k['id'], v))
    ok = sum(d) >= 0.85 * len(d); miss = len(s) - sum(s)
    print('%s: right %d/%d, lower bound %.1f %%; decoys called VULN by both %d/%d -> %s' % (c, sum(s), len(s), 100 * bound(sum(s), len(s)), sum(d), len(d),
          'VOID' if not ok else 'PASS' if len(s) >= 59 and miss <= (1 if len(s) >= 100 else 0) else 'NOT PASSED'))
    for i, v in bad: print('   ', i, {g: (x[0], x[-1][:230]) for g, x in v.items()})
