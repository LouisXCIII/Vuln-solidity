r"""sim_line0.py - G63 effect of the anchor-line fix, simulated exactly at function level from the v22 caches.

A v11-hook finding with line 0 was dropped; after the fix its line is the first non-blank line at or after
start+rel, which lies inside the SAME function (the hook runs per function, rel is relative to that body).
So the fix's function-level effect is: the class of each such finding is added to the row(s) of its own
function (same path, same name). Counts only.
"""
import sys, gzip, json, collections
sys.path.insert(0, '/home/user/Vuln-solidity/pick_by_class/rules_v11/ext_tools')
from consensus_tier import wil, POOL, CL
IO = '/tmp/claude-0/s/831440846204/scratchpad/io'
HOOK = ('RET_V12_', 'ACC_V11_', 'ACC_V12_', 'REE_V11_', 'REE_V12_', 'GAS_V12_', 'INT_V13', 'TOD_V14', 'CTU_V13', 'TOD_V15')
for b in ('dappscan', 'salzano', 'smartbugs'):
    lost = collections.defaultdict(set)
    for l in gzip.open('%s/v22_%s/ext_findings.jsonl.gz' % (IO, b), 'rt'):
        o = json.loads(l)
        for f in o['findings']:
            if f['line'] == 0 and f.get('cls') and (f['pid'] or '').startswith(HOOK):
                lost[(o['path'], f['fn'])].add(f['cls'])
    c = collections.Counter()
    for l in gzip.open('%s/v22_%s/ext_lf_spec.jsonl.gz' % (IO, b), 'rt'):
        r = json.loads(l)
        g = set(r.get('gold') or [])
        before = {f.partition('/')[0] for f in r['fired']}
        after = before | lost.get((r['path'], r.get('fn')), set())
        for cl in CL:
            pool = POOL.get(cl, {cl})
            hb, ha = bool(before & pool), bool(after & pool)
            gl = cl in g
            c[(cl, 'pos')] += gl
            c[(cl, 'b', gl)] += hb; c[(cl, 'a', gl)] += ha
    print('== %s' % b)
    for cl in CL:
        pos = c[(cl, 'pos')]
        if not pos: continue
        tb, fb, ta, fa = c[(cl, 'b', True)], c[(cl, 'b', False)], c[(cl, 'a', True)], c[(cl, 'a', False)]
        if (tb, fb) == (ta, fa): continue
        print('  %-13s pos %4d  R %.3f -> %.3f  P %.3f -> %.3f   (+TP %d, +FP %d)' % (
            cl, pos, tb / pos, ta / pos, tb / max(1, tb + fb), ta / max(1, ta + fa), ta - tb, fa - fb))
