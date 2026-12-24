"""Draw the blind sample of the proofs test.  python3 -I draw_proofs.py TEST.jsonl OUT_DIR PAGES_DIR KNOWN.json KNOWN.jsonl DEV.jsonl...
Families that occur in development (DEV, KNOWN) are removed. KNOWN = alerts of PR 21 and PR 26 with both graders' verdicts; decoys come from the ones called VULN by both."""
import collections
import json
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, '..', '..', 'signature_v2_exec'), sys.argv[3]]
import page as PG
import siglearn as L

SEED, N, DECOYS = 20261225, 100, 30
rows = lambda p: [json.loads(l) for l in open(p) if '"class"' in l]


def item(r, cls, i):
    src = open(r['path'], errors='replace').read(); m = re.search(r'pragma solidity[^;]*;', src)
    p = PG.page(src, r['contract'], 'function' if re.match(r'function\s*\(', r['code']) else r['function'], r['code'], cap=26000, wr=1500)
    return dict(id=i, code=p[0] if p else r['code'], context='compiled with solc %s; %s\n%s' % (r['solc'], m[0] if m else 'no pragma', p[1] if p else ''), path=r['path'], fsrc=r['fsrc'], why=r['why'], page=bool(p), **{'class': cls})


def main():
    test, out = rows(sys.argv[1]), sys.argv[2]; known = rows(sys.argv[5]); old = [r for p in sys.argv[6:] for r in rows(p)] + known
    for r in test + old: r['key'] = L.squash(r['code'])
    old = list({r['key']: r for r in old}.values()); reps = L.families(old); home = {r['key']: r['family'] for r in old}; limit = len(reps[1]); L.families(test, reps=reps); fresh = [r for r in test if r['family'] >= limit]
    print('test functions', len(test), 'in new families', len(fresh)); rnd = random.Random(SEED); alerts, decoys = [], []; os.makedirs(out, exist_ok=True)
    truth = [k for k in json.load(open(sys.argv[4])) if k['v'] and k['path']]
    for c in ('Reentrancy', 'IntegerOU', 'DoS'):
        R = [r for r in fresh if r['class'] == c]; by = collections.defaultdict(list)
        for r in R:
            if r['label']: by[r['family']].append(r)
        F = sorted(by); rnd.shuffle(F); pick = [rnd.choice(by[f]) for f in F[:N]]
        print('%s: %d functions in %d families; SAFE %d functions in %d families; graded %d' % (c, len(R), len({r['family'] for r in R}), sum(map(len, by.values())), len(by), len(pick)))
        print('   reasons in the sample', collections.Counter(w for r in pick for w in r['why']).most_common(8))
        bad = {}
        for k in truth:
            for r in known:
                if k['cls'] == c == r['class'] and (r['path'], r['function']) == (k['path'], k['function'] or 'fallback') and not r['label']: bad.setdefault(home[r['key']], r)
        G = sorted(bad); rnd.shuffle(G); d = [bad[f] for f in G[:DECOYS]]; print('   decoys', len(d))
        alerts += [item(r, c, '%s-S%03d' % (c, i)) for i, r in enumerate(pick)]
        decoys += [dict(item(r, c, '%s-D%03d' % (c, i)), truth='VULN', source='both graders of PR 21 / PR 26') for i, r in enumerate(d)]
    for f, q in (('alerts', alerts), ('decoys', decoys)): open(os.path.join(out, f + '.jsonl'), 'w').writelines(json.dumps(x) + '\n' for x in q)
    with open(os.path.join(out, 'RESULT_functions.jsonl'), 'w') as o:
        for r in fresh: o.write(json.dumps({k: '/'.join(r[k].split('/')[-2:]) if k == 'path' else r[k] for k in ('path', 'contract', 'function', 'fsrc', 'class', 'family', 'label', 'why')}) + '\n')
    s = [len(x['code']) + len(x['context']) for x in alerts + decoys]; print('items', len(s), 'about', sum(s) // 4, 'tokens per grader; without page', sum(not x['page'] for x in alerts + decoys), 'cut', sum('// CUT' in x['context'] for x in alerts + decoys))


if __name__ == '__main__': main()
