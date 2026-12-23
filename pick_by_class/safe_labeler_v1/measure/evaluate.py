"""Test of the frozen student.  python3 -I evaluate.py LEARN_F.jsonl TEST_F.jsonl OUT_DIR PAGES_DIR     (functions written by apply_safe.py)
Families that occur in learning are removed. Writes RESULT_functions.jsonl (one row per new function), alerts.jsonl and decoys.jsonl for the blind kit.
PAGES_DIR holds flat.py of PR 24 and page.py of PR 28 (they print a function together with what it uses)."""
import collections
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, '..', '..', 'signature_v2_exec'), sys.argv[4]]
import page as PG
import siglearn as L

SEED, N, DECOYS = 20261223, 100, 30
CLEAR = {'UncheckedCall': {'IGNORED'}, 'UnusedReturn': {'IGNORED'}, 'TOD': {'RACE', 'ZERO'}}     # NOT SAFE beyond doubt; unclear ones are no decoys
SUBTLE = {'overwritten', 'cleared', 'unread', 'event', 'arg', 'stored'}
read = lambda p: [json.loads(l) for l in open(p)]


def item(r, cls, i):
    p = PG.page(open(r['path'], errors='replace').read(), r['contract'], r['function'], r['code'], cap=26000, wr=1200)
    return dict(id=i, code=p[0] if p else r['code'], context=p[1] if p else '', path=r['path'], fsrc=r['fsrc'], page=bool(p), **{'class': cls})


def main():
    old, new = read(sys.argv[1]), read(sys.argv[2])
    for r in old + new: r['key'] = L.squash(r['code'])
    reps = L.families(old); known = len(reps[1]); L.families(new, reps=reps)
    fresh = [r for r in new if r['family'] >= known]
    print('test functions', len(new), 'in new families', len(fresh))
    out = sys.argv[3]; os.makedirs(out, exist_ok=True); rnd = random.Random(SEED); alerts, decoys = [], []
    for c in ('UncheckedCall', 'UnusedReturn', 'TOD'):
        R = [r for r in fresh if c in r['classes']]; fam = lambda q: {r['family'] for r in q}
        safe = fam(r for r in R if r['run'] == 'SAFE'); lab = [r for r in R if r['student']]; base = [r for r in R if r['baseline']]
        wrong = lambda q: fam(r for r in q if r['run'] == 'NOT_SAFE')
        dec = lambda q: fam(r for r in q if r['run'] != 'UNDECIDED')
        print('\n%s: functions %d, families %d, SAFE by the run %d families' % (c, len(R), len(fam(R)), len(safe)))
        for name, q in (('student', lab), ('baseline', base)):
            print('  %-8s labels %d functions in %d families; not safe by the run %d of %d decided families; covers %d of %d SAFE families; %d functions the run could not decide'
                  % (name, len(q), len(fam(q)), len(wrong(q)), len(dec(q)), len(safe & fam(q)), len(safe), sum(r['run'] == 'UNDECIDED' for r in q)))
        for r in lab:
            if r['run'] == 'NOT_SAFE': print('  WRONG', r['path'], r['contract'], r['function'], r['res'], r['fates'])
        by = collections.defaultdict(list)
        for r in lab: by[r['family']].append(r)
        F = sorted(by); rnd.shuffle(F); pick = [rnd.choice(by[f]) for f in F[:N]]
        bad = collections.defaultdict(list)
        for r in R:
            if r['run'] == 'NOT_SAFE' and set(r['res']) <= CLEAR[c] and not r['student'] and r['family'] not in {p['family'] for p in pick}: bad[r['family']].append(r)
        G = sorted(bad); rnd.shuffle(G); one = [rnd.choice(bad[f]) for f in G]
        sub = [r for r in one if set(r['fates']) & SUBTLE] if c != 'TOD' else []
        d = sub[:DECOYS // 2]; d += [r for r in one if r not in d][:DECOYS - len(d)]
        print('  graded sample %d, decoys %d (%d with a flag that is stored but not used)' % (len(pick), len(d), sum(r in sub for r in d)))
        alerts += [item(r, c, '%s-S%03d' % (c, i)) for i, r in enumerate(pick)]
        decoys += [dict(item(r, c, '%s-D%03d' % (c, i)), truth='VULN', source='run: ' + ' '.join(r['res'])) for i, r in enumerate(d)]
    for f, q in (('alerts', alerts), ('decoys', decoys)): open(os.path.join(out, f + '.jsonl'), 'w').writelines(json.dumps(x) + '\n' for x in q)
    keep = ('path', 'contract', 'function', 'fsrc', 'classes', 'family', 'student', 'baseline', 'run', 'res', 'fates')
    with open(os.path.join(out, 'RESULT_functions.jsonl'), 'w') as o:
        for r in fresh: o.write(json.dumps({k: r[k] if k != 'path' else '/'.join(r[k].split('/')[-2:]) for k in keep}) + '\n')
    s = sorted(len(x['code']) + len(x['context']) for x in alerts + decoys)
    print('\nitems', len(s), 'about', sum(s) // 4, 'tokens per grader; without page', sum(not x['page'] for x in alerts + decoys), 'cut', sum('// CUT' in x['context'] for x in alerts + decoys))


if __name__ == '__main__': main()
