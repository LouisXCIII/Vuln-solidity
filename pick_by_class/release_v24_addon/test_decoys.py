"""python3 -I test_decoys.py: pick, build with kit.py when it is given as argument, answer, check."""
import csv
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, 'grading_context'))
import decoys as D

item = lambda i, c, t, ctx=False: dict(id='k%s%s%d' % (c, t, i), code='function f%s%s%d() public {}' % (c, t, i), context='x', truth=t, source='run', needs_context=ctx, **{'class': c})
known = [item(i, c, t, i % 3 == 0) for c in ('DoS', 'TOD', 'Timestamp') for t in ('VULN', 'SAFE') for i in range(40)]
pages = [dict(id='p%d' % i, code='function p%d() public {}' % i, context='x', complete=True, **{'class': 'DoS'}) for i in range(150)]
pages[0]['code'] = known[0]['code'].replace(' {}', '{ }')                    # same function as a known sample

got = D.pick(known, pages, 1, 30, 30)
assert known[0] not in got and {k['class'] for k in got[:60]} == {'DoS'}
assert sum(k['truth'] == 'SAFE' for k in got) >= 61 and len(got) >= .3 * (len(got) + len(pages)) and len({k['id'] for k in got}) == len(got)
try:
    D.pick(known, [dict(pages[0], complete=False)], 1, 30, 30)
    raise AssertionError('took an incomplete page')
except SystemExit:
    pass


def answers(kit, wrong):
    """Everybody right, except grader b on `wrong` SAFE samples of DoS."""
    left = wrong
    key = {u: (g, k) for k in D.read(os.path.join(kit, 'key', 'KEY.jsonl')) for g, u in k['uid'].items()}
    for g in ('a', 'b'):
        base = os.path.join(kit, 'graders', g)
        for b in os.listdir(base):
            with open(os.path.join(base, b, 'items.md'), encoding='utf-8') as f:
                uids = [l.split()[1] for l in f if l.startswith('## G')]
            with open(os.path.join(base, b, 'answers.tsv'), 'w', encoding='utf-8') as f:
                f.write('uid\tverdict\tconfidence\tnote\n')
                for u in uids:
                    v = key[u][1]['truth'] or 'VULN'
                    if g == 'b' and left and v == 'SAFE' and key[u][1]['cls'] == 'DoS':
                        v, left = 'VULN', left - 1
                    f.write('%s\t%s\thigh\tx\n' % (u, v))


if len(sys.argv) > 1:
    with tempfile.TemporaryDirectory() as t:
        for name, rows in (('p', pages), ('d', got)):
            with open(os.path.join(t, name), 'w', encoding='utf-8') as f:
                f.writelines(json.dumps(r) + '\n' for r in rows)
        kit = os.path.join(t, 'KIT')
        subprocess.run([sys.executable, '-I', sys.argv[1], 'build', '--alerts', t + '/p', '--decoys', t + '/d', '--out', kit, '--graders', 'a,b', '--seed', '3'], check=True)
        answers(kit, 3)
        assert D.check(kit) == {'DoS': True}
        answers(kit, 5)
        assert D.check(kit) == {'DoS': False}
        subprocess.run([sys.executable, '-I', sys.argv[1], 'score', kit], check=True)
print('ok')
