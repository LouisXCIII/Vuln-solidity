"""decoy_kits2.py OUT.jsonl EARLIER_ITEMS.jsonl DECOYS.jsonl..: decoys of v2's six kits, drawn as in detector_v1/measure/decoy_kits.py.
None may resemble an item of an earlier kit. New: an UnusedReturn SAFE decoy may not show an unchecked transfer, send or call in a helper on its page."""
import collections
import json
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, '..', 'detector_v1', 'measure')]
import decoy_kits as K1  # noqa: E402
import detector2 as D  # noqa: E402

C = ('UnusedReturn', 'TOD', 'Timestamp', 'AccessControl', 'CallToUnknown')
QUOTA = {                                                                   # kit: SAFE per class, VULN per class
    'A1': ((80, 1, 2, 5, 0), (31, 5, 2, 2, 1)), 'A2': ((55, 1, 1, 4, 0), (22, 4, 2, 1, 1)), 'A3': ((68, 1, 1, 5, 0), (25, 4, 2, 1, 1)),
    'B1': ((0, 6, 16, 40, 1), (0, 27, 6, 7, 1)), 'B2': ((0, 6, 16, 38, 1), (0, 17, 6, 6, 1)), 'B3': ((0, 6, 16, 39, 0), (0, 32, 8, 7, 1))}
BARE = re.compile(r'(?m)(?:^|[;{})])\s*(?:[\w\[\]().]|\s(?=\())*\.\s*(?:transfer|transferFrom|send)\s*\([^;]*,[^;]*\)\s*;|(?:^|[;{}])\s*[\w().\[\]]+\.(?:call|send)\b')


def sound(d):
    if not K1.sound(d): return False
    if d['class'] == 'UnusedReturn' and d['truth'] == 'SAFE': return not BARE.search(d['context'].split('// other functions of the contract')[0])
    if d['truth'] == 'VULN': return not (d['class'] == 'TOD' and D.same_token(dict(src=d['code']))) and not re.search(r'address\s*\(\s*this\s*\)\s*\)\s*;', d['code'])
    return True


def main(out, earlier, *files):
    seen = {'SAFE': K1.Clusters(), 'VULN': K1.Clusters()}
    for l in open(earlier):
        x = json.loads(l)
        for s in seen.values(): s.new(x['class'], x['code'])
    pool = collections.defaultdict(list)
    for d in (json.loads(l) for f in files for l in open(f)):
        if 'err' not in d and sound(d) and seen[d['truth']].new(d['class'], d['code']): pool[d['class'], d['truth']].append(d)
    for k in sorted(pool): random.Random('20261230 %s %s' % k).shuffle(pool[k])
    print({'%s %s' % k: len(v) for k, v in sorted(pool.items())}); rows = []
    for kit, both in QUOTA.items():
        for truth, want in zip(('SAFE', 'VULN'), both):
            got, spare = [], 0
            for c, n in zip(C, want):
                q = pool[c, truth]; take = [q.pop() for _ in range(min(n, len(q)))]; got += take; spare += n - len(take)
            for c in ('AccessControl', 'Timestamp') + (('UnusedReturn',) if kit[0] == 'A' else ('TOD',)):
                while spare and pool[c, truth]: got.append(pool[c, truth].pop()); spare -= 1
            print(kit, truth, len(got), 'near twins', sum(bool(d.get('twin')) for d in got), dict(collections.Counter(d['class'] for d in got)), 'missing', spare)
            rows += [dict(kit=kit, id='e%04d' % (len(rows) + i), path=d['path'].split('/src/')[-1], **{k: d[k] for k in K1.KEEP}) for i, d in enumerate(got)]
    open(out, 'w').writelines(json.dumps(r) + '\n' for r in rows)


if __name__ == '__main__': main(*sys.argv[1:])
