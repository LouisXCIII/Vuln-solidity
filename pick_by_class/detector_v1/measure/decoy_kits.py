"""decoy_kits.py OUT.jsonl EARLIER_ITEMS.jsonl DECOYS.jsonl..: draw the decoys of the six final kits (A1-A3 pooled, B1-B3 without UnusedReturn).
Per kit 61 SAFE and 30 VULN, one per cluster, none in two kits, none like an item of an earlier kit."""
import collections
import json
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from clusters import Clusters

SAFE = {'A': dict(UnusedReturn=48, TOD=4, Timestamp=3, AccessControl=5, CallToUnknown=1), 'B': dict(TOD=11, Timestamp=15, AccessControl=34, CallToUnknown=1)}
VULN = {'A': dict(UnusedReturn=22, TOD=4, Timestamp=2, AccessControl=1, CallToUnknown=1), 'B': dict(TOD=14, Timestamp=6, AccessControl=8, CallToUnknown=2)}
TRADE = re.compile(r'\.\s*(?:swap\w*|exact\w*|exchange\w*|\w*iquidity\w*)\s*[({]')
WHO = re.compile(r'\bonly(?!EOA|GovEarn)[A-Z]\w*|require\(\s*(?:_msgSender\(\)|msg\.sender)\s*==|transferFrom\(\s*(?:msg\.sender|_msgSender)|msg\.value')  # whose money is traded, or who may choose the minimum
NOT_CALLER = ('onlyOneBlock', 'onlyOverriden')                          # not a check of who calls / open on one path
KEEP = ('class', 'code', 'context', 'truth', 'source', 'contract', 'function')


def sound(d):
    """a SAFE TOD decoy: one trade only, its minimum chosen by the owner of the money or a trusted caller"""
    if len(d['code'] + d['context']) > 16000: return False
    if d['truth'] == 'SAFE' and d['class'] in ('AccessControl', 'CallToUnknown'):   # the guard is on the page and checks the caller
        g = next(x for x in re.search(r'guard (\w+)|without (\w+)|that (\w+) accepts', d['source']).groups() if x)
        return g not in NOT_CALLER and bool(re.search(r'\bmodifier\s+%s\b' % g, d['context'] + d['code']))
    if d['class'] != 'TOD' or d['truth'] != 'SAFE': return True
    return len(TRADE.findall(d['code'])) == 1 and not TRADE.search(d['context'].split('// other functions of the contract')[0]) and not re.search(r'getAmount|reserve|onlyEOA|onlyGovEarn', d['code'], re.I) and bool(WHO.search(d['code']))


def main(out, earlier, *files):
    seen = {'SAFE': Clusters(), 'VULN': Clusters()}
    for l in open(earlier):
        x = json.loads(l)
        for s in seen.values(): s.new(x['class'], x['code'])
    pool = collections.defaultdict(list)
    for d in (json.loads(l) for f in files for l in open(f)):
        if 'err' not in d and sound(d) and seen[d['truth']].new(d['class'], d['code']): pool[d['class'], d['truth']].append(d)
    for k in sorted(pool): random.Random('20261227 %s %s' % k).shuffle(pool[k])
    print({'%s %s' % k: len(v) for k, v in sorted(pool.items())}); rows = []
    for kit in ('A1', 'A2', 'A3', 'B1', 'B2', 'B3'):
        for truth, want in (('SAFE', SAFE), ('VULN', VULN)):
            got, spare = [], 0
            for c, n in want[kit[0]].items():
                q = pool[c, truth]; take = [q.pop() for _ in range(min(n, len(q)))]; got += take; spare += n - len(take)
            for c in ('AccessControl', 'Timestamp', 'TOD') + (('UnusedReturn',) if kit[0] == 'A' else ()):
                while spare and pool[c, truth]: got.append(pool[c, truth].pop()); spare -= 1
            print(kit, truth, len(got), 'near twins', sum(bool(d.get('twin')) for d in got), dict(collections.Counter(d['class'] for d in got)))
            rows += [dict(kit=kit, id='d%04d' % (len(rows) + i), path=d['path'].split('/src/')[-1], **{k: d[k] for k in KEEP}) for i, d in enumerate(got)]
    open(out, 'w').writelines(json.dumps(r) + '\n' for r in rows)


if __name__ == '__main__': main(*sys.argv[1:])
