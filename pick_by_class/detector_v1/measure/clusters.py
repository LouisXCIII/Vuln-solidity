"""clusters.py SCAN.jsonl LIST.txt OUT.jsonl [KNOWN.jsonl]: alerts of detector.py -> one alert per class and near-duplicate cluster, in the order of LIST.

Cluster = same class and 4-gram Jaccard >= 0.5 on the function text without comments, against the first member of each cluster so far.
A function with several alerts of a class is one unit; the first alert in the file stands for it. Clusters like a function in KNOWN (known.py) are left out and counted."""
import collections
import json
import re
import sys


def grams(s):
    t = re.findall(r'\w+|[^\w\s]', re.sub(r'//[^\n]*|/\*.*?\*/', '', s, flags=re.S))
    return frozenset(tuple(t[i:i + 4]) for i in range(max(1, len(t) - 3)))


class Clusters:
    def __init__(self): self.seen, self.exact = collections.defaultdict(list), {}

    def new(self, cls, src):
        g = grams(src)
        if (cls, g) in self.exact: return False
        self.exact[cls, g] = 1
        for q in self.seen[cls]:
            a, b = len(g), len(q)
            if 2 * min(a, b) >= max(a, b) and 3 * len(g & q) >= a + b: return False      # |g & q| / |g | q| >= 1/2
        self.seen[cls].append(g)
        return True


def main(scan, order, out, known=None):
    at = {p: i for i, p in enumerate(open(order).read().split('\n')) if p}
    rows = sorted((r for r in map(json.loads, open(scan)) if r['path'] in at), key=lambda r: at[r['path']])
    c, n, raw, files = Clusters(), collections.Counter(), collections.Counter(), collections.Counter()
    old = Clusters(); left = collections.Counter()
    for r in map(json.loads, open(known)) if known else (): old.new(r['class'], r['src'])
    with open(out, 'w') as f:
        for r in rows:
            for x in r['alerts']: raw[x['class']] += 1
            for k in {x['class'] for x in r['alerts']}: files[k] += 1
            for x in sorted(r['alerts'], key=lambda x: (x['line'], x['pid'])):
                if c.new(x['class'], x['src']):
                    if known and not old.new(x['class'], x['src']): left[x['class']] += 1; continue
                    f.write(json.dumps(dict(x, path=r['path'], solc=r['solc'], order=sum(n.values()))) + '\n'); n[x['class']] += 1
    ok = sum(r['status'] == 'ok' for r in rows); total = sum(n.values())
    print('files %d, compiled %d, with an alert %d; clusters %d' % (len(rows), ok, sum(bool(r['alerts']) for r in rows), total))
    if known: print('left out, met in development:', dict(left))
    for k in sorted(n, key=n.get, reverse=True):
        print('%-15s clusters %5d (%4.1f %%)  alerts %5d  files %5d' % (k, n[k], 100 * n[k] / total, raw[k], files[k]))


if __name__ == '__main__': main(*sys.argv[1:])
