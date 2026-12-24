"""select_shapes.py: applies the selection rule of shapes.py to the graded alerts that the filter keeps, and checks shapes.ALERT / SILENT against it.

Real attacks (no AI verdict) and alerts without a verdict are not counted."""
import collections
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__)); D = os.path.join(HERE, '..', '..', 'alert_filter_v1')
sys.path.insert(0, os.path.join(HERE, '..'))
import shapes


def wilson(k, n, z=1.6448536):
    p = k / n; return (p + z * z / 2 / n - z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n)) / (1 + z * z / n)


def counts():
    t = collections.defaultdict(lambda: collections.defaultdict(lambda: [0, 0]))
    for r in map(json.loads, open(os.path.join(D, 'RESULT_v2_development.jsonl'))):
        if r['group'] == 'real_attack' or r['ok'] is None: continue
        kept = r['keep'] if 'keep' in r else r['v'] in ('SEEN', 'SEEN_ROLE', 'CONFIRMED')
        if kept: t[r['pid'].replace('TOD_V15_', '')]['development'][not r['ok']] += 1
    for r in map(json.loads, open(os.path.join(D, 'RESULT_v2_fresh.jsonl'))):
        if r['keep'] and 'right' in r: t[r['pid']]['unopened'][not r['right']] += 1
    return t


def main():
    t, bad, total = counts(), 0, collections.defaultdict(lambda: [0, 0])
    print('%-28s %12s %12s   all      share  Wilson' % ('shape', 'development', 'unopened'))
    for p, by in sorted(t.items()):
        right, wrong = (sum(v[i] for v in by.values()) for i in (0, 1)); n = right + wrong
        take = right >= .98 * n and wilson(right, n) >= .90
        name = p if p[:3] in ('ACC', 'CTU') or p.startswith('TIME') else 'TOD_V15_' + p
        have = shapes.ALERT.get(name)
        ok = bool(have) == take and (not have or have[2:] == (right, wrong)); bad += not ok
        for k in by if take else (): total[k][0] += by[k][0]; total[k][1] += by[k][1]
        print('%-28s %7d / %-3d %7d / %-3d %4d / %-2d  %.3f  %.3f  %s%s' % (p, *by['development'], *by['unopened'], right, wrong, right / n, wilson(right, n), 'ALERT' if take else 'silent', '' if ok else '  <- shapes.py differs'))
    print('allowed shapes together:', {k: '%d / %d' % tuple(v) for k, v in total.items()})
    return bad


if __name__ == '__main__': sys.exit(1 if main() else 0)
