r"""compare_lf.py - one yardstick for several labelling-function sources on one benchmark.

Rows are joined on (path, span). Only functions in files that EVERY compared tool analysed are
counted, so a tool that crashes on hard files is not rewarded with an easier denominator.
Per class: P / R / F1 / lcb for each source alone, for their INTERSECTION (all fire) and UNION.
DoS uses the {DoS, DoSGas} pool for the project's rules, as ext_measure --map-variant spec does.
"""
import sys, json, gzip, math, collections, argparse
POOL = {'DoS': {'DoS', 'DoSGas'}}
CL = ['IntegerOU', 'AccessControl', 'Reentrancy', 'UnusedReturn', 'Timestamp', 'DoSGas', 'TOD', 'DoS', 'CallToUnknown']


def wil(k, n):
    if not n:
        return 0.0
    z = 1.96; p = k / n
    return (p + z * z / (2 * n) - z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / (1 + z * z / n)


def load(path, cls_of=lambda s: s.partition('/')[0]):
    d = {}
    for ln in gzip.open(path, 'rt'):
        r = json.loads(ln)
        d[(r['path'], tuple(r['span']))] = (set(r.get('gold') or []), {cls_of(s) for s in r['fired']},
                                            r.get('analysed', True))
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rules', required=True, help="the project's ext_lf_spec.jsonl.gz")
    ap.add_argument('--tool', action='append', required=True, help='name=path to a tool lf file')
    a = ap.parse_args()
    R = load(a.rules)
    T = {}
    for spec in a.tool:
        n, _, p = spec.partition('=')
        T[n] = load(p)
    keys = [k for k in R if all(k in t and t[k][2] for t in T.values())]
    print('functions in files every tool analysed: %d of %d' % (len(keys), len(R)))
    srcs = ['rules'] + list(T)
    extra = ['ALL', 'VOTE2', 'EITHER'] if len(srcs) > 2 else ['ALL', 'EITHER']
    print('%-14s %4s  %s' % ('class', 'pos', '  '.join('%-22s' % s for s in srcs + extra)))
    for c in CL:
        pos = sum(1 for k in keys if c in R[k][0])
        if not pos:
            continue
        def pred(k, s):
            if s == 'rules':
                return bool(R[k][1] & POOL.get(c, {c}))
            return c in T[s][k][1]
        cells = []
        for s in srcs + extra:
            tp = fp = 0
            for k in keys:
                if s == 'ALL':
                    f = all(pred(k, x) for x in srcs)
                elif s == 'VOTE2':
                    f = sum(pred(k, x) for x in srcs) >= 2
                elif s == 'EITHER':
                    f = any(pred(k, x) for x in srcs)
                else:
                    f = pred(k, s)
                g = c in R[k][0]
                tp += f and g; fp += f and not g
            P = tp / (tp + fp) if tp + fp else 0.0; Rr = tp / pos
            cells.append('R%.2f P%.3f(%d)' % (Rr, P, tp + fp))
        print('%-14s %4d  %s' % (c, pos, '  '.join('%-22s' % x for x in cells)))


if __name__ == '__main__':
    main()
