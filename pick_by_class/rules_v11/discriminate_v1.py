"""discriminate_v1.py - can the SET OF FIRED CLASSES predict the TRUE class, where the true class did not fire?

58% of DAppSCAN misses and 70% of Salzano misses are `wrong_class`: the span holds anchors, but none of the true
class (preflight_mech.py). No arbitration among the fired classes can produce the right answer, because the right
answer is not among them. So the question is narrower and testable: is there signal in WHICH wrong classes fired?

If P(true | fired-set) is concentrated, a cheap correction model fixes a large share of the 58% with no new
features at all. If it is diffuse, discrimination needs the function's content and belongs to the model on the
slice.

Protocol: fit on the dev half of the audit split, evaluate on the hold half; Salzano is a second untouched hold.
Reported against two baselines - the class prior, and "predict the single most common true class" - because a
confusion model that cannot beat the prior is not a model.

Usage: python3 -I pick_by_class/rules_v11/discriminate_v1.py <out-tag> <bench> <kind> [--salt disc]
"""
import os, sys, json, gzip, math, hashlib, argparse, collections, importlib.util as _u

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _common_v11 as C
_spec = _u.spec_from_file_location('em', os.path.join(HERE, 'ext_measure.py'))
em = _u.module_from_spec(_spec)
_spec.loader.exec_module(em)

CL10 = ('IntegerOU', 'Reentrancy', 'DoSGas', 'UnusedReturn', 'TOD', 'Timestamp', 'AccessControl', 'DoS',
        'CallToUnknown')


def side(salt, audit):
    return 'dev' if int(hashlib.md5((salt + '|' + audit).encode()).hexdigest(), 16) % 5 < 3 else 'hold'


def collect(tag, bench, kind, salt):
    """-> [(split, frozenset(fired classes), frozenset(true classes))] over annotated spans."""
    R = {o['path']: o for o in map(json.loads, gzip.open(os.path.join(tag, 'ext_findings.jsonl.gz'), 'rt'))}
    GT = em._load_gt_dappscan(bench, 50) if kind == 'dappscan' else em.load_gt(bench, kind)
    out = []
    for e in GT:
        o = R.get(e['path'])
        if o is None or not o['spans']:
            continue
        ann = collections.defaultdict(set)
        for v in e['vulnerabilities']:
            c = C.norm_cls(em.CAT2CLS.get(v['category']) or '')
            if not c:
                continue
            for ln in v['lines']:
                h = [(s, t) for _n, s, t in o['spans'] if s <= ln <= t]
                if h:
                    ann[min(h, key=lambda q: q[1] - q[0])].add(c)
        sp = side(salt, e.get('partition') or '?') if kind == 'dappscan' else 'salzano'
        for span, truth in ann.items():
            s, t = span
            fired = frozenset(x['cls'] for x in o['findings'] if s <= x['line'] <= t and x['cls'])
            out.append((sp, fired, frozenset(truth)))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('tag'); ap.add_argument('bench'); ap.add_argument('kind'); ap.add_argument('--salt', default='disc')
    a = ap.parse_args()
    rows = collect(a.tag, a.bench, a.kind, a.salt)

    # only the wrong_class cases are at stake: anchors fired, but not of the true class
    def wrongs(sp):
        return [(f, tr) for s, f, tr in rows if s == sp and f and not (f & tr)]

    dev, hold = wrongs('dev'), wrongs('hold')
    sal = wrongs('salzano')
    print('spans voi annotation: %d   | wrong_class: dev %d, hold %d, salzano %d'
          % (len(rows), len(dev), len(hold), len(sal)))
    if not dev:
        print('khong co du lieu dev cho salt nay'); return

    # ---- model: P(true | fired-set), backing off to P(true | each fired class), then to the prior
    exact = collections.defaultdict(collections.Counter)
    single = collections.defaultdict(collections.Counter)
    prior = collections.Counter()
    for f, tr in dev:
        for c in tr:
            exact[f][c] += 1
            prior[c] += 1
            for g in f:
                single[g][c] += 1

    def predict(f):
        if f in exact and exact[f]:
            return exact[f].most_common(1)[0][0], 'exact'
        agg = collections.Counter()
        for g in f:
            for c, n in single.get(g, {}).items():
                agg[c] += n
        if agg:
            return agg.most_common(1)[0][0], 'backoff'
        return (prior.most_common(1)[0][0] if prior else None), 'prior'

    top_prior = prior.most_common(1)[0][0] if prior else None
    print('\nlop dung pho bien nhat tren dev (baseline "doan 1 lop"): %s' % top_prior)
    print('\n%-10s %6s %9s %9s %9s   %s' % ('split', 'n', 'model', 'baseline', 'tang', 'nguon du doan'))
    for name, data in (('dev(fit)', dev), ('hold', hold), ('salzano', sal)):
        if not data:
            continue
        ok = base = 0
        src = collections.Counter()
        for f, tr in data:
            p, how = predict(f)
            src[how] += 1
            ok += (p in tr)
            base += (top_prior in tr)
        n = len(data)
        print('%-10s %6d %8.3f %9.3f %+9.3f   %s'
              % (name, n, ok / n, base / n, ok / n - base / n, dict(src)))

    print('\nP(true | fired) tren dev, 12 to hop fired pho bien nhat:')
    cnt = collections.Counter(f for f, _tr in dev)
    print('  %-34s %4s  %s' % ('fired', 'n', 'phan bo lop dung'))
    for f, n in cnt.most_common(12):
        d = exact[f]
        tot = sum(d.values())
        top = ', '.join('%s %.0f%%' % (c, 100.0 * v / tot) for c, v in d.most_common(3))
        print('  %-34s %4d  %s' % ('|'.join(sorted(f))[:34], n, top))


if __name__ == '__main__':
    main()
