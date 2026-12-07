"""Score a filled review_v1.tsv: precision per class and per tier with Wilson 95% CI (UNSURE counted as wrong = conservative).
Usage: python3 -I pick_by_class/review_score.py [pick_by_class/out/review_v1.tsv]"""
import os, sys, csv, math, collections, json
HERE = os.path.dirname(os.path.abspath(__file__))
p = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'out', 'review_v1.tsv')
def wilson(k, n, z=1.96):
    if not n: return (None, None)
    ph = k / n; d = 1 + z * z / n; c = ph + z * z / (2 * n); r = z * math.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n))
    return (round((c - r) / d, 3), round((c + r) / d, 3))
agg = collections.defaultdict(lambda: [0, 0])
for r in csv.DictReader(open(p), delimiter='\t'):
    v = (r.get('verdict') or '').strip().upper()
    if not v: continue
    for k in (r['class'], r['class'] + '|' + r['tier']):
        agg[k][1] += 1; agg[k][0] += v == 'OK'
out = {k: dict(ok=a, n=n, precision=round(a / n, 3), wilson95=wilson(a, n)) for k, (a, n) in sorted(agg.items())}
print(json.dumps(out, indent=1)); json.dump(out, open(os.path.join(HERE, 'out', 'review_v1_score.json'), 'w'), indent=1)
