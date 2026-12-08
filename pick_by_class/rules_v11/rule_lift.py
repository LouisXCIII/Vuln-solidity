"""rule_lift.py <tag> [--cls C] [--min-tp 2] - per-rule likelihood ratio, coverage and precision lower bound, from an existing
pick_by_class/rules_v10/<tag>/findings.jsonl.gz (no analyzer re-run).

Why not precision. measure_rules.py counts a rule's FP as "fired inside a row whose class is OtherLogic". OtherLogic rows are audit
findings outside CL10 and are *asserted* hard negatives for all nine heads (PLAN_DATASET.md:43); nobody checked that those functions are
free of the CL10 mechanisms. So for a rule whose pattern has prevalence q in ordinary DeFi code, FP ~= q * |OtherLogic|, and the reported
precision measures prevalence, not error. Two rules with the same precision can be very different:

  TP/FP = 23/182  over ~1300 negatives -> fires on 14% of unlabelled code: a prevalence detector
  TP/FP =   8/0   over ~1300 negatives -> fires on  0% of unlabelled code: a real discriminator

The quantity that separates them, and the one a Dawid-Skene / Snorkel label model needs per labelling function, is the likelihood ratio

  p_pos = P(rule fires in row | row is a human-labelled positive of class c)
  p_neg = P(rule fires in row | row is an OtherLogic hard negative)
  lift  = p_pos / p_neg

lift is read as "how many times more often this rule fires on a true positive than on unlabelled code". lift <= 2 means the rule carries
almost no information about the class however its precision reads; lift >= 20 with p_neg near 0 is a label candidate. Unreported positives
inside OtherLogic inflate p_neg, so lift is a LOWER bound on the rule's true discriminating power - the opposite direction from
precision, which the same contamination makes look worse than it is in a way no rule change can fix.

Columns: TP FN FP TN, recall (=p_pos), fpr (=p_neg), lift, prec, prec_lcb95 (Clopper-Pearson one-sided; a "99% precision" claim needs
>= 0.99 here, which needs >= 299 clean observations), n_pos/n_neg = the denominators.
"""
import sys, os, json, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common_v11 as C

ap = argparse.ArgumentParser()
ap.add_argument('tag')
ap.add_argument('--cls', default=None, help='only this class')
ap.add_argument('--min-tp', type=int, default=1, help='hide rules with fewer TP than this in both splits')
ap.add_argument('--by-era', action='store_true', help='also split each class by pragma era (ge08 / lt08)')
a = ap.parse_args()

C.chdir_root()
rows, R2F, F = C.load_rows(), C.row_to_file(), C.load_findings(a.tag)
classes = [a.cls] if a.cls else C.CLS

# k[(split, cls, pid)] -> Counter(TP, FP); n[(split, cls)] -> Counter(pos, neg)
k = collections.defaultdict(collections.Counter)
n = collections.defaultdict(collections.Counter)
kera = collections.defaultdict(collections.Counter)

for r in rows:
    o = F.get(R2F.get(r['id']))
    if not o or o['fail'] or not r.get('ls'):
        continue
    ls, le = int(r['ls']), int(r['le'])
    inside = [x for x in o['findings'] if ls <= x['line'] <= le]
    c, s, e = C.norm_cls(r['cls']), C.split_of(r), C.era(r)

    if r['role'] == 'pos' and c in classes:
        n[(s, c)]['pos'] += 1
        kera[(s, c, e)]['pos'] += 1
        pids = {x['pid'] for x in inside if x['cls'] == c}
        for pid in pids:
            k[(s, c, pid)]['TP'] += 1
        if pids:
            kera[(s, c, e)]['TPany'] += 1

    # same negative definition as measure_rules.py: OtherLogic is a hard negative for every head
    targets = classes if r['cls'] == 'OtherLogic' else ([c] if r['role'] in ('neg_after_fix', 'neg_verified') and c in classes else [])
    for t in targets:
        n[(s, t)]['neg'] += 1
        if r['cls'] == 'OtherLogic':
            n[(s, t)]['neg_otherlogic'] += 1
            kera[(s, t, e)]['neg'] += 1
        hit = {x['pid'] for x in inside if x['cls'] == t}
        for pid in hit:
            k[(s, t, pid)]['FP'] += 1
        if hit and r['cls'] == 'OtherLogic':
            kera[(s, t, e)]['FPany'] += 1

HDR = '%-6s %-14s %-26s %5s %5s %5s %6s %7s %7s %7s %7s %10s' % (
    'split', 'class', 'pattern_id', 'TP', 'FN', 'FP', 'npos', 'recall', 'fpr', 'lift', 'prec', 'prec_lcb95')
out = []
for s in ('dev', 'hold'):
    print('\n' + HDR)
    print('-' * len(HDR))
    for c in classes:
        npos, nneg = n[(s, c)]['pos'], n[(s, c)]['neg']
        pids = sorted({p for (ss, cc, p) in k if ss == s and cc == c},
                      key=lambda p: -k[(s, c, p)]['TP'])
        for pid in pids:
            tp, fp = k[(s, c, pid)]['TP'], k[(s, c, pid)]['FP']
            if max(tp, k[('dev', c, pid)]['TP'], k[('hold', c, pid)]['TP']) < a.min_tp:
                continue
            p_pos = tp / npos if npos else None
            p_neg = fp / nneg if nneg else None
            lift = (p_pos / p_neg) if (p_pos and p_neg) else (float('inf') if p_pos and p_neg == 0 else None)
            prec = tp / (tp + fp) if tp + fp else None
            lcb = C.cp_lower(tp, tp + fp) if tp + fp else None
            rec = dict(split=s, cls=c, pid=pid, TP=tp, FN=npos - tp, FP=fp, TN=nneg - fp, n_pos=npos, n_neg=nneg,
                       recall=p_pos, fpr=p_neg, lift=None if lift == float('inf') else lift,
                       lift_inf=lift == float('inf'), prec=prec, prec_lcb95=lcb)
            out.append(rec)
            print('%-6s %-14s %-26s %5d %5d %5d %6d %7s %7s %7s %7s %10s' % (
                s, c, str(pid)[:26], tp, npos - tp, fp, npos, C.fmt(p_pos), C.fmt(p_neg, 4),
                'inf' if lift == float('inf') else C.fmt(lift, 1), C.fmt(prec), C.fmt(lcb)))

print('\nnegative pool per class (same for every rule of that class): ' +
      ', '.join('%s %s=%d (OtherLogic %d)' % (s, c, n[(s, c)]['neg'], n[(s, c)]['neg_otherlogic'])
                for s in ('dev', 'hold') for c in classes[:1]))

if a.by_era:
    print('\nany-rule-of-class, by compiler era (pragma shortcut check)')
    print('%-6s %-14s %-8s %6s %7s %6s %7s' % ('split', 'class', 'era', 'npos', 'recall', 'nneg', 'fpr'))
    for s in ('dev', 'hold'):
        for c in classes:
            for e in ('lt08', 'ge08', 'unknown'):
                v = kera[(s, c, e)]
                if not (v['pos'] or v['neg']):
                    continue
                print('%-6s %-14s %-8s %6d %7s %6d %7s' % (
                    s, c, e, v['pos'], C.fmt(v['TPany'] / v['pos']) if v['pos'] else '-',
                    v['neg'], C.fmt(v['FPany'] / v['neg'], 4) if v['neg'] else '-'))

OUT = 'pick_by_class/rules_v11/%s' % a.tag
os.makedirs(OUT, exist_ok=True)
json.dump(out, open(OUT + '/rule_lift.json', 'w'), indent=1)
print('\nwrote %s/rule_lift.json (%d rule rows)' % (OUT, len(out)))
