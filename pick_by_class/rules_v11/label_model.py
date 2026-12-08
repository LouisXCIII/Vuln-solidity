"""label_model.py <lf.jsonl.gz> - fit a label model over the rule firings and compare it with the labeller's current
OR / tier-weight scheme, per class, on ground truth.

This is step 5 of the agreed order, run on the labelling-function matrix that ext_measure.py dumps: one row per function,
carrying the gold classes from the benchmark's line-level annotations and the set of '<class>/<pattern_id>' that fired in
that function's span.

Four arms, all scored on the same held-out partition, so the comparison is the ablation that
RULES_WEAK_LABELS_99_PLAN section 5.2 asks for:

  BEST   the single highest-lift rule of the class (what a careful hand-picked rule would give)
  OR     any rule of the class fires (what the current labeller's pos/weak dictionaries amount to)
  WVOTE  the same posterior as DS but with a_j, b_j measured SUPERVISED on the fit split. WVOTE vs DS therefore
         isolates exactly one thing: what unsupervised estimation costs. (A plain 'sum of log-LR over fired rules > 0'
         is not used as an arm: with every rule having LR > 1 it degenerates to OR, which is already an arm.)
  DS     Dawid-Skene: each rule j has sensitivity a_j = P(fire | y=1) and false-alarm rate b_j = P(fire | y=0),
         estimated by EM over the FIT split WITHOUT using its gold labels, then the posterior
             logit q_i = logit(pi) + sum_j [ l_ij log(a_j/b_j) + (1-l_ij) log((1-a_j)/(1-b_j)) ]
         is evaluated on the held-out split. This is the arm that tests whether a label model recovers rule accuracy
         from agreement alone - the premise of weak supervision, and the thing to know before trusting it on the
         private trainset, where no gold exists to check it against.

DS is fit unsupervised on purpose. If its recovered a_j / b_j land near the supervised values, weak supervision is
sound for this rule family; if they do not, the project's weak labels cannot be trusted to be better than the
single best rule, whatever the tier table says.

Reported per class and arm: precision, recall, F1, MCC, and the Clopper-Pearson lower bound on precision, on the
held-out split. Pure Python.

Usage:
  python3 -I pick_by_class/rules_v11/label_model.py pick_by_class/rules_v11/salzano_v10/ext_lf_spec.jsonl.gz \
      --fit smartbugs_results --hold zeus_vulnerable
"""
import os, sys, json, gzip, math, argparse, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common_v11 as C

EPS = 1e-6


def clamp(p, lo=EPS, hi=1 - EPS):
    return max(lo, min(hi, p))


def logit(p):
    p = clamp(p)
    return math.log(p / (1 - p))


def sigmoid(z):
    if z < -500:
        return 0.0
    if z > 500:
        return 1.0
    return 1 / (1 + math.exp(-z))


def metrics(pred, gold):
    tp = sum(1 for p, g in zip(pred, gold) if p and g)
    fp = sum(1 for p, g in zip(pred, gold) if p and not g)
    fn = sum(1 for p, g in zip(pred, gold) if not p and g)
    tn = sum(1 for p, g in zip(pred, gold) if not p and not g)
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = (2 * prec * rec / (prec + rec)) if prec and rec else None
    den = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = ((tp * tn - fp * fn) / den) if den else None
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, prec=prec, rec=rec, f1=f1, mcc=mcc,
                prec_lcb95=C.cp_lower(tp, tp + fp) if tp + fp else None)


def dawid_skene(L, iters=200, tol=1e-9):
    """L: list of lists of 0/1 over J rules. Unsupervised EM. -> (pi, a[], b[], q[])"""
    n, J = len(L), (len(L[0]) if L else 0)
    if not n or not J:
        return 0.0, [], [], []
    # init: q = fraction of rules firing, shrunk towards the mean so EM does not start degenerate
    base = sum(sum(r) for r in L) / (n * J)
    q = [clamp(0.5 * (sum(r) / J) + 0.5 * base) for r in L]
    pi, a, b, prev = 0.0, [0.0] * J, [0.0] * J, None
    for _ in range(iters):
        sq = sum(q)
        pi = clamp(sq / n)
        for j in range(J):
            num_a = sum(q[i] * L[i][j] for i in range(n))
            num_b = sum((1 - q[i]) * L[i][j] for i in range(n))
            a[j] = clamp((num_a + 0.5) / (sq + 1.0))
            b[j] = clamp((num_b + 0.5) / (n - sq + 1.0))
        for i in range(n):
            z = logit(pi)
            for j in range(J):
                if L[i][j]:
                    z += math.log(a[j] / b[j])
                else:
                    z += math.log((1 - a[j]) / (1 - b[j]))
            q[i] = sigmoid(z)
        ll = sum(math.log(clamp(x)) if x > 0.5 else math.log(clamp(1 - x)) for x in q)
        if prev is not None and abs(ll - prev) < tol:
            break
        prev = ll
    return pi, a, b, q


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('lf')
    ap.add_argument('--fit', default=None, help='partition(s) to fit on, comma separated; default = all but --hold')
    ap.add_argument('--hold', required=True, help='held-out partition(s), comma separated')
    ap.add_argument('--min-fire', type=int, default=3, help='ignore rules firing fewer times than this on the fit split')
    a = ap.parse_args()

    rows = [json.loads(l) for l in gzip.open(a.lf, 'rt')]
    hold = set(a.hold.split(','))
    fit = set(a.fit.split(',')) if a.fit else {r['partition'] for r in rows} - hold
    FR = [r for r in rows if r['partition'] in fit]
    HR = [r for r in rows if r['partition'] in hold]
    print('LF matrix %s' % a.lf)
    print('fit partitions %s: %d functions | hold %s: %d functions' % (sorted(fit), len(FR), sorted(hold), len(HR)))
    if not FR or not HR:
        sys.exit('empty fit or hold split')

    classes = sorted({c for r in rows for c in r['gold']})
    out = []
    for cls in classes:
        rules = sorted({f for r in FR for f in r['fired'] if f.startswith(cls + '/')})
        fire_n = collections.Counter(f for r in FR for f in r['fired'] if f in set(rules))
        rules = [j for j in rules if fire_n[j] >= a.min_fire]
        if not rules:
            continue
        idx = {j: k for k, j in enumerate(rules)}
        mk = lambda R: [[1 if j in set(r['fired']) else 0 for j in rules] for r in R]
        LF, LH = mk(FR), mk(HR)
        gF = [1 if cls in r['gold'] else 0 for r in FR]
        gH = [1 if cls in r['gold'] else 0 for r in HR]
        if sum(gH) == 0:
            continue

        # supervised per-rule rates on the fit split, for WVOTE and as the yardstick for DS
        sup_a, sup_b, w = [], [], []
        npos, nneg = sum(gF), len(gF) - sum(gF)
        for k, j in enumerate(rules):
            ta = sum(1 for i in range(len(FR)) if LF[i][k] and gF[i])
            tb = sum(1 for i in range(len(FR)) if LF[i][k] and not gF[i])
            sa, sb = clamp((ta + 0.5) / (npos + 1.0)), clamp((tb + 0.5) / (nneg + 1.0))
            sup_a.append(sa)
            sup_b.append(sb)
            w.append(math.log(sa / sb))

        pi, ds_a, ds_b, _q = dawid_skene(LF)
        pri = logit(clamp(sum(gF) / len(gF)))

        best_k = max(range(len(rules)), key=lambda k: w[k])
        pred_best = [bool(r[best_k]) for r in LH]
        pred_or = [any(r) for r in LH]
        def posterior(r, aa, bb, prior):
            z = prior
            for k in range(len(rules)):
                if r[k]:
                    z += math.log(aa[k] / bb[k])
                else:
                    z += math.log((1 - aa[k]) / (1 - bb[k]))
            return sigmoid(z)

        pred_wv = [posterior(r, sup_a, sup_b, pri) >= 0.5 for r in LH]
        pred_ds = [posterior(r, ds_a, ds_b, logit(pi)) >= 0.5 for r in LH]

        print('\n=== %s   hold npos=%d / %d functions   %d rules' % (cls, sum(gH), len(gH), len(rules)))
        print('  %-6s %5s %5s %5s %7s %7s %7s %7s %10s' % ('arm', 'TP', 'FP', 'FN', 'prec', 'rec', 'F1', 'MCC', 'prec_lcb95'))
        for nm, pr in (('BEST', pred_best), ('OR', pred_or), ('WVOTE', pred_wv), ('DS', pred_ds)):
            m = metrics(pr, gH)
            print('  %-6s %5d %5d %5d %7s %7s %7s %7s %10s' % (
                nm, m['TP'], m['FP'], m['FN'], C.fmt(m['prec']), C.fmt(m['rec']), C.fmt(m['f1']),
                C.fmt(m['mcc']), C.fmt(m['prec_lcb95'])))
            out.append(dict(cls=cls, arm=nm, **m))
        print('  best rule by log-LR on fit: %s  (w=%.2f)' % (rules[best_k], w[best_k]))
        print('  %-30s %8s %8s %8s %8s' % ('rule', 'sup a', 'DS a', 'sup b', 'DS b'))
        for k, j in enumerate(rules):
            print('  %-30s %8.3f %8.3f %8.4f %8.4f' % (j.split('/', 1)[1][:30], sup_a[k], ds_a[k], sup_b[k], ds_b[k]))
        ra = sum(abs(math.log(ds_a[k] / sup_a[k])) for k in range(len(rules))) / len(rules)
        rb = sum(abs(math.log(ds_b[k] / sup_b[k])) for k in range(len(rules))) / len(rules)
        print('  mean |log ratio| DS vs supervised:  sensitivity %.2f   false-alarm %.2f   (DS prior pi=%.3f, true %.3f)'
              % (ra, rb, pi, sum(gF) / len(gF)))
        out.append(dict(cls=cls, arm='_rates', rules=rules, sup_a=sup_a, sup_b=sup_b, ds_a=ds_a, ds_b=ds_b,
                        ds_pi=pi, true_pi=sum(gF) / len(gF), mean_abs_log_ratio_a=ra, mean_abs_log_ratio_b=rb))

    o = os.path.join(os.path.dirname(a.lf), 'label_model.json')
    json.dump(dict(fit=sorted(fit), hold=sorted(hold), results=out), open(o, 'w'), indent=1)
    print('\nwrote %s' % o)
    print('\nRead DS against BEST, not against OR. If DS does not beat BEST on the held-out split, the extra rules add')
    print('nothing a label model can use, and the labeller should emit the single rule, not a vote.')


if __name__ == '__main__':
    main()
