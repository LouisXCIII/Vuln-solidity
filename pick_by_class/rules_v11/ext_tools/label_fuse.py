#!/usr/bin/env python3
"""label_fuse.py - precision-weighted + selective fusion of the labelling functions, the information-
preserving sibling of consensus_tier.py.

consensus_tier.py fuses the LFs by an EQUAL vote: "rules AND >=k tools agree". Weak-supervision theory
(Snorkel/FlyingSquid) says equal votes leave precision on the table - a 0.006-precision rule should not
weigh like a 0.99-precision oracle - and abstention (selective labelling) consistently improves label
quality (Language-Models-in-the-Loop, NeurIPS'22). This module keeps the same LF inputs and the same
pre-registered-threshold discipline, but:

  1. ESTIMATES each LF's precision p_i for class C on a FIT split (Laplace-smoothed, min support);
  2. SCORES a function by the independent-vote log-odds of the LFs that fired AND analysed it:
        score = sum_i logit(p_i)        (Naive-Bayes / Snorkel-lite; an abstaining LF contributes 0)
     so P5 (p_i ~ 0.99, logit ~ +4.6) dominates and a weak rule barely moves the score;
  3. SELECTS a threshold tau on the FIT split for a precision FLOOR, and ABSTAINS below it;
  4. reports, on the HELD split, precision / recall / coverage / Wilson-LCB at tau AND a precision-at-
     coverage sweep, next to the equal-vote baselines (>=1, >=2 tools) it must beat.

tau is chosen on fit for a floor declared in advance, never moved after seeing the hold numbers (G52).
It emits no labels; it measures which fusion rule reaches a target precision at the most coverage, so a
rule can be picked and pre-registered. "99 precision at what coverage" is read straight off the sweep.

Inputs are the same files consensus_tier.load() reads: {path, span, gold:[...], analysed, fired:["C/ID"]}.
The P5 LF file is produced by sigmine/p5_foundry/p5_lf.py in the solidity-vuln-pipeline repo (P5 being
the Foundry dynamic PoC, the top-weight LF here); pass it like any other, e.g. --lf p5=p5_lf.jsonl.gz.

    python3 -I pick_by_class/rules_v11/ext_tools/label_fuse.py --rules rules.jsonl.gz \
        --lf slither=slither_lf.jsonl.gz --lf mythril=mythril_lf.jsonl.gz --lf p5=p5_lf.jsonl.gz [--floor 0.99]

Contributed from the P5 line of work (solidity-vuln-pipeline:sigmine, see its error_ledger row 021 and
RESEARCH_frontiers_2026-12-11.md). Pure stdlib, same as _common_v11's no-numpy constraint.
"""
import argparse, gzip, hashlib, json, math

POOL = {'DoS': {'DoS', 'DoSGas'}}


def _load(p):
    op = gzip.open if p.endswith('.gz') else open
    d = {}
    with op(p, 'rt', encoding='utf-8') as f:
        for l in f:
            if not l.strip() or l.lstrip().startswith('//'):
                continue
            r = json.loads(l)
            d[(r['path'], tuple(r['span']))] = (set(r.get('gold') or []), set(r.get('fired') or []),
                                                r.get('analysed', True))
    return d


def fires(fired, cls):
    want = POOL.get(cls, {cls})
    return any(f.partition('/')[0] in want for f in fired)


def wilson_lcb(k, n, z=1.96):
    if not n:
        return 0.0
    p = k / n
    return max(0.0, (p + z * z / (2 * n) - z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / (1 + z * z / n))


def logit(p, eps=1e-3):
    p = min(1 - eps, max(eps, p))
    return math.log(p / (1 - p))


def side(path):
    return 'fit' if int(hashlib.md5(('fuse|' + str(path)).encode()).hexdigest(), 16) % 5 < 3 else 'hold'


def fuse_class(keys, R, LFs, cls, floor, min_support=20):
    """Measurements for one class, or None if too few positives."""
    pos = sum(1 for k in keys if cls in R[k][0])
    if pos < 5:
        return None
    names = ['rules'] + list(LFs)
    src = dict(LFs); src['rules'] = R
    fit = [k for k in keys if side(k[0]) == 'fit']
    hold = [k for k in keys if side(k[0]) == 'hold']

    prec = {}
    for nm in names:
        T = src[nm]; tp = n = 0
        for k in fit:
            g, fired, an = T[k]
            if an and fires(fired, cls):
                n += 1; tp += cls in R[k][0]
        prec[nm] = (tp + 1) / (n + 2) if n >= min_support else None     # None -> weight 0

    def score(k):
        s = 0.0
        for nm in names:
            g, fired, an = src[nm][k]
            if an and fires(fired, cls) and prec[nm] is not None:
                s += logit(prec[nm])
        return s

    fs = sorted({round(score(k), 3) for k in fit})
    best = None
    for t in fs:
        tp = fp = 0
        for k in fit:
            if score(k) >= t:
                tp += cls in R[k][0]; fp += cls not in R[k][0]
        if tp + fp and tp / (tp + fp) >= floor and (best is None or tp > best[1]):
            best = (t, tp)

    def measure(pred):
        tp = sum(1 for k in hold if pred(k) and cls in R[k][0])
        fp = sum(1 for k in hold if pred(k) and cls not in R[k][0])
        cov = tp + fp
        return dict(p=round(tp / cov, 3) if cov else 0.0, lcb=round(wilson_lcb(tp, cov), 3),
                    r=round(tp / max(sum(1 for k in hold if cls in R[k][0]), 1), 3), n=cov, tp=tp)

    out = dict(cls=cls, pos=pos, fit_prec={k: (round(v, 3) if v is not None else None) for k, v in prec.items()})
    tool_votes = lambda k: sum(1 for nm in LFs if src[nm][k][2] and fires(src[nm][k][1], cls))
    out['eq>=1'] = measure(lambda k: fires(R[k][1], cls) and tool_votes(k) >= 1)
    out['eq>=2'] = measure(lambda k: fires(R[k][1], cls) and tool_votes(k) >= 2)
    if best is not None:
        tau = best[0]; out['fused@floor'] = dict(tau=round(tau, 3), **measure(lambda k: score(k) >= tau))
    else:
        out['fused@floor'] = dict(abstain=True, note='no tau reached floor %.2f on fit' % floor)
    sweep = []
    for q in (0.9, 0.95, 0.99):
        pick = None
        for t in fs:
            m = measure(lambda k: score(k) >= t)
            if m['p'] >= q and (pick is None or m['r'] > pick['r']):
                pick = dict(target=q, **m, tau=round(t, 3))
        sweep.append(pick or dict(target=q, unreached=True))
    out['sweep'] = sweep
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--rules', required=True)
    ap.add_argument('--lf', action='append', default=[], help='name=path (consensus LF shape)')
    ap.add_argument('--floor', type=float, default=0.9)
    ap.add_argument('--classes', default='')
    a = ap.parse_args()
    R = _load(a.rules)
    LFs = {}
    for s in a.lf:
        n, _, p = s.partition('='); LFs[n] = _load(p)
    keys = [k for k in R if all(k in t and t[k][2] for t in LFs.values())]
    print('functions every LF analysed: %d   LFs: %s' % (len(keys), ', '.join(['rules'] + list(LFs))))
    classes = [c for c in a.classes.split(',') if c] or sorted({c for k in keys for c in R[k][0]})
    for cls in classes:
        r = fuse_class(keys, R, LFs, cls, a.floor)
        if r:
            print('\n' + json.dumps(r, ensure_ascii=False))


if __name__ == '__main__':
    main()
