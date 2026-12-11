r"""signature_model.py - per-class binary model over structural features, with abstention.

See ARCHITECTURE_signature_model.md for the design and the measurements behind each choice. This
file is stage 2 and 3 of that document: fit on DAppSCAN dev (split by audit directory), evaluate on
DAppSCAN hold, then gate on Salzano and SmartBugs-curated, which are NEVER fitted on.

The acceptance gate, from §7 of the architecture: a class moves to the model only if its precision
is at least the current policy's on DAppSCAN hold AND on Salzano AND on SmartBugs. Every earlier
approach in this project died on the second of those, so it is a hard gate, and a class that fails
it keeps the policy it has. Negative results are printed, not hidden.
"""
import os
import re
import sys
import json
import gzip
import hashlib
import argparse
import collections

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))     # repo root, for label_unified_v9
import signature_features as SF
from label_policy import family, WITHDRAWN
from label_emit import POLICY, DEFAULT_MIN_FAMILIES


def load_rows(tag, root, bench_root):
    """One row per (function): body, file head, fired rules, gold classes, partition."""
    from label_unified_v9 import blank_comments_keep_bytes as CL
    out = []
    srccache = {}
    for ln in gzip.open(os.path.join(root, tag, 'ext_lf_spec.jsonl.gz'), 'rt'):
        o = json.loads(ln)
        p = o['path']
        if p not in srccache:
            try:
                srccache[p] = CL(open(os.path.join(bench_root, p), encoding='utf-8',
                                     errors='replace').read()).split('\n')
            except Exception:
                srccache[p] = None
        src = srccache[p]
        if src is None:
            continue
        lo, hi = o['span']
        out.append(dict(part=o.get('partition') or '?', body='\n'.join(src[lo - 1:hi]),
                        head='\n'.join(src[:40]), fired=o['fired'], gold=set(o['gold'])))
    return out


def fam_precision(rows, cls):
    """Per-(class, family) precision on the fit split, used as one feature. Minimum support 20:
    without it the first version of label_policy.py selected rules with 1-3 firings and measured
    noise (G15)."""
    tp, n = collections.Counter(), collections.Counter()
    for r in rows:
        fams = set()
        for s in r['fired']:
            c, _, pid = s.partition('/')
            if c == cls and pid not in WITHDRAWN:
                fams.add(family(pid))
        for f in fams:
            n[f] += 1
            if cls in r['gold']:
                tp[f] += 1
    return {(cls, f): (tp[f] + 1) / (n[f] + 4) for f in n if n[f] >= 20}


def policy_pred(cls, fired):
    """The baseline this must beat: the shipped per-class policy in label_emit.py."""
    fams = set()
    for s in fired:
        c, _, pid = s.partition('/')
        if c == cls and pid not in WITHDRAWN:
            fams.add(family(pid))
    return len(fams) >= POLICY.get(cls, DEFAULT_MIN_FAMILIES)


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


def score(y, yhat):
    tp = sum(1 for a, b in zip(y, yhat) if a and b)
    fp = sum(1 for a, b in zip(y, yhat) if b and not a)
    fn = sum(1 for a, b in zip(y, yhat) if a and not b)
    return prf(tp, fp, fn)


def support(y, yhat):
    """(labels emitted, true among them, Wilson 95% lower bound on precision).

    Added 2026-12-11, OUTPUT ONLY - the verdict rule below is unchanged. The gate asks whether
    precision is at least the policy's, and a model can pass that by labelling almost nothing:
    the CVE-fitted IntegerOU model reads p=1.000 on SmartBugs from 2 labels. Printing how many
    labels a precision rests on, and its lower bound, is what lets a reader tell a better labeller
    from one that abstains. The rule itself was fixed in the architecture before these results
    and is not moved after seeing them."""
    import math
    n = sum(1 for b in yhat if b)
    k = sum(1 for a, b in zip(y, yhat) if a and b)
    if not n:
        return 0, 0, 0.0
    z, ph = 1.96, k / n
    lcb = (ph + z * z / (2 * n) - z * math.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n))) / (1 + z * z / n)
    return n, k, lcb


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', default='/tmp/claude-0/s/831440846204/scratchpad')
    ap.add_argument('--fit', default='v17_dappscan')
    ap.add_argument('--fit-bench', default='/home/user/inpluslab/dappscan')
    ap.add_argument('--gates', default='v16_salzano:/home/user/fsalzano/salzano,'
                                       'v17_smartbugs:/home/user/smartbugs/smartbugs-curated')
    ap.add_argument('--floor', type=float, default=0.10,
                    help='a class abstains unless it clears this precision on the fit split')
    ap.add_argument('--no-fitprec', action='store_true',
                    help="drop the own_best_family_prec feature. It carries the FIT CORPUS's measured "
                         "family precision into the gate corpora, where the same family scores "
                         "differently - RET_001 is 0.35 on DAppSCAN and 0.002 on Salzano - so it is a "
                         "corpus-dependent feature inside a basis that is meant to be invariant.")
    a = ap.parse_args()

    from sklearn.ensemble import GradientBoostingClassifier
    from sklearn.linear_model import LogisticRegression

    rows = load_rows(a.fit, a.root, a.fit_bench)
    side = lambda p: 'dev' if int(hashlib.md5(('sm|' + p).encode()).hexdigest(), 16) % 5 < 3 else 'hold'
    dev = [r for r in rows if side(r['part']) == 'dev']
    hold = [r for r in rows if side(r['part']) == 'hold']
    gates = []
    for spec in a.gates.split(','):
        if not spec:
            continue
        tag, _, bench = spec.partition(':')
        if os.path.exists(os.path.join(a.root, tag, 'ext_lf_spec.jsonl.gz')):
            gates.append((tag.replace('v16_', '').replace('v17_', ''), load_rows(tag, a.root, bench)))
    print('fit %d / hold %d functions; gates: %s'
          % (len(dev), len(hold), ', '.join('%s %d' % (n, len(r)) for n, r in gates)))

    classes = sorted({c for r in rows for c in r['gold']})
    verdicts = {}
    for cls in classes:
        fp_ = fam_precision(dev, cls)
        def X(rs):
            SF.FEATURE_ORDER = None if False else SF.FEATURE_ORDER
            out = []
            for r in rs:
                f = SF.row_features(cls, r['body'], r['head'], r['fired'], fp_)
                if a.no_fitprec:
                    f.pop('own_best_family_prec', None)
                out.append(SF.vectorise(f))
            return out
        SF.FEATURE_ORDER = None                       # stable order, recomputed per class
        Xd, yd = X(dev), [int(cls in r['gold']) for r in dev]
        if sum(yd) < 15:
            print('\n%-14s SKIP: only %d positives on the fit split' % (cls, sum(yd)))
            continue
        Xh, yh = X(hold), [int(cls in r['gold']) for r in hold]
        G = [(n, X(rs), [int(cls in r['gold']) for r in rs]) for n, rs in gates]

        best = None
        for name, mk in (('logreg', lambda: LogisticRegression(max_iter=2000, class_weight='balanced', C=1.0)),
                         ('gbm', lambda: GradientBoostingClassifier(n_estimators=200, max_depth=3,
                                                                    learning_rate=0.05, random_state=0))):
            m = mk().fit(Xd, yd)
            pd_ = m.predict_proba(Xd)[:, 1]
            # pick the threshold on the FIT split only, highest F1 subject to the precision floor
            cand = []
            for t in [i / 100 for i in range(5, 100, 5)]:
                p, r, f = score(yd, [x >= t for x in pd_])
                if p >= a.floor:
                    cand.append((f, t, p, r))
            if not cand:
                continue
            f, t, p, r = max(cand)
            if best is None or f > best[0]:
                best = (f, name, m, t, p, r)
        if best is None:
            print('\n%-14s ABSTAIN: no threshold reached precision %.2f on the fit split'
                  % (cls, a.floor))
            verdicts[cls] = 'abstain'
            continue
        _f, name, m, t, pfit, rfit = best
        print('\n%-14s model=%-7s thr=%.2f   fit p=%.3f r=%.3f' % (cls, name, t, pfit, rfit))
        pol_h = score(yh, [policy_pred(cls, r['fired']) for r in hold])
        mod_h = score(yh, [x >= t for x in m.predict_proba(Xh)[:, 1]])
        # the hold half of the FIT corpus, whatever that corpus is. It printed 'dappscan-hold'
        # unconditionally, which mislabelled the CVE-fitted run's in-distribution split.
        print('   %-16s policy p=%.3f r=%.3f F1=%.3f   model p=%.3f r=%.3f F1=%.3f'
              % ('fit-hold', pol_h[0], pol_h[1], pol_h[2], mod_h[0], mod_h[1], mod_h[2]))
        ok = mod_h[0] >= pol_h[0]
        for n, Xg, yg in G:
            pol_yhat = [policy_pred(cls, r['fired']) for r in dict(gates)[n]]
            mod_yhat = [x >= t for x in m.predict_proba(Xg)[:, 1]]
            pol_g = score(yg, pol_yhat)
            mod_g = score(yg, mod_yhat)
            print('   %-16s policy p=%.3f r=%.3f F1=%.3f   model p=%.3f r=%.3f F1=%.3f %s'
                  % (n, pol_g[0], pol_g[1], pol_g[2], mod_g[0], mod_g[1], mod_g[2],
                     '' if mod_g[0] >= pol_g[0] else '<-- FAILS the gate'))
            pn, pk, pl = support(yg, pol_yhat)
            mn, mk, ml = support(yg, mod_yhat)
            print('   %-16s   support: policy %d/%d labels true (lcb %.3f)   model %d/%d (lcb %.3f)   positives %d'
                  % ('', pk, pn, pl, mk, mn, ml, sum(yg)))
            ok = ok and mod_g[0] >= pol_g[0]
        verdicts[cls] = 'model' if ok else 'keep policy'
        print('   verdict: %s' % verdicts[cls].upper())
    print('\n==== summary ====')
    for cls in classes:
        print('  %-14s %s' % (cls, verdicts.get(cls, 'skipped')))


if __name__ == '__main__':
    main()
