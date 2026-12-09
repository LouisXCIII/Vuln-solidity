r"""label_policy.py - what label quality can this rule set actually deliver?

WHY (2026-12-09)
----------------
The project's headline metric is L1 anchor recall, but the PRODUCT is weak labels for training. A
rule that fires wrongly teaches the model wrongly, so for the product the binding quantity is
precision, not reach. Two measurements frame this:

  * RESULTS_label_model_2026-12-08: OR-voting on real audited DApp code gives precision 0.003-0.087.
    The labels fed to training on that kind of code are mostly wrong. Dawid-Skene does not fix it and
    loses to picking the single best rule, because the rules are CORRELATED - many fire on the same
    line - which breaks its conditional-independence assumption. DS misestimates rule sensitivity by
    3x to 17x.
  * ceiling_tight (G14): L1 is at 85% of its attainable ceiling (0.593 of 0.699), so reach is nearly
    exhausted and precision is where the headroom is.

So this script does not add rules. It asks which LABELLING POLICY over the rules that already exist
gives usable labels, and it attacks the diagnosed cause - correlation - directly, by collapsing each
mechanism family to a single vote before counting agreement.

POLICIES
  OR         any rule of the class fires. What label_unified_v9 does today.
  BEST       the single rule with the best precision on the fit split.
  PREC-GATE  only rules whose fit-split precision clears a threshold; OR over those.
  FAMILY-2   at least two DISTINCT mechanism families of the class fire. 22 of the rules are
             REEN_V10_* variants of one mechanism, so counting raw pids would let one mechanism
             agree with itself; families are what makes agreement mean independent evidence.

Thresholds and rule selections are fitted on the DAppSCAN dev audit directories ONLY and applied
unchanged to DAppSCAN hold and to Salzano, which is never fitted on (HANDOFF.md:85 allows it as a
numbers-only check set).
"""
import os
import re
import json
import gzip
import hashlib
import argparse
import collections

# one mechanism, many regex variants -> one vote
FAMILY_RULES = (
    (re.compile(r'^REEN_V10_'), 'REEN_V10'),
    (re.compile(r'^REE_V11_CEI'), 'REE_V11_CEI'),
    (re.compile(r'^TOD_DEFI_'), 'TOD_DEFI'),
    (re.compile(r'^TOD_T\d'), 'TOD_T'),
    (re.compile(r'^ACC_V10_'), 'ACC_V10'),
    (re.compile(r'^ACC_V11_'), 'ACC_V11'),
    (re.compile(r'^EXC_\d'), 'EXC'),
    (re.compile(r'^CTU_\d'), 'CTU'),
    (re.compile(r'^DOS_[DV\d]'), 'DOS'),
)
WITHDRAWN = {'INT_V13_RET_ARITH'}            # G12: KEEP emptied, must not count as a vote


def family(pid):
    pid = pid.split('@')[0]
    for rx, fam in FAMILY_RULES:
        if rx.match(pid):
            return fam
    return pid


def load(tag, root):
    rows = []
    p = os.path.join(root, tag, 'ext_lf_spec.jsonl.gz')
    for ln in gzip.open(p, 'rt'):
        o = json.loads(ln)
        fired = collections.defaultdict(set)      # class -> set of families
        pids = collections.defaultdict(set)       # class -> set of pids
        for s in o['fired']:
            cls, _, pid = s.partition('/')
            if pid in WITHDRAWN:
                continue
            fired[cls].add(family(pid))
            pids[cls].add(pid)
        rows.append((o.get('partition') or '?', set(o['gold']), fired, pids))
    return rows


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return p, r, f


def score(rows, cls, decide):
    tp = fp = fn = 0
    for _part, gold, fired, pids in rows:
        y = cls in gold
        yhat = decide(fired.get(cls, set()), pids.get(cls, set()))
        if yhat and y:
            tp += 1
        elif yhat and not y:
            fp += 1
        elif y and not yhat:
            fn += 1
    return tp, fp, fn


def fit_pid_precision(rows, cls, min_support=20):
    """Per-pid precision on the fit split.

    A MINIMUM SUPPORT is essential and its absence was a real bug in the first run: with only a
    +1/+4 shrink, BEST picked rules with 1-3 firings on the fit split (TOD_T7 n=1, DOS_006 n=1,
    INT_002 n=3), so BEST and PREC-GATE measured noise rather than a policy. Rules below the floor
    are excluded from selection entirely."""
    tp = collections.Counter()
    n = collections.Counter()
    for _part, gold, fired, pids in rows:
        for pid in pids.get(cls, ()):
            n[pid] += 1
            if cls in gold:
                tp[pid] += 1
    return ({pid: (tp[pid] + 1) / (n[pid] + 4) for pid in n if n[pid] >= min_support}, n)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', default='/tmp/claude-0/s/831440846204/scratchpad')
    ap.add_argument('--fit-tag', default='v17_dappscan')
    ap.add_argument('--hold-tags', default='v16_salzano,v17_smartbugs')
    ap.add_argument('--gate', type=float, default=0.15, help='PREC-GATE threshold on fit precision')
    ap.add_argument('--min-support', type=int, default=20,
                    help='a rule must fire this often on the fit split to be eligible for BEST or '
                         'the gate; without it BEST selects 1-firing rules and measures noise')
    ap.add_argument('--summary', action='store_true', help='one best-policy line per class and set')
    ap.add_argument('--select', action='store_true',
                    help='choose one policy per class on the fit split and report it on every '
                         'held-out set; with --out-policy, write the choice to JSON')
    ap.add_argument('--floor', type=float, default=0.10,
                    help='precision floor on the fit split; a class whose best policy is below it '
                         'ABSTAINS rather than emit labels that are mostly wrong')
    ap.add_argument('--out-policy', default=None, help='write the selected per-class policy here')
    a = ap.parse_args()
    chosen = {}

    allrows = load(a.fit_tag, a.root)
    side = lambda p: 'dev' if int(hashlib.md5(('lp|' + p).encode()).hexdigest(), 16) % 5 < 3 else 'hold'
    dev = [r for r in allrows if side(r[0]) == 'dev']
    hold = [r for r in allrows if side(r[0]) == 'hold']
    sets = [('dappscan-dev', dev), ('dappscan-hold', hold)]
    for t in a.hold_tags.split(','):
        if t and os.path.exists(os.path.join(a.root, t, 'ext_lf_spec.jsonl.gz')):
            sets.append((t.replace('v16_', '').replace('v17_', ''), load(t, a.root)))

    classes = sorted({c for _p, g, _f, _q in allrows for c in g})
    print('fit split: %s dev (%d functions). Thresholds and rule picks come from there only.'
          % (a.fit_tag, len(dev)))
    for cls in classes:
        pprec, pn = fit_pid_precision(dev, cls, a.min_support)
        best = max(pprec, key=lambda k: pprec[k]) if pprec else None
        gated = {p for p, v in pprec.items() if v >= a.gate}
        pol = [('OR', lambda fam, pids: bool(pids)),
               ('BEST', lambda fam, pids, b=best: b in pids),
               ('PREC-GATE', lambda fam, pids, g=gated: bool(pids & g)),
               ('FAMILY-2', lambda fam, pids: len(fam) >= 2),
               ('FAMILY-3', lambda fam, pids: len(fam) >= 3),
               ('GATE+FAM2', lambda fam, pids, g=gated: bool(pids & g) and len(fam) >= 2)]
        res = collections.defaultdict(dict)
        for name, fn in pol:
            for sname, rows in sets:
                npos = sum(1 for _p, g, _f, _q in rows if cls in g)
                if not npos:
                    continue
                tp, fp, fnn = score(rows, cls, fn)
                res[sname][name] = (npos,) + prf(tp, fp, fnn)
        if a.select:
            # Choose ONE policy per class on the fit split only, maximising F1 subject to a
            # precision floor. If nothing clears the floor the class ABSTAINS: for training data a
            # missing label costs recall, a wrong label teaches the model the wrong thing, and
            # RESULTS_label_model measured OR at precision 0.003-0.087 on real audited code.
            cand = {n: v for n, v in res.get('dappscan-dev', {}).items() if v[1] >= a.floor}
            if cand:
                pick = max(cand, key=lambda k: cand[k][3])
                chosen[cls] = dict(policy=pick, fit_prec=round(cand[pick][1], 4),
                                   fit_rec=round(cand[pick][2], 4), fit_f1=round(cand[pick][3], 4),
                                   best_pid=best, gate=a.gate, gated_pids=sorted(gated),
                                   min_support=a.min_support)
            else:
                topf1 = max(res.get('dappscan-dev', {}).items(), key=lambda kv: kv[1][3], default=(None,(0,0,0,0)))
                chosen[cls] = dict(policy='ABSTAIN', reason='no policy reached precision %.2f on fit'
                                   % a.floor, best_fit_prec=round(topf1[1][1], 4))
            c = chosen[cls]
            print('%-14s -> %-10s %s' % (cls, c['policy'],
                  ('fit p=%.3f r=%.3f F1=%.3f' % (c['fit_prec'], c['fit_rec'], c['fit_f1']))
                  if c['policy'] != 'ABSTAIN' else c['reason']))
            for sname in [s for s, _ in sets]:
                if sname in ('dappscan-dev',) or sname not in res: continue
                if c['policy'] == 'ABSTAIN': continue
                npos, pp, rr, ff = res[sname][c['policy']]
                _n, p0, r0, f0 = res[sname]['OR']
                print('                 %-16s npos=%-5d p=%.3f r=%.3f F1=%.3f   (OR F1=%.3f %s)'
                      % (sname, npos, pp, rr, ff, f0, ('x%.2f' % (ff / f0)) if f0 else ''))
        elif a.summary:
            for sname in [s for s, _ in sets]:
                if sname not in res or 'OR' not in res[sname]:
                    continue
                npos, p0, r0, f0 = res[sname]['OR']
                bestname = max(res[sname], key=lambda k: res[sname][k][3])
                _n, p1, r1, f1 = res[sname][bestname]
                print('%-14s %-16s %5d   OR p=%.3f r=%.3f F1=%.3f   ->  %-9s p=%.3f r=%.3f F1=%.3f  %s'
                      % (cls, sname, npos, p0, r0, f0, bestname, p1, r1, f1,
                         ('x%.1f F1' % (f1 / f0)) if f0 else ''))
        else:
            print('\n=== %s   (best fit rule: %s, prec_fit %.2f on n=%d; gate keeps %d rules)'
                  % (cls, best, pprec.get(best, 0), pn.get(best, 0), len(gated)))
            print('   %-12s %-16s %6s %7s %7s %7s' % ('policy', 'set', 'npos', 'prec', 'rec', 'F1'))
            for name, _fn in pol:
                for sname in [s for s, _ in sets]:
                    if name in res.get(sname, {}):
                        npos, p, r, f = res[sname][name]
                        print('   %-12s %-16s %6d %7.3f %7.3f %7.3f' % (name, sname, npos, p, r, f))


    if a.select and a.out_policy:
        json.dump(dict(fit=a.fit_tag, floor=a.floor, min_support=a.min_support,
                       families={f: r.pattern for r, f in [(rx, fam) for rx, fam in FAMILY_RULES]},
                       withdrawn=sorted(WITHDRAWN), per_class=chosen),
                  open(a.out_policy, 'w'), indent=1)
        print('\nwrote %s' % a.out_policy)


if __name__ == '__main__':
    main()
