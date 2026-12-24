"""build_v23_rw.py v4 "V1b-final" (2026-12-23, user orders (a)/(b)/(c) + block A item 1) - builds v2.3.
  - Balanced classes: IntegerOU, DoSGas, UnusedReturn only. Fields src/ast_mode to <=0.72, era just-enough <=0.75.
    TOD and every other class keep v2.2 weights bit-for-bit. Oracle labels: none (weight 0 by order).
  - Protection: every strong cell (active channel w>0), VULN and SAFE, keeps factor 1. w (strong) is never written.
  - Factors in [0.2, 1]. Compensation is per class PER SIDE (pos refills pos, neg refills neg): water-fill lambda over the
    weak, non-strong, uncapped rows of that side, w_weak capped at 1.0 (never raised), iterated via bisection until the
    class total is within 1% of v2.2 - else ABORT with the class and shortfall (user gate).
  - 273 smartscan TOD VULN agent labels are NOT used: 252/273 are near-clones (J>=0.5, median best-J 0.90) of eval-pool
    functions, 253/273 were rule-fired selections - attaching would contaminate eval cells (reason recorded per order (c)).
  - Output: v23/{train,val}.jsonl.gz (val byte-copied; sha must stay b31291f3...), V23_REPORT.json.
    Only w_weak values of weak cells of the 3 balanced classes differ from final_ctufix; y / y_weak / eval / w are
    untouched by construction. The 5-field table is re-measured FROM THE WRITTEN FILE afterwards (user parallel item 4)
    because cap redistribution can re-skew groups and leak_check does not look at weights.
  python3 -I build_v23_rw.py --build          # writes v23/; prints report
  python3 -I build_v23_rw.py                  # dry run (solve + lambda only, no write)
"""
import os, json, gzip, math, shutil, hashlib, collections, argparse
from array import array

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, 'final_ctufix')
CL = ['IntegerOU', 'DoS', 'Reentrancy', 'CallToUnknown', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn', 'AccessControl']
BAL = [CL.index(c) for c in ('IntegerOU', 'DoSGas', 'UnusedReturn')]
REP = [CL.index(c) for c in ('IntegerOU', 'Reentrancy', 'DoSGas', 'UncheckedCall', 'TOD', 'Timestamp', 'UnusedReturn')]
TGT = {'src': 0.72, 'ast': 0.72, 'era': 0.75}
ALPHA, STEP_DOWN, MAX_IT, FLOOR, REG, TOL = 0.5, 0.5, 60, 0.2, 0.75, 0.01
F4 = ('era', 'src', 'pid', 'ast')
NOTE_TOD = ('273 smartscan TOD VULN agent labels NOT used: 252/273 near-clone (J>=0.5, median best-J 0.90) of eval-pool '
            'functions and 253/273 rule-fired selection; attaching would contaminate eval cells.')
DISCLOSURES = {'TOD': 'src KHONG DAT 0.75 (v2.2 weights kept): neg-only group s7_safe_smartscan + source skew. Disclosure, not exemption.',
               'Reentrancy': 'anchor pid KHONG DAT 0.75 (v2.2 weights kept, class not balanced by order).',
               'UncheckedCall': 'anchor pid KHONG DAT 0.75 (v2.2 weights kept, class not balanced by order).',
               'Timestamp': 'anchor pid KHONG DAT 0.75 (v2.2 weights kept, class not balanced by order).'}


def stratum(r):
    return (r.get('pragma_era') or 'none', r.get('src_kind') or '?', (r.get('anchor') or {}).get('pattern_id') or '?',
            r.get('ast_mode') or 'none')


def eff_of(r, i):
    if r['w'][i] > 0: return r['y'][i], r['w'][i], 'w'
    if r['w_weak'][i] > 0: return r['y_weak'][i], 0.3 * r['w_weak'][i], 'w_weak'
    return 0, 0.0, None


def cat_auc(groups):
    sc = {k: (v[0] / (v[0] + v[1])) for k, v in groups.items() if v[0] + v[1] > 0}
    Wp = sum(v[0] for v in groups.values()); Wn = sum(v[1] for v in groups.values())
    if Wp <= 0 or Wn <= 0: return float('nan')
    num = 0.0
    for kp, vp in groups.items():
        if vp[0] <= 0: continue
        for kn, vn in groups.items():
            if vn[1] <= 0: continue
            d = sc[kp] - sc[kn]
            num += vp[0] * vn[1] * (1.0 if d > 0 else 0.5 if d == 0 else 0.0)
    a = num / (Wp * Wn)
    return max(a, 1 - a)


def marg(J, M, f):
    fi = F4.index(f)
    out = collections.defaultdict(lambda: [0.0, 0.0])
    for st, v in J.items():
        mp, mn = M[st]
        out[st[fi]][0] += v['pp'] + v['pf'] * mp
        out[st[fi]][1] += v['np'] + v['nf'] * mn
    return out


def solve(J):
    M = {st: [1.0, 1.0] for st in J}
    for _ in range(MAX_IT):
        aucs = {f: cat_auc(marg(J, M, f)) for f in TGT}
        bad = [(a - TGT[f], a, f) for f, a in aucs.items() if not math.isnan(a) and a > TGT[f]]
        if not bad: break
        _, _, wf = max(bad)
        fi = F4.index(wf)
        mt = marg(J, M, wf)
        tp = sum(v[0] for v in mt.values()); tn = sum(v[1] for v in mt.values())
        R = tp / tn if tn > 0 else 0.0
        fac = {}
        for g, (p, n) in mt.items():
            if p <= 0 or R <= 0: fac[g] = (1.0, 1.0)
            elif n <= 0: fac[g] = (STEP_DOWN, 1.0)
            else:
                O = p / n
                if O > R: fac[g] = ((R / O) ** ALPHA, 1.0)
                else: fac[g] = (1.0, (O / R) ** ALPHA)
        moved = False
        for st in J:
            fp, fn = fac.get(st[fi], (1.0, 1.0))
            a = max(FLOOR, M[st][0] * fp); b = max(FLOOR, M[st][1] * fn)
            if a != M[st][0] or b != M[st][1]: moved = True
            M[st][0] = a; M[st][1] = b
        if not moved: break
    return M


def waterfill(wm, target_weak):
    """wm: array of (w_weak * m) per weak row of one class-side. Find lambda with
    sum(0.3 * min(1, wm*lam)) = target_weak (eff). Returns (lam, achieved, n_capped)."""
    if not len(wm): return 1.0, 0.0, 0
    def tot(lam):
        s = 0.0; c = 0
        for v in wm:
            x = v * lam
            if x >= 1.0: s += 1.0; c += 1
            else: s += x
        return 0.3 * s, c
    lo, hi = 1e-9, 1e9
    for _ in range(80):
        mid = math.sqrt(lo * hi)
        s, _ = tot(mid)
        if s < target_weak: lo = mid
        else: hi = mid
    s, c = tot(hi)
    return hi, s, c


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build', action='store_true')
    ap.add_argument('--out', default='v23')
    a = ap.parse_args()

    # pass 1: strata tables + per-side weak raw masses + v2.2 side totals
    J = {i: collections.defaultdict(lambda: dict(pf=0.0, pp=0.0, nf=0.0, np=0.0)) for i in BAL}
    side_tot = collections.defaultdict(float)   # (i, side) -> v2.2 eff total
    strong_tot = collections.defaultdict(float)
    for l in gzip.open(os.path.join(SRC, 'train.jsonl.gz'), 'rt'):
        r = json.loads(l); st = stratum(r)
        for i in BAL:
            y, e, ch = eff_of(r, i)
            if not ch: continue
            s = 'pos' if y else 'neg'
            side_tot[(i, s)] += e
            v = J[i][st]
            if ch == 'w': v['pp' if y else 'np'] += e; strong_tot[(i, s)] += e
            else: v['pf' if y else 'nf'] += e

    sols = {i: solve(J[i]) for i in BAL}

    # pass 2: collect weak (w_weak*m) per class-side for water-fill
    wm = {(i, s): array('d') for i in BAL for s in ('pos', 'neg')}
    for l in gzip.open(os.path.join(SRC, 'train.jsonl.gz'), 'rt'):
        r = json.loads(l); st = stratum(r)
        for i in BAL:
            y, e, ch = eff_of(r, i)
            if ch != 'w_weak': continue
            m = sols[i].get(st, [1.0, 1.0])[0 if y else 1]
            wm[(i, 'pos' if y else 'neg')].append(r['w_weak'][i] * m)

    lam = {}; report = dict(note_tod_ss273=NOTE_TOD, lambda_side={}, mass_check={})
    for i in BAL:
        for s in ('pos', 'neg'):
            target_weak = side_tot[(i, s)] - strong_tot[(i, s)]
            L, got, nc = waterfill(wm[(i, s)], target_weak)
            lam[(i, s)] = L
            achieved = got + strong_tot[(i, s)]
            dev = (achieved - side_tot[(i, s)]) / side_tot[(i, s)] if side_tot[(i, s)] else 0.0
            report['lambda_side']['%s|%s' % (CL[i], s)] = dict(lam=round(L, 4), capped_rows=nc,
                                                               side_dev_pct=round(100 * dev, 3))
        tot_b = side_tot[(i, 'pos')] + side_tot[(i, 'neg')]
        tot_a = sum((report['lambda_side']['%s|%s' % (CL[i], s)]['side_dev_pct'] / 100 + 1) * side_tot[(i, s)]
                    for s in ('pos', 'neg'))
        devc = abs(tot_a - tot_b) / tot_b
        report['mass_check'][CL[i]] = dict(v22=round(tot_b, 1), v23=round(tot_a, 1), dev_pct=round(100 * devc, 3))
        if devc > TOL:
            print(json.dumps(report, indent=1))
            raise SystemExit('ABORT user gate: %s class mass deviates %.2f%% > 1%% (no uncapped room left)' % (CL[i], 100 * devc))

    if not a.build:
        print(json.dumps(report, indent=1)); return

    out = os.path.join(HERE, a.out); os.makedirs(out, exist_ok=True)
    with gzip.open(os.path.join(out, 'train.jsonl.gz'), 'wt') as ft:
        for l in gzip.open(os.path.join(SRC, 'train.jsonl.gz'), 'rt'):
            r = json.loads(l); st = stratum(r); touched = False
            for i in BAL:
                y, e, ch = eff_of(r, i)
                if ch != 'w_weak': continue
                m = sols[i].get(st, [1.0, 1.0])[0 if y else 1]
                nv = min(1.0, r['w_weak'][i] * m * lam[(i, 'pos' if y else 'neg')])
                if nv != r['w_weak'][i]: r['w_weak'][i] = nv; touched = True
            ft.write(json.dumps(r) + '\n') if touched else ft.write(l if l.endswith('\n') else l + '\n')
    shutil.copyfile(os.path.join(SRC, 'val.jsonl.gz'), os.path.join(out, 'val.jsonl.gz'))

    # post-build measurement FROM THE WRITTEN FILE: 5-field AUC + ESS + side totals + label integrity
    cat = {i: {f: collections.defaultdict(lambda: [0.0, 0.0]) for f in F4} for i in REP}
    nt = {i: dict(x=array('d'), y=array('b'), w=array('d')) for i in REP}
    ess = collections.defaultdict(lambda: [0.0, 0.0, 0])
    newside = collections.defaultdict(float)
    lab_mismatch = 0
    f_old = gzip.open(os.path.join(SRC, 'train.jsonl.gz'), 'rt')
    for l in gzip.open(os.path.join(out, 'train.jsonl.gz'), 'rt'):
        r = json.loads(l); ro = json.loads(f_old.readline()); st = stratum(r)
        if r['y'] != ro['y'] or r['y_weak'] != ro['y_weak'] or r.get('eval') != ro.get('eval') or r['w'] != ro['w'] \
           or r['row_id'] != ro['row_id']:
            lab_mismatch += 1
        for i in REP:
            y, e, ch = eff_of(r, i)
            if not ch: continue
            s = 'pos' if y else 'neg'
            newside[(i, s)] += e
            k = (i, s); E = ess[k]; E[0] += e; E[1] += e * e; E[2] += 1
            nt[i]['x'].append(float(r.get('n_tokens') or 0)); nt[i]['y'].append(1 if y else 0); nt[i]['w'].append(e)
            for fi, f in enumerate(F4):
                cat[i][f][st[fi]][0 if y else 1] += e
    assert lab_mismatch == 0, 'labels/strong weights changed: %d rows' % lab_mismatch

    def wauc_cont(xs, ys, ws):
        order = sorted(range(len(xs)), key=xs.__getitem__)
        Wp = sum(ws[j] for j in order if ys[j]); Wn = sum(ws[j] for j in order if not ys[j])
        if Wp <= 0 or Wn <= 0: return float('nan')
        num = cum_n = 0.0; j = 0; n = len(order)
        while j < n:
            k = j; gp = gn = 0.0; x0 = xs[order[j]]
            while k < n and xs[order[k]] == x0:
                o = order[k]
                if ys[o]: gp += ws[o]
                else: gn += ws[o]
                k += 1
            num += gp * cum_n + 0.5 * gp * gn
            cum_n += gn; j = k
        A = num / (Wp * Wn); return max(A, 1 - A)

    report['post_build'] = {}
    for i in REP:
        c = CL[i]
        aucs = {f: round(cat_auc(cat[i][f]), 4) for f in F4}
        aucs['n_tokens'] = round(wauc_cont(nt[i]['x'], nt[i]['y'], nt[i]['w']), 4)
        verdict = {f: ('DAT' if v <= REG else 'KHONG DAT') for f, v in aucs.items() if not math.isnan(v)}
        es = {}
        for s in ('pos', 'neg'):
            E = ess[(i, s)]
            ea = E[0] ** 2 / E[1] if E[1] else 0
            assert ea <= E[2] + 1e-6
            es[s] = dict(ess=round(ea, 1), rows=E[2], eff_total=round(newside[(i, s)], 1))
        d = dict(auc=aucs, verdict=verdict, ess=es, balanced=(i in BAL))
        if c in DISCLOSURES: d['disclosure'] = DISCLOSURES[c]
        report['post_build'][c] = d
    report['label_integrity'] = 'OK: y / y_weak / eval / w / row_id identical on all rows'
    for fn in ('train.jsonl.gz', 'val.jsonl.gz'):
        h = hashlib.sha256()
        for b in iter(lambda: open(os.path.join(out, fn), 'rb').read(0) or None, None): break
        with open(os.path.join(out, fn), 'rb') as fh:
            for b in iter(lambda: fh.read(1 << 20), b''): h.update(b)
        report.setdefault('sha256', {})[fn] = h.hexdigest()
    json.dump(report, open(os.path.join(out, 'V23_REPORT.json'), 'w'), indent=1)
    print(json.dumps(report, indent=1))


if __name__ == '__main__':
    main()
