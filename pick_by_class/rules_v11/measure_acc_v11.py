"""measure_acc_v11.py - dev/hold measurement of the candidate AccessControl rules in acc_v11.py.

Runs the candidates on the CLEANED source (the pipeline's own blank_comments_keep_bytes), over the function spans
already cached by ext_measure.py, so no re-analysis is needed. Reports, per rule:
  TP  = annotated AccessControl functions it fires in        FP = functions with no AccessControl annotation
  lift = recall / fpr                                        prec_lcb95 = Clopper-Pearson one-sided lower bound
DAppSCAN is split dev/hold by AUDIT directory; Salzano is a second, entirely uninspected hold.
Usage: python3 -I pick_by_class/rules_v11/measure_acc_v11.py
"""
import os, sys, json, gzip, hashlib, collections, importlib.util as _u

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _common_v11 as C
import acc_v11

_spec = _u.spec_from_file_location('em', os.path.join(HERE, 'ext_measure.py'))
em = _u.module_from_spec(_spec)
_spec.loader.exec_module(em)
sys.path.insert(0, C.D)
from label_unified_v9 import blank_comments_keep_bytes as CLEAN

BENCHES = [('dappscan', '/home/user/inpluslab/dappscan', 'dappscan_v10'),
           ('salzano', '/home/user/fsalzano/salzano', 'salzano_v10')]


def ac_side(audit):
    return 'dev' if int(hashlib.md5(('ac|' + audit).encode()).hexdigest(), 16) % 5 < 3 else 'hold'


def collect(kind, bench, tag):
    """-> [(split, body_text, is_ac_positive)] over every function span of the benchmark."""
    cache = os.path.join(C.D, 'pick_by_class/rules_v11', tag, 'ext_findings.jsonl.gz')
    R = {o['path']: o for o in map(json.loads, gzip.open(cache, 'rt'))}
    GT = em._load_gt_dappscan(bench, 50) if kind == 'dappscan' else em.load_gt(bench, kind)
    out = []
    for e in GT:
        o = R.get(e['path'])
        if o is None or not o['spans']:
            continue
        p = os.path.join(bench, e['path'])
        try:
            src = CLEAN(open(p, encoding='utf-8', errors='surrogateescape').read()).split('\n')
        except Exception:
            continue
        byname = {}
        for _n, s, t in o['spans']:
            byname.setdefault(str(_n), (s, t))
        ac = set()
        for v in e['vulnerabilities']:
            if em.CAT2CLS.get(v['category']) != 'AccessControl':
                continue
            placed = False
            for ln in v['lines']:
                hit = [(s, t) for _n, s, t in o['spans'] if s <= ln <= t]
                if hit:
                    ac.add(min(hit, key=lambda q: q[1] - q[0])); placed = True
            if not placed:
                for fn in v.get('fns') or []:
                    if fn in byname:
                        ac.add(byname[fn]); placed = True
        # for dappscan the split is by audit; salzano is one uninspected hold
        sp = ac_side(e.get('partition') or '?') if kind == 'dappscan' else 'salzano_hold'
        for _n, s, t in o['spans']:
            out.append((sp, '\n'.join(src[s - 1:t]), (s, t) in ac))
    return out


def main():
    rows = []
    for kind, bench, tag in BENCHES:
        try:
            rows += collect(kind, bench, tag)
        except Exception as exc:
            print('skip %s: %r' % (kind, exc))
    guard = collections.Counter()
    tally = collections.defaultdict(collections.Counter)
    npos, nneg = collections.Counter(), collections.Counter()
    for sp, body, is_ac in rows:
        g = acc_v11.is_guarded(body)
        if is_ac:
            npos[sp] += 1
            guard[(sp, 'guarded' if g else 'unguarded')] += 1
        else:
            nneg[sp] += 1
        for pid in (acc_v11.fires(body) | acc_v11.fires_priv(body)):
            tally[(sp, pid)]['TP' if is_ac else 'FP'] += 1
    print('functions scanned: %d' % len(rows))
    for sp in sorted(npos):
        print('  %-13s AccessControl positives=%-4d negatives=%-6d  (guarded %d / unguarded %d)'
              % (sp, npos[sp], nneg[sp], guard[(sp, 'guarded')], guard[(sp, 'unguarded')]))
    print('\n%-13s %-24s %5s %6s %7s %8s %7s %7s %10s'
          % ('split', 'rule', 'TP', 'FP', 'recall', 'fpr', 'lift', 'prec', 'prec_lcb95'))
    allp = sorted({pid for _s, pid in tally})
    for sp in sorted(npos):
        for pid in allp:
            k = tally[(sp, pid)]
            tp, fp = k['TP'], k['FP']
            if not (tp or fp):
                continue
            rec = tp / npos[sp] if npos[sp] else 0.0
            fpr = fp / nneg[sp] if nneg[sp] else 0.0
            lift = (rec / fpr) if fpr else float('inf')
            prec = tp / (tp + fp) if tp + fp else 0.0
            print('%-13s %-24s %5d %6d %7.3f %8.5f %7s %7.3f %10.3f'
                  % (sp, pid, tp, fp, rec, fpr, ('%.1f' % lift) if fpr else 'inf', prec, C.cp_lower(tp, tp + fp)))
        # union over the new rules, which is what an added anchor family would do
        u_tp = u_fp = 0
        for sp2, body, is_ac in rows:
            if sp2 != sp:
                continue
            if (acc_v11.fires(body) | acc_v11.fires_priv(body)):
                if is_ac:
                    u_tp += 1
                else:
                    u_fp += 1
        rec = u_tp / npos[sp] if npos[sp] else 0.0
        fpr = u_fp / nneg[sp] if nneg[sp] else 0.0
        print('%-13s %-24s %5d %6d %7.3f %8.5f %7s %7.3f %10.3f'
              % (sp, 'ANY_ACC_V11_ALL', u_tp, u_fp, rec, fpr, ('%.1f' % (rec / fpr)) if fpr else 'inf',
                 u_tp / (u_tp + u_fp) if u_tp + u_fp else 0.0, C.cp_lower(u_tp, u_tp + u_fp)))
        print()


if __name__ == '__main__':
    main()
