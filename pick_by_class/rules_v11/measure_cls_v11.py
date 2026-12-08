"""measure_cls_v11.py - dev/hold measurement of candidate rules for ONE CL10 class.

Generalises measure_acc_v11.py. Runs the candidate rules on the CLEANED source (the pipeline's own
blank_comments_keep_bytes) over the function spans already cached by ext_measure.py, so nothing is re-analysed.
Reports per rule: TP / FP / recall / fpr / lift(=recall/fpr) / precision / Clopper-Pearson one-sided LCB95, then
the union of the new rules and the union with the v10 anchors already in the cache.

DAppSCAN is split dev/hold by AUDIT directory with md5(salt+'|'+audit) % 5 < 3 -> dev. Salzano is a second,
entirely uninspected hold. Only the dev half was ever read.

Usage: python3 -I pick_by_class/rules_v11/measure_cls_v11.py <Class> <salt> <module> [keep_pid,...]
  e.g. python3 -I pick_by_class/rules_v11/measure_cls_v11.py TOD tod tod_v11
"""
import os, sys, json, gzip, hashlib, collections, importlib, importlib.util as _u

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _common_v11 as C

_spec = _u.spec_from_file_location('em', os.path.join(HERE, 'ext_measure.py'))
em = _u.module_from_spec(_spec)
_spec.loader.exec_module(em)
sys.path.insert(0, C.D)
from label_unified_v9 import blank_comments_keep_bytes as CLEAN

BENCHES = [('dappscan', '/home/user/inpluslab/dappscan', 'dappscan_v10'),
           ('salzano', '/home/user/fsalzano/salzano', 'salzano_v10')]


def side(salt, audit):
    return 'dev' if int(hashlib.md5((salt + '|' + audit).encode()).hexdigest(), 16) % 5 < 3 else 'hold'


def collect(cls, salt, kind, bench, tag):
    """-> [(split, body_text, is_positive, v10_hit)] over every cached function span."""
    cache = os.path.join(C.D, 'pick_by_class/rules_v11', tag, 'ext_findings.jsonl.gz')
    R = {o['path']: o for o in map(json.loads, gzip.open(cache, 'rt'))}
    GT = em._load_gt_dappscan(bench, 50) if kind == 'dappscan' else em.load_gt(bench, kind)
    out = []
    for e in GT:
        o = R.get(e['path'])
        if o is None or not o['spans']:
            continue
        try:
            src = CLEAN(open(os.path.join(bench, e['path']), encoding='utf-8',
                             errors='surrogateescape').read()).split('\n')
        except Exception:
            continue
        byname = {}
        for _n, s, t in o['spans']:
            byname.setdefault(str(_n), (s, t))
        pos = set()
        for v in e['vulnerabilities']:
            if em.CAT2CLS.get(v['category']) != cls:
                continue
            placed = False
            for ln in v['lines']:
                hit = [(s, t) for _n, s, t in o['spans'] if s <= ln <= t]
                if hit:
                    pos.add(min(hit, key=lambda q: q[1] - q[0])); placed = True
            if not placed:
                for fn in v.get('fns') or []:
                    if fn in byname:
                        pos.add(byname[fn]); placed = True
        sp = side(salt, e.get('partition') or '?') if kind == 'dappscan' else 'salzano_hold'
        for _n, s, t in o['spans']:
            v10 = any(s <= x['line'] <= t and x['cls'] == cls for x in o['findings'])
            out.append((sp, '\n'.join(src[s - 1:t]), (s, t) in pos, v10))
    return out


def main():
    cls, salt, modname = sys.argv[1], sys.argv[2], sys.argv[3]
    keep = set(sys.argv[4].split(',')) if len(sys.argv) > 4 and sys.argv[4] else None
    M = importlib.import_module(modname)
    fire = getattr(M, 'fires_all', None) or M.fires

    rows = []
    for kind, bench, tag in BENCHES:
        try:
            rows += collect(cls, salt, kind, bench, tag)
        except Exception as exc:
            print('skip %s: %r' % (kind, exc))

    tally = collections.defaultdict(collections.Counter)
    npos, nneg = collections.Counter(), collections.Counter()
    for sp, body, is_pos, _v10 in rows:
        (npos if is_pos else nneg)[sp] += 1
        for pid in fire(body):
            tally[(sp, pid)]['TP' if is_pos else 'FP'] += 1

    print('class=%s  module=%s  functions scanned: %d' % (cls, modname, len(rows)))
    for sp in sorted(npos):
        print('  %-13s positives=%-4d negatives=%-6d' % (sp, npos[sp], nneg[sp]))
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
            print('%-13s %-24s %5d %6d %7.3f %8.5f %7s %7.3f %10.3f'
                  % (sp, pid, tp, fp, rec, fpr, ('%.1f' % (rec / fpr)) if fpr else 'inf',
                     tp / (tp + fp) if tp + fp else 0.0, C.cp_lower(tp, tp + fp)))
        print()

    # union of the new rules, and union with the v10 anchors (what adding this family would do to L1)
    print('%-13s %5s %8s %11s %9s %8s %s'
          % ('split', 'npos', 'L1(v10)', 'L1(v11only)', 'L1(union)', '+cases', 'fpr v10 -> union'))
    for sp in sorted(npos):
        n = npos[sp] or 1
        a = b = u = 0
        fv10 = fun = 0
        for sp2, body, is_pos, v10 in rows:
            if sp2 != sp:
                continue
            f = fire(body)
            if keep is not None:
                f = f & keep
            if is_pos:
                a += bool(v10); b += bool(f); u += bool(v10 or f)
            else:
                fv10 += bool(v10); fun += bool(v10 or f)
        print('%-13s %5d %8.3f %11.3f %9.3f %9d   %.4f -> %.4f'
              % (sp, npos[sp], a / n, b / n, u / n, u - a, fv10 / max(1, nneg[sp]), fun / max(1, nneg[sp])))


if __name__ == '__main__':
    main()
