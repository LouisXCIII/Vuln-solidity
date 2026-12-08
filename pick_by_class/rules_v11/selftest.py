"""selftest.py - build a synthetic dataset with a known answer, run rule_lift.py and anchor_recall.py on it, and assert the
numbers. Run this on the real machine before the first real run: it proves the scripts and the schema agree there.

The expected values are recomputed here from the fixture specification by a second, deliberately plain implementation, not
taken from the scripts under test. Writes only to a temporary directory; touches nothing in the dataset.
"""
import os, sys, json, gzip, math, shutil, hashlib, tempfile, subprocess, collections
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _common_v11 as C

# ---------------------------------------------------------------- fixture spec
# (row_id, cls, role, family, group, span, fires)  fires = list of (class, pattern_id) the analyzer reports inside the span
SPEC = []
for i in range(24):                                    # DoS positives; 15 fired by PUSH_OTHER, 4 of those also by D3
    f = [('DoS', 'PUSH_OTHER')] if i < 15 else []
    if i < 4:
        f.append(('DoS', 'D3'))
    SPEC.append(('p%02d' % i, 'DoS', 'pos', 'famP%02d' % i, 'grpP%02d' % i, (10, 20), f))
for i in range(12):                                    # AccessControl positives; 9 fired by ACC_OWN, none else
    SPEC.append(('a%02d' % i, 'AccessControl', 'pos', 'famA%02d' % i, 'grpA%02d' % i, (10, 20),
                 [('AccessControl', 'ACC_OWN')] if i < 9 else []))
for i in range(150):                                   # OtherLogic hard negatives
    f = []
    if i < 21:
        f.append(('DoS', 'PUSH_OTHER'))                # prevalence 21/150 = 0.14, as in RULES_DoS.md
    if 140 <= i < 143:
        f.append(('DoS', 'D3'))
    SPEC.append(('n%03d' % i, 'OtherLogic', 'hardneg_otherlogic', 'famN%03d' % i, 'grpN%03d' % i, (10, 20), f))
# two groups deliberately straddling the family split, to exercise preflight's leak counter
_side = lambda k: int(hashlib.md5(k.encode()).hexdigest(), 16) % 5 < 3
_FDEV = next(n for n in ('famD%d' % i for i in range(999)) if _side(n))
_FHOLD = next(n for n in ('famD%d' % i for i in range(999)) if not _side(n))
SPEC.append(('dup1', 'DoS', 'pos', _FDEV, 'grpDUP', (10, 20), [('DoS', 'PUSH_OTHER')]))
SPEC.append(('dup2', 'DoS', 'pos', _FHOLD, 'grpDUP', (10, 20), [('DoS', 'PUSH_OTHER')]))
ORPHAN = 'orphan'                                      # positive with no unit at all  -> L0
CTXONLY = 'ctxonly'                                    # positive only in another unit's context -> L4
SPEC.append((ORPHAN, 'DoS', 'pos', 'famO', 'grpO', (1, 5), []))
SPEC.append((CTXONLY, 'DoS', 'pos', 'famC', 'grpC', (1, 5), []))


def build(root):
    for d in ('pick_by_class/formal_check_v1', 'pick_by_class/expand_v1/slices', 'pick_by_class/rules_v10/t0',
              'pick_by_class/rules_v11'):
        os.makedirs(os.path.join(root, d), exist_ok=True)
    for p in ('pick_by_class/formal_check_v1/trainset_MUST_EXCLUDE_v1.tsv', 'pick_by_class/exclusions_v1_1.tsv',
              'pick_by_class/expand_v1/exclusions_evalfamily_v1.tsv', 'pick_by_class/expand_v1/exclusions_tokid_v1.tsv'):
        open(os.path.join(root, p), 'w').close()
    rows, units, finds = [], [], []
    for rid, cls, role, fam, grp, (ls, le), fires in SPEC:
        rows.append(dict(id=rid, cls=cls, role=role, label='POS' if role == 'pos' else 'HARDNEG', weight=1.0,
                         tier='T2-CGT', source='fixture', family=fam, group=grp, cluster=None, pair=None,
                         file=rid + '.sol', func='f', ls=ls, le=le, ge08=1 if rid.endswith(('0', '2', '4', '6', '8')) else 0,
                         ref=None, code='function f() public { payable(r).transfer(1); }', callee_code=None, gate_note=None))
        if rid == ORPHAN:
            continue
        sha = 'sha_' + rid
        if rid == CTXONLY:
            units.append(dict(unit_id=sha + '|0', file_sha=sha, anchor_mode='analyzer', fn='g', anchor_line=99,
                              labels=[], context_of=[dict(row_id=rid, cls=cls, role=role, via='includes_lines')]))
        else:
            units.append(dict(unit_id=sha + '|0', file_sha=sha,
                              anchor_mode='analyzer' if fires else 'fn_entry', fn='f', anchor_line=ls + 1,
                              labels=[dict(cls=cls, label='POS' if role == 'pos' else 'HARDNEG', role=role, weight=1.0,
                                           tier='T2-CGT', row_id=rid,
                                           via='anchored_inside' if fires else 'own_fn_entry')], context_of=[]))
        finds.append(dict(sha=sha, fail=None, findings=[dict(fn='f', line=ls + 1, type=p, cls=c, pid=p, tier='C')
                                                        for c, p in fires]))
    with gzip.open(os.path.join(root, C.TRAINSET), 'wt') as f:
        for r in rows:
            f.write(json.dumps(r) + '\n')
    with gzip.open(os.path.join(root, C.UNITS), 'wt') as f:
        for u in units:
            f.write(json.dumps(u) + '\n')
    with gzip.open(os.path.join(root, 'pick_by_class/rules_v10/t0/findings.jsonl.gz'), 'wt') as f:
        for o in finds:
            f.write(json.dumps(o) + '\n')
    for n in ('_common_v11.py', 'rule_lift.py', 'anchor_recall.py', 'neg_audit.py', 'preflight.py'):
        shutil.copy(os.path.join(HERE, n), os.path.join(root, 'pick_by_class/rules_v11', n))
    return rows


def expected(rows, split_by):
    """Plain independent recomputation of what rule_lift.py must report."""
    sp = lambda r: 'dev' if int(hashlib.md5(
        (str(r['family']) if split_by == 'family' else str(r['group'])).encode()).hexdigest(), 16) % 5 < 3 else 'hold'
    fires = {rid: fs for rid, _c, _r, _f, _g, _s, fs in SPEC}
    npos, nneg = collections.Counter(), collections.Counter()
    tp, fp = collections.Counter(), collections.Counter()
    for r in rows:
        if r['id'] == ORPHAN:                       # no unit, no file -> skipped by the scripts
            continue
        s, c = sp(r), r['cls']
        f = fires[r['id']]
        if r['role'] == 'pos':
            npos[(s, c)] += 1
            for fc, fp_ in f:
                if fc == c:
                    tp[(s, c, fp_)] += 1
        elif r['cls'] == 'OtherLogic':
            for t in C.CLS:
                nneg[(s, t)] += 1
            for fc, fp_ in set(f):
                fp[(s, fc, fp_)] += 1
    return npos, nneg, tp, fp


def main():
    root = tempfile.mkdtemp(prefix='rules_v11_selftest_')
    try:
        rows = build(root)
        env = dict(os.environ, DATASET_ROOT=root)
        R = os.path.join(root, 'pick_by_class/rules_v11')
        fails = []

        p = subprocess.run([sys.executable, '-I', os.path.join(R, 'preflight.py'), 't0'],
                           env=env, capture_output=True, text=True)
        if 'PREFLIGHT OK' not in p.stdout:
            fails.append('preflight did not pass:\n' + p.stdout + p.stderr)
        if 'straddling dev and hold under the family split: 1 of' not in p.stdout:
            fails.append('preflight did not report exactly the 1 straddling group the fixture contains')

        p = subprocess.run([sys.executable, '-I', os.path.join(R, 'rule_lift.py'), 't0', '--split-by', 'both', '--by-era'],
                           env=env, capture_output=True, text=True)
        if p.returncode:
            fails.append('rule_lift failed:\n' + p.stderr)
        got = json.load(open(os.path.join(root, 'pick_by_class/rules_v11/t0/rule_lift.json')))
        for sb in ('family', 'group'):
            npos, nneg, tp, fp = expected(rows, sb)
            seen = 0
            for g in [x for x in got if x['split_by'] == sb]:
                k = (g['split'], g['cls'], g['pid']); seen += 1
                for name, want in (('TP', tp[k]), ('FP', fp[k]), ('n_pos', npos[(g['split'], g['cls'])]),
                                   ('n_neg', nneg[(g['split'], g['cls'])])):
                    if g[name] != want:
                        fails.append('%s %s %s: %s got %s want %s' % (sb, k[0], k[1] + '/' + k[2], name, g[name], want))
                if g['n_pos'] and abs(g['recall'] - g['TP'] / g['n_pos']) > 1e-12:
                    fails.append('%s %s recall inconsistent' % (sb, k))
                if g['n_neg'] and abs(g['fpr'] - g['FP'] / g['n_neg']) > 1e-12:
                    fails.append('%s %s fpr inconsistent' % (sb, k))
                if g['fpr'] and g['lift'] is not None and abs(g['lift'] - g['recall'] / g['fpr']) > 1e-9:
                    fails.append('%s %s lift != recall/fpr' % (sb, k))
                if g['FP'] == 0 and g['TP'] and not g['lift_inf']:
                    fails.append('%s %s zero-FP rule not marked lift_inf' % (sb, k))
                if g['TP'] + g['FN'] != g['n_pos'] or g['FP'] + g['TN'] != g['n_neg']:
                    fails.append('%s %s counts do not add up' % (sb, k))
            want_rules = len({(s, c, pid) for (s, c, pid) in list(tp) + list(fp)})
            if seen != want_rules:
                fails.append('%s: %d rule rows reported, %d expected' % (sb, seen, want_rules))

        p = subprocess.run([sys.executable, '-I', os.path.join(R, 'anchor_recall.py'), 't0', '--split-by', 'group'],
                           env=env, capture_output=True, text=True)
        if p.returncode:
            fails.append('anchor_recall failed:\n' + p.stderr)
        ar = json.load(open(os.path.join(root, 'pick_by_class/rules_v11/t0/anchor_recall_class_group.json')))
        tot = collections.Counter()
        for r in ar['rows']:
            for k, v in r.items():
                if isinstance(v, int):
                    tot[k] += v
        nposD = sum(1 for rid, c, ro, *_ in SPEC if ro == 'pos' and c == 'DoS') + 0
        nposA = sum(1 for rid, c, ro, *_ in SPEC if ro == 'pos' and c == 'AccessControl')
        if tot['pos'] != nposD + nposA:
            fails.append('anchor_recall positives %d, expected %d' % (tot['pos'], nposD + nposA))
        if tot['L1'] != 15 + 2 + 9:                 # 15 DoS by PUSH_OTHER, dup1+dup2, 9 AccessControl
            fails.append('L1 = %d, expected 26' % tot['L1'])
        if tot['L2'] != tot['L1']:
            fails.append('L2 = %d, expected == L1 (%d) in this fixture' % (tot['L2'], tot['L1']))
        if tot['L0_no_unit'] != 1:
            fails.append('L0_no_unit = %d, expected 1 (the orphan row)' % tot['L0_no_unit'])
        if tot['L4_context_only'] != 1:
            fails.append('L4_context_only = %d, expected 1 (the ctxonly row)' % tot['L4_context_only'])
        if tot['L3'] != nposD + nposA - 2:          # every positive except orphan and ctxonly
            fails.append('L3 = %d, expected %d' % (tot['L3'], nposD + nposA - 2))
        if tot['L3_analyzer'] != 26 or tot['L3_fn_entry'] != tot['L3'] - 26:
            fails.append('L3 by anchor_mode wrong: analyzer=%d fn_entry=%d' % (tot['L3_analyzer'], tot['L3_fn_entry']))

        for x, n, want in ((299, 299, 0.99), (8, 8, 0.6877), (0, 10, 0.0)):
            if abs(C.cp_lower(x, n) - want) > 5e-4:
                fails.append('cp_lower(%d,%d) = %.4f, expected %.4f' % (x, n, C.cp_lower(x, n), want))
        lo, hi = C.wilson(23, 205)
        if not (0.075 < lo < 0.077 and 0.162 < hi < 0.163):
            fails.append('wilson(23,205) = (%.4f, %.4f)' % (lo, hi))

        p = subprocess.run([sys.executable, '-I', os.path.join(R, 'neg_audit.py'), 'sample', 't0', 'DoS', 'PUSH_OTHER',
                            '--n', '20', '--out-tag', 'st'], env=env, capture_output=True, text=True)
        if p.returncode:
            fails.append('neg_audit sample failed:\n' + p.stderr)
        key = [l.split('\t') for l in open(os.path.join(root, 'pick_by_class/rules_v11/t0/audit_st_key.tsv'))][1:]
        if len(key) != 20 or sum(int(k[2]) for k in key) != 10:
            fails.append('neg_audit sample: %d cases, %d fired (want 20 / 10)' % (len(key), sum(int(k[2]) for k in key)))
        rev = open(os.path.join(root, 'pick_by_class/rules_v11/t0/audit_st_review.md')).read()
        for leak in ('PUSH_OTHER', 'fired', 'DoS_V10'):
            if leak in rev.replace('Blind mechanism review - DoS', ''):
                fails.append('review file leaks %r to the reviewer' % leak)
        with open(os.path.join(root, 'ans.tsv'), 'w') as f:
            nf = 0
            for k in key:
                if int(k[2]):
                    f.write('%s\tYES\n' % k[0])
                else:
                    nf += 1; f.write('%s\t%s\n' % (k[0], 'YES' if nf <= 2 else 'NO'))
        p = subprocess.run([sys.executable, '-I', os.path.join(R, 'neg_audit.py'), 'score', 't0', 'st',
                            os.path.join(root, 'ans.tsv')], env=env, capture_output=True, text=True)
        if 'u_fired    = 1.000' not in p.stdout or 'u_notfired = 0.200' not in p.stdout:
            fails.append('neg_audit score wrong:\n' + p.stdout + p.stderr)

        print('\n'.join('FAIL ' + f for f in fails) if fails else
              'SELFTEST OK - %d checks, fixture %d rows' % (4, len(rows)))
        return 1 if fails else 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
