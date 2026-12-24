#!/usr/bin/env python3
"""python3 -I test_weak_option.py"""
import gzip, json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import weak_option as W

RE = W.CL10.index('Reentrancy'); AC = W.CL10.index('AccessControl')


def row(i, y, slot, weight, tier, src='s', c=RE, pid='RE_001', yw=None):
    r = dict(row_id='r%d' % i, indices=[i], y=[0] * 10, w=[0.0] * 10, y_weak=[0] * 10, w_weak=[0.0] * 10, tier=[''] * 10, weak_tier=[''] * 10, eval=[0] * 10, group_id='g%d' % i,
             content_sha256='f%d' % i, fn=['f', 1, 9], pragma_era='0.5', ast_mode='ast', src_kind=src, anchor=dict(vuln_type='X', cls=W.CL10[c], pattern_id=pid))
    if slot == 'w': r['y'][c], r['w'][c], r['tier'][c] = y, weight, tier
    else: r['y_weak'][c], r['w_weak'][c], r['weak_tier'][c] = y, weight, tier
    if yw is not None: r['y_weak'][c], r['w_weak'][c] = yw
    return r


def effective(r, c=RE): return r['w'][c] if r['w'][c] > 0 else 0.3 * r['w_weak'][c]           # train_cloud_v9.targets_weights


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(); self.p = lambda n: os.path.join(self.d.name, n)
        self.rows = [row(i, 1, 'w_weak', 0.5, 'rule') for i in range(40)] + [row(100 + i, 0, 'w_weak', 0.8, 'silent') for i in range(80)] + \
            [row(200 + i, 1, 'w', 1.0, 'judge') for i in range(10)] + [row(300 + i, 0, 'w', 1.0, 'gold') for i in range(5)] + \
            [row(400 + i, 1, 'w', 0.6, 'wave5_rule', yw=(1, 0.5)) for i in range(6)] + [row(500 + i, 0, 'w_weak', 0.8, 'silent', src='only_neg') for i in range(7)] + \
            [row(600, 1, 'w_weak', 0.5, 'rule', c=AC), row(601, 1, 'w_weak', 0.4, 'judge_qa')]
        with gzip.open(self.p('t.gz'), 'wt') as f: f.writelines(json.dumps(r) + '\n' for r in self.rows)

    def tearDown(self): self.d.cleanup()

    def go(self, ok=True, out=True, approve=True, negatives='match', pid=(), extra=None, more=(), **x):
        o = dict(approved_by='louis' if approve else None, date='d' if approve else None, negatives=negatives, balance_pid=list(pid), classes=dict(Reentrancy=dict(dict(mode='off', right=None, also_tiers=[]), **x)))
        o.update(extra or {}); json.dump(o, open(self.p('o.json'), 'w')); n = self.p('new.gz')
        if os.path.exists(n): os.remove(n)
        q = subprocess.run([sys.executable, '-I', os.path.join(HERE, 'weak_option.py'), '--train', self.p('t.gz'), '--option', self.p('o.json'), '--report', self.p('r.json')] + (['--out', n] if out else []) + list(more), capture_output=True, text=True)
        self.assertEqual(q.returncode == 0, ok, q.stderr + q.stdout)
        if ok: return (list(W.rows_of(n)) if out else None), json.load(open(self.p('r.json')))['classes']['Reentrancy']
        self.assertIn('refused', q.stderr); self.assertFalse(os.path.exists(n))

    def test_off_really_teaches_nothing(self):
        new, rep = self.go(also_tiers=['wave5_rule'])
        for a, b in zip(self.rows, new):
            i = a['indices'][0]
            if i < 40 or 400 <= i < 406: self.assertEqual((b['w'][RE], b['w_weak'][RE], effective(b)), (0, 0, 0))
        self.assertEqual(rep['after']['weak_positive']['rows'], 0); self.assertEqual(rep['after']['positive_weight'], 10.1)

    def test_graded_other_classes_and_labels_untouched(self):
        new, _ = self.go(also_tiers=['wave5_rule'])
        for a, b in zip(self.rows, new):
            if 200 <= a['indices'][0] < 306 or a['indices'][0] >= 500: self.assertEqual(a, b)          # graded, one-sided cell from before, other class, judge in the weak slot
            for k in a:
                if k not in ('w', 'w_weak'): self.assertEqual(a[k], b[k])

    def test_confident_rule_rows_stay_unless_named(self):
        new, _ = self.go(); self.assertEqual([r['w'][RE] for r in new if 400 <= r['indices'][0] < 406], [0.6] * 6)

    def test_scale_caps_and_never_raises(self):
        new, rep = self.go(mode='scale', right=0.2); self.assertEqual({r['w_weak'][RE] for r in new if r['indices'][0] < 40}, {0.2}); self.assertIsNotNone(rep['after']['wrong_share_of_positive_weight'])
        new, _ = self.go(mode='scale', right=0.9); self.assertEqual(new, self.rows)

    def test_negatives_follow_their_cell(self):
        _, rep = self.go(); ratio = lambda d: (d['positive_weight'], d['negative_weight'] - 1.7)      # 1.7 = the cell without positives
        (p0, n0), (p1, n1) = ratio(rep['before']), ratio(rep['after']); self.assertAlmostEqual(p0 / n0, p1 / n1, delta=0.02)
        new, _ = self.go(negatives='keep'); self.assertEqual({r['w_weak'][RE] for r in new if 100 <= r['indices'][0] < 180}, {0.8})

    def test_refusals(self):
        self.go(ok=False, approve=False); self.go(ok=False, mode='scale'); self.go(ok=False, also_tiers=['judge']); self.go(ok=False, right=13); self.go(approve=False, out=False)

    def test_one_rule_stays_the_rest_is_off(self):
        for r in self.rows[:10] + self.rows[40:50]: r['anchor']['pattern_id'] = 'CLEAN'
        with gzip.open(self.p('t.gz'), 'wt') as f: f.writelines(json.dumps(r) + '\n' for r in self.rows)
        ok = dict(mode='scale', k=48, n=50, fresh_sample=True); new, rep = self.go(rules=dict(CLEAN=ok))
        self.assertEqual([r['w_weak'][RE] for r in new[:40]], [0.5] * 10 + [0.0] * 30); self.assertEqual(rep['after']['weak_positive_by_rule'], dict(CLEAN=dict(rows=10, weight=1.5)))
        self.assertEqual({r['w_weak'][RE] for r in new[40:50]}, {0.8}); self.assertLess(max(r['w_weak'][RE] for r in new[50:120]), 0.8)       # negatives follow their own rule
        self.assertAlmostEqual(W.rate(ok), 0.879, places=3)
        for bad in (dict(ok, fresh_sample=False), dict(mode='scale'), dict(mode='keep')): self.go(ok=False, rules=dict(CLEAN=bad)); self.go(out=False, rules=dict(CLEAN=bad))
        self.go(ok=False, rules=dict(CLEAN=dict(ok, k=60)))

    def test_function_entry_has_a_name(self): self.assertEqual(W.pid_of(dict(anchor=dict(vuln_type='FunctionEntry', pattern_id=''))), 'FN_ENTRY')

    def test_safe_manifest(self):
        I = W.CL10.index('IntegerOU'); mk = lambda i, y, slot, w, tier, era: dict(row(i, y, slot, w, tier, c=I), pragma_era=era)
        rows = [mk(i, 1, 'w', 1.0, 'judge', '0.5') for i in range(10)] + [mk(20 + i, 0, 'w', 1.0, 'judge', '0.5') for i in range(30)] + \
            [mk(50 + i, 1, 'w', 1.0, 'judge', '0.8') for i in range(2)] + [mk(60 + i, 1, 'w_weak', 0.0, '', '0.8') for i in range(40)]
        for r in rows: r['anchor']['line'] = 5
        with gzip.open(self.p('t.gz'), 'wt') as f: f.writelines(json.dumps(r) + '\n' for r in rows)
        site = lambda i: dict(content_sha256='f%d' % i, contract='C%d' % (i % 20), function='f', line=5, anchor_class='IntegerOU', verdict='SAFE', w=0.88)
        with open(self.p('m'), 'w') as f: f.writelines(json.dumps(site(i)) + '\n' for i in list(range(60, 100)) + [50])
        json.dump(dict(approved_by='l', date='d', negatives='match', classes=dict(IntegerOU=dict(mode='off')), safe_manifest=dict(weight=0.87)), open(self.p('o.json'), 'w')); n = self.p('new.gz')
        q = subprocess.run([sys.executable, '-I', os.path.join(HERE, 'weak_option.py'), '--train', self.p('t.gz'), '--option', self.p('o.json'), '--report', self.p('r.json'), '--out', n, '--safe-manifest', self.p('m')], capture_output=True, text=True)
        self.assertEqual(q.returncode, 0, q.stderr); new = list(W.rows_of(n)); w = [r['w'][I] for r in new[42:]]
        self.assertAlmostEqual(sum(w), 6.0, places=3); self.assertEqual({r['y'][I] for r in new[42:]}, {0})      # 0.8 may reach 3 : 1, the ratio of 0.5, not more
        self.assertEqual(new[:42], rows[:42]); self.assertEqual(json.load(open(self.p('r.json')))['classes']['IntegerOU']['safe_manifest']['rows_still_vulnerable_left_alone'], 1)
        self.go(ok=False, extra=dict(safe_manifest=dict(weight=0.87)))

    def test_graded_rows_and_dropped_clones(self):
        def files(g, d=()):
            with open(self.p('g'), 'w') as f: f.writelines(json.dumps(dict(row_id='r%d' % i, cls='Reentrancy', label=y)) + '\n' for i, y in g)
            open(self.p('d'), 'w').write('\n'.join(d)); return ['--graded', self.p('g'), '--drop-rows', self.p('d')]
        gw = dict(graded=dict(positive=0.78, negative=0.5)); new, rep = self.go(extra=gw, more=files([(0, '1'), (1, '0')], ['r2', 'r200'])); by = {r['row_id']: r for r in new}
        self.assertEqual([(by[k]['y'][RE], by[k]['w'][RE], by[k]['w_weak'][RE]) for k in ('r0', 'r1', 'r3')], [(1, 0.78, 0), (0, 0.5, 0), (0, 0, 0)])
        self.assertEqual(len(new), len(self.rows) - 2); self.assertNotIn('r200', by); self.assertEqual(rep['before']['weak_positive']['rows'], 39)
        for g, d in (([(200, '1')], []), ([(0, '1'), (0, '0')], []), ([(9999, '1')], []), ([], ['nope'])): self.go(ok=False, extra=gw, more=files(g, d))
        self.go(ok=False, more=files([(0, '1')]))

    def test_wrong_share_uses_the_rate_of_the_rule(self):
        _, rep = self.go(out=False, mode='off', right=0.1, rules=dict(RE_001=dict(mode='scale', k=48, n=50))); self.assertAlmostEqual(rep['after']['wrong_share_of_positive_weight'], 0.121 * 6 / (6 + 10 + 3.6 + 0.12 * 0), delta=0.002)
        _, rep = self.go(out=False, right=0.1, rules=dict(RE_001=dict(mode='scale'))); self.assertIsNone(rep['after']['wrong_share_of_positive_weight'])

    def test_shipped_options_are_unapproved_and_load(self):
        for f in ('WEAK_OPTION.json', 'WEAK_OPTION_PID.json', 'WEAK_OPTION_RULES.json'): self.assertIsNone(W.load_option(os.path.join(HERE, f))['approved_by'])

    def test_pid_balance(self):
        xs = [dict(y=y, raw=1.0, lam=0.3, conf=False, soft=True, tier='r', group='g', era='e', src_kind='s', ast_mode='a', pid=p) for y, p, n in ((1, 'A', 60), (0, 'A', 30), (1, 'B', 40), (0, 'B', 70)) for _ in range(n)]
        o = dict(mode='keep'); self.assertLess(W.auc(xs, W.plan(xs, o, 'match', True), 'pid'), W.auc(xs, W.plan(xs, o, 'match', False), 'pid') - 0.05)

    def test_pid_check(self):
        f = {('%d' % i, 'e'): dict(fired=int(i % 2), graded=set(), weak={i % 2}) for i in range(60)}; f.update({('g%d' % i, 'e'): dict(fired=i // 2 % 2, graded={i % 2}, weak=set()) for i in range(80)})
        r = W.pid_check(f); self.assertEqual((r['e/weak']['auc'], r['e/graded']['auc']), (1.0, 0.5)); self.assertEqual(W.pid_check({('a', 'e'): dict(fired=1, graded={1}, weak=set())})['e/graded']['auc'], 'too few')


if __name__ == '__main__': unittest.main(warnings='ignore')
