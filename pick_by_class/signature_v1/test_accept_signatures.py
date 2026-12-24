"""Synthetic tests: python3 test_accept_signatures.py. With PIPELINE_DIR=<folder holding learned_signature_v1, such as the repository root> also runs end to end."""
import hashlib, json, os, random, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import accept_signatures as A

fires = lambda r: 'C:x' in r['features']


def rows(n, p, clones=1, source=lambda i: 'ab'[i % 2], weak=lambda i: 0, seed=0, fold=3):
    R = random.Random(seed); out = []
    for i in range(n):
        y = int(R.random() < p)
        out += [dict(id='%d-%d' % (i, j), class_id='TOD', label=y, split='train', fold=fold, family='f%d-%d' % (fold, i), features=['C:x', 'R:OLD'],
                     label_tier='gold', label_source=source(i), weak_label=weak(i)) for j in range(clones)]
    return out + [dict(id='n%d' % i, class_id='TOD', label=0, split='train', fold=fold, family='n%d-%d' % (fold, i), features=['C:y'], label_tier='gold',
                       label_source='ab'[i % 2], weak_label=0) for i in range(10)]


class T(unittest.TestCase):
    def one(self, rs, **k): return A.gate(rs, [('s', 'TOD', fires)], **k)[0]

    def test_bound(self):
        self.assertAlmostEqual(0.05 ** (1 / 149), A.lower_bound(149, 149), 6); self.assertGreater(A.lower_bound(149, 149), 0.98)
        self.assertGreater(A.lower_bound(311, 313), 0.98); self.assertLess(A.lower_bound(310, 312), 0.98); self.assertEqual(0, A.lower_bound(0, 9))

    def test_good_signature(self):
        r = self.one(rows(40, 1)); self.assertTrue(r['accept'], r); self.assertEqual(round(r['lower_bound'], 3), r['weight'])

    def test_clones_are_one_vote(self): self.assertFalse(self.one(rows(8, 1, clones=20))['accept'])
    def test_wrong(self): self.assertFalse(self.one(rows(200, .7))['accept'])
    def test_repeats_rules(self): self.assertIn('repeats', ' '.join(self.one(rows(40, 1, weak=lambda i: 1))['why']))
    def test_rows_picked_by_a_rule(self):
        hits = rows(300, 1, weak=lambda i: 1); others = [dict(r, family='o' + r['family']) for r in rows(60, .5, seed=1)]
        self.assertIn('where no current rule fires', ' '.join(self.one(hits + others)['why']))

    def test_one_sided_source(self): self.assertIn('without negatives', ' '.join(self.one(rows(40, 1, source=lambda i: 'abz'[i % 3]))['why']))
    def test_trainer_folds_do_not_count(self): self.assertEqual(0, self.one(rows(40, 1, fold=2))['families'])

    def test_prepare(self):
        k = A.prepare(rows(2, 1) + [dict(label_tier='rule', features=[])], {'gold'})
        self.assertEqual(12, len(k)); self.assertEqual(['C:x'], k[0]['features'])

    @unittest.skipUnless(os.environ.get('PIPELINE_DIR'), 'PIPELINE_DIR not set')
    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            p = lambda x: os.path.join(d, x); env = dict(os.environ, PYTHONPATH=os.pathsep.join([HERE, os.environ['PIPELINE_DIR']]))
            A.write(p('rows.jsonl.gz'), [dict(r, id='%s-%d' % (r['id'], f), content_sha256=hashlib.sha256(('%s-%d' % (r['id'], f)).encode()).hexdigest()) for f in range(5) for r in rows(60, 1, fold=f)])
            with open(p('reg.json'), 'w') as f: json.dump({'version': 'protected-registry-v1', 'registry_id': 't', 'identities': {'family': ['zz']}, 'sources': []}, f)
            run = lambda *a: subprocess.run([sys.executable, '-m', *a], env=env, cwd=d, check=True, capture_output=True, text=True).stdout
            run('accept_signatures', 'prepare', '--rows', p('rows.jsonl.gz'), '--tiers', 'gold', '--out', p('clean.jsonl.gz'))
            run('learned_signature_v1.trainer', '--input', p('clean.jsonl.gz'), '--protected-registry', p('reg.json'), '--output', p('bank.json'), '--report', p('rep.json'))
            self.assertIn('1 of 1 accepted', run('accept_signatures', 'gate', '--rows', p('clean.jsonl.gz'), '--bank', p('bank.json'), '--out', p('gate.json')))


if __name__ == '__main__': unittest.main()
