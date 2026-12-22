#!/usr/bin/env python3
"""Synthetic end-to-end tests of pick_by_class/release_weak_v2 (no project data, no solc, no GPU). Needs numpy, scipy, scikit-learn.
The fake v1 has the known defect: CallToUnknown positives are all enrich rows (no edges, no token_lines, merged punctuation)."""
import argparse, csv, gzip, hashlib, json, os, random, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pick_by_class', 'release_weak_v2'))
import build_release_weak_v2 as B, leak_check as L

CTU, REEN = L.CL10.index('CallToUnknown'), L.CL10.index('Reentrancy')
NEWF, OLDF = [4526, 4527, 4528, 4529, 4531], [5, 10, 6]


def row(i, c, y, enrich=False, src='corpus', group=None, **k):
    rng = random.Random('%s%s%s' % (i, c, src)); ids = [2] + rng.choices(range(200, 320), k=30) + (OLDF if enrich else NEWF) + [3]
    r = dict(row_id='r%s' % i, content_sha256='c%s' % i, file_name='f%s.sol' % i, group_id=group or 'g%s' % i, indices=ids, edges=None if enrich else [[1, 2, 'data']],
             token_lines=None if enrich else [1] * len(ids), line_order=None if enrich else [1, 2], slice_method='window', tokenization_source='enrich_integrate_v9' if enrich else 'anchor_slice',
             anchor=dict(line=1, vuln_type='CallToUnknown', cls=L.CL10[c]), fn=['f', 1, 3], y=[0] * 10, w=[0.0] * 10, eval=[0] * 10, tier=[''] * 10, join=[''] * 10, y_weak=[0] * 10, w_weak=[0.0] * 10,
             weak_tier=[''] * 10, prov={}, pragma_era='0.8', ast_mode='full', src_kind=src, family=None)
    r['y'][c] = y; r['w'][c] = 1.0; r.update(k); return r


def put(p, t):
    with open(p, 'w') as f: f.write(t)


def sol(i):
    return '// file %d\n\npragma solidity ^0.8.0;\ncontract C%d {\n  // note\n  function go%d(address a) public {\n    a.call("");\n  }\n  function other() public { }\n}\n' % (i, i, i)


class ReleaseWeakV2(unittest.TestCase):
    N = 150

    def setUp(self):
        self.t = tempfile.TemporaryDirectory(); t = self.t.name; self.p = lambda *x: os.path.join(t, *x)
        for d in ('v1', 'src', 'staged', 'run/slices', 'run/hints/_slice_text'): os.makedirs(self.p(d))
        tr = [row(i, CTU, 0, group='n%d' % i) for i in range(self.N)] + [row(1000 + i, REEN, i % 2) for i in range(self.N)]
        for i in range(self.N):                                    # enrich spans index the normalized text (blank lines and comments gone)
            s = sol(i); put(self.p('src', 'e%d.sol' % i), s); nt = B.normalize(s)
            ln = next(k for k, x in enumerate(nt.split('\n'), 1) if 'function go' in x)
            tr.append(row(5000 + i, CTU, 1, enrich=True, src='ctu_aec', file_name='e%d.sol' % i, content_sha256=B.sha256t(nt), fn=['go%d' % i, ln, ln + 2], prov={'CallToUnknown': ['judge:x']}))
        tr.append(row(9000, CTU, 1, enrich=True, src='mut_v5_ct'))
        tr.append(row(9001, CTU, 1, enrich=True, src='topup_x', file_name='gone.sol'))
        self.val = [row(7000 + i, REEN, i % 2) for i in range(20)]
        B.write_gz(self.p('v1', 'train.jsonl.gz'), tr); B.write_gz(self.p('v1', 'val.jsonl.gz'), self.val)

    def tearDown(self): self.t.cleanup()

    def plan(self, pilot=0):
        return B.plan(argparse.Namespace(v1=self.p('v1'), work=self.p('w'), sources=[self.p('src')], source_map=None, map_root='.', pilot_per_class=pilot))

    def fake_run(self, ids=None, break_file=None, shift=True):
        """stands in for the corpus pipeline: staged file with shifted lines, CSV, hints and slice records"""
        out = []
        for l in L.rows_of(self.p('w', 'regen_labels.jsonl.gz')):
            fn = l['staged_name']; s = B.read_text(self.p('w', 'src', fn)); s = '\n\n' + s if shift else s; put(self.p('staged', fn), s)
            ls = s.split('\n'); a = next(k for k, x in enumerate(ls, 1) if 'function go' in x); o = next(k for k, x in enumerate(ls, 1) if 'function other' in x)
            put(self.p('run/hints', fn + '.json'), json.dumps(dict(injected=[[l['fn'][0], a, a + 2], ['other', o, o]], ast_mode='full'))); recs = []
            for vt, al in (('FunctionEntry', a), ('CallToUnknown', a + 1), ('Reentrancy', a + 1), ('FunctionEntry', o)):
                tok = (ids or (lambda *_: None))(l, vt, al) or [2, 4550] + random.Random(fn + vt + str(al)).choices(range(200, 320), k=30) + NEWF + [3]
                recs.append(dict(anchor_line=al, vuln_type=vt, edges=[] if fn == break_file else [[a, a + 1, 'data']], token_lines=[al] * len(tok), line_order=[a, a + 1]))
                out.append(dict(file_name=fn, indices=','.join(map(str, tok)), anchor_vuln_type=vt, anchor_line=al, anchor_pattern_id='p', anchor_tier='N', slice_lines='%d,%d' % (a, a + 1), slice_method='window', tokenization_source='anchor_slice'))
            put(self.p('run/hints/_slice_text', hashlib.sha1(B.blank_comments(s).encode()).hexdigest() + '.json'), json.dumps(dict(slices=recs)))
        with open(self.p('run/slices/integrated_dataset_SLICED.csv'), 'w', newline='') as f:
            w = csv.DictWriter(f, list(out[0])); w.writeheader(); w.writerows(out)

    def assemble(self):
        m = B.assemble(argparse.Namespace(v1=self.p('v1'), work=self.p('w'), run=self.p('run'), staged=self.p('staged'), out=self.p('v2')))
        return m, list(L.rows_of(self.p('v2', 'train.jsonl.gz')))

    def test_v1_fails_and_v2_passes_construction(self):
        r1 = L.run(self.p('v1')); d1 = r1['classes']['CallToUnknown']
        self.assertEqual(r1['verdict'], 'FAIL'); self.assertGreater(d1['construction']['auc'], 0.95); self.assertEqual(d1['construction']['verdict'], 'FAIL')
        self.assertEqual(r1['classes']['Reentrancy']['construction']['auc'], 0.5)
        pl = self.plan(); self.assertEqual((pl['files_to_run'], pl['stats']['mutant_rows_dropped']), (self.N, 1))
        self.assertEqual(pl['labels_lost_before_run'], {'CallToUnknown|pos|no_source': 1})
        self.fake_run(); m, rows = self.assemble(); new = [r for r in rows if r.get('v2_origin') == 'regen']
        self.assertEqual(m['labels_moved'], {'CallToUnknown|pos': self.N}); self.assertEqual(m['labels_lost'], {})
        self.assertEqual({r['anchor']['vuln_type'] for r in new}, {'FunctionEntry', 'CallToUnknown'}); self.assertEqual(len(new), 2 * self.N)   # not other(), not the Reentrancy slice
        self.assertFalse(any(4550 in r['indices'] for r in new)); self.assertTrue(all(len(r['indices']) == len(r['token_lines']) for r in new))
        r2 = L.run(self.p('v2')); d2 = r2['classes']['CallToUnknown']
        self.assertEqual(r2['invariants_verdict'], 'PASS'); self.assertEqual((d2['construction']['auc'], d2['construction']['verdict']), (0.5, 'PASS'))
        # the second leak (only positives come from ctu_aec) survives the rebuild and must still stop the release
        self.assertEqual(d2['one_sided']['share_of_positive_weight'], 1.0); self.assertEqual(r2['verdict'], 'FAIL')
        self.assertEqual(B.sha256f(self.p('v1', 'val.jsonl.gz')), B.sha256f(self.p('v2', 'val.jsonl.gz')))

    def test_partial_leak_is_caught(self):
        rows = [row(i, CTU, i % 2, group='q%d' % i) for i in range(600)]
        for i, r in enumerate(rows):
            if i % 2 and i % 10 < 5: r['ast_mode'] = 'parse_only'
        os.makedirs(self.p('x')); B.write_gz(self.p('x', 'train.jsonl.gz'), rows); d = L.run(self.p('x'))['classes']['CallToUnknown']['construction']
        self.assertEqual(d['verdict'], 'FAIL'); self.assertGreater(d['auc'], 0.65)

    def test_member_call_is_content_not_construction(self):
        rows = [row(i, CTU, i % 2, group='q%d' % i) for i in range(600)]
        for i, r in enumerate(rows):
            if i % 2: r['indices'].append(4530); r['token_lines'].append(1)      # '.' only in positives
        os.makedirs(self.p('x')); B.write_gz(self.p('x', 'train.jsonl.gz'), rows)
        self.assertEqual(L.run(self.p('x'))['classes']['CallToUnknown']['construction']['auc'], 0.5)

    def test_attribution_and_what_a_rebuild_cannot_fix(self):
        rows = [row(i, CTU, i % 2, group='q%d' % i, ast_mode='parse_only' if i % 2 and i % 4 == 1 else 'full') for i in range(600)]
        rows += [row(2000 + i, CTU, 1, enrich=True, src='ctu_aec', ast_mode='full') for i in range(300)] + [row(9000, CTU, 1, enrich=True, src='mut_v5_ct')]
        os.makedirs(self.p('x')); B.write_gz(self.p('x', 'train.jsonl.gz'), rows); r = L.run(self.p('x')); d = r['classes']['CallToUnknown']
        self.assertGreater(d['by_feature']['edges'], 0.7); self.assertAlmostEqual(d['without_enrich']['auc'], 0.75, delta=0.03); self.assertEqual(d['without_enrich']['n_pos'], 300)
        self.assertEqual(r['enrich_and_mutant_rows']['mut_v5_ct [mutant]'], {'rows': 1, 'CallToUnknown|pos': 1})

    def test_pilot_takes_a_fixed_small_part(self):
        self.assertEqual(self.plan(pilot=5)['stats']['PILOT_rows'], 5); a = sorted(os.listdir(self.p('w', 'src')))
        self.plan(pilot=5); self.assertEqual(a, sorted(os.listdir(self.p('w', 'src'))))

    def test_rows_rebuilt_by_another_builder_are_not_enrich(self):
        self.assertFalse(L.is_enrich(row(1, CTU, 1, src='ctu_aec'))); self.assertTrue(L.is_enrich(row(1, CTU, 1, src='ctu_aec', edges=None)))
        self.assertTrue(L.is_enrich(row(1, CTU, 1, enrich=True)))

    def test_mixed_source_can_still_give_the_label_away(self):
        rows = [row(i, CTU, 0) for i in range(900)] + [row(5000 + i, CTU, i % 2, src='ctu_aec') for i in range(200)]
        os.makedirs(self.p('x')); B.write_gz(self.p('x', 'train.jsonl.gz'), rows); B.write_gz(self.p('x', 'val.jsonl.gz'), [row(9000, CTU, 0)])
        d = L.run(self.p('x'))['classes']['CallToUnknown']
        self.assertEqual((d['construction']['auc'], d['one_sided']['share_of_positive_weight']), (0.5, 0.0)); self.assertGreater(d['source_only']['auc'], 0.9)
        self.assertEqual(d['labelled_rows'], {'train': {'pos': 100, 'neg': 1000}, 'val': {'pos': 0, 'neg': 1}})

    def test_few_groups_is_not_a_pass(self):
        rows = [row(i, CTU, i % 2, group='q%d' % (i % 6), ast_mode=random.Random(i).choice(['full', 'parse_only'])) for i in range(60)]
        os.makedirs(self.p('x')); B.write_gz(self.p('x', 'train.jsonl.gz'), rows)
        self.assertNotEqual(L.run(self.p('x'))['classes']['CallToUnknown']['construction']['verdict'], 'PASS')

    def test_edgeless_slices_lose_the_label_instead_of_falling_back(self):
        self.plan(); f = next(iter(L.rows_of(self.p('w', 'regen_labels.jsonl.gz'))))['staged_name']; self.fake_run(break_file=f); m, rows = self.assemble()
        self.assertEqual(m['labels_lost'], {'CallToUnknown|pos|no_slice': 1}); self.assertEqual(m['stats']['slice_without_edges_dropped'], 4)
        self.assertFalse(any(L.is_enrich(r) for r in rows))

    def test_val_sequence_and_f4(self):
        self.plan(); c0 = next(r for r in L.rows_of(self.p('v1', 'train.jsonl.gz')) if r['group_id'] == 'n0')['indices']; first = {}
        def ids(l, vt, al):
            first.setdefault('a', l['staged_name']); first.setdefault('b', l['staged_name'] if l['staged_name'] != first['a'] else None)
            if first['b'] is None and l['staged_name'] != first['a']: first['b'] = l['staged_name']
            if l['staged_name'] == first['a']: return self.val[0]['indices']
            if l['staged_name'] == first['b'] and vt == 'CallToUnknown': return c0
        self.fake_run(ids=ids); m, rows = self.assemble()
        self.assertEqual(m['labels_lost'], {'CallToUnknown|pos|sequence_in_val': 1}); self.assertEqual(m['stats']['regen_merged_into_corpus_row'], 1)
        r = next(r for r in rows if r['group_id'] == 'n0'); self.assertEqual((r['y'][CTU], r['w'][CTU], r['owasp_y'][2]), (1, 1.0, 1))
        self.assertEqual(L.run(self.p('v2'))['invariants']['token_seqs_shared_train_val'], 0)

    def test_overloaded_changed_function_is_lost(self):
        lab = dict(fn=['f', 1, 1], fn_hash='nope'); self.assertEqual(B.locate(lab, [('f', 1, 1), ('f', 2, 2)], ['a', 'b']), (None, 'fn_overloaded_and_changed'))
        self.assertEqual(B.locate(lab, [('f', 1, 1)], ['a']), (('f', 1, 1), 'name')); self.assertEqual(B.locate(lab, [], ['a']), (None, 'fn_missing'))


if __name__ == '__main__': unittest.main()
