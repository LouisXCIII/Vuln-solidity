import json, random, tempfile, unittest
from pathlib import Path

from learned_signature_v1.schema import ProtectedRegistry
from learned_signature_v1.trainer import train_bank
from learned_signature_v2.trainer import Table, families_needed, fires, lower_bound, simplify, train


def registry():
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / 'r.json'
        p.write_text(json.dumps(dict(version='protected-registry-v1', registry_id='t', identities=dict(family=['held-out']))))
        return ProtectedRegistry.load(p)


def rows(seed, families, label, cls='Reentrancy'):
    """C:sink and C:guard at random, 24 atoms of noise; label(rng, sink, guard)."""
    R, out = random.Random(seed), []
    for f in range(families):
        for j in range(R.choice((1, 1, 2))):
            sink, guard = R.random() < .5, R.random() < .5
            feats = ['C:n%d' % k for k in range(24) if R.random() < .3] + ['C:sink'] * sink + ['C:guard'] * guard
            out.append(dict(id='%d-%d' % (f, j), class_id=cls, label=int(label(R, sink, guard)), split='train', fold=f % 5, family='f%d' % f, features=feats, content_sha256='%d.%d' % (f, j)))
    return out


MISSING_GUARD = lambda R, sink, guard: sink and not guard


class TrainerV2(unittest.TestCase):
    def test_bound(self):
        self.assertEqual([families_needed(.8, .05 / k) for k in (1, 5)], [14, 21])
        self.assertAlmostEqual(lower_bound(14, 14, .05), .05 ** (1 / 14))
        self.assertAlmostEqual(lower_bound(45, 47, .05), 0.872, 3)                       # the figure in rules_v14/README.md

    def test_learns_a_missing_guard_that_v1_cannot(self):
        data = rows(1, 600, MISSING_GUARD)
        bank, _ = train(data, registry())
        self.assertIn((['C:sink'], ['C:guard']), [(s['all'], s['none']) for s in bank])
        self.assertTrue(all(0.8 <= s['weight'] <= 0.94 for s in bank))
        self.assertEqual(train_bank(data, 'a' * 64, registry())[0].signatures, ())
        s = next(s for s in bank if s['all'] == ['C:sink'])
        self.assertTrue(fires(s, ['C:sink', 'C:x'])); self.assertFalse(fires(s, ['C:sink', 'C:guard']))

    def test_condition_without_evidence_is_dropped(self):
        row = lambda i, label, *feats: dict(id=str(i), class_id='Reentrancy', label=label, split='train', fold=0, family='f%d' % i, features=feats, content_sha256=str(i))
        data = [row(i, 1, 'C:sink') for i in range(20)] + [row(20 + i, 1, 'C:sink', 'C:chance') for i in range(3)] + [row(30, 0, 'C:sink', 'C:chance')] + [
            row(40 + i, 0, 'C:sink', 'C:guard') for i in range(3)]
        names = ['C:sink', 'C:chance', 'C:guard']; conj, D = ((0, True), (1, False), (2, False)), Table(data, names)
        self.assertEqual(simplify([D], conj, .8), conj)                                      # 3 right of 4 kept out by C:chance: not enough to drop it
        fixed = [row(50, 1, 'C:sink', 'C:chance'), row(51, 0, 'C:sink', 'C:guard')]          # a function before its fix, and after
        self.assertEqual(simplify([D, Table(fixed, names)], conj, .8), ((0, True), (2, False)))

    def test_pairs_of_calibration_folds_are_not_used(self):
        data = rows(1, 600, MISSING_GUARD); pair = lambda f: dict(data[0], id='p%d' % f, family='p%d' % f, fold=f)
        self.assertEqual([train(data, registry(), pairs=[pair(f)])[1]['parameters']['pair_rows'] for f in range(5)], [1, 1, 0, 0, 0])

    def test_undecided_rows_correct_the_search(self):
        """The runner gives no label where a helper checks the caller. Only the undecided rows show that `sink without guard` is not enough."""
        data = rows(1, 600, MISSING_GUARD); alert = lambda bank, *f: any(fires(s, f) for s in bank)
        blind = lambda *f, folds=range(5): [dict(r, id='u' + r['id'], label=None, family='u' + r['family'], features=list(f), content_sha256='u' + r['content_sha256'])
                                            for r in data if r['label'] == 1 and r['fold'] in folds]
        self.assertTrue(alert(train(data, registry())[0], 'C:sink', 'C:helper'))
        self.assertFalse(alert(train(data, registry(), undecided=blind('C:sink', 'C:helper'))[0], 'C:sink', 'C:helper'))
        bank, rep = train(data, registry(), undecided=blind('C:sink', folds=(2, 3, 4)) + [dict(r, id='v' + r['id'], family='v' + r['family'], content_sha256='v' + r['content_sha256'])
                                                                                       for r in blind('C:sink', folds=(2, 3, 4))])
        self.assertFalse(alert(bank, 'C:sink'))                                              # most alerts undecided: the bound speaks for the smaller part
        self.assertTrue(any(t['calibrated'] and not t['accepted'] for t in rep['classes']['Reentrancy']['tested']))

    def test_noise_is_not_accepted(self):
        for seed in range(5):
            self.assertEqual(train(rows(seed, 300, lambda R, s, g: R.random() < .7), registry())[0], [])

    def test_signature_must_beat_its_class(self):
        self.assertEqual(train(rows(3, 500, lambda R, s, g: True), registry())[0], [])      # every row positive: nothing to learn

    def test_audit_folds_can_only_reject(self):
        split, data = dict(calibration=(2,), audit=(3, 4)), rows(1, 600, MISSING_GUARD)
        flipped = [dict(r, label=1 - r['label']) if r['fold'] in (3, 4) else r for r in data]
        a, b = train(data, registry(), **split)[1], train(flipped, registry(), **split)
        pick = lambda rep: [(t['all'], t['none'], t['calibration']) for t in rep['classes']['Reentrancy']['tested']]
        self.assertEqual(pick(a), pick(b[1])); self.assertEqual(b[0], [])

    def test_protected_and_unidentified_rows_are_left_out(self):
        data = rows(1, 50, MISSING_GUARD)
        held = [dict(data[0], id='h', family='held-out', fold=0), dict({k: v for k, v in data[0].items() if k != 'content_sha256'}, id='u')]
        self.assertEqual(train(data + held, registry())[1]['usable_rows'], len(data))


if __name__ == '__main__': unittest.main()
