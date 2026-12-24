import unittest
from split_eval_train import split

R = [dict(family='f%d' % i, label=str(int(i % 3 == 0)), source='D2' if i % 2 else 'D1', era='new' if i % 5 else 'old') for i in range(151)]


class T(unittest.TestCase):
    def test_size_and_stable(self):
        a = split(R, 51); b = split(R[::-1], 51)
        self.assertEqual(sum(r['part'] == 'eval' for r in a), 51)
        self.assertEqual({r['family']: r['part'] for r in a}, {r['family']: r['part'] for r in b})

    def test_share_in_each_label(self):
        a = split(R, 51)
        for y in '01':
            v = [r for r in a if r['label'] == y]; self.assertLess(abs(sum(r['part'] == 'eval' for r in v) / len(v) - 51 / 151), 0.05)

    def test_refuses(self):
        for rows, n in ((R + R[:1], 51), (R, 0), (R, 151)):
            with self.assertRaises(SystemExit): split(rows, n)


if __name__ == '__main__': unittest.main()
