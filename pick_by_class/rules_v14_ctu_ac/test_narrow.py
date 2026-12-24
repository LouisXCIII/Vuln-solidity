"""Tests for narrow.py: it gives exactly the kept shapes, and the other files are unchanged by it.
  SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_ctu_ac/test_narrow.py"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ac_more
import ac_v16
import ctu_ac
import narrow as W
import test_ac_v16 as V
import test_ctu_ac as T


@unittest.skipIf(not [v for v in T.installed() if v[:2] == (0, 8)], 'no solc 0.8')
class Narrow(unittest.TestCase):
    def test_same_as_the_full_rules_on_the_kept_shapes(self):
        srcs = ['pragma solidity ^0.8.0;' + T.TOKEN % body for body, _ in T.CASES.values()] + [V.SRC % body for body, _ in V.CASES.values()]
        hits = 0
        for src in srcs:
            got, why = W.analyze({'t.sol': src})
            self.assertIsNotNone(got, why)
            full = [f['pid'] for m in (ctu_ac, ac_more, ac_v16) for f in m.analyze({'t.sol': src})[0]['t.sol']]
            self.assertEqual(sorted(p for p in full if p in W.PIDS), sorted(f['pid'] for f in got['t.sol']))
            hits += len(got['t.sol'])
        self.assertGreater(hits, 10)

    def test_flag(self):
        facts = W.analyze({'t.sol': V.SRC % V.CASES['eth_to'][0]})[0]['t.sol']
        self.assertEqual([], W.detect(facts, 1, 99))
        self.assertEqual(['ACC_V16_ETH_OUT'], W.detect(facts, 1, 99, on=True))

    def test_pids_exist(self):
        self.assertLessEqual(set(W.PIDS), set(ctu_ac.CLASS) | set(ac_more.CLASS) | set(ac_v16.CLASS))


if __name__ == '__main__':
    unittest.main()
