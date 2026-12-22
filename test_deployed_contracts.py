import json, gzip, os, tempfile, unittest

from learned_signature_v2.oracle.deployed import one_file, write


class OneFile(unittest.TestCase):
    def test_lines_are_kept_when_the_order_is_fine(self):
        text = '// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\npragma abicoder v2;\nimport {\n A } from "./A.sol";\npragma abicoder v2;\ncontract A {}\ncontract B is A { string s = "}"; }\n'
        out = one_file(text)
        self.assertEqual(len(out), len(text)); self.assertEqual(out.split('\n')[6:], text.split('\n')[6:])
        self.assertNotIn('import', out); self.assertNotIn('SPDX', out); self.assertEqual(out.count('abicoder'), 1)

    def test_bases_come_first(self):
        out = one_file('pragma solidity ^0.8.0;\ncontract C is B(1), I { uint x; }\nstruct S { uint a; }\ncontract B is A { constructor(uint) {} }\ninterface I {}\ncontract A {}\n')
        at = [out.index(x) for x in ('contract A', 'contract B', 'contract C')]
        self.assertEqual(at, sorted(at)); self.assertLess(out.index('interface I'), at[2]); self.assertIn('struct S { uint a; }', out)

    def test_write(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(write([('00/%d.sol' % i, 'contract C%d {}' % i) for i in range(51)], d), 51)
            todo = json.load(open(os.path.join(d, 'todo.json'))); self.assertEqual(len({t['pkg'] for t in todo}), 2)
            self.assertIn(todo[50]['path'], json.load(gzip.open(todo[50]['pkg']))['sol'])


if __name__ == '__main__': unittest.main()
