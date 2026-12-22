"""End-to-end test of measure_ur.py on a made-up data tree (no project data).
  SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v13/test_measure_ur.py"""
import gzip
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ur_typed as U

TOKENS = '''pragma solidity ^0.8.0;
interface Token { function transfer(address a, uint v) external returns (bool); }
interface VoidToken { function transfer(address a, uint v) external; }
'''
FLAT = TOKENS + '''contract C {
    Token token; VoidToken voidToken;
    function bare(address a, uint v) external { token.transfer(a, v); }
    function silent(address a, uint v) external { voidToken.transfer(a, v); }
    function guarded(address a, uint v) external {
        if (v > 0)
            token.transfer(a, v);
    }
}
'''
USER = '''pragma solidity ^0.8.0;
import "@lib/Tokens.sol";
contract D { Token token; function pay(address a, uint v) external { token.transfer(a, v); } }
'''


def write(path, text):
    with open(path, 'w') as f:
        f.write(text)


@unittest.skipUnless(any(v[:2] == (0, 8) for v in U.installed()), 'no solc 0.8 in ' + U.SOLC_DIR)
class Measure(unittest.TestCase):
    def test_counts(self):
        with tempfile.TemporaryDirectory() as d:
            files = os.path.join(d, 'external_benchmarks/zellic_d2/files')
            lab = os.path.join(d, 'pick_by_class/agent_labels_v1/out')
            for p in ('aa', 'bb', 'cc'): os.makedirs(os.path.join(files, p))
            for p in ('wave3', 'v7/kit', 'v8/kit'): os.makedirs(os.path.join(lab, p))
            write(os.path.join(files, 'aa/main.sol'), FLAT)
            unit = {'sources': {'src/D.sol': {'content': USER}, 'lib/Tokens.sol': {'content': TOKENS}}, 'settings': {'remappings': ['@lib/=lib/']}}
            write(os.path.join(files, 'bb/contract.json'), json.dumps({'SourceCode': '{' + json.dumps(unit) + '}'}))
            write(os.path.join(files, 'cc/main.sol'), FLAT.replace('Token token;', 'Token token; Missing m;'))
            with gzip.open(os.path.join(lab, 'wave3/labels_agent_v1.jsonl.gz'), 'wt') as f:
                f.write(json.dumps(dict(row='d2:bb|contract.json#0:pay:3', cls='UnusedReturn', label='VULN', stratum='s')) + '\n')
            head = 'item\trow_id\tclass\tstratum\n'
            write(os.path.join(lab, 'v7/kit/KEY_local_do_not_share.tsv'), head)
            rows = [('1', 'aa|main.sol#0:bare:6', 'VULN'), ('2', 'aa|main.sol#0:silent:7', 'SAFE'), ('3', 'aa|main.sol#0:guarded:8', 'VULN'),
                    ('4', 'cc|main.sol#0:bare:6', 'VULN'), ('5', 'gone|main.sol#0:bare:6', 'VULN')]
            write(os.path.join(lab, 'v8/kit/KEY_local_do_not_share.tsv'), head + ''.join('%s\td2r:%s\tUnusedReturn\ts\n' % r[:2] for r in rows))
            for n in (1, 2):
                write(os.path.join(lab, 'v8/kit/answers_rater%d.tsv' % n), 'item\tverdict\n' + ''.join('%s\t%s\n' % (r[0], r[2]) for r in rows))
            code = 'import sys; sys.path.insert(0, %r); import measure_ur as M; M.HERE = %r; M.main()' % (HERE, d)
            r = subprocess.run([sys.executable, '-I', '-c', code, '--data', d, '--solc-dir', U.SOLC_DIR, '--jobs', '2', '--show'], capture_output=True, text=True)
            self.assertEqual(0, r.returncode, r.stderr)
            self.assertIn('## DROPPED | v8 | SAFE', r.stdout)
            self.assertIn('.transfer is function (address,uint256) external\n', r.stdout)
            self.assertIn('## NOT COMPILED | v8 | VULN', r.stdout)
            with open(os.path.join(d, 'out/ur_v13_summary.json')) as f: s = json.load(f)
        self.assertEqual(1, s['wave3 (design)']['v13_VULN'])                 # import resolved through the remapping
        v8 = s['v8']
        self.assertEqual((2, 1), (v8['v12_VULN'], v8['v12_SAFE']))           # v12 also fires on the contract that does not compile
        self.assertEqual((2, 0), (v8['v13_VULN'], v8['v13_SAFE']))
        self.assertEqual((0, 1, 1), (v8['dropped_VULN'], v8['dropped_SAFE'], v8['added_VULN']))
        self.assertEqual(1, v8['unusable'])


if __name__ == '__main__':
    unittest.main()
