"""python3 -I test_approve_race_v13.py [--solc-dir DIR]   (the EVM part runs only with --solc-dir)"""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from approve_race_v13 import detect

SOLC_DIR = None
F = 'function approve(address _spender, uint256 _value) %s { %s }'
SET = 'allowed[msg.sender][_spender] = _value; '
CASES = [  # name, header, body, rule fires, what the EVM shows
    ('plain', 'public returns (bool)', SET + 'return true;', True, 'RACE'),
    ('guard value == 0 || allowance == 0', 'public returns (bool)', 'require(_value == 0 || allowed[msg.sender][_spender] == 0); ' + SET + 'return true;', False, 'GUARDED'),
    ('guard if both != 0 revert', 'public returns (bool)', 'if (_value != 0 && allowed[msg.sender][_spender] != 0) revert(); ' + SET + 'return true;', False, 'GUARDED'),
    ('guard !(both != 0)', 'public returns (bool)', 'require(!((_value != 0) && (allowed[msg.sender][_spender] != 0))); ' + SET + 'return true;', False, 'GUARDED'),
    ('guard returns false', 'public returns (bool)', 'if (_value != 0 && allowed[msg.sender][_spender] != 0) return false; ' + SET + 'return true;', False, 'GUARDED'),
    ('guard allowance == 0 only', 'public returns (bool)', 'require(allowed[msg.sender][_spender] == 0); ' + SET + 'return true;', False, 'GUARDED'),
    ('adds to the allowance', 'public returns (bool)', 'allowed[msg.sender][_spender] += _value; return true;', False, 'OTHER'),
    ('paused at first', 'public returns (bool)', 'require(open); ' + SET + 'return true;', True, 'INCONCLUSIVE'),
]
TOKEN = 'pragma solidity 0.4.24;\ncontract T { bool open; mapping(address => mapping(address => uint256)) allowed;\n%s\nfunction allowance(address o, address s) public view returns (uint256) { return allowed[o][s]; } }'


class Rule(unittest.TestCase):
    def test_cases(self):
        for name, head, body, fires, _ in CASES:
            with self.subTest(name): self.assertEqual(detect(F % (head, body)), fires)

    def test_parent_or_other_contract_decides(self):
        self.assertFalse(detect(F % ('public returns (bool)', 'return super.approve(_spender, _value);')))
        self.assertFalse(detect(F % ('public', 'if (deprecated) { return U(up).approveByLegacy(msg.sender, _spender, _value); } ' + SET)))

    def test_internal_approve_and_erc721(self):
        self.assertTrue(detect(F % ('public virtual override returns (bool)', '_approve(_msgSender(), _spender, _value); return true;')))
        self.assertFalse(detect('function approve(address to, uint256 tokenId) public { address owner = ownerOf(tokenId); _approve(to, tokenId); }'))
        self.assertFalse(detect(F % ('internal', SET)))


class Evm(unittest.TestCase):
    def test_cases(self):
        if not SOLC_DIR: self.skipTest('no --solc-dir')
        from packaging.version import Version
        from approve_race_exec import check
        with tempfile.TemporaryDirectory() as d:
            for name, head, body, _, seen in CASES:
                p = os.path.join(d, 't.sol'); open(p, 'w').write(TOKEN % (F % (head, body)))
                r = check((dict(path=p, line=3), SOLC_DIR, [Version('0.4.24')]))
                with self.subTest(name): self.assertEqual((r['res'], r.get('via')), (seen, 'own'), r)


if __name__ == '__main__':
    if '--solc-dir' in sys.argv:
        i = sys.argv.index('--solc-dir'); SOLC_DIR = sys.argv[i + 1]; del sys.argv[i:i + 2]
    unittest.main()
