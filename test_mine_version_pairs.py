import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'learned_signature_v2', 'oracle'))
from mine_version_pairs import functions, protections

C = 'contract C { address a; uint n; %s }'
def pair(old, new):
    x, y = functions(C % old), functions(C % new)
    return [p[:2] for p in protections(x['C', 'f', 1], y['C', 'f', 1])]


class Pairs(unittest.TestCase):
    SET = 'function f(address x) external %s { %s a = x; n = n + 1; emit Changed(x, n); }'
    PAY = 'function f(address x) external %s { uint v = n; n = 0; token.transfer(x, v); emit Paid(x, v); }'

    def test_guard_added(self):
        self.assertEqual(pair(self.SET % ('', ''), self.SET % ('onlyOwner', '')), [('AccessControl', 'modifier_added')])
        self.assertEqual(pair(self.SET % ('', ''), self.SET % ('', 'require(msg.sender == boss);')), [('AccessControl', 'check_added')])

    def test_guard_only_moved(self):
        self.assertEqual(pair(self.SET % ('', 'require(msg.sender == boss);'), self.SET % ('onlyOwner', '')), [])
        self.assertEqual(pair(self.SET % ('', '_checkOwner();'), self.SET % ('onlyOwner', '')), [])

    def test_lock_and_wrapper(self):
        self.assertEqual(pair(self.PAY % '', self.PAY % 'nonReentrant'), [('Reentrancy', 'lock_added')])
        self.assertEqual(pair(self.PAY % 'lock', self.PAY % 'nonReentrant'), [])
        self.assertEqual(pair(self.PAY % '', (self.PAY % '').replace('transfer', 'safeTransfer')), [('UnusedReturn', 'safe_wrapper')])

    def test_comments_and_strings_do_not_count(self):
        self.assertEqual(list(functions('contract C { /* function g() {} */ function f() public { x = "}"; } }')), [('C', 'f', 0)])


if __name__ == '__main__': unittest.main()
