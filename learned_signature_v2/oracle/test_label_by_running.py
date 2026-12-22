"""Known answers for the labelling. EXEC_DIR, SOLC_JS_DIR, SOLC_WRAPPER as the options of label_by_running.py."""
import os, sys, unittest

sys.path[:0] = [os.environ['EXEC_DIR'], os.path.dirname(os.path.abspath(__file__))]
import label_by_running as L, unused_return_exec as X, approve_race_exec as R

HEAD = '''pragma solidity ^0.8.0;
interface IERC20 { function transfer(address a, uint256 b) external returns (bool); function balanceOf(address a) external view returns (uint256); }
interface IR { function onERC721Received(address a, address b, uint256 c, bytes calldata d) external returns (bytes4); }
'''
CASES = {
    ('Reentrancy', 1): ['''contract T { mapping(address => uint) b; function f() public { uint a = b[msg.sender]; (bool ok,) = msg.sender.call{value: a}(""); require(ok); b[msg.sender] = 0; } }''',
                        '''contract T { mapping(address => uint) b; function f(uint a) public { require(b[msg.sender] >= a); (bool ok,) = msg.sender.call{value: a}(""); require(ok); unchecked { b[msg.sender] -= a; } } }''',
                        '''contract T { IERC20 t; mapping(address => uint) b; function f() public { uint a = b[msg.sender]; t.transfer(msg.sender, a); b[msg.sender] = 0; } }'''],
    ('Reentrancy', 0): ['''contract T { uint l; modifier lock() { require(l != 2); l = 2; _; l = 1; } function f() public payable lock { (bool ok,) = msg.sender.call(""); require(ok); } }''',        # the refused entry is not paid for
                        '''contract T { mapping(address => uint) b; function f() public { uint a = b[msg.sender]; b[msg.sender] = 0; (bool ok,) = msg.sender.call{value: a}(""); require(ok); } }''',
                        '''contract T { uint l; mapping(address => uint) b; modifier lock() { require(l != 2); l = 2; _; l = 1; } function f() public lock { uint a = b[msg.sender]; (bool ok,) = msg.sender.call{value: a}(""); require(ok); b[msg.sender] = 0; } }'''],
    ('Reentrancy', None): ['''contract T { mapping(address => uint) b; function f() public { uint a = b[msg.sender]; payable(msg.sender).transfer(a); b[msg.sender] = 0; } }'''],
    ('AccessControl', 1): ['contract T { address o; function f(address a) public { o = a; } }', 'contract T { uint x; address o; function f() external { o = msg.sender; } }'],
    ('AccessControl', 0): ['contract T { address o; modifier m() { require(msg.sender == o); _; } function f(address a) public m { o = a; } }',
                           'contract T { address o; function c() internal view { if (msg.sender != o) revert(); } function f(address a) public { c(); o = a; } }'],
    ('AccessControl', None): ['contract T { address o; bool d; function f(address a) public { require(!d); d = true; o = a; } }'],        # first caller wins once
    ('CallToUnknown', 1): ['contract T { function f(address a, bytes calldata d) external { (bool ok,) = a.call(d); require(ok); } }'],
    ('CallToUnknown', 0): ['contract T { address o; function f(address a, bytes calldata d) external { require(msg.sender == o); (bool ok,) = a.call(d); require(ok); } }'],
    ('TOD', 1): ['contract T { mapping(address => mapping(address => uint)) public allowance; function approve(address s, uint256 v) public returns (bool) { allowance[msg.sender][s] = v; return true; } }'],
    ('TOD', 0): ['contract T { mapping(address => mapping(address => uint)) public allowance; function approve(address s, uint256 v) public returns (bool) { require(v == 0 || allowance[msg.sender][s] == 0); allowance[msg.sender][s] = v; return true; } }'],
    ('UnusedReturn', 1): ['contract T { function f(IERC20 t) public { t.transfer(msg.sender, 5); } }', 'contract T { function f(address payable a) public { bool ok = a.send(5); ok; } }'],
    ('UnusedReturn', 0): ['contract T { function f(IERC20 t) public { require(t.transfer(msg.sender, 5)); } }', 'contract T { event E(); function f(IERC20 t) public { if (!t.transfer(msg.sender, 5)) emit E(); } }'],
}


class Known(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        X.load_rules(os.environ['EXEC_DIR']); cls.solc = L.Solc(os.environ['SOLC_WRAPPER'], os.environ['SOLC_JS_DIR'])

    @classmethod
    def tearDownClass(cls): cls.solc.close()

    def test_known(self):
        for (cls, want), codes in CASES.items():
            for code in codes:
                with self.subTest(cls=cls, want=want, code=code):
                    src = {'a.sol': HEAD + code}
                    r, why, _ = self.solc.compile(X.U, 'a.sol', src)
                    self.assertTrue(r, why)
                    got = [(x['label'], x['res']) for x in L.rows_of(X, R, 'a.sol', src, r) if x['class_id'] == cls]
                    self.assertIn([g[0] for g in got], ([want],) if want is not None else ([], [None]), got)

    def test_repair(self):
        """The sale is open, the id belongs to nobody, the pool must hold something: storage that the plain fills do not give."""
        code = """contract T { struct D { uint end; uint paid; } mapping(uint => D) d; bool open; mapping(address => uint) b;
          function bad(uint i) public { require(open && d[i].end > block.timestamp); uint a = b[msg.sender]; (bool ok,) = msg.sender.call{value: a}(""); require(ok); b[msg.sender] = 0; }
          function good(uint i) public { require(open && d[i].end > block.timestamp); uint a = b[msg.sender]; b[msg.sender] = 0; (bool ok,) = msg.sender.call{value: a}(""); require(ok); } }"""
        src = {'a.sol': HEAD + code}; r, _, _ = self.solc.compile(X.U, 'a.sol', src)
        ask = lambda: {x['function']: x['label'] for x in L.rows_of(X, R, 'a.sol', src, r) if x['class_id'] == 'Reentrancy'}
        self.assertEqual(ask(), {'bad': None, 'good': None})
        L.ONLY, L.REPAIR = ('Reentrancy',), True
        try: self.assertEqual(ask(), {'bad': 1, 'good': 0})
        finally: L.ONLY, L.REPAIR = None, False


if __name__ == '__main__': unittest.main()
