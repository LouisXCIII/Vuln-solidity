"""Tests for ac_v17.py on small hand-written contracts (no project data).
  SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_ctu_ac/test_ac_v17.py"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ac_v17 as V
import test_ac_v16 as T16

BARE = '''pragma solidity ^0.8.0; contract C { uint n; mapping(address => uint) paid; %s function f(address payable a, uint v, bytes calldata d) external { %s } }'''
PAY = 'receive() external payable {} function note() external { n += 1; }'
ROUTER = 'receive() external payable { require(msg.sender == address(7)); }'
SHOP = '''pragma solidity ^0.8.0;
interface I { function transferFrom(address a, address b, uint v) external returns (bool); function transfer(address a, uint v) external returns (bool);
  function swapExactTokensForTokens(uint a, uint b, address[] calldata p, address to, uint t) external; function permit(address a, uint v) external; function leave(address a, uint v) external; function look() external returns (uint); }
contract C { address owner; uint id; I token; I router; I pool; mapping(address => bool) banned; mapping(address => uint) credit; uint public totalSupply; mapping(address => uint) bal; address[] path;
  constructor() { owner = msg.sender; }
  function read(address a) internal view returns (uint) { return bal[a]; }
  function balanceOf(address a) public view returns (uint) { return read(a); }
  function pay(address a, uint v) external { bal[msg.sender] -= v; bal[a] += v; }
  function ask() external { totalSupply = pool.look(); }
  %s }'''
SHOP_CASES = {
    'deep_burn':      ('function f(address a, uint v) external { bal[a] -= v; }', 'ACC_V17_WIDE'),
    'deep_burn_own':  ('function f(uint v) external { bal[msg.sender] -= v; }', None),
    'not_owner':      ('function f(address a, uint v) external { require(msg.sender != owner); bal[a] -= v; }', 'ACC_V17_WIDE'),
    'owner_only':     ('function f(address a, uint v) external { require(msg.sender == owner); bal[a] -= v; }', None),
    'not_banned':     ('function f(address a, uint v) external { require(!banned[a]); bal[a] -= v; }', 'ACC_V17_WIDE'),
    'in_list':        ('function has(address a) internal view returns (bool) { for (uint i; i < path.length; i++) if (path[i] == a) return true; return false; } '
                       'function f(address a, uint v) external { require(has(msg.sender)); bal[a] -= v; }', None),
    'listed':         ('function f(address a, uint v) external { require(banned[a]); bal[a] -= v; }', None),
    'picks':          ('function f(address a, uint v, uint i) external { require(i == id); bal[a] -= v; }', 'ACC_V17_WIDE'),
    'on_a_date':      ('function f(address a, uint v) external { require(!banned[a] && block.timestamp > 1900000000); bal[a] -= v; }', None),
    'helper_factory': ('function _sync(address a) external { bal[a] = msg.sender == address(9) ? 1 : bal[a]; }', None),
    'stored_ledger':  ('function f(uint v) external { bal[owner] -= v; }', 'ACC_V17_STORED_LEDGER'),
    'stored_owner':   ('function f(uint v) external { require(msg.sender == owner); bal[owner] -= v; }', None),
    'helper':         ('mapping(uint => uint) held; function _drop(address a, uint v) public { credit[a] -= v; }', 'ACC_V17_HELPER'),
    'helper_inner':   ('function _drop(address a, uint v) internal { credit[a] -= v; } function f(uint v) external { _drop(msg.sender, v); }', None),
    'hook':           ('function onERC1155Received(address, address a, uint, uint v, bytes calldata) external returns (bytes4) { credit[a] += v; return 0x0; }', 'ACC_V17_RECEIVER'),
    'hook_checked':   ('function onERC1155Received(address, address a, uint, uint v, bytes calldata) external returns (bytes4) { require(msg.sender == address(token)); credit[a] += v; return 0x0; }', None),
    'encoded':        ('function f(address t, address a, address b, uint v) public { (bool s,) = t.call(abi.encodeWithSelector(I.transferFrom.selector, a, b, v)); require(s); }', 'ACC_V17_ENCODED_PULL'),
    'encoded_own':    ('function f(address t, address b, uint v) public { (bool s,) = t.call(abi.encodeWithSelector(I.transferFrom.selector, msg.sender, b, v)); require(s); }', None),
    'pull':           ('function f(address a, uint v) external { token.transferFrom(a, address(this), v); router.swapExactTokensForTokens(v, 0, path, owner, 0); }', 'ACC_V17_PULL_UNPAID'),
    'pull_for':       ('function f(address a, uint v) external { token.transferFrom(a, address(this), v); router.swapExactTokensForTokens(v, 0, path, a, 0); }', None),
    'pull_permit':    ('function f(address a, uint v) external { token.permit(a, v); token.transferFrom(a, address(this), v); router.swapExactTokensForTokens(v, 0, path, owner, 0); }', None),
    'data_call':      ('function f(bytes calldata d) external { (bool s,) = address(pool).call(d); require(s); }', 'CTU_V17_DATA_CALL'),
    'data_call_own':  ('function f(bytes calldata d) external { require(msg.sender == owner); (bool s,) = address(pool).call(d); require(s); }', None),
    'trust':          ('function f(I old, uint v) external { old.transferFrom(msg.sender, address(this), v); old.leave(msg.sender, v); credit[msg.sender] += v; }', V.TRUST),
    'trust_listed':   ('mapping(address => uint) known; function f(I old, uint v) external { require(known[address(old)] == 7); old.leave(msg.sender, v); credit[msg.sender] += v; }', None),
    'loan':           ('function receiveFlashLoan(address[] memory t, uint[] memory v, uint[] memory, bytes memory d) external { require(msg.sender == address(pool)); address to = abi.decode(d, (address)); I(t[0]).transfer(to, v[0]); }', 'ACC_V17_LOAN_STARTER'),
    'set_target':     ('function setPool(I p) external { pool = p; }', 'ACC_V17_SET_TARGET'),
    'set_target_own': ('function setPool(I p) external { require(msg.sender == owner); pool = p; }', None),
}
BARE_CASES = {
    'eth':        (PAY, 'a.transfer(v);', 'ACC_V17_ETH_BARE'),
    'eth_router': (ROUTER, 'a.transfer(v);', None),
    'eth_unpaid': ('', 'a.transfer(v);', None),
    'eth_due':    (PAY, 'v = paid[msg.sender]; paid[msg.sender] = 0; a.transfer(v);', None),
    'kill':       (PAY, 'selfdestruct(a);', 'ACC_V17_KILL_BARE'),
    'spend':      (PAY, '(bool s,) = a.call{value: v}(d); require(s);', 'CTU_V17_SPEND_CALL'),
}
CTOR = '''pragma solidity ^0.4.18; contract Coin { address public owner; bool public done = %s; mapping(address => uint) balances;
  modifier open() { require(!done); _; } modifier own() { require(msg.sender == owner); _; }
  function balanceOf(address a) public view returns (uint) { return balances[a]; }
  function stop() own public { done = true; }
  function give(address a, uint v) open private { balances[a] = balances[a] + v; }
  function %s() public { %s owner = msg.sender; give(owner, 5000); } }'''


def pids(src):
    facts, status = V.analyze({'t.sol': src})
    return (None if facts is None else sorted({(f['pid']) for f in facts['t.sol']})), status


class Cases(unittest.TestCase):
    def check(self, src, want):
        got, status = pids(src)
        self.assertIsNotNone(got, status)
        self.assertEqual([want] if want else [], got)

    @unittest.skipIf(not T16.has((0, 8)), 'no solc 0.8')
    def test_shop(self):
        for name, (body, want) in SHOP_CASES.items():
            with self.subTest(name):
                self.check(SHOP % body, want)

    @unittest.skipIf(not T16.has((0, 8)), 'no solc 0.8')
    def test_bare_and_flag(self):
        for name, (rest, body, want) in BARE_CASES.items():
            with self.subTest(name):
                self.check(BARE % (rest, body), want)
        facts = V.analyze({'t.sol': BARE % (PAY, 'a.transfer(v);')})[0]['t.sol']
        self.assertEqual([], V.detect(facts, 1, 99))
        self.assertIn('ACC_V17_ETH_BARE', {f['pid'] for f in facts})
        self.assertEqual([], V.detect(facts, 1, 99, on=True))          # weak since round 12
        facts = V.analyze({'t.sol': SHOP % SHOP_CASES['loan'][0]})[0]['t.sol']
        self.assertEqual([], V.detect(facts, 1, 99, on=True))
        facts = V.analyze({'t.sol': SHOP % SHOP_CASES['trust'][0]})[0]['t.sol']
        self.assertEqual([], V.detect(facts, 1, 99, on=True))
        self.assertEqual([V.TRUST], V.detect(facts, 1, 99, trust=True))
        self.assertNotIn(V.TRUST, V.CLASS)

    @unittest.skipIf(not T16.has((0, 4)), 'no solc 0.4')
    def test_constructor(self):
        self.check(CTOR % ('false', 'CoinToken', ''), 'ACC_V17_CTOR_OWNER')
        self.check(CTOR % ('true', 'CoinToken', ''), None)
        self.check(CTOR % ('false', 'Coin', ''), None)
        self.check(CTOR % ('false', 'CoinToken', 'require(owner == 0);'), None)
        self.check(CTOR % ('false', 'CoinToken', 'require(msg.sender == owner);'), None)
        self.check('pragma solidity ^0.4.18; contract U { address factory; address user; function use() public { require(msg.sender == factory); user = 7; }'
                   ' function initialize(address u) public { if (user != address(0)) revert(); factory = msg.sender; user = u; } }', None)


if __name__ == '__main__':
    unittest.main()
