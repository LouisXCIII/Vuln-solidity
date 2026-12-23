"""Tests for ac_v16.py on small hand-written contracts (no project data).
  SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_ctu_ac/test_ac_v16.py"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ac_v16 as N
import test_ctu_ac as T

SRC = '''pragma solidity ^0.8.0;
contract C {
  address owner; bool done; uint start; uint public totalSupply; mapping(address => uint) public balanceOf; mapping(address => bool) admins; mapping(address => bool) banned;
  mapping(address => uint) due;
  constructor() { owner = msg.sender; }
  receive() external payable {}
  modifier onlyOwner() { require(msg.sender == owner); _; }
  modifier onlyAdmin() { require(admins[msg.sender]); _; }
  function work() external onlyOwner { totalSupply += 1; }
  function help() external onlyAdmin { totalSupply += 2; }
  function move(address a, uint v) external { require(!banned[msg.sender]); balanceOf[msg.sender] -= v; balanceOf[a] += v; }
  %s
}'''
NAMES = {p.split('V16_')[1]: p for p in N.PIDS}
CASES = {
    'eth_to':          ('function f(address payable a, uint v) external { a.transfer(v); }', 'ETH_OUT'),
    'eth_all':         ('function f() external { (bool s,) = msg.sender.call{value: address(this).balance}(""); require(s); }', 'ETH_OUT'),
    'eth_owner':       ('function f(address payable a, uint v) external onlyOwner { a.transfer(v); }', None),
    'eth_only_admin':  ('function f(address payable a, uint v) external onlyAdmin { a.transfer(v); }', None),
    'eth_paid':        ('function f(address payable a) external payable { a.transfer(msg.value); }', None),
    'eth_forward':     ('function f(address payable[] calldata a, uint v) external payable { for (uint i; i < a.length; i++) a[i].transfer(v); }', None),
    'eth_due':         ('function f() external { uint v = due[msg.sender]; due[msg.sender] = 0; payable(msg.sender).transfer(v); }', None),
    'eth_burn':        ('function f(uint v) external { balanceOf[msg.sender] -= v; payable(msg.sender).transfer(v); }', None),
    'eth_to_owner':    ('function f() external { payable(owner).transfer(address(this).balance); }', None),
    'self_mint':       ('function f(uint v) external { totalSupply += v; balanceOf[msg.sender] += v; }', 'SELF_MINT'),
    'self_mint_checked': ('function add(uint a, uint b) internal pure returns (uint c) { c = a + b; require(c >= a); } function f(uint v) external { totalSupply = add(totalSupply, v); balanceOf[msg.sender] = add(balanceOf[msg.sender], v); }', 'SELF_MINT'),
    'self_mint_admin': ('function f(uint v) external onlyAdmin { balanceOf[msg.sender] += v; }', None),
    'self_mint_claim': ('function f(uint v) external { due[msg.sender] -= v; balanceOf[msg.sender] += v; }', None),
    'self_mint_paid':  ('function f(uint v) external payable { require(msg.value == v); balanceOf[msg.sender] += v; }', None),
    'self_mint_limit': ('function f(uint v) external { require(due[msg.sender] + v < 5); due[msg.sender] += v; balanceOf[msg.sender] += v; }', None),
    'owner_funds':     ('function f(address a, uint v) external { require(balanceOf[owner] >= v); balanceOf[owner] -= v; balanceOf[a] += v; }', 'OWNER_FUNDS'),
    'owner_funds_own': ('function f(address a, uint v) external { require(msg.sender == owner); balanceOf[owner] -= v; balanceOf[a] += v; }', None),
    'owner_funds_buy': ('function f(uint v) external payable { require(msg.value > v); balanceOf[owner] -= v; balanceOf[msg.sender] += v; }', None),
    'set_balance':     ('function f(address a, uint v) external { balanceOf[a] = v; }', 'SET_BALANCE'),
    'set_balance_owner': ('function f(address a, uint v) external onlyOwner { balanceOf[a] = v; }', None),
    'set_balance_construct': ('function f(address a, uint v) external { assembly { if extcodesize(address()) { revert(0, 0) } } balanceOf[a] = v; }', None),
    'role':            ('function f(address a, bool b) external { admins[a] = b; }', 'ROLE_MAP'),
    'role_owner':      ('function f(address a, bool b) external onlyOwner { admins[a] = b; }', None),
    'role_ban':        ('function f(address a, bool b) external { banned[a] = b; }', None),
    'role_once':       ('function f(address a) external { require(!done); done = true; admins[a] = true; }', None),
    'clear':           ('function f() external { owner = address(0); }', 'OWNER_CLEAR'),
    'clear_owner':     ('function f() external onlyOwner { owner = address(0); }', None),
    'clear_other':     ('address oracle; function g() external { require(msg.sender == oracle); totalSupply = 3; } function f() external { oracle = address(7); }', None),
    'clear_late':      ('function f() external { require(block.timestamp > 1637366400); owner = address(0); }', None),
}
OLD = '''pragma solidity ^0.4.0; contract CoinLeague { mapping(address => uint) balances; uint public totalSupply; string public name;
  function balanceOf(address a) constant returns (uint) { return balances[a]; }
  function %s() { balances[msg.sender] = 5000; totalSupply = 5000; name = "x"; } }'''
KILL = 'pragma solidity ^0.8.0; contract K { mapping(address => uint) public balanceOf; function f(address payable a) external %s { selfdestruct(a); } address o; modifier own() { require(msg.sender == o); _; } }'


def pids(src):
    facts, status = N.analyze({'t.sol': src})
    return None if facts is None else sorted({(f['pid'], f['function']) for f in facts['t.sol']}), status


def has(major):
    return [v for v in T.installed() if v[:2] == major]


class Cases(unittest.TestCase):
    @unittest.skipIf(not has((0, 8)), 'no solc 0.8')
    def test_cases(self):
        for name, (body, want) in CASES.items():
            with self.subTest(name):
                got, status = pids(SRC % body)
                self.assertIsNotNone(got, status)
                self.assertEqual([(NAMES[want], 'f')] if want else [], got)

    @unittest.skipIf(not has((0, 8)), 'no solc 0.8')
    def test_kill_and_flag(self):
        self.assertEqual([('ACC_V16_KILL', 'f')], pids(KILL % '')[0])
        self.assertEqual([], pids(KILL % 'own')[0])
        facts = N.analyze({'t.sol': KILL % ''})[0]['t.sol']
        self.assertEqual([], N.detect(facts, 1, 99, on=False))
        self.assertEqual(['ACC_V16_KILL'], N.detect(facts, 1, 99, on=True))

    @unittest.skipIf(not has((0, 4)), 'no solc 0.4')
    def test_old_constructor(self):
        self.assertEqual([('ACC_V16_OLD_CTOR', 'CoinLLeague')], pids(OLD % 'CoinLLeague')[0])
        self.assertEqual([], pids(OLD % 'CoinLeague')[0])


if __name__ == '__main__':
    unittest.main()
