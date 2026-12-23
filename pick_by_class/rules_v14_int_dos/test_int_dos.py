"""Tests for int_dos.py on small hand-written contracts (no project data).
  SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_int_dos/test_int_dos.py      # versions that are not installed are skipped"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import int_dos as R
from ur_typed import installed

BASE = '''
interface IERC { function transferFrom(address f, address t, uint v) external returns (bool); }
contract C {
  mapping(address => uint) bal; mapping(address => mapping(address => uint)) allowed; mapping(address => uint) lockT; mapping(address => uint) last;
  mapping(uint => mapping(address => uint)) bal2; mapping(uint => uint) supply; mapping(address => uint) credit; mapping(address => uint64) held;
  mapping(address => uint64) blocked; uint total; address owner; address payable king; uint bid; address payable[] ps; uint price; bool done;
  bool open; uint8 fee; uint8 liq; mapping(address => bool) isOwner; uint n;
  constructor() public { owner = msg.sender; }
  function join() public payable { require(msg.value == 1 ether); ps.push(msg.sender); }
  function withdraw() public { require(now > lockT[msg.sender]); uint v = bal[msg.sender]; bal[msg.sender] = 0; msg.sender.transfer(v); }
  function move() public { require(now >= last[msg.sender] + 1 days); last[msg.sender] = now; }
  %s
}'''
BYP, UND, LOCK, KING, LOOP, BALEQ, TIMER = ('INT_V14_BYPASS', 'INT_V14_UNDERFLOW', 'INT_V14_LOCK', 'DOS_V14_KING', 'DOS_V14_PAYLOOP', 'DOS_V14_BALANCE_EQ', 'DOS_V14_TIMER')
PAY = 'for (uint i = 0; i < ps.length; i++) '
# name: (function f, expected pids)
CASES = {
    'batch':            ('function f(address[] memory r, uint v) public { uint c = r.length; uint a = c * v; require(v > 0 && bal[msg.sender] >= a); bal[msg.sender] -= a; for (uint i = 0; i < c; i++) bal[r[i]] += v; }', [BYP]),
    'batch_checked':    ('function f(address[] memory r, uint v) public { uint c = r.length; uint a = c * v; require(c > 0 && a / c == v && bal[msg.sender] >= a); bal[msg.sender] -= a; for (uint i = 0; i < c; i++) bal[r[i]] += v; }', []),
    'batch_small':      ('function f(address[] memory r, uint v) public { require(v < 1e30 && r.length < 100); uint a = r.length * v; require(bal[msg.sender] >= a); bal[msg.sender] -= a; for (uint i = 0; i < r.length; i++) bal[r[i]] += v; }', []),
    'fee_sum':          ('function f(address t, uint v, uint g) public { require(bal[msg.sender] >= v + g); bal[t] += v; bal[msg.sender] -= v + g; }', [BYP]),
    'fee_sum_checked':  ('function f(address t, uint v, uint g) public { require(v + g >= v && bal[msg.sender] >= v + g); bal[t] += v; bal[msg.sender] -= v + g; }', []),
    'buy':              ('function f(uint k) public payable { require(open && price > 0 && msg.value >= k * price); bal[msg.sender] += k; }', [BYP]),
    'buy_owner':        ('function f(uint k) public payable { require(msg.sender == owner && msg.value >= k * price); bal[msg.sender] += k; }', []),
    'transfer':         ('function f(address t, uint v) public { require(bal[msg.sender] >= v); bal[msg.sender] -= v; bal[t] += v; }', []),
    'transfer_minus':   ('function f(address t, uint v) public { require(bal[msg.sender] - v >= 0); bal[msg.sender] -= v; bal[t] += v; }', [UND]),
    'from_no_allow':    ('function f(address a, address t, uint v) public { require(bal[a] >= v); bal[a] -= v; allowed[a][msg.sender] -= v; bal[t] += v; }', [UND]),
    'from_allow':       ('function f(address a, address t, uint v) public { require(bal[a] >= v && allowed[a][msg.sender] >= v); bal[a] -= v; allowed[a][msg.sender] -= v; bal[t] += v; }', []),
    'burn_supply':      ('function f(uint v) public { require(bal[msg.sender] >= v); bal[msg.sender] -= v; total -= v; }', []),
    'burn_supply_id':   ('function f(uint id, uint v) public { require(bal2[id][msg.sender] >= v); bal2[id][msg.sender] -= v; supply[id] -= v; }', []),
    'burn_scaled':      ('function f(uint v) public { uint a = v * 1e18; require(bal[msg.sender] >= a); bal[msg.sender] -= a; total -= a; }', []),
    'free_part':        ('function f(uint64 v) public { require(held[msg.sender] - blocked[msg.sender] >= v); held[msg.sender] -= v; }', []),
    'initializer':      ('function f(uint8 a, uint8 b) public { require(!done); done = true; require(a + b < 100); fee = a; liq = b; }', []),
    'mint_loop':        ('function f(uint k) public { require(total + k <= 10000); total += k; for (uint i = 0; i < k; i++) bal2[i][msg.sender] = k; }', []),
    'deposit_cap':      ('function f(IERC t, uint v) public { require(total + v <= 10000); require(t.transferFrom(msg.sender, address(this), v)); credit[msg.sender] += v; }', []),
    'burn_total_only':  ('function f(uint v) public { total -= v; }', []),
    'sum_of_shares':    ('mapping(address => mapping(address => uint)) part; function g(address a, uint v) public { require(msg.sender == owner); part[a][msg.sender] = v; credit[a] += v; } function f(address a, uint v) public { require(part[a][msg.sender] >= v); part[a][msg.sender] -= v; credit[a] -= v; }', []),
    'never_written':    ('mapping(address => uint) mark; function f(address t, uint v) public { require(v + mark[msg.sender] <= bal[msg.sender]); bal[msg.sender] -= v; bal[t] += v; }', []),
    'lock_more':        ('function f(uint s) public { lockT[msg.sender] += s; }', [LOCK]),
    'lock_choice':      ('function f(uint s) public { lockT[msg.sender] = now + s; }', []),
    'king':             ('function f() public payable { require(msg.value > bid); king.transfer(bid); king = msg.sender; bid = msg.value; }', [KING]),
    'king_send':        ('function f() public payable { require(msg.value > bid); if (!king.send(bid)) credit[king] += bid; king = msg.sender; bid = msg.value; }', []),
    'king_require':     ('function f() public payable { require(msg.value > bid); (bool ok,) = king.call.value(bid)(""); require(ok); king = msg.sender; bid = msg.value; }', [KING]),
    'king_wallets':     ('function f() public payable { require(msg.sender == tx.origin && msg.value > bid); king.transfer(bid); king = msg.sender; bid = msg.value; }', []),
    'king_owner':       ('function f() public payable { require(msg.sender == owner); king.transfer(bid); king = msg.sender; bid = msg.value; }', []),
    'loop':             ('function f() public { require(msg.sender == owner); ' + PAY + 'ps[i].transfer(1); }', [LOOP]),
    'loop_send':        ('function f() public { ' + PAY + '{ bool ok = ps[i].send(1); ok; } }', []),
    'loop_retry':       ('function f() public { ' + PAY + '{ bool ok = ps[i].send(1); if (!ok) --i; } }', []),
    'loop_credit':      ('function f() public { ' + PAY + 'credit[ps[i]] += 1; }', []),
    'loop_chosen':      ('function f(uint[] memory k) public { require(msg.sender == owner); for (uint i = 0; i < k.length; i++) ps[k[i]].transfer(1); }', []),
    'loop_given':       ('function f(address payable[] memory q) public { for (uint i = 0; i < q.length; i++) q[i].transfer(1); }', []),
    'balance_eq':       ('function f() public { require(address(this).balance == total); open = true; }', [BALEQ]),
    'balance_empty':    ('function f() public { require(msg.sender == owner && address(this).balance == 0); selfdestruct(msg.sender); }', []),
    'balance_same_call': ('function f() public { uint b = address(this).balance - 1; msg.sender.transfer(1); require(address(this).balance == b); }', []),
    'balance_ge':       ('function f() public { require(address(this).balance >= total); open = true; }', []),
    'balance_branch':   ('function f() public { if (address(this).balance == total) open = true; }', []),
    'timer':            ('function f(address a) public { last[a] = now; }', [TIMER]),
    'timer_from_pair':  ('function f(address a, address b, uint v) public { bal[a] = bal[a] - 0; if (a == king) last[b] = now; bal[b] += 0 * v; }', []),
    'timer_seconds':    ('mapping(address => uint) hot; function g() public { require(now >= hot[msg.sender] + 30); hot[msg.sender] = now; } function f(address a) public { hot[a] = now; }', []),
    'timer_until':      ('mapping(address => uint) hot; function g() public { require(now >= hot[msg.sender]); hot[msg.sender] = now; } function f(address a) public { hot[a] = now + 30 days; }', [TIMER]),
    'timer_allowance':  ('function f(address a, uint v) public { require(v > 0 && allowed[a][msg.sender] >= v); allowed[a][msg.sender] -= v; last[a] = now; }', []),
    'timer_once':       ('function f(address a) public { require(last[a] == 0); last[a] = now; }', []),
    'timer_own':        ('function f() public { last[msg.sender] = now; }', []),
    'timer_owner':      ('function f(address a) public { require(msg.sender == owner); last[a] = now; }', []),
}
NEW = '''
contract C { mapping(address => uint) bal; %s }'''
NEW_CASES = {
    'checked':          ('function f(address[] memory r, uint v) public { uint a = r.length * v; require(bal[msg.sender] >= a); bal[msg.sender] -= a; for (uint i; i < r.length; i++) bal[r[i]] += v; }', []),
    'unchecked':        ('function f(address[] memory r, uint v) public { unchecked { uint a = r.length * v; require(v > 0 && bal[msg.sender] >= a); bal[msg.sender] -= a; for (uint i; i < r.length; i++) bal[r[i]] += v; } }', [BYP]),
    'votes_cast':       ('mapping(address => uint96) votes; function f(address t, uint v) public { require(votes[msg.sender] >= uint96(v)); votes[msg.sender] -= uint96(v); bal[msg.sender] -= v; bal[t] += v; }', []),
    'cast_free':        ('mapping(address => uint64) held; function f(address t, uint v) public { require(v > 0 && held[msg.sender] >= uint64(v)); held[msg.sender] -= uint64(v); bal[t] = v; }', []),                                        # narrowing casts are left out
}


class Shapes(unittest.TestCase):
    def run_cases(self, base, cases, version):
        if version not in installed():
            self.skipTest('solc %d.%d.%d is not installed' % version)
        for name, (body, want) in cases.items():
            with self.subTest(name):
                got, why = R.analyze({'a.sol': 'pragma solidity %d.%d.%d;' % version + base % body})
                self.assertIsNotNone(got, why)
                self.assertEqual(sorted({h['pid'] for h in got['a.sol'] if h['function'] == 'f'}), want)

    def test_0_5(self):
        self.run_cases(BASE, CASES, (0, 5, 17))

    def test_0_8(self):
        self.run_cases(NEW, NEW_CASES, (0, 8, 28))

    def test_flag_is_off(self):
        os.environ.pop('RULES_V14_INT_DOS', None)
        hit = [{'pid': KING, 'fn_line': 3}]
        self.assertEqual(R.detect(hit, 1, 5), [])
        self.assertEqual(R.detect(hit, 1, 5, on=True), [KING])
        self.assertEqual(R.detect(None, 1, 5, on=True), [])


if __name__ == '__main__':
    unittest.main()
