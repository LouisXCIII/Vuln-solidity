"""Tests for ctu_ac.py on small hand-written contracts (no project data).
  SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_ctu_ac/test_ctu_ac.py      # versions that are not installed are skipped"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ctu_ac as R
from ur_typed import installed

TOKEN = '''
interface IT { function transferFrom(address f, address t, uint v) external returns (bool); function allowance(address o, address s) external view returns (uint);
  function balanceOf(address a) external view returns (uint); function transfer(address t, uint v) external returns (bool); }
interface IR { function has(address a) external view returns (bool); function must(address a) external view; function vote(address a) external returns (bool); }
interface IDS { function setOwner(address a) external; }
interface IP { function transferFrom(address t, address f, address b, uint v) external; }
contract C {
  address owner; address pending; bool done; bool paused; uint lock; address router; IT token; mapping(address => bool) ok; address[] list;
  mapping(address => uint) public balanceOf; mapping(address => mapping(address => uint)) allowed; uint totalSupply; bytes32 root;
  constructor() { owner = msg.sender; }
  modifier onlyOwner() { require(msg.sender == owner); _; }
  modifier broken() { if (msg.sender == owner) { _; } _; }
  modifier flagged() { bool go; if (msg.sender == owner) { go = true; } require(go); _; }
  modifier nonReentrant() { require(lock == 0); lock = 1; _; lock = 0; }
  modifier initializer() { require(!done); done = true; _; }
  function fail() internal pure { revert("no"); }
  function check() internal view { if (msg.sender != owner) fail(); }
  function sender() internal view returns (address) { return msg.sender; }
  function isOwner() internal view returns (bool) { return sender() == owner; }
  function admin() external onlyOwner { totalSupply = 1; }
  function burnFrom(address a, uint v) internal { balanceOf[a] -= v; totalSupply -= v; }
  %s
}'''
CALL, DELEG, AUTH, KILL, SPEND, BURN, MINT, ORIGIN = ('CTU_V14_ARB_CALL', 'CTU_V14_ARB_DELEGATECALL', 'ACC_V14_AUTH_WRITE', 'ACC_V14_SELFDESTRUCT',
                                                     'ACC_V14_SPEND_APPROVAL', 'ACC_V14_BURN_OTHERS', 'ACC_V14_OPEN_MINT', 'ACC_V14_TX_ORIGIN')
OZ5 = 'struct S { uint64 _initialized; bool _initializing; address own; } function _st() private pure returns (S storage $) { assembly { $.slot := 0x1234 } } modifier init5() { S storage $ = _st(); bool top = !$._initializing; uint64 n = $._initialized; bool first = n == 0 && top; bool build = n == 1 && address(this).code.length == 0; if (!first && !build) { revert(); } $._initialized = 1; _; } '
# name: (function f, expected pids)
CASES = {
    'call':            ('function f(address t, bytes calldata d) external { (bool s,) = t.call(d); require(s); }', [CALL]),
    'call_not_self':   ('function f(address t, bytes calldata d) external { require(t != address(this)); (bool s,) = t.call(d); require(s); }', [CALL]),
    'call_lock':       ('function f(address t, bytes calldata d) external nonReentrant { (bool s,) = t.call(d); require(s); }', [CALL]),
    'call_sig_param':  ('function f(address t, string calldata g) external { (bool s,) = t.call(abi.encodeWithSignature(g, msg.sender)); require(s); }', [CALL]),
    'call_fixed_sel':  ('function f(address t, uint v) external { (bool s,) = t.call(abi.encodeWithSelector(IT(t).transfer.selector, t, v)); require(s); }', []),
    'call_assert_no':  ('function f(address t, bytes calldata d, uint v) external { if (balanceOf[msg.sender] < v) assert(false); (bool s,) = t.call(d); require(s); }', [CALL]),
    'call_never':      ('function no(address) internal pure returns (bool) { return false; } function f(address t, bytes calldata d) external { require(no(t)); (bool s,) = t.call(d); require(s); }', []),
    'init_facet':      ('function isInit() internal view returns (bool) { return totalSupply != 0; } function initialize(address t, bytes calldata d) external { require(!isInit()); (bool s,) = t.delegatecall(d); require(s); totalSupply = 1; }', []),
    'auth_status':     ('uint status; address boss; function g() external { require(msg.sender == boss); totalSupply = 2; } function initialize(address a) external { require(status == 0); boss = a; status = 1; }', []),
    'mint_from_pot':   ('uint pot; function f(address a, uint v) external { uint c = pot; require(c >= v); balanceOf[a] += v; pot = c - v; }', []),
    'call_owner':      ('function f(address t, bytes calldata d) external onlyOwner { (bool s,) = t.call(d); require(s); }', []),
    'call_check_fn':   ('function f(address t, bytes calldata d) external { check(); (bool s,) = t.call(d); require(s); }', []),
    'call_flagged':    ('function f(address t, bytes calldata d) external flagged { (bool s,) = t.call(d); require(s); }', []),
    'call_early_ret':  ('function f(address t, bytes calldata d) external { if (!isOwner()) return; (bool s,) = t.call(d); require(s); }', []),
    'call_whitelist':  ('function f(address t, bytes calldata d) external { require(ok[t]); (bool s,) = t.call(d); require(s); }', []),
    'call_fixed':      ('function f(address t, bytes calldata d) external { require(t == router); (bool s,) = t.call(d); require(s); }', []),
    'call_state':      ('function f(bytes calldata d) external { (bool s,) = router.call(d); require(s); }', []),
    'call_signed':     ('function f(address t, bytes calldata d, uint8 v, bytes32 r, bytes32 z) external { require(ecrecover(keccak256(d), v, r, z) == owner); (bool s,) = t.call(d); require(s); }', []),
    'call_simulated':  ('function f(address t, bytes calldata d) external { (bool s,) = t.call(d); s; revert("done"); }', []),
    'delegate_simulated': ('function out(bytes memory b) internal pure { assembly { revert(add(b, 32), mload(b)) } } function f(address t, bytes calldata d) external { (, bytes memory r) = t.delegatecall(d); out(r); }', []),
    'delegate':        ('function f(address t, bytes calldata d) external { (bool s,) = t.delegatecall(d); require(s); }', [DELEG]),
    'delegate_owner':  ('function f(address t, bytes calldata d) external onlyOwner { (bool s,) = t.delegatecall(d); require(s); }', []),
    'delegate_registry': ('IR reg; function f(address t, bytes calldata d) external { require(reg.has(t)); (bool s,) = t.delegatecall(d); require(s); }', []),
    'delegate_must':   ('IR reg; function f(address t, bytes calldata d) external { reg.must(t); (bool s,) = t.delegatecall(d); require(s); }', []),
    'delegate_own_reg': ('function f(IR reg, address t, bytes calldata d) external { require(reg.has(t)); (bool s,) = t.delegatecall(d); require(s); }', [DELEG]),
    'kill_vote':       ('IR reg; function f(address payable a) external { if (reg.vote(a)) selfdestruct(a); }', []),
    'kill_time':       ('uint free; function f(address payable a) external { require(block.number > free); selfdestruct(a); }', []),
    'kill_asm_check':  ('function enforce(bool b) internal pure { assembly { if lt(b, 1) { revert(0, 0) } } } function f(address payable a) external { enforce(msg.sender == owner); selfdestruct(a); }', []),
    'kill_asm_open':   ('function enforce(bool b) internal pure { assembly { if lt(b, 1) { revert(0, 0) } } } function f(address payable a) external { enforce(a != address(0)); selfdestruct(a); }', [KILL]),
    'owner_bought':    ('function f(uint i) external { token.transferFrom(msg.sender, address(this), i); owner = msg.sender; }', []),
    'owner_open':      ('function f(address a) external { require(a != address(0)); owner = a; }', [AUTH]),
    'owner_sender':    ('function f() external { owner = msg.sender; }', [AUTH]),
    'owner_broken':    ('function f(address a) external broken { owner = a; }', [AUTH]),
    'owner_guarded':   ('function f(address a) external onlyOwner { owner = a; }', []),
    'owner_claim':     ('function f() external { require(msg.sender == pending); owner = msg.sender; }', []),
    'owner_init':      ('function f(address a) external initializer { owner = a; }', []),
    'owner_init_oz5':  (OZ5 + 'function f(address a) external init5 { owner = a; }', []),
    'owner_init_oz4':  ('uint8 _initialized; function f(address a) external { require(_initialized < 1); _initialized = 1; owner = a; }', []),
    'call_lock_oz5':   ('struct S { uint _status; } uint constant ENTERED = 2; function _st() private pure returns (S storage $) { assembly { $.slot := 0x1234 } } modifier once5() { S storage $ = _st(); if ($._status == ENTERED) revert(); $._status = ENTERED; _; $._status = 1; } '
                        'function f(address t, bytes calldata d) external once5 { (bool s,) = t.call(d); require(s); }', [CALL]),
    'call_selector':   ('function f(address t, bytes calldata d) external { bytes4 g = bytes4(d[:4]); if (g != IT.transfer.selector) { revert(); } (bool s,) = t.call(d); require(s); }', []),
    'call_only_try':   ('function f(address t, bytes calldata d) external { (bool s,) = t.call(d); if (s) { revert("yes"); } else { revert("no"); } }', []),
    'call_during':     ('uint swapStatus; function go() external { swapStatus = 1; swapStatus = 0; } function f(address t, bytes calldata d) external { require(swapStatus == 1); totalSupply = 1; (bool s,) = t.delegatecall(d); require(s); }', [DELEG]),
    'kill_during':     ('uint swapStatus; function go() external { swapStatus = 1; swapStatus = 0; } function f(address payable a) external { require(swapStatus == 1); selfdestruct(a); }', []),
    'owner_ternary':   ('function may(address a) public view returns (bool) { bool r; a == owner ? r = true : r = false; return r; } function f(address a) external { require(may(msg.sender)); owner = a; }', []),
    'owner_construct': ('function f(address a) external { if (address(this).code.length > 0) { revert(); } owner = a; }', []),
    'owner_voted':     ('mapping(address => uint) votes; function f(address a) external { require(votes[a] > totalSupply / 2); owner = a; }', []),
    'owner_empty_check': ('function may() internal virtual returns (bool) {} function f(address a) external { require(may()); owner = a; }', []),
    'spend_dsproxy':   ('function f(address a, address b, uint v) external { IDS(address(this)).setOwner(b); token.transferFrom(a, b, v); }', []),
    'spend_same':      ('function f(address a, uint v) external { token.transferFrom(a, a, v); }', []),
    'origin_contract': ('function f(uint v) external { require(tx.origin == address(token) || msg.sender == address(token)); totalSupply = v; }', []),
    'owner_init_late': ('function f(address a) external { owner = a; require(!done); done = true; }', []),
    'owner_if_zero':   ('function f(address a) external { require(owner == address(0)); owner = a; }', []),
    'kill':            ('function f(address payable a) external { selfdestruct(a); }', [KILL]),
    'kill_owner':      ('function f(address payable a) external onlyOwner { selfdestruct(a); }', []),
    'spend':           ('function f(IT t, address a, address b, uint v) external { require(t.transferFrom(a, b, v)); }', [SPEND]),
    'spend_to_sender': ('function f(address a, uint v) external { token.transferFrom(a, msg.sender, v); }', [SPEND]),
    'spend_own':       ('function f(address b, uint v) external { token.transferFrom(msg.sender, b, v); }', []),
    'spend_deposit':   ('function f(address a, uint v) external { token.transferFrom(a, address(this), v); }', []),
    'spend_allowance': ('function f(address a, address b, uint v) external { require(token.allowance(a, msg.sender) >= v); token.transferFrom(a, b, v); }', []),
    'burn':            ('function f(address a, uint v) external { burnFrom(a, v); }', [BURN]),
    'burn_wrong_key':  ('function f(address a, address b, uint v) external { require(allowed[a][b] >= v); balanceOf[a] -= v; balanceOf[b] += v; }', [BURN]),
    'burn_own':        ('function f(uint v) external { burnFrom(msg.sender, v); }', []),
    'burn_allowance':  ('function f(address a, uint v) external { allowed[a][msg.sender] -= v; burnFrom(a, v); }', []),
    'burn_late_check': ('function f(address a, uint v) external { burnFrom(a, v); require(allowed[a][sender()] >= v); }', []),
    'burn_owner':      ('function f(address a, uint v) external onlyOwner { burnFrom(a, v); }', []),
    'mint':            ('function f(address a, uint v) external { totalSupply += v; balanceOf[a] = balanceOf[a] + v; }', [MINT]),
    'mint_owner':      ('function f(address a, uint v) external onlyOwner { balanceOf[a] += v; }', []),
    'mint_paid':       ('function f() external payable { balanceOf[msg.sender] += msg.value; }', []),
    'mint_deposit':    ('function f(uint v) external { require(token.transferFrom(msg.sender, address(this), v)); balanceOf[msg.sender] += v; }', []),
    'mint_transfer':   ('function f(address a, uint v) external { balanceOf[msg.sender] -= v; balanceOf[a] += v; }', []),
    'mint_claim':      ('mapping(address => uint) due; function f(address a, uint v) external { due[a] -= v; balanceOf[a] += v; }', []),
    'burn_consent':    ('function f(address a, uint v) external { require(allowed[a][address(0)] >= v); balanceOf[a] -= v; }', []),
    'spend_facade':    ('function transferFrom(address a, address b, uint v) external { require(a != b); } function f(address a, address b, uint v) external { token.transferFrom(a, b, v); }', []),
    'spend_proxy4':    ('IP proxy; function f(address t, address b, uint v) external { proxy.transferFrom(t, msg.sender, b, v); }', []),
    'mint_fixed':      ('function f() external { balanceOf[msg.sender] += 100; }', []),
    'origin':          ('function f(uint v) external { require(tx.origin == owner); totalSupply = v; }', [ORIGIN]),
    'origin_or':       ('function f(uint v) external { require(msg.sender == router || tx.origin == owner); totalSupply = v; }', [ORIGIN]),
    'origin_if':       ('function f(uint v) external { if (tx.origin != owner) revert(); totalSupply = v; }', [ORIGIN]),
    'origin_and':      ('function f(uint v) external { require(tx.origin == owner); require(msg.sender == router); totalSupply = v; }', []),
    'origin_once':     ('bool set; function initialize(uint v) external { require(tx.origin == owner); require(!set); set = true; totalSupply = v; }', []),
    'origin_eoa':      ('function f(uint v) external { require(tx.origin == msg.sender); totalSupply = v; }', []),
    'origin_exempt':   ('function f(uint v) external { if (tx.origin != owner) { v = v / 2; } totalSupply = v; }', []),
}
OLD = '''pragma solidity %s; contract Owned { address owner; modifier onlyOwner { if (msg.sender != owner) throw; _; } function %s() { owner = msg.sender; }
  function g(uint v) onlyOwner { x = v; } uint x; }'''


def pids(src):
    facts, status = R.analyze({'t.sol': src})
    return None if facts is None else sorted({(f['pid'], f['function']) for f in facts['t.sol']}), status


class Cases(unittest.TestCase):
    def test_cases(self):
        if not [v for v in installed() if (0, 8, 0) <= v < (0, 9, 0)]:
            self.skipTest('no solc 0.8')
        for name, (body, want) in CASES.items():
            with self.subTest(name):
                got, status = pids('pragma solidity ^0.8.0;' + TOKEN % body)
                self.assertIsNotNone(got, status)
                self.assertEqual(sorted((p, 'f') for p in want), got)

    def test_constructor_name(self):
        if (0, 4, 18) not in installed():
            self.skipTest('no solc 0.4.18')
        self.assertEqual([], pids(OLD % ('0.4.18', 'Owned'))[0])                    # the old constructor
        self.assertEqual([(AUTH, 'owned')], pids(OLD % ('0.4.18', 'owned'))[0])     # a misspelt one: anybody can call it

    def test_names_and_flag(self):
        src = 'pragma solidity ^0.8.0;' + TOKEN % CASES['kill'][0]
        if not [v for v in installed() if (0, 8, 0) <= v < (0, 9, 0)]:
            self.skipTest('no solc 0.8')
        self.assertEqual([], pids(src.replace('contract C', 'contract MockC'))[0])
        facts = R.analyze({'t.sol': src})[0]['t.sol']
        self.assertEqual([], R.detect(facts, 1, 999, on=False))
        self.assertEqual([KILL], R.detect(facts, 1, 999, on=True))
        self.assertEqual([], R.detect(None, 1, 999, on=True))


if __name__ == '__main__':
    unittest.main()
