"""Tests for ac_more.py on small hand-written contracts (no project data).
  SOLC_DIR=~/.solcx python3 -I pick_by_class/rules_v14_ctu_ac/test_ac_more.py"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ac_more as M
import ctu_ac as R
import test_ctu_ac as T

SRC = '''pragma solidity ^0.8.0;
interface IT { function transferFrom(address f, address t, uint v) external returns (bool); function allowance(address o, address s) external view returns (uint);
  function approve(address s, uint v) external returns (bool); function balanceOf(address a) external view returns (uint); function transfer(address t, uint v) external returns (bool); }
interface IPool { function deposit(uint v) external; function flash(uint v) external; function swapExactIn(uint v, uint m, address to) external; function swapExactETHForTokens(uint m, address to) external payable; }
library S { function safeApprove(IT t, address s, uint v) internal { require(t.approve(s, v)); } }
contract C {
  using S for IT;
  address owner; IT token; IPool pool; uint price; uint rate; uint unused; bool busy; mapping(address => uint) public balanceOf; mapping(address => uint) shares; mapping(uint => address) held;
  constructor() { owner = msg.sender; }
  modifier onlyOwner() { require(msg.sender == owner); _; }
  function setRate(uint v) external onlyOwner { rate = v; }
  function buy() external payable { shares[msg.sender] += msg.value / price * rate; }
  %s
}'''
NFT = 'function ownerOf(uint id) public view returns (address) { return held[id]; } '
NAMES = {p.split('V15_')[1]: p for p in M.PIDS}
LOAN = 'function executeOperation(address t, uint v, uint fee, address start, bytes calldata d) external returns (bool) { %s (address m, uint n) = abi.decode(d, (address, uint)); IPool(m).deposit(n); return true; }'
CASES = {
    'approve':          ('function f(address s, uint v) external { token.approve(s, v); }', 'OPEN_APPROVE'),
    'approve_lib':      ('function f(IT t, address s, uint v) external { t.safeApprove(s, v); }', 'OPEN_APPROVE'),
    'approve_owner':    ('function f(address s, uint v) external onlyOwner { token.approve(s, v); }', None),
    'approve_fixed':    ('function f(uint v) external { token.approve(address(pool), v); }', None),
    'approve_through':  ('function f(IPool p, uint v) external { token.approve(address(p), v); p.deposit(v); }', None),
    'approve_paid':     ('function f(address s, uint v) external { token.transferFrom(msg.sender, address(this), v); token.approve(s, v); }', None),
    'pull':             ('function f(address a, uint v) external { token.transferFrom(a, address(this), v); shares[msg.sender] += v; }', 'PULL_FROM'),
    'pull_third':       ('function f(address a, address b, uint v) external { token.transferFrom(a, address(this), v); token.transfer(b, v); }', 'PULL_FROM'),
    'pull_credit_same': ('function f(address a, uint v) external { token.transferFrom(a, address(this), v); shares[a] += v; }', None),
    'pull_consent':     ('function f(address a, uint v) external { require(token.allowance(a, msg.sender) >= v); token.transferFrom(a, address(this), v); shares[msg.sender] += v; }', None),
    'pull_wrong_check': ('function f(address a, address b, uint v) external { require(token.allowance(msg.sender, address(this)) >= v); token.transferFrom(a, address(this), v); token.transfer(b, v); }', 'PULL_FROM'),
    'send':             ('function f(address a, uint v) external { token.transfer(a, v); }', 'OPEN_SEND'),
    'send_swap':        ('function f(address a, uint v) external { pool.swapExactIn(v, 0, a); }', 'OPEN_SEND'),
    'send_bought':      ('function f(uint v) external payable { pool.deposit(v); token.transfer(msg.sender, v); }', None),
    'send_asm_buy':     ('function f(uint v, bytes memory d) external { address p = address(pool); assembly { let r := call(gas(), p, 0, add(d, 32), mload(d), 0, 0) if iszero(r) { revert(0, 0) } } token.transfer(msg.sender, v); }', None),
    'send_shares':      ('function f(address a, uint v) external { shares[msg.sender] -= v; token.transfer(a, v); }', None),
    'send_owner':       ('function f(address a, uint v) external onlyOwner { token.transfer(a, v); }', None),
    'loan_no_caller':   (LOAN % '', 'CALLBACK_CALLER'),
    'loan_no_start':    (LOAN % 'require(msg.sender == address(pool));', 'CALLBACK_START'),
    'loan_checked':     (LOAN % 'require(msg.sender == address(pool)); require(start == address(this));', None),
    'loan_flag':        (LOAN % 'require(msg.sender == address(pool)); require(busy);', None),
    'loan_hash':        ('bytes32 want; ' + LOAN % 'require(msg.sender == address(pool)); require(want == keccak256(d));', None),
    'loan_v3_pool':     ('function uniswapV3FlashCallback(uint a, uint b, bytes calldata d) external { require(msg.sender == address(pool)); (address m, uint n) = abi.decode(d, (address, uint)); IPool(m).deposit(n); }', None),
    'loan_v3_own_pool': ('function uniswapV3FlashCallback(uint a, uint b, bytes calldata d) external { (address m, uint n, address p) = abi.decode(d, (address, uint, address)); require(msg.sender == p); IPool(m).deposit(n); }', 'CALLBACK_START'),
    'loan_repay_only':  ('function executeOperation(address t, uint v, uint fee, address start, bytes calldata d) external returns (bool) { IT(t).approve(address(pool), v + fee); return true; }', None),
    'setter':           ('function setPrice(uint v) external { price = v; }', 'OPEN_SETTER'),
    'setter_owner':     ('function setPrice(uint v) external onlyOwner { price = v; }', None),
    'send_swap_eth':    ('function f(address a, uint m) external payable { pool.swapExactETHForTokens{value: msg.value}(m, a); }', None),
    'approve_fill':     ('function f(address s, uint v, bytes calldata d) external { token.approve(s, v); (bool ok,) = address(pool).call(d); require(ok); }', None),
    'loan_for_starter': ('function executeOperation(address t, uint v, uint fee, address start, bytes calldata d) external { require(msg.sender == address(pool)); (address m, uint n) = abi.decode(d, (address, uint)); IT(m).transferFrom(start, address(this), n); IPool(m).deposit(n); }', None),
    'loan_expected':    ('address expected; function go(address p) external onlyOwner { expected = p; } function executeOperation(address t, uint v, uint fee, address start, bytes calldata d) external { require(msg.sender == expected); delete expected; (address m, uint n) = abi.decode(d, (address, uint)); IPool(m).deposit(n); }', None),
    'setter_named_check': ('function enforceIsContractOwner() internal view { require(msg.sender == owner); } function setPrice(uint v) external { enforceIsContractOwner(); price = v; }', None),
    'setter_unused':    ('function setUnused(uint v) external { unused = v; }', None),
    'setter_own_entry': ('function setShare(uint v) external { shares[msg.sender] = v; }', None),
    'setter_paid':      ('function setPrice(uint v) external payable { require(msg.value > 1 ether); price = v; }', None),
    'fixed_mint':       ('function f() external { balanceOf[msg.sender] += 1000; }', 'OPEN_FIXED_MINT'),
    'fixed_mint_once':  ('mapping(address => bool) had; function f() external { require(!had[msg.sender]); had[msg.sender] = true; balanceOf[msg.sender] += 1000; }', None),
    'nft':              ('function f(address a, uint id) external { require(held[id] == a); held[id] = address(0); }', 'NFT_TAKE'),
    'nft_owner':        ('function f(address b, uint id) external { require(held[id] == msg.sender); held[id] = b; }', None),
    'nft_mint':         ('function f(address b, uint id) external { require(held[id] == address(0)); held[id] = b; }', None),
}


def source(body):
    return SRC % ((NFT if 'held[' in body else '') + body)


@unittest.skipIf(not [v for v in T.installed() if (0, 8, 0) <= v < (0, 9, 0)], 'no solc 0.8')
class Cases(unittest.TestCase):
    def test_cases(self):
        for name, (body, want) in CASES.items():
            with self.subTest(name):
                facts, status = M.analyze({'t.sol': source(body)})
                self.assertIsNotNone(facts, status)
                self.assertEqual([NAMES[want]] if want else [], sorted({f['pid'] for f in facts['t.sol']}))

    def test_v14_unchanged_by_the_new_file(self):
        for name, (body, want) in T.CASES.items():
            with self.subTest(name):
                src = 'pragma solidity ^0.8.0;' + T.TOKEN % body
                self.assertEqual(sorted(want), sorted({f['pid'] for f in R.analyze({'t.sol': src})[0]['t.sol']}))

    def test_flag(self):
        facts = M.analyze({'t.sol': source(CASES['send'][0])})[0]['t.sol']
        self.assertEqual([], M.detect(facts, 1, 999))
        self.assertEqual([NAMES['OPEN_SEND']], M.detect(facts, 1, 999, on=True))
        weak = M.analyze({'t.sol': source(CASES['fixed_mint'][0])})[0]['t.sol']
        self.assertEqual([1, []], [len(weak), M.detect(weak, 1, 999, on=True)])


if __name__ == '__main__':
    unittest.main()
