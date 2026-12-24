"""python3 -I test_context_page.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'grading_context'))
from context_page import page

SOURCE = '''pragma solidity ^0.7.0;
library M { function plus(uint a, uint b) internal pure returns (uint) { return a + b; } }
contract Base { uint internal total; bool locked; address boss;
  modifier lock() { require(!locked); locked = true; _; locked = false; }
  modifier onlyBoss() { require(msg.sender == boss); _; }
  function hook() internal virtual { total = 0; } }
contract A is Base { using M for uint; uint cap = 5;
  constructor() { boss = msg.sender; }
  function hook() internal override { super.hook(); }
  function pay(uint n) external lock { hook(); total = total.plus(n); }
  function setTotal(uint n) internal { total = n; }
  function openSet(uint n) public onlyBoss { setTotal(n); }
  function unrelated() public { cap = 6; } }'''
CODE = 'function pay(uint n) external lock { hook(); total = total.plus(n); }'

p = page(SOURCE, 'A', 'pay', CODE)
assert p['code'] == CODE and not p['missing'], p
for shown in ('pragma solidity ^0.7.0', 'modifier lock()', 'return a + b', 'super.hook()', 'total = 0;', 'uint internal total', 'boss = msg.sender',
              'function setTotal', 'function openSet', 'modifier onlyBoss', 'A, Base'):
    assert shown in p['context'], shown
assert 'unrelated' not in p['context']
assert page(SOURCE.replace('modifier lock() { require(!locked); locked = true; _; locked = false; }', 'modifier lock() virtual;'), 'A', 'pay', CODE)['missing']
assert page(SOURCE.replace('contract Base', 'contract Other'), 'A', 'pay', CODE)['missing']
assert page(SOURCE, 'A', 'nothing', 'x')['code'] is None
print('ok')
