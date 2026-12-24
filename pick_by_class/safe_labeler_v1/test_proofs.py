"""SOLC_DIR=DIR python3 -m pytest test_proofs.py    small contracts whose answer is known; None = silent"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, '..', 'exec_check_v1')]
import proofs as P
import unused_return_exec as X

X.load_rules(os.path.join(HERE, '..', 'rules_v13'))
LOCK = 'bool l; modifier lock(){ require(!l); l = true; _; l = false; }'
FAKE = 'bool l; modifier lock(){ require(l); l = true; _; l = false; }'
R = 'contract A { mapping(address=>uint) b; %s function f(uint v) public %s { require(b[msg.sender] >= v); %s } }'
CALL, TAKE = '(bool ok,) = msg.sender.call.value(v)(""); require(ok);', 'b[msg.sender] -= v;'
I = 'contract A { mapping(address=>uint) b; uint t; function f(address to, uint v) public { %s } }'
CASES = [
    ('Reentrancy', R % ('', '', CALL + TAKE), None), ('Reentrancy', R % ('', '', TAKE + CALL), 'SAFE'),
    ('Reentrancy', R % (LOCK, 'lock', CALL + TAKE), 'SAFE'), ('Reentrancy', R % (FAKE, 'lock', CALL + TAKE), None),
    ('Reentrancy', R % (LOCK + ' function g(address o, uint v) public { b[msg.sender] -= v; b[o] += v; }', 'lock', CALL + TAKE), None),        # an unlocked way to the same balance
    ('Reentrancy', R % ('', '', 'msg.sender.transfer(v);' + TAKE), 'SAFE'),
    ('Reentrancy', 'interface T { function transfer(address a, uint v) external returns (bool); } contract A { T t; mapping(address=>uint) b; constructor(T x) public { t = x; } function f(uint v) public { t.transfer(msg.sender, v); b[msg.sender] -= v; } }', 'SAFE'),
    ('Reentrancy', 'interface T { function transfer(address a, uint v) external returns (bool); } contract A { T t; mapping(address=>uint) b; function s(T x) public { t = x; } function f(uint v) public { t.transfer(msg.sender, v); b[msg.sender] -= v; } }', None),
    ('Reentrancy', 'interface T { function transfer(address a, uint v) external returns (bool); } contract A { mapping(address=>uint) b; function f(T t, uint v) public { t.transfer(msg.sender, v); b[msg.sender] -= v; } }', None),
    ('IntegerOU', I % 'require(b[msg.sender] >= v); b[msg.sender] -= v; b[to] += v;', 'SAFE'), ('IntegerOU', I % 'b[msg.sender] -= v; b[to] += v;', None),
    ('IntegerOU', I % 'require(b[msg.sender] - v >= 0); b[msg.sender] -= v;', None), ('IntegerOU', I % 'require(t + v <= 1000); t += v;', None),
    ('IntegerOU', I % 'require(t + v >= t); t += v;', 'SAFE'), ('IntegerOU', I % 'require(b[msg.sender] >= v); b[msg.sender] = 0; b[msg.sender] -= v;', None),
    ('IntegerOU', I % 'require(v <= 100); t = v * 1 ether;', 'SAFE'), ('IntegerOU', I % 't = v * 1 ether;', None),
    ('IntegerOU', 'contract A { struct S { uint a; uint c; } uint t; function f(S memory s, uint v) public payable { require(s.a + s.c <= v); t = v; } }', None),
    ('DoS', R % ('', '', TAKE + 'msg.sender.transfer(v);'), 'SAFE'),
    ('DoS', 'contract A { address payable k; uint p; function f() public payable { require(msg.value > p); k.transfer(p); k = msg.sender; p = msg.value; } }', None),
    ('DoS', 'contract A { address payable[] a; function j() public { a.push(msg.sender); } function f() public { for (uint i; i < a.length; i++) msg.sender.transfer(1); } }', None),
]


@pytest.mark.parametrize('cls,body,want', CASES)
def test(cls, body, want):
    src = 'pragma solidity 0.5.17; pragma experimental ABIEncoderV2; ' + body
    out, why = X._solc((0, 5, 17), src, False)
    assert out, why
    rows = [r for r in P.verdicts(out['sources']['a.sol']['ast'], src, (0, 5, 17)) if r['class'] == cls and r['function'] == 'f']
    assert len(rows) == 1 and rows[0]['label'] == want, rows and rows[0]['why']
